#! /usr/bin/env python
# -*- coding: utf-8 -*-
# AirPort - Indigo plugin for Apple AirPort base stations and Time Capsules
# Author: Durosity
# ACP protocol support ported in part from node-acp (MIT, (c) Samuel Elliott).

import json
import logging
import os
import queue
import re
import socket
import threading
import time
import xml.etree.ElementTree as ET

import indigo

from airport_acp import ACPClient, ACPError, AuthenticationError
from airport_acp import wifi as wifi_ops
from airport_acp.device import read_states, _uptime_text
from airport_acp.v1 import ACPv1Client, read_states as v1_read_states, decode as v1_decode
from airport_acp.scan import scan as acp_scan, GEN_V1, GEN_CURRENT, GEN_SNMP
from airport_acp.values import decode as acp_decode
from airport_acp import settings as acp_settings
from airport_acp.catalogue import PROPERTIES as ACP_PROPERTIES
from airport_acp import snmp_status
from airport_legacy import (LegacyBaseStation, LegacyError, SNMPError, SNMPTimeout,
                            discover as legacy_discover, read_states as legacy_read_states)

try:
    from zeroconf import Zeroconf, ServiceBrowser, ServiceStateChange
except ImportError:  # plugin still works by IP address without Bonjour
    Zeroconf = None

PLUGIN_ID = "com.durosity.indigoplugin.airport"
DEVICE_TYPE = "airportBaseStation"
LEGACY_TYPE = "legacyBaseStation"
V1_TYPE = "acpV1BaseStation"
V1_SNOW_TYPE = "acpV1Snow"
V1_TYPES = (V1_TYPE, V1_SNOW_TYPE)

# Model-family device types. Each runs one of three admin protocols, kept in the
# device's "protocol" property: "acp" (802.11n/ac), "v1" (Snow, 802.11g) or
# "snmp" (Graphite). Older devices of the types above convert themselves.
EXTREME_TYPE = "airportExtreme"
EXPRESS_TYPE = "airportExpress"
TIME_CAPSULE_TYPE = "airportTimeCapsule"
STATION_TYPE = "airportStation"
FAMILY_TYPES = (EXTREME_TYPE, EXPRESS_TYPE, TIME_CAPSULE_TYPE, STATION_TYPE)
OLD_TYPE_PROTOCOL = {DEVICE_TYPE: "acp", LEGACY_TYPE: "snmp", V1_TYPE: "v1", V1_SNOW_TYPE: "v1"}
FAMILY_NAMES = {EXTREME_TYPE: "AirPort Extreme", EXPRESS_TYPE: "AirPort Express",
                TIME_CAPSULE_TYPE: "Time Capsule", STATION_TYPE: "AirPort Base Station"}


def model_label(protocol, family, states):
    """A readable model name, e.g. "AirPort Express 802.11g", from what the unit reports."""
    from airport_acp.v1 import RADIO_IGNORES_RASTATE
    if protocol == "snmp":
        return "AirPort Graphite"
    if protocol == "v1":
        if states.get("productId") in RADIO_IGNORES_RASTATE:
            return "AirPort Snow"
        return FAMILY_NAMES[family] + " 802.11g"
    return FAMILY_NAMES[family]


def protocol_of(dev):
    return dev.pluginProps.get("protocol") or OLD_TYPE_PROTOCOL.get(dev.deviceTypeId, "acp")


# syAP product IDs seen on real units (extend as new models are tested)
PRODUCT_FAMILY = {1: STATION_TYPE, 3: EXTREME_TYPE, 102: EXPRESS_TYPE, 105: EXTREME_TYPE, 107: EXPRESS_TYPE,
                  113: TIME_CAPSULE_TYPE, 115: EXPRESS_TYPE}


def family_for(protocol, states):
    """Which family device type a unit belongs to, from what it reports."""
    from airport_acp.v1 import RADIO_IGNORES_RASTATE
    if protocol == "snmp":
        return STATION_TYPE                      # Graphite
    if protocol == "v1":
        if states.get("productId") in RADIO_IGNORES_RASTATE:
            return STATION_TYPE                  # Snow
        return EXPRESS_TYPE if ("airplayName" in states or "airplayEnabled" in states) else EXTREME_TYPE
    if states.get("productId") in PRODUCT_FAMILY and protocol == "acp":
        return PRODUCT_FAMILY[states["productId"]]
    if str(states.get("model", "")).startswith("TimeCapsule") or states.get("diskCount"):
        return TIME_CAPSULE_TYPE
    # only an AirPort Express has AirPlay settings (auRR is there even before a speaker name is set)
    if "airplayName" in states or "airplayEnabled" in states:
        return EXPRESS_TYPE
    return EXTREME_TYPE
BONJOUR_SERVICE = "_airport._tcp.local."
RESTART_GRACE = 300     # seconds a unit may stay unreachable after we restart it
RESTART_POLL = 15       # poll interval while waiting for a restart to finish
MIN_POLL = 30


def _norm_mac(text):
    return str(text or "").replace("-", ":").lower()


def _usable_ipv4(addresses):
    for address in addresses or []:
        if address.count(".") == 3 and not address.startswith("169.254."):
            return address
    return ""


def _parse_txt(raw):
    """AirPort TXT records hold comma-separated key=value pairs."""
    out, i = {}, 0
    raw = raw or b""
    while i < len(raw):
        length = raw[i]
        entry = raw[i + 1:i + 1 + length].decode("utf-8", "replace")
        i += 1 + length
        for part in entry.split(","):
            if "=" in part:
                key, value = part.split("=", 1)
                out[key.strip()] = value.strip()
    return out


class Plugin(indigo.PluginBase):

    def __init__(self, plugin_id, plugin_display_name, plugin_version, plugin_prefs, **kwargs):
        super().__init__(plugin_id, plugin_display_name, plugin_version, plugin_prefs, **kwargs)
        self.debug = bool(plugin_prefs.get("showDebugInfo", False))
        self.locks = {}
        self.next_poll = {}
        self.restarting = {}        # dev.id -> deadline
        self.restart_started = {}   # dev.id -> time the restart was requested
        self.pending = {}           # dev.id -> True while a stored change awaits restart
        self.last_uptime = {}
        self.traffic_prev = {}
        self.pending_settings = {}
        self.bonjour = {}           # service name -> {"txt": {...}, "addresses": [...]}
        self.bonjour_queue = queue.Queue()
        self.zeroconf = None
        self.browser = None
        self.static_states = self._load_static_states()
        self.protocol_states = self._load_protocol_states()
        threading.Thread(target=self._refresh_dnssd, daemon=True).start()
        self.recheck_create = False
        self.triggers = {}
        self.syslog_thread = None
        self.syslog_sock = None
        self.syslog_stop = False

    # ------------------------------------------------------------------ lifecycle
    def startup(self):
        self._apply_logging()
        if self.pluginPrefs.get("bonjourEnabled", True):
            self._start_bonjour()
        if self.pluginPrefs.get("syslogEnabled", False):
            self._start_syslog()
        self.logger.info("AirPort plugin started")

    def shutdown(self):
        self._stop_bonjour()
        self._stop_syslog()

    def closedPrefsConfigUi(self, values_dict, user_cancelled):
        if user_cancelled:
            return
        self.debug = bool(values_dict.get("showDebugInfo", False))
        self.pluginPrefs["traceProtocol"] = bool(values_dict.get("traceProtocol", False))
        self._apply_logging()
        if values_dict.get("bonjourEnabled", True):
            self._start_bonjour()
        else:
            self._stop_bonjour()
        if values_dict.get("autoCreate", False):
            self.recheck_create = True   # handled on the main loop
        if values_dict.get("syslogEnabled", False):
            self._start_syslog()
        else:
            self._stop_syslog()
        self._apply_poll_prefs(values_dict)

    def _apply_logging(self):
        level = logging.DEBUG if self.debug else logging.INFO
        self.indigo_log_handler.setLevel(level)
        lib = logging.getLogger("airport_acp")
        if self.indigo_log_handler not in lib.handlers:
            lib.addHandler(self.indigo_log_handler)
        lib.propagate = False
        trace = self.debug and bool(self.pluginPrefs.get("traceProtocol", False))
        lib.setLevel(logging.DEBUG if trace else logging.INFO)

    def _default_poll(self):
        try:
            return max(MIN_POLL, int(self.pluginPrefs.get("defaultPollInterval", 300)))
        except (TypeError, ValueError):
            return 300

    def validatePrefsConfigUi(self, values_dict):
        errors = indigo.Dict()
        try:
            if int(values_dict.get("defaultPollInterval", 300)) < MIN_POLL:
                errors["defaultPollInterval"] = "Use at least %d seconds." % MIN_POLL
        except (TypeError, ValueError):
            errors["defaultPollInterval"] = "Enter a number of seconds."
        if errors:
            return False, values_dict, errors
        return True, values_dict

    def _apply_poll_prefs(self, values_dict):
        if values_dict.get("applyPollToAll"):
            count = 0
            for dev in indigo.devices.iter("self"):
                props = dev.pluginProps
                if props.get("pollInterval", "") != "":
                    props["pollInterval"] = ""
                    dev.replacePluginPropsOnServer(props)
                    count += 1
            self.logger.info("default poll interval (%s seconds) now used by every base station (%d changed)"
                             % (values_dict.get("defaultPollInterval"), count))
            values_dict["applyPollToAll"] = False
            self.pluginPrefs["applyPollToAll"] = False
        for dev in indigo.devices.iter("self"):
            self.next_poll[dev.id] = min(self.next_poll.get(dev.id, 0), time.time() + 2)

    def _load_protocol_states(self):
        """State ids each protocol can fill (protocol_states.json, kept from the original
        per-protocol device types). The family types carry the union, so each device shows
        only its own protocol's states."""
        result = {}
        paths = [os.path.join(os.getcwd(), "protocol_states.json")]
        if getattr(self, "pluginFolderPath", None):
            paths.insert(0, os.path.join(self.pluginFolderPath, "Contents", "Server Plugin", "protocol_states.json"))
        for path in paths:
            try:
                result = {k: set(v) for k, v in json.load(open(path)).items()}
                break
            except (OSError, ValueError):
                continue
        # Also allow every state the protocol's reader can set (some, like airplayName or
        # statusLight, are defined by another protocol's type but filled by this one too).
        here = os.path.dirname(paths[-1])
        for protocol, source in (("acp", "airport_acp/device.py"), ("v1", "airport_acp/v1.py"),
                                 ("snmp", "airport_legacy/legacy.py")):
            try:
                text = open(os.path.join(here, source)).read()
            except OSError:
                continue
            result.setdefault(protocol, set()).update(re.findall(r'(?:s|states)\["([A-Za-z0-9_]+)"\]\s*=', text))
        return result

    def _load_static_states(self):
        # Indigo runs plugin.py without __file__; the working directory is
        # the bundle's "Server Plugin" folder, and pluginFolderPath is the bundle.
        candidates = [os.path.join(os.getcwd(), "Devices.xml")]
        folder = getattr(self, "pluginFolderPath", None)
        if folder:
            candidates.insert(0, os.path.join(folder, "Contents", "Server Plugin", "Devices.xml"))
        for path in candidates:
            try:
                root = ET.parse(path).getroot()
                return {s.get("id") for s in root.iter("State")}
            except Exception:
                continue
        self.logger.warning("could not read Devices.xml; model-specific states may be duplicated")
        return set()

    # ------------------------------------------------------------------ devices
    def deviceStartComm(self, dev):
        if not dev.pluginProps.get("protocol"):
            props = dev.pluginProps
            props["protocol"] = protocol_of(dev)
            dev.replacePluginPropsOnServer(props)
            dev = indigo.devices[dev.id]
        self.locks.setdefault(dev.id, threading.Lock())
        self.next_poll[dev.id] = 0
        dev.stateListOrDisplayStateIdChanged()
        if not dev.pluginProps.get("password"):
            self._set_status(dev, "no password", "not set", error=True)

    def deviceStopComm(self, dev):
        self.next_poll.pop(dev.id, None)

    def validateDeviceConfigUi(self, values_dict, type_id, dev_id):
        errors = indigo.Dict()
        if not values_dict.get("address", "").strip():
            errors["address"] = "Enter the base station's IP address or hostname."
        try:
            if values_dict.get("pollInterval", "") != "" and int(values_dict.get("pollInterval")) < MIN_POLL:
                errors["pollInterval"] = "Use at least %d seconds." % MIN_POLL
        except ValueError:
            errors["pollInterval"] = "Enter a number of seconds."
        if errors:
            return False, values_dict, errors
        values_dict["address"] = values_dict["address"].strip()
        if dev_id and "cfg_name" in values_dict and values_dict.get("cfgReady"):
            changes, problem = self._pending_config(values_dict, dev_id)
            if problem:
                errors["cfg_name"] = problem
                return False, values_dict, errors
            self.pending_settings[dev_id] = changes
        values_dict["cfg_wifiPassword"] = ""       # never stored in the device's properties
        values_dict["cfg_wepKey"] = ""
        return True, values_dict

    def getDeviceStateList(self, dev):
        state_list = indigo.PluginBase.getDeviceStateList(self, dev)
        allowed = self.protocol_states.get(protocol_of(dev)) if dev.deviceTypeId in FAMILY_TYPES else None
        if allowed:
            # family types hold every protocol's states; show only the ones this unit can fill
            state_list = [st for st in state_list if st.get("Key") in allowed or st.get("Key") == "onOffState"]
        if dev.deviceTypeId in FAMILY_TYPES and dev.deviceTypeId != EXPRESS_TYPE:
            # only the AirPort Express plays audio (AirTunes / AirPlay)
            state_list = [st for st in state_list if st.get("Key") not in ("airplayName", "airplayEnabled", "airplayPasswordSet")]
        try:
            extras = json.loads(dev.pluginProps.get("extraStates", "[]"))
        except ValueError:
            extras = []
        for key, kind in extras:
            label = key.replace("_", " ")
            if kind == "Number":
                state_list.append(self.getDeviceStateDictForNumberType(key, label, label))
            elif kind == "Boolean":
                state_list.append(self.getDeviceStateDictForBoolTrueFalseType(key, label, label))
            else:
                state_list.append(self.getDeviceStateDictForStringType(key, label, label))
        return state_list

    # ------------------------------------------------------------------ settings in the device window
    def region_list(self, filter="", values_dict=None, type_id="", target_id=0):
        from airport_acp.regions import choices
        return [("keep", "(leave as it is)")] + [(str(code), label) for code, label in choices()]

    def action_set_region(self, plugin_action, dev):
        from airport_acp.regions import name as region_name
        try:
            code = int(plugin_action.props.get("region", ""))
        except ValueError:
            self.logger.error('"%s": choose a region' % dev.name)
            return
        self._write_setting(dev, {"syRe": code.to_bytes(4, "big")}, "region",
                            "Wi-Fi region (to %s)" % region_name(code), bool(plugin_action.props.get("restart", True)),
                            needs_restart=True)

    def timezone_list(self, filter="", values_dict=None, type_id="", target_id=0):
        from airport_acp.timezone import zone_names
        return [("keep", "(leave as it is)")] + [(z, z.replace("_", " ")) for z in zone_names()]

    def action_set_time(self, plugin_action, dev):
        from airport_acp import timezone as tzmod
        props = plugin_action.props
        values, what = {}, []
        zone = props.get("zone", "keep")
        if zone and zone != "keep":
            try:
                values["timz"] = tzmod.build(zone)
            except ValueError as err:
                self.logger.error('"%s": %s' % (dev.name, err))
                return
            what.append("time zone %s" % zone)
        if props.get("automatic", "keep") != "keep":
            server = (props.get("server") or "time.apple.com").strip() if props.get("automatic") == "on" else ""
            values["ntSV"] = server.encode("utf-8")
            what.append("automatic time %s" % ("on (%s)" % server if server else "off"))
        if not values:
            self.logger.info('"%s": nothing to change' % dev.name)
            return
        self._write_setting(dev, values, "time", ", ".join(what), bool(props.get("restart", True)),
                            optional=("timz", "ntSV"), needs_restart=True)

    def action_set_snmp_community(self, plugin_action, dev):
        community = (plugin_action.props.get("community") or "").strip()
        if not community:
            self.logger.error('"%s": enter an SNMP community' % dev.name)
            return
        self._write_setting(dev, {"snCS": community.encode("utf-8")}, "snmp-community", "SNMP community",
                            bool(plugin_action.props.get("restart", True)), optional=("snCS",), needs_restart=True)

    def action_set_firmware_checks(self, plugin_action, dev):
        from airport_acp.timezone import FIRMWARE_CHECK
        on = plugin_action.props.get("enabled", "on") == "on"
        values = {"SUEn": b"\x01" if on else b"\x00"}
        if on:
            values["SUFq"] = FIRMWARE_CHECK[plugin_action.props.get("frequency", "weekly")].to_bytes(4, "big")
        self._write_setting(dev, values, "firmware-checks", "firmware update checks (%s)" % (
            plugin_action.props.get("frequency", "weekly") if on else "off"), bool(plugin_action.props.get("restart", False)),
            immediate=False)

    # ---------------------------------------------------------------- router settings
    def _modify_and_write(self, dev, code, change, label, what, restart):
        """Read a structured setting, change it, and write it back verified."""
        try:
            with self._client(dev) as client:
                raw = client.get_raw([code]).get(code)
        except (ACPError, OSError) as err:
            self.logger.error('"%s": could not read %s: %s' % (dev.name, what, err))
            return
        try:
            new, changed = change(raw if isinstance(raw, bytes) else b"")
        except ValueError as err:
            self.logger.error('"%s": %s' % (dev.name, err))
            return
        if not changed:
            self.logger.info('"%s": %s: nothing to change' % (dev.name, what))
            return
        self._write_setting(dev, {code: new}, label, what, restart, optional=(code,), needs_restart=True)

    def action_set_router_mode(self, plugin_action, dev):
        from airport_acp.router import MODES
        mode = plugin_action.props.get("mode", "bridge")
        self._write_setting(dev, dict(MODES[mode]), "router-mode",
                            "router mode (%s)" % ("bridge" if mode == "bridge" else "DHCP and NAT"),
                            bool(plugin_action.props.get("restart", True)), needs_restart=True)

    def action_set_dhcp_range(self, plugin_action, dev):
        from airport_acp.router import dhcp_range
        props = plugin_action.props
        try:
            values = dhcp_range(props.get("start", ""), props.get("end", ""), float(props.get("leaseHours", "24")) * 3600)
        except ValueError as err:
            self.logger.error('"%s": %s' % (dev.name, err))
            return
        self._write_setting(dev, values, "dhcp-range", "DHCP range %s to %s" % (props.get("start"), props.get("end")),
                            bool(props.get("restart", True)), needs_restart=True)

    def action_add_reservation(self, plugin_action, dev):
        from airport_acp import router
        p = plugin_action.props
        self._modify_and_write(dev, "DRes", lambda raw: (router.set_reservation(raw, p.get("mac", ""), p.get("ip", ""),
                                                                                  p.get("description", "")), True),
                               "dhcp-reservation", "DHCP reservation for %s" % p.get("mac", ""), bool(p.get("restart", True)))

    def action_remove_reservation(self, plugin_action, dev):
        from airport_acp import router
        p = plugin_action.props
        self._modify_and_write(dev, "DRes", lambda raw: router.remove_reservation(raw, p.get("mac", "")),
                               "dhcp-reservation", "DHCP reservations (removed %s)" % p.get("mac", ""),
                               bool(p.get("restart", True)))

    def action_add_port_mapping(self, plugin_action, dev):
        from airport_acp import router
        p = plugin_action.props
        self._modify_and_write(dev, "fire", lambda raw: (router.set_port_mapping(
            raw, p.get("description", ""), p.get("host", ""), p.get("tcpPublic", ""), p.get("tcpPrivate", ""),
            p.get("udpPublic", ""), p.get("udpPrivate", "")), True),
            "port-mapping", "port mapping %s" % (p.get("description") or p.get("tcpPublic") or p.get("udpPublic")),
            bool(p.get("restart", True)))

    def action_remove_port_mapping(self, plugin_action, dev):
        from airport_acp import router
        p = plugin_action.props
        self._modify_and_write(dev, "fire", lambda raw: router.remove_port_mapping(raw, p.get("description", "")),
                               "port-mapping", "port mappings (removed %s)" % p.get("description", ""),
                               bool(p.get("restart", True)))

    def action_v1_access_control(self, plugin_action, dev):
        """MAC address access control on the 802.11g models (ACP v1)."""
        from airport_acp.v1 import ACPv1Client, acl_entries, acl_table, write_verified as v1_write
        if protocol_of(dev) != "v1":
            self.logger.error('"%s": this action is for the 802.11g AirPort Express and Extreme' % dev.name)
            return
        if not dev.pluginProps.get("password"):
            self.logger.error('"%s": no admin password set' % dev.name)
            return
        p = plugin_action.props
        op = p.get("operation", "add")
        mac = (p.get("macRemove" if op == "remove" else "mac") or "").strip().lower().replace("-", ":")
        if op in ("add", "remove") and not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
            self.logger.error('"%s": not a MAC address: %s' % (dev.name, p.get("mac")))
            return
        with self.locks.setdefault(dev.id, threading.Lock()):
            try:
                client = ACPv1Client(dev.pluginProps.get("address", ""), dev.pluginProps.get("password"))
                current = client.get_raw(["acTa", "acEn"])
                entries = acl_entries(current.get("acTa"))
                writes = {}
                if op == "add":
                    entries = [e for e in entries if e[0] != mac] + [(mac, (p.get("description") or "").strip())]
                    writes["acTa"] = acl_table(entries)
                    if p.get("enable", True):
                        writes["acEn"] = b"\x01"
                elif op == "remove":
                    entries = [e for e in entries if e[0] != mac]
                    writes["acTa"] = acl_table(entries)
                elif op == "on":
                    if not entries:
                        self.logger.error('"%s": add at least one device before turning access control on, '
                                          'or nothing could join' % dev.name)
                        return
                    writes["acEn"] = b"\x01"
                elif op == "off":
                    writes["acEn"] = b"\x00"
                for code, value in writes.items():          # one property per connection
                    v1_write(client, {code: value}, self._backup_dir(), str(dev.id), "access-control")
                if op == "add" and writes.get("acEn") == b"\x01" and len(entries) == 1:
                    self.logger.warning('"%s": access control is on, so only %s can join now' % (dev.name, mac))
                if p.get("restart", True):
                    client.set_raw({}, reboot=True)
            except (ACPError, OSError, ValueError) as err:
                self.logger.error('"%s": could not change access control: %s' % (dev.name, err))
                return
        self.logger.info('"%s": access control %s (verified)%s' % (
            dev.name, {"add": "entry for %s added" % mac, "remove": "entry for %s removed" % mac,
                       "on": "turned on", "off": "turned off"}[op],
            "; restarting to apply" if p.get("restart", True) else "; applies when the base station next restarts"))
        if p.get("restart", True):
            self._mark_restarting(dev)

    def action_set_setup_over_wan(self, plugin_action, dev):
        allow = plugin_action.props.get("allow", "on") == "on"
        if not allow:
            self.logger.warning('"%s": with setup over WAN off, a base station in router mode stops answering '
                                'this Mac if the Mac is on its internet side' % dev.name)
        self._write_setting(dev, {"waNM": b"\x00" if allow else b"\x01"}, "setup-over-wan",
                            "setup over WAN (%s)" % ("allowed" if allow else "not allowed"), False,
                            optional=("waNM",), immediate=True)

    def action_set_internet(self, plugin_action, dev):
        from airport_acp import router
        p = plugin_action.props
        kind = p.get("kind", "dhcp")
        values = {}
        if kind == "pppoe":
            account = (p.get("account") or "").strip()
            if not account:
                self.logger.error('"%s": enter the PPPoE account name' % dev.name)
                return
            sc, ac = router.PPPOE_MODES[p.get("connection", "alwayson")]
            values.update(dict(router.MODES["dhcpnat"]))
            values.update({"waCV": router.WAN_PPPOE.to_bytes(4, "big"), "peUN": account.encode("utf-8"),
                           "peSC": sc, "peAC": ac})
            if p.get("password"):
                values["pePW"] = p["password"].encode("utf-8")
            idle = 0 if p.get("connection", "alwayson") == "alwayson" else int(float(p.get("idleMinutes", "0") or 0) * 60)
            values["peID"] = idle.to_bytes(4, "big")
            what = "internet connection (PPPoE, %s)" % p.get("connection", "alwayson")
        elif kind == "static":
            try:
                values = {"waCV": router.WAN_STATIC.to_bytes(4, "big"), "waIP": router.ip_bytes(p.get("ip", "")),
                          "waSM": router.ip_bytes(p.get("mask", "255.255.255.0")),
                          "waRA": router.ip_bytes(p.get("router", "")),
                          "waD1": router.ip_bytes(p.get("dns1") or "0.0.0.0"),
                          "waD2": router.ip_bytes(p.get("dns2") or "0.0.0.0"),
                          "waDN": (p.get("domain") or "").strip().encode("utf-8")}
            except ValueError as err:
                self.logger.error('"%s": %s' % (dev.name, err))
                return
            self.logger.warning('"%s": with a static address the base station moves to %s; the device\'s address is '
                                'updated to match' % (dev.name, p.get("ip")))
            what = "internet connection (static %s)" % p.get("ip")
            props = dev.pluginProps
            if props.get("address") != p.get("ip"):
                props["address"] = p.get("ip").strip()
                self._pending_address = (dev.id, props)
        else:
            values = {"waCV": router.WAN_DHCP.to_bytes(4, "big"), "pePW": b"", "peUN": b""}
            what = "internet connection (DHCP)"
        self._write_setting(dev, values, "internet", what, bool(p.get("restart", True)),
                            optional=("peUN", "pePW", "peSC", "peAC", "peID", "waD1", "waD2", "waDN"), needs_restart=True)
        pending = getattr(self, "_pending_address", None)
        if pending and pending[0] == dev.id:
            dev.replacePluginPropsOnServer(pending[1])
            self._pending_address = None

    def action_set_nat_options(self, plugin_action, dev):
        p = plugin_action.props
        values = {}
        if p.get("natPmp", "keep") != "keep":
            values["naFl"] = (1 if p.get("natPmp") == "on" else 0).to_bytes(4, "big")
        if p.get("defaultHostChange"):
            host = (p.get("defaultHost") or "").strip()
            try:
                from airport_acp.router import ip_bytes
                values["nDMZ"] = ip_bytes(host) if host else bytes(4)
            except ValueError:
                self.logger.error('"%s": not an IPv4 address: %s' % (dev.name, host))
                return
        if not values:
            self.logger.info('"%s": nothing to change' % dev.name)
            return
        self._write_setting(dev, values, "nat-options", "NAT options", bool(p.get("restart", True)),
                            optional=("nDMZ",), needs_restart=True)

    CFG_FIELDS = ("cfg_name", "cfg_wifi", "cfg_network", "cfg_wifiPassword", "cfg_channel1", "cfg_channel2",
                  "cfg_airplayName")

    def getDeviceConfigUiValues(self, plugin_props, type_id, dev_id):
        """Fill the 'Base station settings' section from what the unit last reported."""
        values = indigo.Dict(plugin_props)
        errors = indigo.Dict()
        try:
            dev = indigo.devices[dev_id]
        except (KeyError, TypeError):
            dev = None
        st = dev.states if dev is not None else {}
        protocol = plugin_props.get("protocol") or (protocol_of(dev) if dev is not None else "acp")
        # settings are only offered once a login has read the unit (not read-only SNMP, not a wrong password)
        values["cfgReady"] = bool(plugin_props.get("password")) and st.get("status") == "online" and (
            st.get("credentialStatus", "ok") == "ok")
        values["cfg_name"] = st.get("name", "") or ""
        if protocol == "acp":
            values["cfg_network"] = st.get("radio1_network", "") or ""
            values["cfg_channel1"] = "0" if st.get("radio1_channelMode") == "automatic" else str(st.get("radio1_channel", "") or "")
            values["cfg_channel2"] = "0" if st.get("radio2_channelMode") == "automatic" else str(st.get("radio2_channel", "") or "")
            values["hasRadio2"] = bool(st.get("radio2_network") or st.get("radio2_channel"))
            values["isSecured"] = str(st.get("radio1_security", "none")) not in ("none", "")
        else:
            values["cfg_network"] = st.get("networkName", "") or ""
            values["cfg_channel1"] = "0" if st.get("channelMode") == "automatic" else str(st.get("channel", "") or "")
            values["hasRadio2"] = False
            values["isSecured"] = False
        values["canWifiOff"] = "onOffState" in st
        label = st.get("radio1_security") if protocol == "acp" else st.get("security")
        current = {"none": 0, "WPA Personal": 3, "WPA/WPA2 Personal": 4, "WPA2 Personal": 5}.get(label) if label else None
        values["cfg_security"] = str(current) if current is not None else "keep"
        values["cfg_securityCurrent"] = str(current) if current is not None else ""
        # Graphite/Snow use WEP only (their own actions); everything else can be secured here
        values["canSecure"] = protocol == "acp" or (protocol == "v1" and st.get("productId") != 1)
        values["cfg_wifi"] = "on" if st.get("onOffState", True) else "off"
        values["hasAirPlay"] = dev is not None and dev.deviceTypeId == EXPRESS_TYPE
        values["cfg_airplayName"] = st.get("airplayName", "") or ""
        values["cfg_wifiPassword"] = ""
        values["cfg_wepKey"] = ""
        values["cfg_wepOff"] = False
        # WEP-only models: the Graphite (SNMP) and the Snow (ACP v1, product 1)
        values["isGraphite"] = protocol == "snmp" or (protocol == "v1" and st.get("productId") == 1)
        # only trust the region once a login has read it (an unread state is 0, which is "United States")
        known_region = bool(st.get("region"))
        values["cfg_region"] = str(st.get("regionCode")) if known_region else "keep"
        values["cfg_regionCurrent"] = values["cfg_region"]
        values["hasRegion"] = protocol == "acp"
        values["cfg_zone"] = st.get("timeZone") or "keep"
        values["cfg_zoneCurrent"] = st.get("timeZone") or ""
        values["cfg_autoTime"] = bool(st.get("ntpServer"))
        values["cfg_autoTimeCurrent"] = bool(st.get("ntpServer"))
        values["hasTime"] = protocol == "acp"
        values["cfg_restart"] = True
        # network mode and the settings only AirPort Utility 5.6 shows: offered with "Leave as it is", so the
        # window opens instantly instead of reading them from the unit
        values["hasAdvanced"] = protocol == "acp"
        values["hasDisks"] = protocol == "acp" and bool(st.get("diskCount") or (dev is not None and dev.deviceTypeId == TIME_CAPSULE_TYPE))
        for key, default in (("cfg_netMode", "keep"), ("cfg_joinOrExtend", False), ("cfg_unplug", False), ("cfg_snmp", "keep"),
                             ("cfg_multicast", "keep"), ("cfg_groupKey", ""), ("cfg_guest", "keep"), ("cfg_setWorkgroup", False),
                             ("cfg_workgroup", ""), ("cfg_wins", "")):
            values[key] = default
        return values, errors

    def device_net_mode_changed(self, values_dict, type_id="", dev_id=0):
        values_dict["cfg_joinOrExtend"] = values_dict.get("cfg_netMode") in ("join", "extend")
        if not values_dict["cfg_joinOrExtend"]:
            values_dict["cfg_unplug"] = False
        return values_dict

    def _pending_config(self, values_dict, dev_id):
        """Collect the settings the user changed; never keep the Wi-Fi password in the props."""
        try:
            st = indigo.devices[dev_id].states
        except (KeyError, TypeError):
            return {}, "the device must be saved once before its settings can be changed"
        protocol = values_dict.get("protocol") or OLD_TYPE_PROTOCOL.get(indigo.devices[dev_id].deviceTypeId, "acp")
        changes = {}
        name = (values_dict.get("cfg_name") or "").strip()
        if name and name != st.get("name"):
            changes["name"] = name
        network = (values_dict.get("cfg_network") or "").strip()
        current_net = st.get("radio1_network") if protocol == "acp" else st.get("networkName")
        if network and network != current_net:
            changes["network"] = network
        for n in (1, 2):
            text = (values_dict.get("cfg_channel%d" % n) or "").strip()
            if not text:
                continue
            try:
                channel = int(text)
            except ValueError:
                return {}, "channel %d must be a number (0 = automatic)" % n
            if protocol == "acp":
                auto = st.get("radio%d_channelMode" % n) == "automatic"
                if (channel == 0 and not auto) or (channel and (auto or channel != st.get("radio%d_channel" % n))):
                    changes["channel%d" % n] = channel
            elif n == 1:
                auto = st.get("channelMode") == "automatic"
                if (channel == 0 and st.get("channelMode") == "fixed") or (channel and (auto or channel != st.get("channel"))):
                    changes["channel1"] = channel
        if values_dict.get("isGraphite"):
            key = (values_dict.get("cfg_wepKey") or "").strip().replace(":", "").replace(" ", "")
            if key:
                if len(key) != 10 or any(c not in "0123456789abcdefABCDEF" for c in key):
                    return {}, "the WEP key must be 10 hexadecimal digits (0-9, A-F)"
                if values_dict.get("cfg_wepOff"):
                    return {}, "enter a WEP key or turn WEP off, not both"
                changes["wepKey"] = key
            elif values_dict.get("cfg_wepOff") and st.get("encryption"):
                changes["wepOff"] = True
        password = values_dict.get("cfg_wifiPassword") or ""
        security = values_dict.get("cfg_security", "keep")
        if security not in ("keep", "") and security != values_dict.get("cfg_securityCurrent", ""):
            changes["security"] = int(security)
            if int(security) and not password:
                return {}, "enter a Wi-Fi password for the new security setting"
        if password:
            if not 8 <= len(password) <= 63:
                return {}, "the Wi-Fi password must be 8 to 63 characters"
            if security == "0":
                return {}, "a password needs WPA security, not None"
            changes["password"] = password
        if "onOffState" in st:
            want = values_dict.get("cfg_wifi", "on") == "on"
            if want != bool(st.get("onOffState")):
                changes["wifi"] = want
        zone = values_dict.get("cfg_zone", "keep")
        if zone not in ("keep", "", values_dict.get("cfg_zoneCurrent", "")):
            changes["zone"] = zone
        if protocol == "acp" and bool(values_dict.get("cfg_autoTime")) != bool(values_dict.get("cfg_autoTimeCurrent")):
            changes["autoTime"] = bool(values_dict.get("cfg_autoTime"))
        region = values_dict.get("cfg_region", "keep")
        if region not in ("keep", "", values_dict.get("cfg_regionCurrent", "")):
            changes["region"] = int(region)
        airplay = (values_dict.get("cfg_airplayName") or "").strip()
        if airplay and airplay != (st.get("airplayName") or ""):
            changes["airplayName"] = airplay
        if protocol == "acp":
            mode = values_dict.get("cfg_netMode", "keep")
            if mode in ("create", "join", "extend"):
                if mode != "create":
                    if not values_dict.get("cfg_unplug"):
                        return {}, "tick UNPLUG ETHERNET to join or extend a network"
                    if not changes.get("network") and not network:
                        return {}, "enter the name of the network to %s in Wi-Fi network name" % mode
                # the name / security / password go with the mode, on the first radio only
                nm = {"mode": mode}
                for key in ("network", "security", "password"):
                    if key in changes:
                        nm[key] = changes.pop(key)
                if mode != "create" and "network" not in nm:
                    nm["network"] = network
                changes["networkMode"] = nm
            adv = {}
            for key in ("snmp", "multicast", "guest"):
                if values_dict.get("cfg_" + key, "keep") not in ("keep", ""):
                    adv[key] = values_dict["cfg_" + key]
            gk = (values_dict.get("cfg_groupKey") or "").strip()
            if gk:
                try:
                    if not 0 < float(gk) <= 24 * 30:
                        raise ValueError
                except ValueError:
                    return {}, "the WPA group key timeout is a number of hours"
                adv["groupKeyHours"] = gk
            if values_dict.get("cfg_setWorkgroup"):
                adv["setWorkgroup"] = True
                adv["workgroup"] = (values_dict.get("cfg_workgroup") or "").strip()
                adv["winsServer"] = (values_dict.get("cfg_wins") or "").strip()
            if adv:
                changes["advanced"] = adv
        return changes, None

    def closedDeviceConfigUi(self, values_dict, user_cancelled, type_id, dev_id):
        changes = self.pending_settings.pop(dev_id, None)
        if user_cancelled or not changes:
            return
        restart = bool(values_dict.get("cfg_restart", True))
        threading.Thread(target=self._apply_device_settings, args=(dev_id, changes, restart), daemon=True).start()

    def _apply_device_settings(self, dev_id, changes, restart):
        dev = indigo.devices[dev_id]
        protocol = protocol_of(dev)
        joining = (changes.get("networkMode") or {}).get("mode") in ("join", "extend")
        if joining:
            restart = False         # never restart a unit that's still cabled into join / extend
        what = ", ".join(k if k != "password" else "Wi-Fi password" for k in changes)
        self.logger.info('"%s": applying settings from the device window (%s)' % (dev.name, what))
        with self.locks.setdefault(dev.id, threading.Lock()):
            try:
                if protocol == "acp":
                    self._apply_acp_settings(dev, changes, restart)
                elif protocol == "v1":
                    self._apply_v1_settings(dev, changes, restart)
                else:
                    self._apply_graphite_settings(dev, changes)
                    return
            except (ACPError, OSError, ValueError) as err:
                self.logger.error('"%s": could not apply the settings: %s' % (dev.name, err))
                return
        if joining:
            self.logger.warning('"%s": settings applied (verified). NOW UNPLUG ITS ETHERNET CABLE, then unplug its power and plug it '
                                'back in. It will come back over Wi-Fi, possibly at a new address.' % dev.name)
            return
        if restart:
            self._mark_restarting(dev)
        else:
            self.next_poll[dev.id] = time.time() + 5
        self.logger.info('"%s": settings applied (verified)%s' % (
            dev.name, "; restarting" if restart else "; some take effect at the next restart"))

    def _apply_acp_settings(self, dev, changes, restart):
        state_dir, host = self._backup_dir(), str(dev.id)
        from airport_acp import manage
        address, password = dev.pluginProps.get("address", ""), dev.pluginProps.get("password", "")
        if "advanced" in changes:
            self._apply_advanced(dev, changes.pop("advanced"))
        nm = changes.pop("networkMode", None)
        if nm:
            radio = {"index": 0, "networkMode": nm["mode"]}
            for key in ("network", "security", "password"):
                if key in nm:
                    radio[key] = str(nm[key]) if key == "security" else nm[key]
            done = manage.apply("acp", address, password, {"radios": [radio]}, state_dir)
            self.logger.info('"%s": network mode: %s' % (dev.name, ", ".join(done) or "already set"))
        with self._client(dev) as client:
            if "name" in changes:
                acp_settings.write_verified(client, {"syNm": changes["name"].encode("utf-8")}, state_dir, host, "cfg-name")
            if "airplayName" in changes:
                acp_settings.write_verified(client, {"auNN": changes["airplayName"].encode("utf-8")}, state_dir, host,
                                            "cfg-airplay", optional=("auNN",))
            if "zone" in changes:
                from airport_acp import timezone as tzmod
                acp_settings.write_verified(client, {"timz": tzmod.build(changes["zone"])}, state_dir, host, "cfg-zone",
                                            optional=("timz",))
            if "autoTime" in changes:
                acp_settings.write_verified(client, {"ntSV": b"time.apple.com" if changes["autoTime"] else b""}, state_dir,
                                            host, "cfg-ntp", optional=("ntSV",))
            if "region" in changes:
                acp_settings.write_verified(client, {"syRe": changes["region"].to_bytes(4, "big")}, state_dir, host, "cfg-region")
            info = wifi_ops.wifi_info(client)
            fields = []
            for i in range(len(info)):
                if "network" in changes:
                    fields.append((("radios", i, "raNm"), changes["network"]))
                if "security" in changes:
                    fields.append((("radios", i, "raWM"), changes["security"]))
                if "password" in changes:
                    if not info[i]["secured"] and not changes.get("security"):
                        raise ValueError("radio %d has no security set; choose WPA2 first" % (i + 1))
                    fields.append((("radios", i, "raCr"), changes["password"]))
            for n in (1, 2):
                if "channel%d" % n in changes and n <= len(info):
                    channel = changes["channel%d" % n]
                    fields += ([(("radios", n - 1, "raCA"), True)] if channel == 0 else
                               [(("radios", n - 1, "raCA"), False), (("radios", n - 1, "raCh"), channel)])
            if fields:
                wifi_ops.change_wifi(client, fields, state_dir, host, "cfg-wifi", reboot=False)
            if "wifi" in changes:
                client.reconnect()
                wifi_ops.set_wifi(client, changes["wifi"], state_dir, host, reboot=False)
            if restart:
                client.reconnect()
                client.reboot()

    def _apply_v1_settings(self, dev, changes, restart):
        from airport_acp.v1 import write_verified as v1_write, set_wifi as v1_set_wifi, decode as decode_v1
        client = ACPv1Client(dev.pluginProps.get("address", ""), dev.pluginProps.get("password"))
        state_dir, host = self._backup_dir(), str(dev.id)
        current = client.get_raw(["syNm", "raNm", "raCh"])

        def text(code, value):
            raw = value.encode("mac_roman", "replace")
            return raw + (b"\x00" if isinstance(current.get(code), bytes) and current[code].endswith(b"\x00") else b"")
        if "name" in changes:
            v1_write(client, {"syNm": text("syNm", changes["name"])}, state_dir, host, "cfg-name")
        if "network" in changes:
            v1_write(client, {"raNm": text("raNm", changes["network"])}, state_dir, host, "cfg-network")
        if "wepKey" in changes or changes.get("wepOff"):
            # Snow (verified, 4.0.9): raWE = the 40-bit key as 5 raw bytes, raWM 1 = WEP, 0 = none;
            # a device joins with the same 10 hex digits
            if "wepKey" in changes:
                v1_write(client, {"raWE": bytes.fromhex(changes["wepKey"])}, state_dir, host, "cfg-wep-key")
                v1_write(client, {"raWM": (1).to_bytes(4, "big")}, state_dir, host, "cfg-wep-mode")
            else:
                v1_write(client, {"raWM": bytes(4)}, state_dir, host, "cfg-wep-mode")
                v1_write(client, {"raWE": b""}, state_dir, host, "cfg-wep-key")
        if "channel1" in changes and isinstance(current.get("raCh"), bytes):
            auto = client.get_raw(["raCA"]).get("raCA")
            channel = changes["channel1"]
            if isinstance(auto, bytes):
                v1_write(client, {"raCA": (0 if channel else 1).to_bytes(len(auto), "big")}, state_dir, host, "cfg-auto-channel")
            if channel:
                v1_write(client, {"raCh": channel.to_bytes(len(current["raCh"]), "big")}, state_dir, host, "cfg-channel")
        if "security" in changes or "password" in changes or "network" in changes:
            # Same scheme as the 802.11n units (verified on an AirPort Express 802.11g): raWM mode,
            # raCr password, raWE = PBKDF2-HMAC-SHA1(password, network name, 4096, 32)
            import hashlib
            secret = client.get_raw(["raWM", "raCr"], include_secret=True)
            mode = changes.get("security", int.from_bytes(secret.get("raWM", b"\0\0\0\0"), "big"))
            password = changes.get("password", "").encode("utf-8") or (secret.get("raCr") or b"")
            ssid = changes.get("network") or decode_v1("raNm", current.get("raNm", b""))
            if "security" in changes:
                v1_write(client, {"raWM": mode.to_bytes(len(secret.get("raWM") or b"\0\0\0\0"), "big")}, state_dir, host, "cfg-security")
            if mode in (3, 4, 5) and password:
                if "password" in changes:
                    v1_write(client, {"raCr": password}, state_dir, host, "cfg-password")
                v1_write(client, {"raWE": hashlib.pbkdf2_hmac("sha1", password, ssid.encode("utf-8"), 4096, 32)},
                         state_dir, host, "cfg-key")
        if "wifi" in changes:
            v1_set_wifi(client, changes["wifi"], state_dir, host, reboot=False)
        if restart:
            client.set_raw({}, reboot=True)

    def _apply_graphite_settings(self, dev, changes):
        values = {}
        if "name" in changes:
            values["baseStationName"] = changes["name"]
        if "network" in changes:
            values["networkName"] = changes["network"]
        if "channel1" in changes:
            values["channel"] = changes["channel1"]
        wep = None
        if "wepKey" in changes:
            values.update({"encryption": True, "wepKeySelector": 0})
            wep = {0: changes["wepKey"]}
        elif changes.get("wepOff"):
            values["encryption"] = False
        if values:
            self._graphite_write(dev, values, wep=wep, what="settings from the device window")

    # ------------------------------------------------------------------ first-time setup
    def _setup_candidates(self):
        """Bonjour entries from the plugin's browser plus what macOS's own Bonjour found (cached by a
        background lookup, because Indigo gives a dynamic list only a few seconds to answer)."""
        found = dict(self.bonjour)
        for name, entry in dict(getattr(self, "_dnssd_cache", {})).items():
            found.setdefault(name, entry)
        self._setup_found = found
        if time.time() - getattr(self, "_dnssd_when", 0) > 20 and not getattr(self, "_dnssd_busy", False):
            threading.Thread(target=self._refresh_dnssd, daemon=True).start()
        return found

    def _refresh_dnssd(self):
        from airport_acp.setup import discover_dnssd
        self._dnssd_busy = True
        try:
            known = set(getattr(self, "bonjour", {}))
            # only resolve units the plugin's own browser hasn't seen
            self._dnssd_cache = discover_dnssd(only=lambda name: name not in known)
            self._dnssd_when = time.time()
        except Exception as err:
            self.logger.debug("dns-sd lookup failed: %s" % err)
        finally:
            self._dnssd_busy = False

    def new_units_list(self, filter="", values_dict=None, type_id="", target_id=0):
        from airport_acp.setup import is_reset
        units = [(name, "%s (%s)" % (name.replace("." + BONJOUR_SERVICE, ""), entry["txt"].get("syDs", "").replace(
                  "Apple Base Station ", "firmware ")))
                 for name, entry in sorted(self._setup_candidates().items()) if is_reset(entry.get("txt", {}), name)]
        return units + [("address", "Another base station, by address (802.11g models, Snow, Graphite)")]

    # Apple's default names, as AirPort Utility suggests them, by product ID
    DEFAULT_NAMES = {1: "AirPort Base Station", 3: "AirPort Extreme", 102: "AirPort Express", 105: "AirPort Extreme",
                     107: "AirPort Express", 113: "AirPort Time Capsule", 115: "AirPort Express"}

    def _default_name(self, entry):
        txt = entry.get("txt", {}) if entry else {}
        try:
            name = self.DEFAULT_NAMES.get(int(txt.get("syAP", "")))
        except ValueError:
            name = None
        if not name:
            model = str(txt.get("syAM", ""))
            name = ("AirPort Time Capsule" if model.startswith("TimeCapsule") else
                    "AirPort Express" if "Express" in str(txt.get("syDs", "")) else "AirPort Base Station")
        taken = {d.name for d in indigo.devices.iter("self")}
        if name not in taken:
            return name
        n = 2
        while "%s %d" % (name, n) in taken:
            n += 1
        return "%s %d" % (name, n)

    def setup_unit_changed(self, values_dict, type_id="", dev_id=0):
        unit = values_dict.get("unit", "")
        entry = getattr(self, "_setup_found", self.bonjour).get(unit)
        previous = getattr(self, "_setup_suggested", "")
        # only replace the name if it's empty or still the one we suggested
        if entry and (not values_dict.get("baseName") or values_dict.get("baseName") == previous):
            values_dict["baseName"] = self._default_name(entry)
            self._setup_suggested = values_dict["baseName"]
        return values_dict

    def setup_mode_changed(self, values_dict, type_id="", dev_id=0):
        values_dict["joinOrExtend"] = values_dict.get("wifiMode", "create") in ("join", "extend")
        if not values_dict["joinOrExtend"]:
            values_dict["loopUnderstood"] = False
        return values_dict

    def _choice_or_default(self, chosen, pref, kind):
        """A menu choice, or the plugin's default when left as "(leave as it is)"."""
        for value in (chosen, self.pluginPrefs.get(pref)):
            if value not in (None, "", "keep"):
                return kind(value)
        return None

    def menu_setup_new(self, values_dict, menu_id):
        errors = indigo.Dict()
        name = (values_dict.get("unit") or "")
        address = (values_dict.get("address") or "").strip()
        if name == "address":
            if not address:
                errors["address"] = "Enter the base station's IP address."
        elif not name or name not in getattr(self, "_setup_found", self.bonjour):
            errors["unit"] = "Choose a base station (or reopen this window to look again)."
        wep = (values_dict.get("wepKey") or "").strip().replace(":", "")
        if wep and (len(wep) != 10 or any(c not in "0123456789abcdefABCDEF" for c in wep)):
            errors["wepKey"] = "10 hexadecimal digits (0-9, A-F), or blank."
        if not (values_dict.get("baseName") or "").strip():
            errors["baseName"] = "Enter a base station name."
        wifi_mode = values_dict.get("wifiMode", "create")
        if wifi_mode in ("join", "extend"):
            if not (values_dict.get("network") or "").strip():
                errors["network"] = "Enter the name of the network to %s." % wifi_mode
            if not values_dict.get("loopUnderstood"):
                errors["loopUnderstood"] = "Tick this to confirm you'll unplug its Ethernet cable before it restarts."
        wifi_pw = values_dict.get("wifiPassword") or self.pluginPrefs.get("defaultWifiPassword", "") or ""
        if wifi_pw and not 8 <= len(wifi_pw) <= 63:
            errors["wifiPassword"] = "8 to 63 characters, or blank for an open network."
        admin = values_dict.get("adminPassword") or ""
        if not admin and self.pluginPrefs.get("defaultPassword"):
            admin = self.pluginPrefs["defaultPassword"]              # from the plugin's configuration
        elif admin != (values_dict.get("adminPassword2") or ""):
            errors["adminPassword2"] = "The two admin passwords don't match."
        if len(admin) < 4 or admin == "public":
            errors["adminPassword"] = ("Choose an admin password (at least 4 characters, not 'public'), "
                                       "or set a default one in the plugin's configuration.")
        if errors:
            return False, values_dict, errors
        options = {"name": values_dict["baseName"].strip(), "network": (values_dict.get("network") or "").strip(),
                   "wifi_password": wifi_pw, "admin_password": admin, "mode": values_dict.get("mode", "bridge"),
                   "region": self._choice_or_default(values_dict.get("region"), "defaultRegion", int),
                   "zone": self._choice_or_default(values_dict.get("zone"), "defaultTimeZone", str),
                   "create": bool(values_dict.get("createDevice", True)), "wep_key": wep,
                   "wifiMode": values_dict.get("wifiMode", "create"), "joinSecurity": values_dict.get("joinSecurity", "5")}
        entry = dict(getattr(self, "_setup_found", self.bonjour)[name]) if name != "address" else {"addresses": [address], "txt": {}}
        threading.Thread(target=self._setup_new, args=(name, entry, options), daemon=True).start()
        for field in ("wifiPassword", "adminPassword", "adminPassword2"):
            values_dict[field] = ""
        return True, values_dict

    def _setup_new(self, name, entry, options):
        self._setting_up = set(getattr(self, "_setting_up", set())) | {_norm_mac(entry.get("txt", {}).get("waMA", ""))}
        try:
            self._setup_new_inner(name, entry, options)
        finally:
            self._setting_up.discard(_norm_mac(entry.get("txt", {}).get("waMA", "")))

    def _setup_new_inner(self, name, entry, options):
        from airport_acp import setup
        label = name.replace("." + BONJOUR_SERVICE, "")
        log = lambda text: self.logger.info('set up "%s": %s' % (options["name"], text))
        generation = "acp"
        if name == "address":
            host = entry["addresses"][0]
            generation = setup.identify(host)
            if generation not in ("acp", "v1", "snmp"):
                self.logger.error('set up "%s": nothing answered as an AirPort at %s' % (options["name"], host))
                return
            if generation == "acp":
                host = setup.reachable([host])
        else:
            host = setup.reachable(entry.get("addresses", []))
        if not host:
            self.logger.error('set up "%s": the base station is not answering from this Mac. A reset unit only accepts '
                              'setup from its own network segment: plug it into the same network as this Mac '
                              '(not another VLAN), or join its Wi-Fi from this Mac, then try again.' % label)
            return
        log("found at %s; logging in with the default password" % host)
        try:
            if generation == "v1":
                log("older model (ACP v1): setup from reset is untested on these - check the result")
                setup.run_v1(host, options, self._backup_dir(), log)
            elif generation == "snmp":
                log("Graphite: setup from reset is untested - check the result")
                setup.run_graphite(host, options, self._backup_dir(), log)
            else:
                setup.run(host, options, self._backup_dir(), log)
        except Exception as err:
            self.logger.error('set up "%s": stopped: %s. Anything already written stays; you can run '
                              'this again (if the admin password was changed, use AirPort Utility or a reset).'
                              % (options["name"], err))
            return
        if not options.get("create"):
            log("finished; it will be back in about a minute")
            return
        if name == "address":
            props = {"address": host, "password": options["admin_password"], "pollInterval": "",
                     "authMode": "auto", "protocol": generation, "restartAfterChange": True}
            try:
                dev = indigo.device.create(protocol=indigo.kProtocol.Plugin, name=options["name"],
                                           deviceTypeId=STATION_TYPE if generation == "snmp" else EXTREME_TYPE,
                                           props=props)
                log('finished; created device "%s" at %s (it may get a new address if it uses DHCP)' % (dev.name, host))
            except Exception as err:
                log("finished, but couldn't create the device (%s); use Scan Network" % err)
            return
        mac = _norm_mac(entry.get("txt", {}).get("waMA", ""))
        # join / extend: allow time for the cable to be unplugged and the power cycled
        deadline = time.time() + (600 if options.get("wifiMode") in ("join", "extend") else 240)
        while time.time() < deadline:
            time.sleep(10)
            for oname, other in list(self.bonjour.items()):
                if mac and _norm_mac(other.get("txt", {}).get("waMA", "")) == mac and not setup.is_reset(other.get("txt", {}), oname):
                    address = _usable_ipv4(other.get("addresses"))
                    existing = self._device_for_address(address, {"waMA": mac}) if address else None
                    if existing:
                        props = existing.pluginProps
                        props["password"] = options["admin_password"]
                        existing.replacePluginPropsOnServer(props)
                        log('finished; device "%s" already existed (found by discovery) - gave it the new password'
                            % existing.name)
                        return
                    if address:
                        props = {"address": address, "password": options["admin_password"], "pollInterval": "",
                                 "authMode": "auto", "protocol": "acp", "restartAfterChange": True}
                        try:
                            dev = indigo.device.create(protocol=indigo.kProtocol.Plugin, name=options["name"],
                                                       deviceTypeId=EXTREME_TYPE, props=props)
                            log('finished; created device "%s" at %s' % (dev.name, address))
                        except Exception as err:
                            log("finished, but couldn't create the device (%s); use Scan Network" % err)
                        return
        log("finished; it didn't reappear over Bonjour within four minutes - use Scan Network to add it")

    # ------------------------------------------------------------------ configuration files (.baseconfig)
    def acp_device_list(self, filter="", values_dict=None, type_id="", target_id=0):
        devs = [(str(d.id), d.name) for d in sorted(indigo.devices.iter("self"), key=lambda d: d.name.lower())
                if d.pluginProps.get("password")]
        if filter == "withAll":
            devs = [("all", "All base stations")] + devs
        return devs

    def _backup_folder(self, folder):
        folder = os.path.expanduser((folder or "").strip() or self.pluginPrefs.get("backupFolder") or "~/Documents/AirPort Backups")
        os.makedirs(folder, exist_ok=True)
        return folder

    def _export_config(self, dev, folder, passwords=False, fmt=""):
        from airport_acp import baseconfig

        def rr(codes):
            with self._client(dev) as client:
                return client.get_raw(codes)

        def rs(codes):
            with self._client(dev) as client:
                return client.get_raw(codes, include_secret=True)
        with self.locks.setdefault(dev.id, threading.Lock()):
            if protocol_of(dev) == "snmp":
                from airport_legacy.legacy import export_file
                data = export_file(LegacyBaseStation(dev.pluginProps.get("address", ""), dev.pluginProps.get("password")).read_config())
                passwords = False          # the Graphite's format never holds its password
            elif protocol_of(dev) == "v1":
                from airport_acp import v1config
                c = ACPv1Client(dev.pluginProps.get("address", ""), dev.pluginProps.get("password"))
                data = v1config.export(lambda codes: c.get_raw(codes, include_secret=passwords), passwords=passwords)
            else:
                data = baseconfig.export(rr, read_secret=rs if passwords else None)
        notes = []
        if fmt and fmt != protocol_of(dev):
            from airport_acp import convert
            data, notes = convert.write_file(convert.read_file(data)[1], fmt)
        safe = re.sub(r"[^A-Za-z0-9_-]+", "-", dev.name).strip("-") or "airport"
        if notes:
            safe += "-as-" + fmt
        path = os.path.join(folder, "%s %s%s.baseconfig" % (safe, time.strftime("%Y-%m-%d %H%M"),
                                                           " with passwords" if passwords else ""))
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600 if passwords else 0o644)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        self.logger.info('"%s": configuration exported to %s (%s)' % (
            dev.name, path, "passwords included, not encrypted - keep it safe" if passwords else "no passwords included"))
        for note in notes:
            self.logger.warning("    %s" % note)
        return path

    def _export_targets(self, choice):
        if choice == "all":
            return [d for d in indigo.devices.iter("self") if d.pluginProps.get("password")]
        try:
            return [indigo.devices[int(choice)]]
        except (KeyError, ValueError, TypeError):
            return []

    def _run_export(self, choice, folder, passwords=False, fmt=""):
        try:
            folder = self._backup_folder(folder)
        except OSError as err:
            self.logger.error("configuration export: can't use folder %s: %s" % (folder, err))
            return
        for dev in self._export_targets(choice):
            try:
                self._export_config(dev, folder, passwords, fmt)
            except Exception as err:
                self.logger.error('"%s": configuration export failed: %s' % (dev.name, err))

    def menu_export_config(self, values_dict, menu_id):
        if not self._export_targets(values_dict.get("deviceId")):
            errors = indigo.Dict(); errors["deviceId"] = "Choose a base station."
            return False, values_dict, errors
        threading.Thread(target=self._run_export, args=(values_dict.get("deviceId"), values_dict.get("folder"),
                                                         bool(values_dict.get("includePasswords")), values_dict.get("format", "")),
                         daemon=True).start()
        return True

    def action_export_config(self, plugin_action, dev=None):
        """Action version, for scheduled backups."""
        choice = plugin_action.props.get("deviceId") or (str(dev.id) if dev else "")
        threading.Thread(target=self._run_export, args=(choice, plugin_action.props.get("folder"),
                                                         bool(plugin_action.props.get("includePasswords"))), daemon=True).start()

    def menu_import_config(self, values_dict, menu_id):
        errors = indigo.Dict()
        targets = self._export_targets(values_dict.get("deviceId"))
        path = os.path.expanduser((values_dict.get("file") or "").strip())
        if len(targets) != 1:
            errors["deviceId"] = "Choose one base station."
        if not os.path.isfile(path):
            errors["file"] = "No file at that path."
        if errors:
            return False, values_dict, errors
        threading.Thread(target=self._run_import, args=(targets[0].id, path, bool(values_dict.get("previewOnly", True)),
                                                         bool(values_dict.get("restart", True)),
                                                         bool(values_dict.get("restorePasswords"))), daemon=True).start()
        return True

    def _run_import(self, dev_id, path, preview, restart, passwords=False):
        from airport_acp import baseconfig, convert, manage
        dev = indigo.devices[dev_id]
        try:
            with open(path, "rb") as fh:
                family, model = convert.read_file(fh.read())
        except Exception:
            family, model = None, None
        if family and family != protocol_of(dev):
            # a file from another kind of base station: convert it, listing what can't be carried over
            ch, notes = convert.to_changes(model, protocol_of(dev))
            kind = {"acp": "an 802.11n/ac base station", "v1": "a Snow or 802.11g base station", "snmp": "a Graphite"}[family]
            self.logger.info('"%s": configuration file "%s" is from %s; converted, these would be written:' % (dev.name, model.get("name", ""), kind))
            for line in convert.describe_changes(ch):
                self.logger.info("    " + line)
            for note in notes:
                self.logger.warning("    " + note)
            if preview:
                self.logger.info('"%s": preview only - nothing written. Untick "Preview only" to apply.' % dev.name)
                return
            try:
                with self.locks.setdefault(dev.id, threading.Lock()):
                    done = manage.apply(protocol_of(dev), dev.pluginProps.get("address", ""), dev.pluginProps.get("password", ""),
                                        ch, self._backup_dir())
                self.logger.info('"%s": imported (%s)' % (dev.name, ", ".join(done) or "nothing to change"))
                if restart and done and protocol_of(dev) == "acp":
                    with self._client(dev) as client:
                        client.reboot()
                    self._mark_restarting(dev)
                elif protocol_of(dev) == "snmp" and done:
                    self._mark_restarting(dev)
            except Exception as err:
                self.logger.error('"%s": import failed: %s' % (dev.name, err))
            return
        if protocol_of(dev) == "snmp":
            return self._run_graphite_import(dev, path, preview)
        if protocol_of(dev) == "v1":
            return self._run_v1_import(dev, path, preview, restart, passwords)
        try:
            with open(path, "rb") as fh:
                cfg = baseconfig.load(fh.read())
        except (OSError, ValueError) as err:
            self.logger.error('"%s": %s' % (dev.name, err))
            return
        info = baseconfig.describe_file(cfg)

        def rr(codes):
            with self._client(dev) as client:
                return client.get_raw(codes)
        def rs(codes):
            with self._client(dev) as client:
                return client.get_raw(codes, include_secret=True)
        if passwords and not info.get("hasPlainPasswords"):
            self.logger.info('"%s": the file has no readable passwords (none, or encrypted by AirPort Utility); '
                             'the base station keeps its own' % dev.name)
        try:
            with self.locks.setdefault(dev.id, threading.Lock()):
                changes = baseconfig.plan(rr, cfg, passwords=passwords, read_secret=rs if passwords else None)
                self.logger.info('"%s": configuration file "%s" (%s, firmware %s): %d setting%s differ%s' % (
                    dev.name, info["name"], info["model"] or "?", info["firmware"] or "?", len(changes),
                    "" if len(changes) == 1 else "s", "" if len(changes) == 1 else ""))
                if info["model"] and dev.states.get("model") and info["model"] != dev.states.get("model"):
                    self.logger.warning('"%s": the file is from a %s, this is a %s' % (dev.name, info["model"], dev.states.get("model")))
                for code, _, before, after in changes:
                    self.logger.info("    %s: %s -> %s" % (code, str(before)[:80], str(after)[:80]))
                if preview or not changes:
                    if changes:
                        self.logger.info('"%s": preview only - nothing written. Untick "Preview only" to apply.' % dev.name)
                    return
                done = baseconfig.apply(lambda: self._client(dev), changes, self._backup_dir(), str(dev.id))
            self.logger.info('"%s": imported (%s)%s' % (dev.name, ", ".join(done), "; restarting" if restart else ""))
            if restart:
                with self._client(dev) as client:
                    client.reboot()
                self._mark_restarting(dev)
        except Exception as err:
            self.logger.error('"%s": import failed: %s' % (dev.name, err))

    def _run_v1_import(self, dev, path, preview, restart, passwords):
        from airport_acp import v1config
        try:
            with open(path, "rb") as fh:
                cfg = v1config.load(fh.read())
        except (OSError, ValueError) as err:
            self.logger.error('"%s": %s' % (dev.name, err))
            return
        with self.locks.setdefault(dev.id, threading.Lock()):
            try:
                c = ACPv1Client(dev.pluginProps.get("address", ""), dev.pluginProps.get("password"))
                changes = v1config.plan(lambda codes: c.get_raw(codes, include_secret=passwords), cfg, passwords)
            except (ACPError, OSError) as err:
                self.logger.error('"%s": could not read the base station: %s' % (dev.name, err))
                return
            self.logger.info('"%s": configuration file "%s": %d setting%s differ' % (dev.name, cfg.get("syNm", ""), len(changes), "" if len(changes) == 1 else "s"))
            for code, _, a, b in changes:
                self.logger.info("    %s: %s -> %s" % (code, str(a)[:80], str(b)[:80]))
            if preview or not changes:
                if changes:
                    self.logger.info('"%s": preview only - nothing written. Untick "Preview only" to apply.' % dev.name)
                return
            try:
                done = v1config.apply(c, changes, self._backup_dir(), str(dev.id))
            except (ACPError, OSError, ValueError) as err:
                self.logger.error('"%s": import failed: %s' % (dev.name, err))
                return
        self.logger.info('"%s": imported (%s)%s' % (dev.name, ", ".join(done), "; restarting" if restart else ""))
        if restart:
            try:
                ACPv1Client(dev.pluginProps.get("address", ""), dev.pluginProps.get("password")).set_raw({}, reboot=True)
            except (ACPError, OSError, AttributeError):
                pass
            self._mark_restarting(dev)

    def _run_graphite_import(self, dev, path, preview):
        from airport_legacy.legacy import load_file, compare_file, file_write_block, write_config, LegacyError
        try:
            with open(path, "rb") as fh:
                data = load_file(fh.read())
        except (OSError, LegacyError) as err:
            self.logger.error('"%s": %s' % (dev.name, err))
            return
        address, password = dev.pluginProps.get("address", ""), dev.pluginProps.get("password")
        with self.locks.setdefault(dev.id, threading.Lock()):
            try:
                station = LegacyBaseStation(address, password)
                current = station.read_config()
                diffs = compare_file(current, data)
            except (SNMPError, OSError) as err:
                self.logger.error('"%s": could not read the Graphite: %s' % (dev.name, err))
                return
            self.logger.info('"%s": Graphite configuration file: %d setting%s differ' % (dev.name, len(diffs), "" if len(diffs) == 1 else "s"))
            for k, a, b in diffs:
                self.logger.info("    %s: %s -> %s" % (k, str(a)[:80], str(b)[:80]))
            if preview or not diffs:
                if diffs:
                    self.logger.info('"%s": preview only - nothing written. Untick "Preview only" to apply.' % dev.name)
                return
            backup = os.path.join(self._backup_dir(), "%s-graphite-%s.bin" % (dev.id, time.strftime("%Y%m%d-%H%M%S")))
            os.makedirs(self._backup_dir(), exist_ok=True)
            fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(current)
            try:
                write_config(station, file_write_block(data, password))
            except (SNMPError, LegacyError, OSError) as err:
                self.logger.error('"%s": import failed: %s (backup at %s)' % (dev.name, err, backup))
                return
            self.logger.info('"%s": configuration written; the Graphite is saving and restarting (previous settings saved to %s)' % (dev.name, backup))
            self._mark_restarting(dev)
            self.next_poll[dev.id] = 0

    # ------------------------------------------------------------------ diagnostic report
    def diagnostic_device_list(self, filter="", values_dict=None, type_id="", target_id=0):
        return [(str(d.id), d.name) for d in sorted(indigo.devices.iter("self"), key=lambda d: d.name.lower())]

    def menu_diagnostic_report(self, values_dict, menu_id):
        try:
            dev = indigo.devices[int(values_dict.get("deviceId", 0))]
        except (KeyError, ValueError, TypeError):
            self.logger.error("choose a base station for the diagnostic report")
            return False
        threading.Thread(target=self._diagnostic_report, args=(dev.id,), daemon=True).start()
        return True

    def _diagnostic_report(self, dev_id):
        import json
        from airport_acp import diagnostics
        from airport_acp.values import decode as acp_value
        from airport_acp.catalogue import LABEL_ONLY
        dev = indigo.devices[dev_id]
        protocol = protocol_of(dev)
        self.logger.info('"%s": creating a diagnostic report (this can take a minute)...' % dev.name)
        report = diagnostics.header(self.pluginVersion, protocol, dev.states)
        found, refused = {}, {}
        scrub = {str(dev.states.get(k) or "") for k in ("name", "networkName", "radio1_network", "radio2_network",
                                                        "serialNumber", "airplayName", "contact", "location", "domainName")}
        try:
            with self.locks.setdefault(dev.id, threading.Lock()):
                if protocol == "snmp":
                    from airport_legacy.legacy import decode_config
                    station = LegacyBaseStation(dev.pluginProps.get("address", ""), dev.pluginProps.get("password"))
                    system = station.system()
                    report["unit"]["description"] = re.sub(r"SN-\S+", "SN-<redacted>", system.get("description", ""))
                    config = decode_config(station.read_config())
                    for key, value in config.items():
                        found[key] = {"value": diagnostics.REDACTED if key in (
                            "baseStationName", "networkName", "contact", "location", "domainName") else diagnostics.anonymise(value)}
                else:
                    codes = sorted(set(ACP_PROPERTIES) | set(LABEL_ONLY))
                    if protocol == "v1":
                        from airport_acp.v1 import TAGS as V1_TAGS, decode as v1_value
                        codes = sorted(set(codes) | set(V1_TAGS))
                        client = ACPv1Client(dev.pluginProps.get("address", ""), dev.pluginProps.get("password"))
                        reader, decoder = client, v1_value
                    else:
                        client = self._client(dev).__enter__()
                        reader, decoder = client, acp_value
                    try:
                        reader.get_raw(["syNm"])          # fail early if the unit isn't answering
                        for i in range(0, len(codes), 20):
                            try:
                                values = reader.get_raw(codes[i:i + 20])
                            except (ACPError, OSError):
                                values = {}
                                for code in codes[i:i + 20]:
                                    try:
                                        values.update(reader.get_raw([code]))
                                    except (ACPError, OSError) as err:
                                        values[code] = err
                            for code, raw in values.items():
                                if isinstance(raw, bytes):
                                    try:
                                        decoded = decoder(code, raw)
                                    except Exception:
                                        decoded = raw
                                    if code in diagnostics.IDENTIFYING_CODES and isinstance(decoded, str):
                                        scrub.add(decoded.strip("\x00").strip())
                                    found[code] = diagnostics.describe(code, raw, decoded)
                                else:
                                    refused[code] = str(getattr(raw, "code", raw))[:40]
                    finally:
                        if protocol != "v1":
                            client.__exit__(None, None, None)
        except Exception as err:
            self.logger.error('"%s": diagnostic report failed: %s' % (dev.name, err))
            return
        report["readable"] = found
        report["refused"] = refused
        report["summary"] = "%d settings readable, %d refused" % (len(found), len(refused))
        folder = os.path.expanduser("~/Desktop")
        if not os.path.isdir(folder):
            folder = self._backup_dir()
        safe = re.sub(r"[^A-Za-z0-9_-]+", "-", str(report["unit"].get("model") or report["unit"].get("productId") or "unit"))
        path = os.path.join(folder, "AirPort-report-%s-%s.json" % (safe, time.strftime("%Y%m%d-%H%M%S")))
        with open(path, "w") as fh:
            fh.write(diagnostics.scrub_text(json.dumps(report, indent=1, default=str), scrub))
        self.logger.info('"%s": diagnostic report saved to %s (%s). Passwords, names, serial numbers, MAC and IP '
                         'addresses have been removed; please look it over, then attach it to a GitHub issue at '
                         'github.com/durosity/Indigo-AirPort/issues' % (dev.name, path, report["summary"]))

    # ------------------------------------------------------------------ main loop
    def runConcurrentThread(self):
        try:
            while True:
                self._drain_bonjour()
                if self.recheck_create:
                    self.recheck_create = False
                    for name, entry in sorted(self.bonjour.items()):
                        self._create_for(name, entry, respect_history=True)
                now = time.time()
                for dev in indigo.devices.iter("self"):
                    if dev.enabled and dev.configured and now >= self.next_poll.get(dev.id, now + 1):
                        self._poll(dev)
                self.sleep(1)
        except self.StopThread:
            pass

    def _interval(self, dev):
        try:
            return max(MIN_POLL, int(dev.pluginProps.get("pollInterval") or self._default_poll()))
        except ValueError:
            return 300

    def _client(self, dev):
        if protocol_of(dev) != "acp":
            raise ACPError("not available on this model (it uses an older admin protocol)")
        props = dev.pluginProps
        return ACPClient(props.get("address", ""), props.get("password", ""),
                         auth=props.get("authMode", "auto") or "auto")

    def _remember_auth(self, dev, client):
        """Pin the login method that worked, so 'auto' can never later fall back
        from the encrypted login to the legacy one."""
        used = client.auth_used
        if not used:
            return
        if dev.pluginProps.get("authMode", "auto") == "auto":
            props = dev.pluginProps
            props["authMode"] = used
            dev.replacePluginPropsOnServer(props)
            if used == "header":
                self.logger.info('"%s": uses the legacy login (password sent in a reversible form, '
                                 'as with AirPort Utility 5); keep it on a trusted network' % dev.name)
        label = {"srp": "encrypted", "header": "legacy"}.get(used, used)
        if dev.states.get("loginMethod") != label:
            dev.updateStateOnServer("loginMethod", label)

    # ------------------------------------------------------------------ polling
    def _ensure_family(self, dev, states):
        """Switch a device to its model family's type once the unit has been read, and
        give a device still carrying its placeholder name the unit's own name."""
        family = family_for(protocol_of(dev), states)
        dev = self._name_from_unit(dev, family, states)
        if dev.deviceTypeId == family:
            return dev
        try:
            props = dev.pluginProps
            if not props.get("protocol"):
                props["protocol"] = protocol_of(dev)
                dev.replacePluginPropsOnServer(props)
            indigo.device.changeDeviceTypeId(dev, family)
            dev = indigo.devices[dev.id]
            dev.stateListOrDisplayStateIdChanged()
            dev = indigo.devices[dev.id]
            self.logger.info('"%s": set up as %s' % (dev.name, indigo.devices[dev.id].model or FAMILY_NAMES[family]))
        except Exception as err:
            self.logger.debug('"%s": could not change device type: %s' % (dev.name, err))
        return dev

    def _name_from_unit(self, dev, family, states):
        props = dev.pluginProps
        placeholder = props.get("autoName")
        if not placeholder or dev.name != placeholder:
            return dev                                   # named by the user: leave it alone
        unit_name = str(states.get("name") or "").strip()
        new = self._unique_name(unit_name or model_label(protocol_of(dev), family, states))
        try:
            props["autoName"] = ""                       # only ever rename once
            dev.replacePluginPropsOnServer(props)
            dev = indigo.devices[dev.id]
            if new != dev.name:
                old = dev.name
                dev.name = new
                dev.replaceOnServer()
                dev = indigo.devices[dev.id]
                self.logger.info('"%s" renamed to "%s" (the name set on the base station)' % (old, new))
        except Exception as err:
            self.logger.debug('"%s": could not rename: %s' % (dev.name, err))
        return dev

    def _poll(self, dev):
        lock = self.locks.setdefault(dev.id, threading.Lock())
        if not lock.acquire(blocking=False):
            return
        try:
            self._poll_locked(dev)
        finally:
            lock.release()

    def _poll_locked(self, dev):
        protocol = protocol_of(dev)
        if protocol == "snmp":
            self._poll_legacy(dev)
            return
        if protocol == "v1":
            self._poll_v1(dev)
            return
        now = time.time()
        if not dev.pluginProps.get("password"):
            self._poll_snmp_only(dev)
            self.next_poll[dev.id] = now + self._interval(dev)
            return
        restarting = self.restarting.get(dev.id)
        try:
            with self._client(dev) as client:
                states = read_states(client)
                matches = True          # the encrypted login only succeeds with the right password
            self._remember_auth(dev, client)
            dev = indigo.devices[dev.id]
        except AuthenticationError:
            self.logger.error('"%s": the base station rejected the stored password' % dev.name)
            self._set_status(dev, "password rejected", "password rejected", error=True)
            self.next_poll[dev.id] = now + self._interval(dev)
            return
        except (ACPError, OSError) as err:
            if restarting and now < restarting:
                self._set_status(dev, "restarting")
                self.next_poll[dev.id] = now + RESTART_POLL
                self.logger.debug('"%s": still restarting (%s)' % (dev.name, err))
            else:
                self.restarting.pop(dev.id, None)
                if dev.states.get("status") != "offline":
                    self.logger.warning('"%s": not reachable (%s)' % (dev.name, err))
                self._set_status(dev, "offline", error=True)
                self.next_poll[dev.id] = now + self._interval(dev)
            return

        uptime = states.get("uptimeSeconds")
        previous = self.last_uptime.get(dev.id)
        started = self.restart_started.get(dev.id)
        if uptime is not None:
            self.last_uptime[dev.id] = uptime
        if restarting is not None and uptime is not None and started is not None:
            if uptime > (now - started) + 30 and now < restarting:
                # Still the pre-restart session: older units take a while to go down.
                self._set_status(dev, "restarting")
                self.next_poll[dev.id] = now + RESTART_POLL
                return
        restarted = (restarting is not None) or (previous is not None and uptime is not None and uptime < previous)
        if restarted:
            self.pending.pop(dev.id, None)
            if restarting is not None:
                self.logger.info('"%s": back online after restart' % dev.name)
        self.restarting.pop(dev.id, None)
        self.restart_started.pop(dev.id, None)

        credential = {True: "ok", False: "password changed on device", None: "ok"}[matches]
        states.update(self._snmp_traffic(dev))
        dev = self._ensure_family(dev, states)
        self._update_states(dev, states, credential)
        self.next_poll[dev.id] = now + self._interval(dev)

    # ------------------------------------------------------------------ SNMP (read-only)
    def _snmp(self, dev):
        return snmp_status.client(dev.pluginProps.get("address", ""),
                                  (dev.pluginProps.get("snmpCommunity") or "public").strip() or "public")

    def _snmp_traffic(self, dev):
        """Interface byte counters and rates; empty if SNMP is off or doesn't answer."""
        if str(dev.pluginProps.get("readTraffic", True)).lower() in ("false", "0"):
            return {}
        try:
            counters = snmp_status.interfaces(self._snmp(dev))
        except (snmp_status.SNMPError, OSError) as err:
            self.logger.debug('"%s": no SNMP traffic counters (%s)' % (dev.name, err))
            return {}
        now = time.time()
        previous, when = self.traffic_prev.get(dev.id, (None, None))
        self.traffic_prev[dev.id] = (counters, now)
        return snmp_status.traffic_states(counters, previous, (now - when) if when else None)

    def _poll_snmp_only(self, dev):
        """No admin password: report what SNMP shows, read-only."""
        try:
            states = snmp_status.apple_status(self._snmp(dev))
        except (snmp_status.SNMPError, OSError):
            states = None
        if not states:
            self._set_status(dev, "no password", "not set", error=True)
            return
        states["uptime"] = _uptime_text(states.get("uptimeSeconds", 0))
        states.update(self._snmp_traffic(dev))
        states["wifiEnabled"] = self._bonjour_live(dev, states) == "on"
        # SNMP doesn't say which model this is, but the unit's Bonjour announcement does
        entry = self._match_bonjour(dev, states)
        try:
            product = int((entry or {}).get("txt", {}).get("syAP", ""))
        except ValueError:
            product = None
        if product in PRODUCT_FAMILY:
            states["productId"] = product
            dev = self._ensure_family(dev, states)
        else:
            dev = self._name_from_unit(dev, dev.deviceTypeId, states)
        self._update_states(dev, states, "not set (SNMP read-only)")

    def _update_states(self, dev, states, credential):
        extras = []
        for key, value in states.items():
            if key in self.static_states:
                continue
            kind = "Boolean" if isinstance(value, bool) else "Number" if isinstance(value, (int, float)) else "String"
            extras.append([key, kind])
        extras.sort()
        if json.dumps(extras) != dev.pluginProps.get("extraStates", "[]"):
            props = dev.pluginProps
            props["extraStates"] = json.dumps(extras)
            dev.replacePluginPropsOnServer(props)
            dev.stateListOrDisplayStateIdChanged()
            dev = indigo.devices[dev.id]

        for i in range(states.get("radioCount", 0) + 1, 3):
            states.setdefault("radio%d_state" % i, "n/a")
            states.setdefault("radio%d_channel" % i, 0)
            states.setdefault("radio%d_network" % i, "")

        live = self._bonjour_live(dev, states)
        setting_on = bool(states.get("wifiEnabled"))
        pending = bool(self.pending.get(dev.id)) or (live in ("on", "off") and (live == "on") != setting_on)

        updates = [{"key": k, "value": v} for k, v in states.items() if k != "temperatureC"]
        updates += [
            {"key": "onOffState", "value": setting_on, "uiValue": self._on_off_ui(setting_on, pending)},
            {"key": "status", "value": "online"},
            {"key": "credentialStatus", "value": credential},
            {"key": "wifiLive", "value": live},
            {"key": "wifiPending", "value": pending},
            {"key": "lastUpdate", "value": time.strftime("%Y-%m-%d %H:%M:%S")},
        ]
        if "temperatureC" in states:
            updates.append({"key": "temperatureC", "value": states["temperatureC"],
                            "uiValue": "%.1f °C" % states["temperatureC"]})
        self._commit(dev, updates)
        dev.setErrorStateOnServer(None)
        self._set_firmware(dev, states.get("firmware"))

    def _set_status(self, dev, status, credential=None, error=False):
        updates = [{"key": "status", "value": status}]
        if credential is not None and "credentialStatus" in dev.states:
            updates.append({"key": "credentialStatus", "value": credential})
        if status == "restarting" and "onOffState" in dev.states and protocol_of(dev) == "acp":
            # Keep the on/off value (HomeKit still sees the setting) but show
            # "restarting" in the State column.
            updates.append({"key": "onOffState", "value": dev.onState, "uiValue": "restarting"})
        self._commit(dev, updates)
        dev.setErrorStateOnServer(status if error else None)

    @staticmethod
    def _on_off_ui(on, pending):
        return ("on" if on else "off") + (" (pending)" if pending else "")

    # ------------------------------------------------------------------ Graphite / Snow
    def _poll_legacy(self, dev):
        now = time.time()
        self.next_poll[dev.id] = now + self._interval(dev)
        address = dev.pluginProps.get("address", "")
        if not dev.pluginProps.get("password"):
            self._set_status(dev, "no password", error=True)
            return
        try:
            states, _raw = legacy_read_states(LegacyBaseStation(address, dev.pluginProps.get("password")))
        except SNMPTimeout:
            # SNMPv1 ignores a wrong community, so tell "wrong password" apart
            # from "unreachable" by asking the unit to identify itself.
            try:
                answered = bool(legacy_discover(address, timeout=1.5))
            except OSError:
                answered = False
            status = "no SNMP reply (check password)" if answered else "offline"
            if dev.states.get("status") != status:
                self.logger.warning('"%s": %s' % (dev.name, status))
            self._set_status(dev, status, error=True)
            return
        except (SNMPError, LegacyError, OSError) as err:
            self.logger.warning('"%s": read failed: %s' % (dev.name, err))
            self._set_status(dev, "error", error=True)
            return
        states["uptime"] = _uptime_text(states.get("uptimeSeconds", 0))
        dev = self._ensure_family(dev, states)
        updates = [{"key": k, "value": v} for k, v in states.items() if k in dev.states]
        updates += [{"key": "status", "value": "online"},
                    {"key": "lastUpdate", "value": time.strftime("%Y-%m-%d %H:%M:%S")}]
        self._commit(dev, updates)
        dev.setErrorStateOnServer(None)
        self._set_firmware(dev, states.get("firmware"))

    # ------------------------------------------------------------------ Snow (ACP v1)
    def _poll_v1(self, dev):
        self.next_poll[dev.id] = time.time() + self._interval(dev)
        if not dev.pluginProps.get("password"):
            self._set_status(dev, "no password", "not set", error=True)
            return
        client = ACPv1Client(dev.pluginProps.get("address", ""), dev.pluginProps.get("password"))
        try:
            states, _values = v1_read_states(client)
            matches = True              # ACP v1 refuses every request without the right password
        except AuthenticationError:
            if dev.states.get("status") != "password rejected":
                self.logger.error('"%s": the base station rejected the stored password' % dev.name)
            self._set_status(dev, "password rejected", "password rejected", error=True)
            return
        except (ACPError, OSError) as err:
            if dev.id in self.restarting and time.time() < self.restarting[dev.id]:
                self._set_status(dev, "restarting")
                self.next_poll[dev.id] = time.time() + RESTART_POLL
                return
            self.restarting.pop(dev.id, None)
            if dev.states.get("status") != "offline":
                self.logger.warning('"%s": not reachable (%s)' % (dev.name, err))
            self._set_status(dev, "offline", error=True)
            return
        if self.restarting.pop(dev.id, None) is not None:
            self.logger.info('"%s": back online after restart' % dev.name)
        if "uptimeSeconds" in states:
            states["uptime"] = _uptime_text(states["uptimeSeconds"])
        dev = self._ensure_family(dev, states)
        updates = [{"key": k, "value": v} for k, v in states.items() if k in dev.states]
        if "wifiEnabled" in states and "onOffState" in dev.states and dev.id not in self.restarting:
            updates.append({"key": "onOffState", "value": bool(states["wifiEnabled"])})
        updates += [{"key": "status", "value": "online"},
                    {"key": "credentialStatus", "value": "password changed on device" if matches is False else "ok"},
                    {"key": "lastUpdate", "value": time.strftime("%Y-%m-%d %H:%M:%S")}]
        self._commit(dev, updates)
        dev.setErrorStateOnServer(None)
        self._set_firmware(dev, states.get("firmware"))

    def _set_firmware(self, dev, firmware):
        """Show the base station firmware in Indigo's Firmware column (dev.version)."""
        if not firmware:
            return
        # Indigo shows a plugin device's pluginProps["version"] in its Firmware column
        # (dev.version itself is read-only on the copies plugins are given).
        try:
            dev = indigo.devices[dev.id]
            if dev.pluginProps.get("version") != firmware:
                props = dev.pluginProps
                props["version"] = firmware
                dev.replacePluginPropsOnServer(props)
        except Exception as err:
            self.logger.debug('"%s": could not set the Firmware column: %s' % (dev.name, err))

    # ------------------------------------------------------------------ Wi-Fi changes
    def _backup_dir(self):
        return os.path.join(indigo.server.getInstallFolderPath(), "Preferences", "Plugins",
                            self.pluginId, "wifi-backups")

    def _change_wifi(self, dev, enable, radios=None):
        if not dev.pluginProps.get("password"):
            self.logger.error('"%s": no admin password set' % dev.name)
            return
        reboot = bool(dev.pluginProps.get("restartAfterChange", True))
        what = "Wi-Fi" if radios is None else "radio %s" % ", ".join(str(r + 1) for r in radios)
        with self.locks.setdefault(dev.id, threading.Lock()):
            try:
                with self._client(dev) as client:
                    result = wifi_ops.set_wifi(client, enable, self._backup_dir(), str(dev.id),
                                               radios=radios, reboot=reboot)
            except AuthenticationError:
                self.logger.error('"%s": the base station rejected the stored password' % dev.name)
                self._set_status(dev, "password rejected", "password rejected", error=True)
                return
            except (ACPError, OSError) as err:
                self.logger.error('"%s": could not change %s: %s' % (dev.name, what, err))
                return

        if not result["written"]:
            self.logger.info('"%s": %s is already %s' % (dev.name, what, "on" if enable else "off"))
            self.next_poll[dev.id] = 0
            return
        self.logger.info('"%s": %s turned %s (verified)%s' % (
            dev.name, what, "on" if enable else "off",
            "; restarting to apply" if result["rebooted"] else "; applies at next restart"))
        self.pending[dev.id] = True
        updates = [{"key": "wifiPending", "value": True}]
        if radios is None:
            updates.append({"key": "onOffState", "value": enable, "uiValue": self._on_off_ui(enable, True)})
        self._commit(dev, updates)
        if result["rebooted"]:
            self._mark_restarting(dev)
        else:
            self.next_poll[dev.id] = time.time() + 5

    def _mark_restarting(self, dev):
        self.restart_started[dev.id] = time.time()
        self.restarting[dev.id] = time.time() + RESTART_GRACE
        self.next_poll[dev.id] = time.time() + 45
        self._set_status(dev, "restarting")

    # ------------------------------------------------------------------ actions
    def actionControlDevice(self, action, dev):
        if protocol_of(dev) == "v1":
            if action.deviceAction == indigo.kDeviceAction.TurnOn:
                self._set_wifi_v1(dev, True)
            elif action.deviceAction == indigo.kDeviceAction.TurnOff:
                self._set_wifi_v1(dev, False)
            elif action.deviceAction == indigo.kDeviceAction.Toggle:
                self._set_wifi_v1(dev, not dev.onState)
            elif action.deviceAction == indigo.kDeviceAction.RequestStatus:
                self.next_poll[dev.id] = 0
            return
        if action.deviceAction == indigo.kDeviceAction.TurnOn:
            self._change_wifi(dev, True)
        elif action.deviceAction == indigo.kDeviceAction.TurnOff:
            self._change_wifi(dev, False)
        elif action.deviceAction == indigo.kDeviceAction.Toggle:
            self._change_wifi(dev, not dev.onState)
        elif action.deviceAction == indigo.kDeviceAction.RequestStatus:
            self.next_poll[dev.id] = 0

    def actionControlUniversal(self, action, dev):
        if action.deviceAction == indigo.kUniversalAction.RequestStatus:
            self.next_poll[dev.id] = 0

    def action_set_radio(self, plugin_action, dev):
        radio = plugin_action.props.get("radio", "all")
        radios = None if radio == "all" else [int(radio) - 1]
        self._change_wifi(dev, plugin_action.props.get("state", "on") == "on", radios)

    def action_set_wifi_early(self, plugin_action, dev):
        self._set_wifi_v1(dev, plugin_action.props.get("state", "off") == "on")

    def _set_wifi_v1(self, dev, enable):
        from airport_acp.v1 import set_wifi as v1_set_wifi, RADIO_IGNORES_RASTATE
        if protocol_of(dev) != "v1":
            self.logger.error('"%s": this action is for the AirPort Snow and 802.11g models' % dev.name)
            return
        if dev.states.get("productId") in RADIO_IGNORES_RASTATE:
            self.logger.warning('"%s": this model (AirPort Snow) stores the Wi-Fi setting but its radio ignores it; '
                                'use a smart plug to switch it off' % dev.name)
            return
        if not dev.pluginProps.get("password"):
            self.logger.error('"%s": no admin password set' % dev.name)
            return
        client = ACPv1Client(dev.pluginProps.get("address", ""), dev.pluginProps.get("password"))
        with self.locks.setdefault(dev.id, threading.Lock()):
            try:
                result = v1_set_wifi(client, enable, self._backup_dir(), str(dev.id), reboot=True)
            except AuthenticationError:
                self.logger.error('"%s": the base station rejected the stored password' % dev.name)
                return
            except (ACPError, OSError) as err:
                self.logger.error('"%s": could not change Wi-Fi: %s' % (dev.name, err))
                return
        if not result["written"]:
            self.logger.info('"%s": Wi-Fi setting is already %s' % (dev.name, "on" if enable else "off"))
            return
        self.logger.info('"%s": Wi-Fi setting changed to %s (verified); restarting to apply%s' % (
            dev.name, "on" if enable else "off",
            ". Note: this model is known to ignore the setting" if result["radio_may_ignore"] else ""))
        self._mark_restarting(dev)

    def action_restart(self, plugin_action, dev):
        with self.locks.setdefault(dev.id, threading.Lock()):
            try:
                with self._client(dev) as client:
                    client.reboot()
            except AuthenticationError:
                self.logger.error('"%s": the base station rejected the stored password' % dev.name)
                return
            except (ACPError, OSError) as err:
                self.logger.error('"%s": restart failed: %s' % (dev.name, err))
                return
        self.logger.info('"%s": restarting' % dev.name)
        self._mark_restarting(dev)

    def action_refresh(self, plugin_action, dev):
        self.next_poll[dev.id] = 0

    # ------------------------------------------------------------------ Bonjour
    def _start_bonjour(self):
        if self.zeroconf or Zeroconf is None:
            if Zeroconf is None:
                self.logger.warning("zeroconf is not available; live Wi-Fi state disabled")
            return
        try:
            self.zeroconf = Zeroconf()
            self.browser = ServiceBrowser(self.zeroconf, BONJOUR_SERVICE, handlers=[self._on_bonjour])
            self.logger.debug("watching Bonjour for AirPort base stations")
        except Exception as err:
            self.logger.warning("could not start Bonjour browsing: %s" % err)
            self.zeroconf = None

    def _stop_bonjour(self):
        if self.zeroconf:
            try:
                self.zeroconf.close()
            except Exception:
                pass
        self.zeroconf = self.browser = None
        self.bonjour = {}

    def _on_bonjour(self, zeroconf=None, service_type=None, name=None, state_change=None, **kwargs):
        # Called on zeroconf's thread; hand off so lookups happen in runConcurrentThread.
        self.bonjour_queue.put((name, state_change))

    def _drain_bonjour(self):
        while True:
            try:
                name, change = self.bonjour_queue.get_nowait()
            except queue.Empty:
                return
            if change == ServiceStateChange.Removed:
                self.bonjour.pop(name, None)
                continue
            if not self.zeroconf:
                continue
            try:
                info = self.zeroconf.get_service_info(BONJOUR_SERVICE, name, timeout=2000)
            except Exception as err:
                self.logger.debug("Bonjour lookup failed for %s: %s" % (name, err))
                continue
            if not info:
                continue
            entry = {"txt": _parse_txt(info.text), "addresses": info.parsed_addresses()}
            self.bonjour[name] = entry
            self.logger.debug("Bonjour: %s %s raSt=%s" % (name, entry["addresses"], entry["txt"].get("raSt")))
            self._apply_bonjour(entry)
            if self.pluginPrefs.get("autoCreate", False):
                self._create_for(name, entry, respect_history=True)

    def _match_bonjour(self, dev, states=None):
        address = dev.pluginProps.get("address", "")
        mac = _norm_mac((states or {}).get("macAddress") or dev.states.get("macAddress")
                        or dev.pluginProps.get("macAddress"))
        for entry in self.bonjour.values():
            if address in entry["addresses"] or (mac and _norm_mac(entry["txt"].get("waMA")) == mac):
                return entry
        return None

    @staticmethod
    def _live_from(entry):
        if not entry:
            return "unknown"
        return {"0": "on", "3": "off"}.get(entry["txt"].get("raSt"), "mode %s" % entry["txt"].get("raSt"))

    def _bonjour_live(self, dev, states=None):
        return self._live_from(self._match_bonjour(dev, states))

    def _apply_bonjour(self, entry):
        """A base station (re)announced itself: update live state straight away."""
        for dev in indigo.devices.iter("self"):
            if not dev.enabled or self._match_bonjour(dev) is not entry:
                continue
            if protocol_of(dev) != "acp":
                # Early models (e.g. the AirPort Express 802.11g) advertise too, but
                # their devices have no live Wi-Fi states.
                if dev.id in self.restarting:
                    self.next_poll[dev.id] = 0
                continue
            live = self._live_from(entry)
            setting_on = bool(dev.states.get("wifiEnabled"))
            pending = bool(self.pending.get(dev.id)) or (live in ("on", "off") and (live == "on") != setting_on)
            if dev.states.get("wifiLive") != live or dev.states.get("wifiPending") != pending:
                updates = [{"key": "wifiLive", "value": live}, {"key": "wifiPending", "value": pending}]
                if dev.id not in self.restarting:
                    updates.append({"key": "onOffState", "value": setting_on,
                                    "uiValue": self._on_off_ui(setting_on, pending)})
                self._commit(dev, updates)
            if dev.id in self.restarting:
                self.next_poll[dev.id] = 0   # it is back: poll now

    # ------------------------------------------------------------------ auto-create
    def _device_for_entry(self, entry):
        mac = _norm_mac(entry["txt"].get("waMA"))
        for dev in indigo.devices.iter("self"):
            dev_mac = _norm_mac(dev.pluginProps.get("macAddress") or dev.states.get("macAddress"))
            if (mac and dev_mac == mac) or dev.pluginProps.get("address", "") in entry["addresses"]:
                return dev
        return None

    def _unique_name(self, base):
        name, n = base, 1
        while name in indigo.devices:
            n += 1
            name = "%s (AirPort)" % base if n == 2 else "%s (AirPort %d)" % (base, n - 1)
        return name

    def _folder_id(self):
        folder = (self.pluginPrefs.get("deviceFolder") or "").strip()
        if not folder:
            return 0
        if folder not in indigo.devices.folders:
            indigo.devices.folder.create(folder)
        return indigo.devices.folders[folder].id

    def _create_for(self, service_name, entry, respect_history):
        """Create a device for a discovered base station unless one exists.

        respect_history: skip units this plugin auto-created before (so a device
        the user deleted is not recreated behind their back).
        """
        mac = _norm_mac(entry["txt"].get("waMA"))
        address = _usable_ipv4(entry["addresses"])
        if not mac or not address or self._device_for_entry(entry):
            return None
        if mac in getattr(self, "_setting_up", set()):
            return None              # Set Up New Base Station creates this one itself when it's done
        history = set(json.loads(self.pluginPrefs.get("autoCreatedMacs", "[]")))
        if respect_history and mac in history:
            return None
        base = service_name.replace("." + BONJOUR_SERVICE, "") or "AirPort %s" % address
        props = {
            "address": address,
            "password": self.pluginPrefs.get("defaultPassword", ""),
            "pollInterval": "",
            "restartAfterChange": True,
            "macAddress": mac,
            "SupportsOnState": True,
            "SupportsStatusRequest": True,
            "protocol": "acp",
        }
        try:
            props["autoName"] = self._unique_name(base)
            dev = indigo.device.create(protocol=indigo.kProtocol.Plugin, address=address,
                                       name=props["autoName"], pluginId=self.pluginId,
                                       deviceTypeId=EXTREME_TYPE, props=props, folder=self._folder_id())
        except Exception as err:
            self.logger.error('could not create a device for "%s": %s' % (base, err))
            return None
        history.add(mac)
        self.pluginPrefs["autoCreatedMacs"] = json.dumps(sorted(history))
        self.logger.info('created device "%s" for %s (model %s)%s' % (
            dev.name, address, entry["txt"].get("syAP", "?"),
            "" if props["password"] else "; enter its admin password in the device settings"))
        return dev

    # ------------------------------------------------------------------ network scan
    def _known_networks(self):
        """/24s of existing AirPort devices, plus this Mac's own IPv4 networks."""
        import ipaddress
        import socket as _socket
        seen = []
        addresses = [d.pluginProps.get("address", "") for d in indigo.devices.iter("self")]
        try:
            addresses += _socket.gethostbyname_ex(_socket.gethostname())[2]
        except OSError:
            pass
        for address in addresses:
            try:
                ip = ipaddress.ip_address(address)
            except ValueError:
                continue
            if ip.version != 4 or ip.is_loopback or ip.is_link_local:
                continue
            cidr = str(ipaddress.ip_network("%s/24" % ip, strict=False))
            if cidr not in seen:
                seen.append(cidr)
        return seen

    def getMenuActionConfigUiValues(self, menu_id):
        values = indigo.Dict()
        if menu_id == "scanNetwork":
            values["network"] = ", ".join(self._known_networks())
            values["createDevices"] = True
        elif menu_id == "setupNew":
            # preselect the first reset unit and suggest Apple's default name for it
            from airport_acp.setup import is_reset
            found = [(n, e) for n, e in sorted(self._setup_candidates().items()) if is_reset(e.get("txt", {}), n)]
            if found:
                values["unit"] = found[0][0]
                values["baseName"] = self._setup_suggested = self._default_name(found[0][1])
            values["joinOrExtend"] = False
            values["createDevice"] = True
        return values

    def menu_scan_network(self, values_dict, menu_id):
        import ipaddress
        networks = [n.strip() for n in (values_dict.get("network") or "").split(",") if n.strip()]
        try:
            if not networks:
                raise ValueError
            for n in networks:
                if ipaddress.ip_network(n, strict=False).num_addresses > 4096:
                    raise ValueError
        except ValueError:
            errors = indigo.Dict()
            errors["network"] = "Enter one or more networks such as 10.0.9.0/24 (no larger than /20)."
            return False, values_dict, errors
        create = bool(values_dict.get("createDevices", True))
        def run():
            for n in networks:
                self._scan_network(n, create)
        threading.Thread(target=run, daemon=True).start()
        return True

    def _scan_network(self, network, create):
        self.logger.info("scanning %s for AirPort base stations..." % network)
        try:
            found = acp_scan(network)
        except Exception as err:
            self.logger.error("scan of %s failed: %s" % (network, err))
            return
        if not found:
            self.logger.info("no AirPort base stations found on %s" % network)
            return
        for result in found:
            host, gen = result["host"], result["generation"]
            label = {GEN_V1: "early model (Snow / early ACP)", GEN_CURRENT: "ACP (802.11n/ac, possibly 802.11g)",
                     GEN_SNMP: "original AirPort (Graphite)"}.get(gen, gen)
            existing = self._device_for_address(host, result["macs"])
            self.logger.info("found %s at %s%s" % (label, host,
                             ' (device "%s")' % existing.name if existing else ""))
            if create and not existing and gen in (GEN_V1, GEN_CURRENT, GEN_SNMP):
                self._create_scanned(host, gen, result["macs"], result.get("name", ""))

    def _device_for_address(self, host, macs=None):
        wanted = {_norm_mac(m) for m in (macs or {}).values()}
        for dev in indigo.devices.iter("self"):
            if dev.pluginProps.get("address", "") == host:
                return dev
            dev_mac = _norm_mac(dev.pluginProps.get("macAddress") or dev.states.get("macAddress"))
            if dev_mac and dev_mac in wanted:
                return dev
        return None

    def _create_scanned(self, host, gen, macs, reported_name=""):
        password = self.pluginPrefs.get("defaultPassword", "")
        name = reported_name   # the Graphite gives its name without a password
        if password and not name:   # best effort: use the unit's own name
            try:
                if gen == GEN_V1:
                    raw = ACPv1Client(host, password, timeout=5).get_raw(["syNm"]).get("syNm")
                    name = v1_decode("syNm", raw) if isinstance(raw, bytes) else ""
                else:
                    with ACPClient(host, password, timeout=5) as client:
                        raw = client.get_raw(["syNm"]).get("syNm")
                    name = acp_decode("syNm", raw) if isinstance(raw, bytes) else ""
            except Exception:
                name = ""
        # the exact family is settled on the first poll (it needs a login)
        type_id = {GEN_V1: STATION_TYPE, GEN_SNMP: STATION_TYPE}.get(gen, EXTREME_TYPE)
        base = name or {GEN_V1: "AirPort base station %s", GEN_SNMP: "AirPort Graphite %s"}.get(gen, "AirPort base station %s") % host
        props = {"address": host, "password": password, "pollInterval": "",
                 "protocol": {GEN_V1: "v1", GEN_SNMP: "snmp"}.get(gen, "acp")}
        if gen == GEN_CURRENT:
            props.update({"restartAfterChange": True, "SupportsOnState": True, "SupportsStatusRequest": True,
                          "macAddress": _norm_mac(macs.get("waMA") or macs.get("laMA") or "")})
        try:
            props["autoName"] = self._unique_name(base)
            dev = indigo.device.create(protocol=indigo.kProtocol.Plugin, address=host,
                                       name=props["autoName"], pluginId=self.pluginId,
                                       deviceTypeId=type_id, props=props, folder=self._folder_id())
        except Exception as err:
            self.logger.error('could not create a device for %s: %s' % (host, err))
            return
        self.logger.info('created device "%s" for %s%s' % (
            dev.name, host, "" if password else "; enter its admin password in the device settings"))

    def menu_create_discovered(self):
        if not self.bonjour:
            self.logger.info("No AirPort base stations seen over Bonjour yet")
            return
        created = [d for name, entry in sorted(self.bonjour.items())
                   if (d := self._create_for(name, entry, respect_history=False))]
        if not created:
            self.logger.info("Every discovered base station already has a device")

    # ------------------------------------------------------------------ Wi-Fi settings
    def _radio_indexes(self, choice, count):
        if choice in ("all", "", None):
            return list(range(count))
        index = int(choice) - 1
        if index >= count:
            raise ValueError("this base station has only %d radio%s" % (count, "" if count == 1 else "s"))
        return [index]

    def _wifi_fields(self, dev, build, label, what, restart, secret=False):
        """build(info) -> list of (path, value); info from wifi_ops.wifi_info().
        Raises ValueError with a user-facing message to refuse the change."""
        if not dev.pluginProps.get("password"):
            self.logger.error('"%s": no admin password set' % dev.name)
            return
        with self.locks.setdefault(dev.id, threading.Lock()):
            try:
                with self._client(dev) as client:
                    info = wifi_ops.wifi_info(client)
                    try:
                        changes = build(info)
                    except ValueError as err:
                        self.logger.error('"%s": %s' % (dev.name, err))
                        return
                    result = wifi_ops.change_wifi(client, changes, self._backup_dir(), str(dev.id),
                                                  label, reboot=restart)
            except AuthenticationError:
                self.logger.error('"%s": the base station rejected the stored password' % dev.name)
                return
            except (ACPError, OSError) as err:
                self.logger.error('"%s": could not change %s: %s' % (dev.name, what, err))
                return
        if not result["written"]:
            self.logger.info('"%s": %s is already set that way' % (dev.name, what))
            return
        changed = "" if secret else " (%s)" % ", ".join(result["changed"])
        self.logger.info('"%s": %s changed (verified)%s%s' % (
            dev.name, what, changed, "; restarting to apply" if result["rebooted"]
            else "; applies when the base station next restarts"))
        if result["rebooted"]:
            self._mark_restarting(dev)
        else:
            self.pending[dev.id] = True
            self.next_poll[dev.id] = time.time() + 5

    def action_set_channel(self, plugin_action, dev):
        try:
            channel = int(plugin_action.props.get("channel", 0))
        except ValueError:
            self.logger.error('"%s": channel must be a number (0 = automatic)' % dev.name)
            return
        choice = plugin_action.props.get("radio", "1")

        def build(info):
            # raCA = automatic channel selection. While it's on, raCh is only the
            # channel the base station picked, so a fixed channel needs raCA off.
            changes = []
            for i in self._radio_indexes(choice, len(info)):
                if channel:
                    changes += [(("radios", i, "raCA"), False), (("radios", i, "raCh"), channel)]
                else:
                    changes += [(("radios", i, "raCA"), True)]
            return changes
        self._wifi_fields(dev, build, "channel", "radio %s channel (to %s)" % (choice, channel or "automatic"),
                          bool(plugin_action.props.get("restart", True)))

    def action_set_tx_power(self, plugin_action, dev):
        power = int(plugin_action.props.get("power", 100))
        choice = plugin_action.props.get("radio", "all")
        self._wifi_fields(dev, lambda info: [(("radios", i, "raPo"), power)
                                             for i in self._radio_indexes(choice, len(info))],
                          "power", "transmit power (%s, to %d%%)" % ("all radios" if choice == "all" else "radio " + choice, power),
                          bool(plugin_action.props.get("restart", True)))

    def action_set_network_name(self, plugin_action, dev):
        name = (plugin_action.props.get("name") or "").strip()
        if not name or len(name.encode("utf-8")) > 32:
            self.logger.error('"%s": network name must be 1 to 32 bytes' % dev.name)
            return
        choice = plugin_action.props.get("radio", "all")
        self._wifi_fields(dev, lambda info: [(("radios", i, "raNm"), name)
                                             for i in self._radio_indexes(choice, len(info))],
                          "network-name", 'network name (to "%s")' % name,
                          bool(plugin_action.props.get("restart", True)))

    def action_set_wifi_password(self, plugin_action, dev):
        password = plugin_action.props.get("password") or ""
        if not 8 <= len(password) <= 63:
            self.logger.error('"%s": Wi-Fi password must be 8 to 63 characters' % dev.name)
            return
        choice = plugin_action.props.get("radio", "all")

        def build(info):
            indexes = self._radio_indexes(choice, len(info))
            unsecured = [i + 1 for i in indexes if not info[i]["secured"]]
            if unsecured:
                raise ValueError("radio %s has no security set; choose WPA2 in AirPort Utility first"
                                 % ", ".join(str(r) for r in unsecured))
            return [(("radios", i, "raCr"), password) for i in indexes]
        self._wifi_fields(dev, build, "wifi-password", "Wi-Fi password",
                          bool(plugin_action.props.get("restart", True)), secret=True)

    def action_set_guest_network(self, plugin_action, dev):
        on = plugin_action.props.get("state", "on") == "on"

        def build(info):
            indexes = [i for i, r in enumerate(info) if r["guest_count"]]
            if not indexes:
                raise ValueError("this base station has no guest network")
            if on and not any(info[i]["guest_configured"] for i in indexes):
                raise ValueError("set the guest network up in AirPort Utility first (name and security)")
            return [(("radios", i, "vaps", 0, "Enabled"), on) for i in indexes]
        self._wifi_fields(dev, build, "guest", "guest network (turned %s)" % ("on" if on else "off"),
                          bool(plugin_action.props.get("restart", True)))

    def action_set_status_light(self, plugin_action, dev):
        # leAc: 1 = always on, 2 = flash on activity (AirPort Utility's labels; persists across restarts)
        mode = int(plugin_action.props.get("mode", 1))
        if mode not in (1, 2):
            mode = 1
        self._write_setting(dev, {"leAc": mode.to_bytes(4, "big")}, "status-light",
                            "status light (to %s)" % ("always on" if mode == 1 else "flash on activity"),
                            bool(plugin_action.props.get("restart", False)), immediate=True)

    def action_set_lan_dhcp(self, plugin_action, dev):
        if protocol_of(dev) != "v1":
            self.logger.error('"%s": this action is for the AirPort Snow and 802.11g models' % dev.name)
            return
        from airport_acp.v1 import write_verified as v1_write_verified
        on = plugin_action.props.get("state", "off") == "on"
        if not dev.pluginProps.get("password"):
            self.logger.error('"%s": no admin password set' % dev.name)
            return
        client = ACPv1Client(dev.pluginProps.get("address", ""), dev.pluginProps.get("password"))
        restart = bool(plugin_action.props.get("restart", True))
        with self.locks.setdefault(dev.id, threading.Lock()):
            try:
                current = client.get_raw(["laDS"]).get("laDS")
                if not isinstance(current, bytes):
                    self.logger.error('"%s": this base station does not report a LAN DHCP setting' % dev.name)
                    return
                value = (1 if on else 0).to_bytes(len(current), "big")
                result = v1_write_verified(client, {"laDS": value}, self._backup_dir(), str(dev.id),
                                           "lan-dhcp", reboot=restart)
            except AuthenticationError:
                self.logger.error('"%s": the base station rejected the stored password' % dev.name)
                return
            except (ACPError, OSError) as err:
                self.logger.error('"%s": could not change LAN DHCP: %s' % (dev.name, err))
                return
        if not result["written"]:
            self.logger.info('"%s": LAN DHCP is already %s' % (dev.name, "on" if on else "off"))
            return
        self.logger.info('"%s": LAN DHCP turned %s (verified)%s' % (
            dev.name, "on" if on else "off", "; restarting" if result["rebooted"] else "; applies at next restart"))
        if result["rebooted"]:
            self._mark_restarting(dev)

    # ------------------------------------------------------------------ more settings
    INFO_SETTINGS = {"syNm": ("base station name", 32), "syCt": ("contact", 64),
                     "syLo": ("location", 64), "ntSV": ("NTP server", 64)}

    def action_set_base_station_info(self, plugin_action, dev):
        code = plugin_action.props.get("setting", "syNm")
        label, limit = self.INFO_SETTINGS.get(code, (None, 0))
        if not label:
            self.logger.error('"%s": unknown setting %s' % (dev.name, code))
            return
        value = (plugin_action.props.get("value") or "").strip()
        if code in ("syNm", "ntSV") and not value:
            self.logger.error('"%s": the %s cannot be empty' % (dev.name, label))
            return
        if len(value.encode("utf-8")) > limit:
            self.logger.error('"%s": the %s can be at most %d bytes' % (dev.name, label, limit))
            return
        self._write_setting(dev, {code: value.encode("utf-8")}, "info-" + code,
                            '%s (to "%s")' % (label, value), bool(plugin_action.props.get("restart", True)),
                            optional=(code,) if code in ("syCt", "syLo") else (), needs_restart=True)

    def action_set_hidden_network(self, plugin_action, dev):
        hidden = plugin_action.props.get("hidden", "hidden") == "hidden"
        choice = plugin_action.props.get("radio", "all")
        self._wifi_fields(dev, lambda info: [(("radios", i, "raCl"), hidden)
                                             for i in self._radio_indexes(choice, len(info))],
                          "hidden", "network %s" % ("hidden" if hidden else "visible"),
                          bool(plugin_action.props.get("restart", True)))

    EARLY_SETTINGS = {"syNm": "base station name", "syCt": "contact", "syLo": "location",
                      "raNm": "Wi-Fi network name", "raCh": "Wi-Fi channel", "raCl": "hidden network"}

    def action_set_early_setting(self, plugin_action, dev):
        if protocol_of(dev) != "v1":
            self.logger.error('"%s": this action is for the AirPort Snow and 802.11g models' % dev.name)
            return
        from airport_acp.v1 import write_verified as v1_write_verified, TAGS as V1_TAGS
        code = plugin_action.props.get("setting", "raNm")
        label = self.EARLY_SETTINGS.get(code)
        text = (plugin_action.props.get("value") or "").strip()
        if not label:
            self.logger.error('"%s": unknown setting %s' % (dev.name, code))
            return
        if not dev.pluginProps.get("password"):
            self.logger.error('"%s": no admin password set' % dev.name)
            return
        client = ACPv1Client(dev.pluginProps.get("address", ""), dev.pluginProps.get("password"))
        restart = bool(plugin_action.props.get("restart", True))
        with self.locks.setdefault(dev.id, threading.Lock()):
            try:
                current = client.get_raw([code]).get(code)
                if not isinstance(current, bytes):
                    self.logger.error('"%s": this base station does not report its %s' % (dev.name, label))
                    return
                kind = V1_TAGS.get(code, ("hex",))[0]
                if kind == "str":
                    if code in ("syNm", "raNm") and not text:
                        self.logger.error('"%s": the %s cannot be empty' % (dev.name, label))
                        return
                    raw = text.encode("mac_roman", "replace")
                    if len(raw) > 32 and code in ("syNm", "raNm"):
                        self.logger.error('"%s": the %s can be at most 32 characters' % (dev.name, label))
                        return
                    if current.endswith(b"\x00"):     # keep the unit's own NUL-termination style
                        raw += b"\x00"
                    value = raw
                else:
                    try:
                        number = int(text)
                    except ValueError:
                        self.logger.error('"%s": the %s must be a number' % (dev.name, label))
                        return
                    if code == "raCh" and not 1 <= number <= 14:
                        self.logger.error('"%s": channel must be 1 to 14' % dev.name)
                        return
                    if code == "raCh":
                        auto = client.get_raw(["raCA"]).get("raCA")
                        if isinstance(auto, bytes) and any(auto):
                            # a fixed channel only takes effect with automatic channel off
                            v1_write_verified(client, {"raCA": bytes(len(auto))}, self._backup_dir(), str(dev.id),
                                              "setting-raCA")
                    value = number.to_bytes(len(current), "big")
                result = v1_write_verified(client, {code: value}, self._backup_dir(), str(dev.id),
                                           "setting-" + code, reboot=restart)
            except AuthenticationError:
                self.logger.error('"%s": the base station rejected the stored password' % dev.name)
                return
            except (ACPError, OSError, OverflowError) as err:
                self.logger.error('"%s": could not change the %s: %s' % (dev.name, label, err))
                return
        if not result["written"]:
            self.logger.info('"%s": the %s is already set that way' % (dev.name, label))
            return
        self.logger.info('"%s": %s changed to "%s" (verified)%s' % (
            dev.name, label, text, "; restarting" if result["rebooted"] else "; applies at next restart"))
        if result["rebooted"]:
            self._mark_restarting(dev)

    # ------------------------------------------------------------------ security, radio mode, options
    def action_set_security(self, plugin_action, dev):
        mode = int(plugin_action.props.get("mode", 4))
        password = plugin_action.props.get("password") or ""
        if mode and not 8 <= len(password) <= 63:
            self.logger.error('"%s": the Wi-Fi password must be 8 to 63 characters' % dev.name)
            return
        choice = plugin_action.props.get("radio", "all")

        def build(info):
            changes = []
            for i in self._radio_indexes(choice, len(info)):
                changes.append((("radios", i, "raWM"), mode))
                if mode:
                    changes.append((("radios", i, "raCr"), password))
            return changes
        from airport_acp.device import SECURITY
        self._wifi_fields(dev, build, "security", "Wi-Fi security (to %s)" % SECURITY.get(mode, mode),
                          bool(plugin_action.props.get("restart", True)), secret=True)

    def action_set_radio_mode(self, plugin_action, dev):
        mode = int(plugin_action.props.get("mode", 6))
        choice = plugin_action.props.get("radio", "1")
        five = mode in (4, 5, 8)

        def build(info):
            indexes = self._radio_indexes(choice, len(info))
            for i in indexes:
                if (info[i]["band"] == "5") != five:
                    raise ValueError("radio %d is a %s GHz radio; choose a %s GHz mode"
                                     % (i + 1, info[i]["band"], info[i]["band"]))
            return [(("radios", i, "raMd"), mode) for i in indexes]
        from airport_acp.device import PHY_MODES
        self._wifi_fields(dev, build, "radio-mode", "radio mode (to %s)" % PHY_MODES.get(mode, mode),
                          bool(plugin_action.props.get("restart", True)))

    WIFI_OPTIONS = {"raWC": "wide channels", "raRo": "interference robustness", "dWDS": "allow extending"}

    def action_set_wifi_option(self, plugin_action, dev):
        option = plugin_action.props.get("option", "raWC")
        on = plugin_action.props.get("state", "on") == "on"
        choice = plugin_action.props.get("radio", "all")
        label = self.WIFI_OPTIONS.get(option, option)

        def build(info):
            indexes = self._radio_indexes(choice, len(info))
            if option == "raWC":
                indexes = [i for i in indexes if info[i]["band"] == "5"]
                if not indexes:
                    raise ValueError("wide channels only apply to a 5 GHz radio")
            return [(("radios", i, option), on) for i in indexes]
        self._wifi_fields(dev, build, "option-" + option, "%s (turned %s)" % (label, "on" if on else "off"),
                          bool(plugin_action.props.get("restart", True)))

    def action_set_guest_name(self, plugin_action, dev):
        name = (plugin_action.props.get("name") or "").strip()
        if not name or len(name.encode("utf-8")) > 32:
            self.logger.error('"%s": the guest network name must be 1 to 32 bytes' % dev.name)
            return

        def build(info):
            indexes = [i for i, r in enumerate(info) if r["guest_count"]]
            if not indexes:
                raise ValueError("this base station has no guest network")
            return [(("radios", i, "vaps", 0, "raNm"), name) for i in indexes]
        self._wifi_fields(dev, build, "guest-name", 'guest network name (to "%s")' % name,
                          bool(plugin_action.props.get("restart", True)))

    def action_set_enterprise(self, plugin_action, dev):
        """WPA2 Enterprise against RADIUS servers (raEA, raI1/raI2, raSe/raS2; verified on the A1264)."""
        from airport_acp.router import ip_bytes
        p = plugin_action.props
        try:
            ip_bytes(p.get("server1", ""))
            if p.get("server2"):
                ip_bytes(p["server2"])
        except ValueError:
            self.logger.error('"%s": enter the RADIUS server as an IPv4 address' % dev.name)
            return
        if not p.get("secret1"):
            self.logger.error('"%s": enter the shared secret' % dev.name)
            return
        mode = int(p.get("mode", "5"))
        try:
            with self._client(dev) as client:
                radios = wifi_ops.radio_count(client) or 1
                changes = []
                for i in range(radios):
                    changes += [(("radios", i, "raWM"), mode), (("radios", i, "raEA"), True),
                                (("radios", i, "raI1"), p["server1"].strip()), (("radios", i, "raSe"), p["secret1"]),
                                (("radios", i, "raI2"), (p.get("server2") or "0.0.0.0").strip()),
                                (("radios", i, "raS2"), p.get("secret2") or "")]
                wifi_ops.change_wifi(client, changes, self._backup_dir(), str(dev.id), "enterprise",
                                     reboot=bool(p.get("restart", True)))
        except (ACPError, OSError, ValueError) as err:
            self.logger.error('"%s": could not set WPA Enterprise: %s' % (dev.name, err))
            return
        self.logger.info('"%s": WPA%s Enterprise with RADIUS %s (verified)%s' % (
            dev.name, "2" if mode == 5 else "/WPA2" if mode == 4 else "", p["server1"],
            "; restarting" if p.get("restart", True) else ""))
        if p.get("restart", True):
            self._mark_restarting(dev)

    def action_set_guest_security(self, plugin_action, dev):
        mode = int(plugin_action.props.get("mode", 5))
        password = plugin_action.props.get("password") or ""
        if mode and not 8 <= len(password) <= 63:
            self.logger.error('"%s": the guest password must be 8 to 63 characters' % dev.name)
            return

        def build(info):
            indexes = [i for i, r in enumerate(info) if r["guest_count"]]
            if not indexes:
                raise ValueError("this base station has no guest network")
            if not any(info[i]["guest_configured"] for i in indexes):
                raise ValueError("give the guest network a name first")
            changes = []
            for i in indexes:
                base = ("radios", i, "vaps", 0)
                changes.append((base + ("raWM",), mode))
                if mode:
                    # as AirPort Utility writes it: password, derived key, secured flag, key rotation
                    changes += [(base + ("raCr",), password), (base + ("raSk",), True), (base + ("raKT",), 3600)]
            return changes
        from airport_acp.device import SECURITY
        self._wifi_fields(dev, build, "guest-security", "guest network security (to %s)" % SECURITY.get(mode, mode),
                          bool(plugin_action.props.get("restart", True)), secret=True)

    def _write_timed_access(self, dev, modify, what, restart=True):
        from airport_acp import timed_access as ta, cflbinary as cfb
        if not dev.pluginProps.get("password"):
            self.logger.error('"%s": no admin password set' % dev.name)
            return
        with self.locks.setdefault(dev.id, threading.Lock()):
            try:
                with self._client(dev) as client:
                    raw = client.get_raw(["tACL"]).get("tACL")
                    value = ta.parse(raw if isinstance(raw, bytes) else b"")
                    new_value = modify(value)
                    if new_value is None:
                        return
                    acp_settings.write_verified(client, {"tACL": cfb.compose(new_value)}, self._backup_dir(),
                                                str(dev.id), "timed-access", optional=("tACL",))
                    info = wifi_ops.wifi_info(client)
                with self._client(dev) as client:
                    # access control has to be on for the entries to apply
                    wifi_ops.change_wifi(client, [(("radios", i, "acEn"), True) for i in range(len(info))],
                                         self._backup_dir(), str(dev.id), "access-control", reboot=False)
                if restart:
                    # the list is only loaded at startup (verified on a TimeCapsule6,113)
                    with self._client(dev) as client:
                        client.reboot()
            except ValueError as err:
                self.logger.error('"%s": %s' % (dev.name, err))
                return
            except AuthenticationError:
                self.logger.error('"%s": the base station rejected the stored password' % dev.name)
                return
            except (ACPError, OSError) as err:
                self.logger.error('"%s": could not change timed access: %s' % (dev.name, err))
                return
        self.logger.info('"%s": %s (verified)%s' % (dev.name, what, "; restarting to apply" if restart else
                                                     "; applies when the base station next restarts"))
        if restart:
            self._mark_restarting(dev)
        else:
            self.next_poll[dev.id] = time.time() + 3

    def action_set_timed_access(self, plugin_action, dev):
        from airport_acp import timed_access as ta
        props = plugin_action.props
        try:
            mac = ta.normalise_mac(props.get("mac") or "")
            if props.get("mode") == "always":
                times = ["t=0-0"]
            else:
                choice = props.get("days", "every")
                days = {"every": None, "weekdays": [0, 1, 2, 3, 4], "weekends": [5, 6]}.get(choice)
                if choice == "custom":
                    days = [n for n in range(7) if props.get("day%d" % n)]
                times = [ta.time_range(props.get("start", 9), props.get("end", 17), days)]
        except ValueError as err:
            self.logger.error('"%s": %s' % (dev.name, err))
            return
        description = (props.get("description") or "").strip() or mac
        add = bool(props.get("add", False)) and times != ["t=0-0"]
        self._write_timed_access(dev, lambda v: ta.set_entry(v, mac, description, times, add=add),
                                 "timed access for %s %s %s" % (mac, "extended with" if add else "set to",
                                 "unlimited" if times == ["t=0-0"] else times[0]), bool(props.get("restart", True)))

    def action_remove_timed_access(self, plugin_action, dev):
        from airport_acp import timed_access as ta
        try:
            mac = ta.normalise_mac(plugin_action.props.get("mac") or "")
        except ValueError as err:
            self.logger.error('"%s": %s' % (dev.name, err))
            return

        def modify(value):
            new_value, removed = ta.remove_entry(value, mac)
            if not removed:
                self.logger.info('"%s": no timed access entry for %s' % (dev.name, mac))
                return None
            return new_value
        self._write_timed_access(dev, modify, "timed access entry for %s removed" % mac,
                                 bool(plugin_action.props.get("restart", True)))

    # ------------------------------------------------------------------ network mode (create / join / extend)
    def action_network_mode(self, plugin_action, dev):
        """Create a network, or join / extend another one (verified on the AirPort Express 802.11n).
        Join and extend are never restarted from here: a unit that's still cabled to the network it
        joins or extends makes a loop, so the cable is unplugged and the power cycled instead."""
        from airport_acp import manage
        if protocol_of(dev) != "acp":
            self.logger.error('"%s": this action is for 802.11n/ac base stations' % dev.name)
            return
        p = plugin_action.props
        mode = p.get("mode", "create")
        if mode != "create" and not p.get("unplugUnderstood"):
            self.logger.error('"%s": tick UNPLUG ETHERNET to confirm the cable will be unplugged first' % dev.name)
            return
        network = (p.get("network") or "").strip()
        if mode != "create" and not network:
            self.logger.error('"%s": enter the name of the network to %s' % (dev.name, mode))
            return
        radio = {"index": 0, "networkMode": mode}
        if network:
            radio["network"] = network
        security = p.get("security", "keep")
        if security != "keep":
            radio["security"] = security
            if security != "0":
                pw = p.get("password") or self.pluginPrefs.get("defaultWifiPassword", "")
                if not 8 <= len(pw) <= 63:
                    self.logger.error('"%s": enter the network password (8 to 63 characters)' % dev.name)
                    return
                radio["password"] = pw

        def run():
            address, password = dev.pluginProps.get("address", ""), dev.pluginProps.get("password", "")
            with self.locks.setdefault(dev.id, threading.Lock()):
                try:
                    done = manage.apply("acp", address, password, {"radios": [radio]}, self._backup_dir())
                except Exception as err:
                    self.logger.error('"%s": could not change the network mode: %s' % (dev.name, err))
                    return
            if not done:
                self.logger.info('"%s": already set that way' % dev.name)
                return
            if mode == "create":
                self.logger.info('"%s": network mode set to create a network (verified); restarting' % dev.name)
                try:
                    with self._client(dev) as client:
                        client.reboot()
                    self._mark_restarting(dev)
                except (ACPError, OSError):
                    pass
            else:
                self.logger.warning('"%s": set to %s %s (verified). NOW UNPLUG ITS ETHERNET CABLE, then unplug its power and plug it back '
                                    'in. It will come back over Wi-Fi, possibly at a new address.' % (dev.name, mode, network))
        threading.Thread(target=run, daemon=True).start()

    # ------------------------------------------------------------------ AirPort Utility 5.6 settings
    MULTICAST = {"2.4 GHz": {"low": 2, "medium": 85, "high": 17}, "5 GHz": {"low": 6, "medium": 18, "high": 36}}

    def _apply_advanced(self, dev, p):
        """SNMP, multicast, group key, guest access and Windows sharing through the shared settings code."""
        from airport_acp import manage
        address, password = dev.pluginProps.get("address", ""), dev.pluginProps.get("password", "")
        d = manage.describe("acp", address, password)
        f, ch = d["fields"], {}
        if p.get("snmp", "keep") != "keep":
            ch["snmpEnabled"] = p["snmp"] == "on"
        radios = []
        for r in f.get("radios", []):
            one = {"index": r["index"]}
            if str(p.get("groupKeyHours") or "").strip():
                one["groupKeyHours"] = float(p["groupKeyHours"])
            if p.get("multicast", "keep") != "keep":
                one["multicast"] = self.MULTICAST.get(r.get("band"), self.MULTICAST["2.4 GHz"])[p["multicast"]]
            if len(one) > 1:
                radios.append(one)
        if radios:
            ch["radios"] = radios
        if "workgroup" in f and p.get("setWorkgroup"):
            ch["workgroup"] = p.get("workgroup", "")
            ch["winsServer"] = p.get("winsServer", "")
        if p.get("guest", "keep") != "keep":
            if "diskGuestAccess" not in f:
                raise ValueError("this base station has no disk sharing")
            ch["diskGuestAccess"] = p["guest"]
        done = manage.apply("acp", address, password, ch, self._backup_dir()) if ch else []
        if done:
            self.logger.info('"%s": %s (verified)' % (dev.name, ", ".join(done)))
        return done

    def action_advanced_settings(self, plugin_action, dev):
        """SNMP access, WPA group key timeout, multicast rate, Windows workgroup / WINS and disk guest
        access (the settings only AirPort Utility 5.6 shows), through the shared settings code."""
        from airport_acp import manage
        if protocol_of(dev) != "acp":
            self.logger.error('"%s": this action is for 802.11n/ac base stations' % dev.name)
            return
        p = plugin_action.props

        def run():
            address, password = dev.pluginProps.get("address", ""), dev.pluginProps.get("password", "")
            with self.locks.setdefault(dev.id, threading.Lock()):
                try:
                    d = manage.describe("acp", address, password)
                    f, ch = d["fields"], {}
                    if p.get("snmp", "keep") != "keep":
                        ch["snmpEnabled"] = p["snmp"] == "on"
                    radios = []
                    for r in f.get("radios", []):
                        one = {"index": r["index"]}
                        if (p.get("groupKeyHours") or "").strip():
                            one["groupKeyHours"] = float(p["groupKeyHours"])
                        if p.get("multicast", "keep") != "keep":
                            one["multicast"] = self.MULTICAST.get(r.get("band"), self.MULTICAST["2.4 GHz"])[p["multicast"]]
                        if len(one) > 1:
                            radios.append(one)
                    if radios:
                        ch["radios"] = radios
                    if "workgroup" in f:
                        if p.get("setWorkgroup"):
                            ch["workgroup"] = (p.get("workgroup") or "").strip()
                            ch["winsServer"] = (p.get("winsServer") or "").strip()
                    if p.get("guest", "keep") != "keep":
                        if "diskGuestAccess" not in f:
                            raise ValueError("this base station has no disk sharing")
                        ch["diskGuestAccess"] = p["guest"]
                    if not ch:
                        self.logger.info('"%s": nothing to change' % dev.name)
                        return
                    done = manage.apply("acp", address, password, ch, self._backup_dir())
                except Exception as err:
                    self.logger.error('"%s": could not change the advanced settings: %s' % (dev.name, err))
                    return
                self.logger.info('"%s": %s (verified)' % (dev.name, ", ".join(done)))
                if p.get("restart", True):
                    try:
                        with self._client(dev) as client:
                            client.reboot()
                        self._mark_restarting(dev)
                    except (ACPError, OSError):
                        pass
        threading.Thread(target=run, daemon=True).start()

    # ------------------------------------------------------------------ Graphite settings
    def _graphite_write(self, dev, changes, wep=None, what="settings", acl=None, plan=None):
        """plan(current) -> {"router mode" etc. fields: ...} from manage.graphite_changes (router mode,
        DHCP, port mappings, Internet) - computed from the block as it is at write time."""
        """Rewrite the Graphite's configuration block in a background thread and verify it."""
        from airport_legacy.legacy import build_write_block, write_config, decode_config, LegacyError
        if protocol_of(dev) != "snmp":
            self.logger.error('"%s": this action is for the AirPort Graphite only' % dev.name)
            return
        if not dev.pluginProps.get("password"):
            self.logger.error('"%s": no password set' % dev.name)
            return
        address, password = dev.pluginProps.get("address", ""), dev.pluginProps.get("password")

        def run():
            with self.locks.setdefault(dev.id, threading.Lock()):
                station = LegacyBaseStation(address, password)
                try:
                    current = station.read_config()
                    from airport_legacy.legacy import access_list
                    acl_value = acl(access_list(current)) if acl else None
                    pm = None
                    if plan:
                        from airport_acp.manage import graphite_changes
                        extra, _w, _a, pm = graphite_changes(current, plan)
                        changes.update(extra)
                    block = build_write_block(current, password, changes, wep_keys=wep, acl=acl_value, port_maps=pm)
                    before, planned = decode_config(current), decode_config(block)
                    from airport_legacy.legacy import port_mappings
                    if all(before.get(k) == planned.get(k) for k in changes) and not wep and (
                            acl_value is None or access_list(current) == access_list(block)) and (
                            pm is None or port_mappings(current) == port_mappings(block)):
                        self.logger.info('"%s": %s already set that way' % (dev.name, what))
                        return
                    path = os.path.join(self._backup_dir(), "%s-graphite-%s.bin" % (dev.id, time.strftime("%Y%m%d-%H%M%S")))
                    os.makedirs(self._backup_dir(), exist_ok=True)
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    with os.fdopen(fd, "wb") as fh:
                        fh.write(current)
                    write_config(station, block)
                except (SNMPError, LegacyError, OSError, ValueError) as err:
                    self.logger.error('"%s": could not change %s: %s' % (dev.name, what, err))
                    return
                self.logger.info('"%s": %s written; the Graphite is saving and restarting' % (dev.name, what))
                self._mark_restarting(dev)
                time.sleep(25)
                deadline = time.time() + 180
                while time.time() < deadline:
                    try:
                        raw_after = station.read_config()
                        after = decode_config(raw_after)
                        break
                    except (SNMPError, OSError):
                        time.sleep(5)
                else:
                    self.logger.error('"%s": did not come back after the change; a backup is at %s' % (dev.name, path))
                    return
                wrong = [k for k in changes if after.get(k) != planned.get(k)]
                if acl_value is not None and access_list(raw_after) != access_list(block):
                    wrong.append("access control")
                if pm is not None and port_mappings(raw_after) != port_mappings(block):
                    wrong.append("port mappings")
                if wrong:
                    self.logger.error('"%s": %s did not take: %s' % (dev.name, what, ", ".join(wrong)))
                else:
                    self.logger.info('"%s": %s changed (verified after restart)' % (dev.name, what))
                self.next_poll[dev.id] = 0
        threading.Thread(target=run, daemon=True).start()

    def action_graphite_access_control(self, plugin_action, dev):
        p = plugin_action.props
        op = p.get("operation", "add")
        mac = (p.get("macRemove" if op == "remove" else "mac") or "").strip().lower().replace("-", ":")
        if op in ("add", "remove") and not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
            self.logger.error('"%s": not a MAC address: %s' % (dev.name, mac))
            return

        def change(current):
            enabled, entries = current
            if op == "add":
                entries = [e for e in entries if e[0] != mac] + [(mac, (p.get("description") or "").strip())]
                enabled = enabled or bool(p.get("enable", True))
            elif op == "remove":
                entries = [e for e in entries if e[0] != mac]
            elif op == "on":
                if not entries:
                    raise ValueError("add at least one device before turning access control on")
                enabled = True
            else:
                enabled = False
            return enabled, entries

        self._graphite_write(dev, {}, what="access control", acl=change)

    GRAPHITE_NUMERIC = {"channel", "rtsThreshold", "dhcpLeaseTime"}
    GRAPHITE_FLAGS = {"closedNetwork", "encryption", "denyUnencrypted", "rtsCts", "microwaveRobustness"}

    def action_set_graphite_setting(self, plugin_action, dev):
        key = plugin_action.props.get("setting", "networkName")
        text = (plugin_action.props.get("value") or "").strip()
        try:
            if key in self.GRAPHITE_NUMERIC:
                value = int(text)
                if key == "channel" and not 1 <= value <= 14:
                    raise ValueError("channel must be 1 to 14")
            elif key in self.GRAPHITE_FLAGS:
                if text.lower() not in ("1", "0", "on", "off", "yes", "no", "true", "false"):
                    raise ValueError("use 1 or 0")
                value = text.lower() in ("1", "on", "yes", "true")
            else:
                value = text
                if key in ("baseStationName", "networkName") and not value:
                    raise ValueError("cannot be empty")
                if key in ("primaryDNS", "secondaryDNS", "syslogHost", "trapHost"):
                    import socket as _s
                    _s.inet_aton(value)
        except (ValueError, OSError) as err:
            self.logger.error('"%s": %s: %s' % (dev.name, key, err))
            return
        self._graphite_write(dev, {key: value}, what=key)

    def action_graphite_router(self, plugin_action, dev):
        p = plugin_action.props
        plan = {"routerMode": p.get("mode", "bridge")}
        if plan["routerMode"] != "bridge":
            for key in ("dhcpStart", "dhcpEnd"):
                if (p.get(key) or "").strip():
                    plan[key] = p[key].strip()
            if (p.get("leaseMinutes") or "").strip():
                plan["dhcpLeaseMinutes"] = p["leaseMinutes"].strip()
            if plan["routerMode"] == "dhcpnat":
                plan["ethernetNat"] = bool(p.get("ethernetNat", False))
        self._graphite_write(dev, {}, what="router mode", plan=plan)

    def action_graphite_port_mapping(self, plugin_action, dev):
        from airport_legacy.legacy import port_mappings
        p = plugin_action.props
        op = p.get("operation", "add")
        try:
            public = int(p.get("publicPort") or 0)
            if op == "add":
                import socket as _s
                _s.inet_aton((p.get("privateIP") or "").strip())
                private_port = int(p.get("privatePort") or public)
                if not (1 <= public <= 65535 and 1 <= private_port <= 65535):
                    raise ValueError("ports are 1 to 65535")
        except (ValueError, OSError) as err:
            self.logger.error('"%s": port mapping: %s' % (dev.name, err))
            return
        address, password = dev.pluginProps.get("address", ""), dev.pluginProps.get("password")
        try:
            current = port_mappings(LegacyBaseStation(address, password).read_config())
        except (SNMPError, OSError) as err:
            self.logger.error('"%s": could not read port mappings: %s' % (dev.name, err))
            return
        if op == "clear":
            entries = []
        else:
            entries = [e for e in current if e["publicPort"] != public]
            if op == "add":
                entries.append({"publicPort": public, "privateIP": p["privateIP"].strip(), "privatePort": private_port})
        self._graphite_write(dev, {}, what="port mappings", plan={"portMappings": entries})

    def action_graphite_internet(self, plugin_action, dev):
        p = plugin_action.props
        plan = {"internet": p.get("configure", "dhcp")}
        if plan["internet"] == "static":
            for key in ("staticIp", "staticMask", "staticRouter", "dns1"):
                if not (p.get(key) or "").strip():
                    self.logger.error('"%s": enter the address, mask, router and DNS server' % dev.name)
                    return
                plan[key] = p[key].strip()
        self._graphite_write(dev, {}, what="Internet settings", plan=plan)

    def action_set_graphite_wep(self, plugin_action, dev):
        slot = int(plugin_action.props.get("slot", 1)) - 1
        key = (plugin_action.props.get("key") or "").strip().replace(":", "").replace(" ", "")
        if key and (len(key) != 10 or any(c not in "0123456789abcdefABCDEF" for c in key)):
            self.logger.error('"%s": a Graphite WEP key is 10 hex digits' % dev.name)
            return
        changes = {}
        if plugin_action.props.get("use", True) and key:
            changes = {"encryption": True, "wepKeySelector": slot << 4}
        self._graphite_write(dev, changes, wep={slot: key}, what="WEP key %d" % (slot + 1))

    # ------------------------------------------------------------------ syslog receiver
    SYSLOG_RE = re.compile(r"^<(\d+)>(\w{3}\s+\d+\s+\d\d:\d\d:\d\d)\s+(\S+)\s+(.*)$", re.S)

    def _start_syslog(self):
        if self.syslog_thread and self.syslog_thread.is_alive():
            return
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", 514))
            sock.settimeout(1.0)
        except OSError as err:
            self.logger.error("could not listen for base station logs on UDP 514: %s" % err)
            return
        self.syslog_sock = sock
        self.syslog_stop = False
        self.syslog_thread = threading.Thread(target=self._syslog_loop, daemon=True)
        self.syslog_thread.start()
        self.logger.info("listening for base station logs on UDP 514")

    def _stop_syslog(self):
        self.syslog_stop = True
        if self.syslog_sock:
            try:
                self.syslog_sock.close()
            except OSError:
                pass
        self.syslog_sock = None

    def _syslog_loop(self):
        while not self.syslog_stop and self.syslog_sock:
            try:
                data, (source, _) = self.syslog_sock.recvfrom(8192)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self._handle_syslog(source, data.decode("utf-8", "replace").strip("\x00\r\n "))
            except Exception as err:
                self.logger.debug("syslog handling failed: %s" % err)

    def _handle_syslog(self, source, text):
        dev = None
        for candidate in indigo.devices.iter("self"):
            if candidate.pluginProps.get("address", "") == source or candidate.states.get("ipAddress") == source:
                dev = candidate
                break
        if dev is None:
            return
        match = self.SYSLOG_RE.match(text)
        message = match.group(4) if match else text
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        if "lastLogMessage" in dev.states:
            dev.updateStatesOnServer([{"key": "lastLogMessage", "value": message[:250]},
                                      {"key": "lastLogTime", "value": stamp}])
        if self.pluginPrefs.get("syslogToEventLog", False):
            self.logger.info('"%s" log: %s' % (dev.name, message[:300]))
        lowered = message.lower()
        self._fire("logMessage", dev,
                   lambda p: not p.get("contains", "").strip() or p.get("contains", "").strip().lower() in lowered)

    def _local_address_for(self, host):
        """This Mac's address on the route to host (what the base station should send to)."""
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect((host, 514))
            return probe.getsockname()[0]
        finally:
            probe.close()

    def action_send_syslog(self, plugin_action, dev):
        stop = bool(plugin_action.props.get("stop", False))
        destination = (plugin_action.props.get("destination") or "").strip()
        try:
            if stop:
                destination = "0.0.0.0"
            elif not destination:
                destination = self._local_address_for(dev.pluginProps.get("address", ""))
            packed = socket.inet_aton(destination)
        except OSError:
            self.logger.error('"%s": "%s" is not an IPv4 address' % (dev.name, destination))
            return
        values = {"slCl": packed}
        level = plugin_action.props.get("level", "keep")
        if not stop and level != "keep":
            values["slvl"] = int(level).to_bytes(4, "big")
        if not stop and not self.pluginPrefs.get("syslogEnabled", False):
            self.logger.warning("base station logs are not being received: tick \"Receive base station "
                                "logs\" in the plugin configuration")
        self._write_setting(dev, values, "syslog", "log destination (to %s)" % destination,
                            bool(plugin_action.props.get("restart", True)), optional=("slCl",),
                            needs_restart=True)

    # ------------------------------------------------------------------ triggers
    def triggerStartProcessing(self, trigger):
        self.triggers[trigger.id] = trigger

    def triggerStopProcessing(self, trigger):
        self.triggers.pop(trigger.id, None)

    def device_list(self, filter="", values_dict=None, type_id="", target_id=0):
        items = [("any", "Any base station")]
        items += [(str(d.id), d.name) for d in sorted(indigo.devices.iter("self"), key=lambda d: d.name.lower())]
        return items

    def _fire(self, event, dev, check=None):
        for trigger in list(self.triggers.values()):
            if trigger.pluginTypeId != event:
                continue
            target = trigger.pluginProps.get("deviceId", "any")
            if target not in ("any", "", str(dev.id)):
                continue
            if check and not check(trigger.pluginProps):
                continue
            self.logger.debug('"%s": firing trigger "%s" (%s)' % (dev.name, trigger.name, event))
            indigo.trigger.execute(trigger)

    def _commit(self, dev, updates):
        """Update states, then fire any triggers the change implies."""
        try:
            prev = dict(dev.states)
        except Exception:
            prev = {}
        dev.updateStatesOnServer(updates)
        new = dict(prev)
        for u in updates:
            new[u["key"]] = u["value"]
        try:
            self._detect_events(dev, prev, new)
        except Exception as err:
            self.logger.debug('"%s": event check failed: %s' % (dev.name, err))

    @staticmethod
    def _wifi_on(states):
        live = states.get("wifiLive")
        if live in ("on", "off"):
            return live == "on"
        if "wifiEnabled" in states and states.get("status") == "online":
            return bool(states.get("wifiEnabled"))
        return None

    @staticmethod
    def _problem_set(text):
        return set() if not text or text == "none" else {p.strip() for p in str(text).split(",") if p.strip()}

    @staticmethod
    def _mac_set(text):
        return {m.strip().lower() for m in str(text or "").split(",") if m.strip()}

    def _detect_events(self, dev, prev, new):
        if not prev:
            return
        old_status, status = prev.get("status"), new.get("status")
        if old_status != status:
            if status == "online" and old_status not in (None, "", "online"):
                self._fire("deviceOnline", dev)
            elif status in ("offline", "error", "no SNMP reply (check password)") and old_status == "online":
                self._fire("deviceOffline", dev)

        before, after = self._wifi_on(prev), self._wifi_on(new)
        if before is not None and after is not None and before != after:
            direction = "on" if after else "off"
            self._fire("wifiChanged", dev, lambda p: p.get("direction", "any") in ("any", direction))

        if status != "online":
            return
        if prev.get("problems") is not None and "problems" in new:
            old_p, new_p = self._problem_set(prev["problems"]), self._problem_set(new["problems"])
            for problem in new_p - old_p:
                self._fire("problemAppeared", dev,
                           lambda p, problem=problem: not p.get("code", "").strip()
                           or p.get("code", "").strip().lower() in problem.lower())
            if old_p and not new_p:
                self._fire("problemCleared", dev)

        old_up, new_up = prev.get("uptimeSeconds"), new.get("uptimeSeconds")
        if isinstance(old_up, int) and isinstance(new_up, int) and old_up > 0 and new_up < old_up:
            self._fire("restartDetected", dev)

        if prev.get("firmware") and new.get("firmware") and prev["firmware"] != new["firmware"]:
            self._fire("firmwareChanged", dev)

        for key, value in new.items():
            if key.endswith("_usedPercent") and isinstance(value, (int, float)):
                old = prev.get(key)
                if isinstance(old, (int, float)):
                    def crossed(p, old=old, value=value):
                        try:
                            limit = float(p.get("threshold", 90))
                        except ValueError:
                            return False
                        return old < limit <= value
                    self._fire("diskUsage", dev, crossed)
            if key.endswith("_smart") and prev.get(key) and value and prev.get(key) != value:
                self._fire("diskSmartChanged", dev)

        if "clientList" in new and prev.get("lastUpdate"):
            old_c, new_c = self._mac_set(prev.get("clientList")), self._mac_set(new["clientList"])
            norm = lambda p: p.get("mac", "").strip().lower().replace("-", ":")
            for mac in new_c - old_c:
                self._fire("clientJoined", dev, lambda p, mac=mac: norm(p) in ("", mac))
            for mac in old_c - new_c:
                self._fire("clientLeft", dev, lambda p, mac=mac: norm(p) in ("", mac))

    # ------------------------------------------------------------------ AirPlay, backup, logs
    def _write_setting(self, dev, values, label, what, restart, optional=(), immediate=False, needs_restart=False):
        if not dev.pluginProps.get("password"):
            self.logger.error('"%s": no admin password set' % dev.name)
            return False
        with self.locks.setdefault(dev.id, threading.Lock()):
            try:
                with self._client(dev) as client:
                    result = acp_settings.write_verified(client, values, self._backup_dir(), str(dev.id),
                                                         label, reboot=restart, optional=optional)
            except AuthenticationError:
                self.logger.error('"%s": the base station rejected the stored password' % dev.name)
                return False
            except (ACPError, OSError) as err:
                self.logger.error('"%s": could not change %s: %s' % (dev.name, what, err))
                return False
        if not result["written"]:
            self.logger.info('"%s": %s is already set that way' % (dev.name, what))
            return True
        if result["rebooted"]:
            tail = "; restarting"
        elif immediate:
            tail = ""
        elif needs_restart:
            tail = "; applies when the base station next restarts"
        else:
            tail = "; if it hasn't taken effect, restart the base station"
        self.logger.info('"%s": %s changed (verified)%s' % (dev.name, what, tail))
        if result["rebooted"]:
            self._mark_restarting(dev)
        else:
            self.next_poll[dev.id] = time.time() + 5
        return True

    def disk_device_list(self, filter="", values_dict=None, type_id="", target_id=0):
        """802.11n/ac devices that report a disk (Time Capsules)."""
        devices = [d for d in indigo.devices.iter("self") if protocol_of(d) == "acp" and d.states.get("diskCount")]
        return [(str(d.id), d.name) for d in sorted(devices, key=lambda d: d.name.lower())]

    def _disk_accounts_change(self, dev, change, what, restart):
        from airport_acp import disks
        with self.locks.setdefault(dev.id, threading.Lock()):
            try:
                with self._client(dev) as client:
                    raw = client.get_raw(["usrd"], include_secret=True).get("usrd")
            except (ACPError, OSError) as err:
                self.logger.error('"%s": could not read disk accounts: %s' % (dev.name, err))
                return
        if not isinstance(raw, bytes):
            self.logger.error('"%s": this base station has no disk accounts' % dev.name)
            return
        try:
            wanted = change(disks.accounts(raw))
            value = disks.set_accounts(raw, wanted)
        except ValueError as err:
            self.logger.error('"%s": %s' % (dev.name, err))
            return
        self._write_setting(dev, {"usrd": value}, "disk-accounts", what, restart, needs_restart=True)

    def action_set_disk_account(self, plugin_action, dev=None):
        dev = self._action_device(plugin_action, dev)
        if dev is None:
            return
        p = plugin_action.props
        name = (p.get("account") or "").strip()
        if not name:
            self.logger.error('"%s": enter an account name' % dev.name)
            return

        def change(current):
            out = [dict(a) for a in current if a["name"] != name]
            out.append({"name": name, "access": p.get("access", "readwrite"), "password": p.get("password") or ""})
            return out
        self._disk_accounts_change(dev, change, "disk account %s" % name, bool(p.get("restart", True)))

    def action_remove_disk_account(self, plugin_action, dev=None):
        dev = self._action_device(plugin_action, dev)
        if dev is None:
            return
        name = (plugin_action.props.get("account") or "").strip()
        self._disk_accounts_change(dev, lambda current: [a for a in current if a["name"] != name],
                                   "disk accounts (removed %s)" % name, bool(plugin_action.props.get("restart", True)))

    def action_set_file_sharing(self, plugin_action, dev=None):
        dev = self._action_device(plugin_action, dev)
        if dev is None:
            return
        props = plugin_action.props
        sharing_on = props.get("sharing", "on") == "on"
        security = props.get("security", "accounts")
        password = props.get("password") or ""
        if sharing_on and security == "disk" and not password:
            self.logger.error('"%s": enter a disk password' % dev.name)
            return
        from airport_acp.device import FILE_SHARING_OFF, FILE_SHARING_PASSWORD
        with self.locks.setdefault(dev.id, threading.Lock()):
            try:
                with self._client(dev) as client:
                    current = client.get_raw(["usbF"]).get("usbF")
            except (ACPError, OSError) as err:
                self.logger.error('"%s": could not read file sharing settings: %s' % (dev.name, err))
                return
        if not isinstance(current, bytes):
            self.logger.error('"%s": this base station has no file sharing settings' % dev.name)
            return
        flags = int.from_bytes(current, "big")
        flags = (flags & ~FILE_SHARING_OFF) if sharing_on else (flags | FILE_SHARING_OFF)
        values = {}
        if sharing_on:
            flags = (flags | FILE_SHARING_PASSWORD) if security in ("disk", "device") else (flags & ~FILE_SHARING_PASSWORD)
            if security in ("disk", "device"):
                values["fssp"] = password.encode("utf-8") if security == "disk" else b""
        values["usbF"] = flags.to_bytes(len(current), "big")
        what = "file sharing (%s)" % ("off" if not sharing_on else
                                      {"accounts": "on, with accounts", "disk": "on, with a disk password",
                                       "device": "on, with the device password"}[security])
        self._write_setting(dev, values, "file-sharing", what, bool(props.get("restart", True)),
                            optional=("fssp",), needs_restart=True)

    def airplay_device_list(self, filter="", values_dict=None, type_id="", target_id=0):
        """Only 802.11n/ac devices that have reported an AirPlay name."""
        devices = [d for d in indigo.devices.iter("self") if protocol_of(d) == "acp" and d.deviceTypeId == EXPRESS_TYPE]
        return [(str(d.id), d.name) for d in sorted(devices, key=lambda d: d.name.lower())]

    def validateActionConfigUi(self, values_dict, type_id, device_id):
        if type_id == "setFileSharing":
            errors = indigo.Dict()
            if not values_dict.get("deviceId"):
                errors["deviceId"] = "Choose a Time Capsule."
            if values_dict.get("sharing") == "on" and values_dict.get("security") == "disk" and not values_dict.get("password"):
                errors["password"] = "Enter a disk password."
            if errors:
                return False, values_dict, errors
        if type_id in ("setAirPlayName", "setAirPlayPassword", "setAirPlayEnabled"):
            errors = indigo.Dict()
            if not values_dict.get("deviceId"):
                errors["deviceId"] = "Choose a base station with AirPlay."
            if type_id == "setAirPlayName" and not (values_dict.get("name") or "").strip():
                errors["name"] = "Enter a name."
            if type_id == "setAirPlayPassword" and not values_dict.get("remove") and not values_dict.get("password"):
                errors["password"] = "Enter a password, or tick Remove the password."
            if errors:
                return False, values_dict, errors
        return True, values_dict

    def _action_device(self, plugin_action, dev):
        """AirPlay actions pick their device in the action's own settings."""
        if dev is not None:
            return dev
        try:
            return indigo.devices[int(plugin_action.props.get("deviceId", 0))]
        except (KeyError, ValueError, TypeError):
            self.logger.error("AirPlay action: the chosen base station no longer exists")
            return None

    def action_set_airplay_name(self, plugin_action, dev=None):
        dev = self._action_device(plugin_action, dev)
        if dev is None:
            return
        name = (plugin_action.props.get("name") or "").strip()
        if not name:
            self.logger.error('"%s": no AirPlay name given' % dev.name)
            return
        self._write_setting(dev, {"auNN": name.encode("utf-8")}, "airplay-name",
                            'AirPlay name (to "%s")' % name, bool(plugin_action.props.get("restart", True)),
                            needs_restart=True)

    def action_set_airplay_password(self, plugin_action, dev=None):
        dev = self._action_device(plugin_action, dev)
        if dev is None:
            return
        remove = bool(plugin_action.props.get("remove", False))
        password = "" if remove else (plugin_action.props.get("password") or "")
        if not remove and not password:
            self.logger.error('"%s": no AirPlay password given (tick "Remove the password" to clear it)' % dev.name)
            return
        self._write_setting(dev, {"auNP": password.encode("utf-8")}, "airplay-password",
                            "AirPlay password (removed)" if remove else "AirPlay password",
                            bool(plugin_action.props.get("restart", False)), optional=("auNP",), immediate=True)

    def action_set_airplay_enabled(self, plugin_action, dev=None):
        dev = self._action_device(plugin_action, dev)
        if dev is None:
            return
        on = plugin_action.props.get("state", "on") == "on"
        self._write_setting(dev, {"auRR": (1 if on else 0).to_bytes(2, "big")}, "airplay-enabled",
                            "AirPlay (turned %s)" % ("on" if on else "off"),
                            bool(plugin_action.props.get("restart", True)))

    def action_backup_config(self, plugin_action, dev):
        folder = os.path.join(indigo.server.getInstallFolderPath(), "Preferences", "Plugins",
                              self.pluginId, "config-backups")
        os.makedirs(folder, exist_ok=True)
        safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in dev.name)
        path = os.path.join(folder, "%s-%s.json" % (safe, time.strftime("%Y%m%d-%H%M%S")))
        with self.locks.setdefault(dev.id, threading.Lock()):
            try:
                with self._client(dev) as client:
                    count = acp_settings.backup_all(client, sorted(ACP_PROPERTIES), path)
            except (ACPError, OSError) as err:
                self.logger.error('"%s": backup failed: %s' % (dev.name, err))
                return
        self.logger.info('"%s": %d settings backed up to %s (contains passwords; readable only by this '
                         'user account)' % (dev.name, count, path))

    def action_log_syslog(self, plugin_action, dev):
        try:
            lines = max(1, min(500, int(plugin_action.props.get("lines", 40))))
        except ValueError:
            lines = 40
        with self.locks.setdefault(dev.id, threading.Lock()):
            try:
                with self._client(dev) as client:
                    raw = client.get_raw(["logm"]).get("logm")
            except (ACPError, OSError) as err:
                self.logger.error('"%s": could not read the system log: %s' % (dev.name, err))
                return
        if not isinstance(raw, bytes):
            self.logger.info('"%s": this base station does not provide a system log' % dev.name)
            return
        entries = [l for l in str(acp_decode("logm", raw)).splitlines() if l.strip()][-lines:]
        self.logger.info('"%s": last %d system log lines:' % (dev.name, len(entries)))
        for line in entries:
            self.logger.info("   %s" % line)

    # ------------------------------------------------------------------ menu
    def menu_list_discovered(self):
        if not self.bonjour:
            self.logger.info("No AirPort base stations seen over Bonjour yet")
            return
        for name, entry in sorted(self.bonjour.items()):
            txt = entry["txt"]
            self.logger.info("%s: %s  model %s  firmware %s  Wi-Fi %s" % (
                name.replace("." + BONJOUR_SERVICE, ""), ", ".join(entry["addresses"]),
                txt.get("syAP", "?"), txt.get("syVs", "?"), self._live_from(entry)))

    def menu_refresh_all(self):
        for dev in indigo.devices.iter("self"):
            self.next_poll[dev.id] = 0
