"""Convert AirPort configurations between base station families.

Every configuration file (AirPort Utility 6.x / 5.6 for 802.11n/ac units, AirPort Admin Utility for
the Snow and 802.11g units, AirPort Admin Utility's raw block for the Graphite) is read into one
common model; the model is then turned into the change set a target base station's own settings
code takes (manage.apply for "acp" / "v1" / "snmp"), together with a list of everything that can't
be carried over, so nothing is dropped silently.

Model (all keys optional):
  name, contact, location
  wifi: network, hidden, channel (0 = automatic), security ("0" none, "1" WEP, "3" WPA, "4" WPA/WPA2,
        "5" WPA2, "e..." enterprise), password (plain text, if the file has it), wepKey (hex)
  router: mode ("bridge" | "dhcpnat" | "dhcponly"), dhcpStart, dhcpEnd, leaseSeconds
  portMappings: [{description, host, publicPort, privatePort, protocol "tcp"|"udp"}]
  reservations: [{mac, ip, description}]
  internet: type ("dhcp" | "static" | "pppoe" | "modem"), ip, mask, router, dns, account, service
  macAccess: enabled, entries [{mac, description}]
  extras: [what the source had that the model has no place for]
"""

import ipaddress
import plistlib
import socket

SECURITY_NAMES = {"0": "none", "1": "WEP", "3": "WPA Personal", "4": "WPA/WPA2 Personal", "5": "WPA2 Personal"}


def _ip(v):
    if isinstance(v, (bytes, bytearray)) and len(v) == 4:
        return socket.inet_ntoa(bytes(v))
    return str(v or "")


# ------------------------------------------------------------------ reading files
def read_file(data):
    """(family, model) from a configuration file's bytes; family is "acp", "v1" or "snmp"."""
    if data[:2] == b"\xe9\xb5":
        fam, model = "snmp", _from_graphite(data)
    else:
        cfg = plistlib.loads(data)
        if not isinstance(cfg, dict) or "syNm" not in cfg:
            raise ValueError("not an AirPort configuration file")
        fam, model = ("acp", _from_acp(cfg)) if isinstance(cfg.get("WiFi"), dict) else ("v1", _from_v1(cfg))
    model["family"] = fam
    return fam, model


def _router_mode(nat, dhcp):
    return "dhcpnat" if nat and dhcp else ("dhcponly" if dhcp else "bridge")


def _from_acp(cfg):
    from . import router
    m = {"name": cfg.get("syNm", ""), "contact": cfg.get("syCt", ""), "location": cfg.get("syLo", ""), "extras": []}
    radios = cfg["WiFi"].get("radios", [])
    if radios:
        r = radios[0]
        sec = r.get("raWM", 0)
        m["wifi"] = {"network": r.get("raNm", ""), "hidden": bool(r.get("raCl")), "channel": 0 if r.get("raCA") else r.get("raCh", 0),
                     "security": ("e%d" % sec) if r.get("raEA") and sec else str(sec), "enabled": r.get("raSt", 0) == 0}
        if isinstance(r.get("raCr"), (bytes, str)) and r.get("raCr"):
            m["wifi"]["password"] = r["raCr"].decode("utf-8", "replace") if isinstance(r["raCr"], bytes) else r["raCr"]
        if len(radios) > 1 and radios[1].get("raNm") != r.get("raNm"):
            m["extras"].append("a separate 5 GHz network (%s)" % radios[1].get("raNm", ""))
        if any(v.get("Enabled") for rr in radios for v in (rr.get("vaps") or [])):
            m["extras"].append("a guest network")
    m["router"] = {"mode": _router_mode(cfg.get("raNA"), cfg.get("raDS")), "dhcpStart": _ip(cfg.get("dhBg")),
                   "dhcpEnd": _ip(cfg.get("dhEn")), "leaseSeconds": cfg.get("dhLe", 86400)}
    fire = cfg.get("fire") or {}
    m["portMappings"] = []
    for e in fire.get("entries", []) if isinstance(fire, dict) else []:
        host = (e.get("hosts") or [""])[0]
        for proto in ("tcp", "udp"):
            pub, priv = e.get(proto + "PublicPorts") or "", e.get(proto + "PrivatePorts") or ""
            if pub:
                m["portMappings"].append({"description": e.get("description", ""), "host": host, "protocol": proto,
                                          "publicPort": str(pub), "privatePort": str(priv or pub)})
    dres = cfg.get("DRes") or {}
    m["reservations"] = [{"mac": r.get("macAddress", ""), "ip": r.get("ipv4Address", ""), "description": r.get("description", "")}
                         for r in (dres.get("dhcpReservations", []) if isinstance(dres, dict) else [])]
    wan = cfg.get("waCV", router.WAN_DHCP)
    kind = {router.WAN_DHCP: "dhcp", router.WAN_STATIC: "static", router.WAN_PPPOE: "pppoe"}.get(wan, "dhcp")
    m["internet"] = {"type": kind, "ip": _ip(cfg.get("waIP")), "mask": _ip(cfg.get("waSM")), "router": _ip(cfg.get("waRA")),
                     "dns": _ip(cfg.get("waD1")), "account": cfg.get("peUN", "")}
    if cfg.get("usrd") or cfg.get("usbF"):
        m["extras"].append("disk sharing settings")
    if cfg.get("tACL"):
        m["extras"].append("timed access control")
    return m


def _from_v1(cfg):
    m = {"name": cfg.get("syNm", ""), "contact": cfg.get("syCt", ""), "location": cfg.get("syLo", ""), "extras": []}
    m["wifi"] = {"network": cfg.get("raNm", ""), "hidden": bool(cfg.get("raCl")), "channel": 0 if cfg.get("raCA") else cfg.get("raCh", 0),
                 "security": str(cfg.get("raWM", 0))}
    if isinstance(cfg.get("raWE"), bytes) and cfg["raWE"]:
        m["wifi"]["wepKey"] = cfg["raWE"].hex()
    m["router"] = {"mode": _router_mode(cfg.get("raNA"), cfg.get("raDS")), "dhcpStart": _ip(cfg.get("dhBg")),
                   "dhcpEnd": _ip(cfg.get("dhEn")), "leaseSeconds": cfg.get("dhLe", 14400)}
    wan = cfg.get("waCV", 0x300)
    m["internet"] = {"type": {0x300: "dhcp", 0x400: "static"}.get(wan, "other (0x%x)" % wan), "ip": _ip(cfg.get("waIP")),
                     "mask": _ip(cfg.get("waSM")), "router": _ip(cfg.get("waRA")), "dns": _ip(cfg.get("waD1")),
                     "account": cfg.get("peUN", "")}
    m["portMappings"], m["reservations"] = [], []
    acta = cfg.get("acTa")
    if isinstance(acta, bytes):
        from .v1 import acl_entries
        m["macAccess"] = {"enabled": bool(cfg.get("acEn")), "entries": [{"mac": a, "description": b} for a, b in acl_entries(acta)]}
    if isinstance(cfg.get("pmTa"), bytes) and any(cfg["pmTa"][16:]):
        m["extras"].append("port mappings (the Snow's table isn't mapped yet)")
    return m


def _from_graphite(data):
    from airport_legacy.legacy import decode_config, access_list, port_mappings, connection_type, account_settings
    cfg = decode_config(data)
    conn = connection_type(cfg)
    m = {"name": cfg.get("baseStationName", ""), "contact": cfg.get("contact", ""), "location": cfg.get("location", ""), "extras": []}
    m["wifi"] = {"network": cfg.get("networkName", ""), "hidden": bool(cfg.get("closedNetwork")), "channel": cfg.get("channel", 0),
                 "security": "1" if cfg.get("encryption") else "0"}
    m["router"] = {"mode": _router_mode(cfg.get("nat"), cfg.get("dhcpServer")), "dhcpStart": cfg.get("dhcpRangeStart", ""),
                   "dhcpEnd": cfg.get("dhcpRangeEnd", ""), "leaseSeconds": cfg.get("dhcpLeaseTime", 3600)}
    m["portMappings"] = [{"description": "", "host": e["privateIP"], "protocol": "tcp", "publicPort": str(e["publicPort"]),
                          "privatePort": str(e["privatePort"])} for e in port_mappings(data)]
    m["reservations"] = []
    kind = "dhcp" if conn == "Ethernet" and cfg.get("dhcpClient") else "static" if conn == "Ethernet" else (
        "pppoe" if conn in ("PPPoE", "America Online (DSL)") else "modem")
    acct = account_settings(data)
    m["internet"] = {"type": kind, "ip": cfg.get("configuredIP", ""), "mask": cfg.get("configuredMask", ""),
                     "router": cfg.get("configuredRouter", ""), "dns": cfg.get("primaryDNS", ""),
                     "account": acct["account"], "service": acct["service"]}
    if kind == "modem":
        m["extras"].append("a %s connection" % conn)
    en, entries = access_list(data)
    m["macAccess"] = {"enabled": en, "entries": [{"mac": a, "description": b} for a, b in entries]}
    return m


# ------------------------------------------------------------------ writing to a family
def to_changes(model, target):
    """(changes for manage.apply on a `target` ("acp" | "v1" | "snmp") unit, [notes on what isn't carried])."""
    notes = ["not carried over: %s" % x for x in model.get("extras", [])]
    ch = {}
    for k in ("name", "contact", "location"):
        if model.get(k):
            ch[k] = model[k]
    w = model.get("wifi") or {}
    radio = {"index": 0}
    if w.get("network"):
        radio["network"] = w["network"]
    radio["hidden"] = bool(w.get("hidden"))
    if w.get("channel"):
        radio["channel"] = int(w["channel"])
    sec = str(w.get("security", "0"))
    if target in ("v1", "snmp"):
        if sec in ("0", "1"):
            radio["security"] = sec
            if sec == "1" and w.get("wepKey"):
                radio["wepKey"] = w["wepKey"]
            elif sec == "1":
                notes.append("WEP is on in the file but its key isn't readable: set a WEP key after importing")
        else:
            notes.append("%s isn't available on this model (it only does WEP): the Wi-Fi security is left as it is"
                         % SECURITY_NAMES.get(sec, "WPA Enterprise"))
    else:
        if sec == "1":
            notes.append("WEP isn't offered on this model: the Wi-Fi security is left as it is")
        elif sec.startswith("e"):
            notes.append("WPA Enterprise needs its RADIUS settings, which aren't converted: security left as it is")
        else:
            radio["security"] = sec
            if sec != "0":
                if w.get("password"):
                    radio["password"] = w["password"]
                else:
                    notes.append("the Wi-Fi password isn't in the file: the base station keeps its current one")
    if w.get("enabled") is False:
        if target == "acp":
            radio["enabled"] = False
        else:
            notes.append("Wi-Fi is off in the file; this model's Wi-Fi is left on")
    ch["radios"] = [radio]
    r = model.get("router") or {}
    if target == "v1":
        if r.get("mode") and r["mode"] != "bridge":
            notes.append("router mode (%s) isn't supported on this model yet: left as it is" % r["mode"])
        if model.get("macAccess"):
            ch["macAccessControl"] = model["macAccess"]["enabled"]
            ch["macAccess"] = model["macAccess"]["entries"]
        if model.get("portMappings"):
            notes.append("%d port mapping(s) not carried over (not supported on this model yet)" % len(model["portMappings"]))
        return ch, notes
    mode = r.get("mode", "bridge")
    if target == "acp" and mode == "dhcponly":
        notes.append("'share a range of addresses (DHCP only)' doesn't exist on this model: bridge mode used instead")
        mode = "bridge"
    ch["routerMode"] = mode
    if mode != "bridge":
        if r.get("dhcpStart"):
            ch["dhcpStart"], ch["dhcpEnd"] = r["dhcpStart"], r.get("dhcpEnd", "")
        if target == "acp":
            ch["dhcpLeaseHours"] = max(1, round((r.get("leaseSeconds") or 86400) / 3600))
        else:
            ch["dhcpLeaseMinutes"] = max(1, round((r.get("leaseSeconds") or 3600) / 60))
    maps = model.get("portMappings") or []
    if target == "acp":
        ch["portMappings"] = [{"description": p.get("description") or "port %s" % p["publicPort"], "host": p["host"],
                               "tcpPublic": p["publicPort"] if p.get("protocol", "tcp") == "tcp" else "",
                               "tcpPrivate": p["privatePort"] if p.get("protocol", "tcp") == "tcp" else "",
                               "udpPublic": p["publicPort"] if p.get("protocol") == "udp" else "",
                               "udpPrivate": p["privatePort"] if p.get("protocol") == "udp" else ""} for p in maps]
        ch["reservations"] = model.get("reservations") or []
        if model.get("macAccess", {}).get("entries"):
            notes.append("%d MAC access entries not carried over (this model uses timed access instead)"
                         % len(model["macAccess"]["entries"]))
    else:
        tcp = [p for p in maps if p.get("protocol", "tcp") == "tcp"]
        if len(tcp) != len(maps):
            notes.append("%d UDP-only port mapping(s) not carried over (the Graphite maps TCP and UDP together by port)"
                         % (len(maps) - len(tcp)))
        if len(tcp) > 20:
            notes.append("only the first 20 port mappings fit on the Graphite")
        ch["portMappings"] = [{"publicPort": int(p["publicPort"].split(",")[0].split("-")[0]),
                               "privateIP": p["host"], "privatePort": int(str(p["privatePort"]).split(",")[0].split("-")[0])}
                              for p in tcp[:20] if p.get("host")]
        if model.get("reservations"):
            notes.append("%d DHCP reservation(s) not carried over (the Graphite has none)" % len(model["reservations"]))
        if model.get("macAccess"):
            ch["macAccessControl"] = model["macAccess"]["enabled"]
            ch["macAccess"] = model["macAccess"]["entries"]
    inet = model.get("internet") or {}
    kind = inet.get("type", "dhcp")
    detail = {"dhcp": "using DHCP", "static": "manual address %s" % inet.get("ip", ""),
              "pppoe": "PPPoE (account %s)" % (inet.get("account") or "-")}.get(kind, kind)
    # Never converted: another unit's static address could clash, and PPPoE or a modem would take
    # this one off the network.
    notes.append("the Internet connection isn't converted (the file has: %s); this base station keeps its own" % detail)
    return ch, notes


def describe_changes(ch):
    """Readable lines for a preview."""
    out = []
    for k, v in ch.items():
        if k == "radios":
            for r in v:
                out += ["Wi-Fi %s: %s" % (kk, "(hidden)" if kk in ("password", "wepKey") else vv) for kk, vv in r.items() if kk != "index"]
        elif isinstance(v, list):
            out.append("%s: %d entr%s" % (k, len(v), "y" if len(v) == 1 else "ies"))
        else:
            out.append("%s: %s" % (k, v))
    return out



# ------------------------------------------------------------------ writing files in any format
FORMATS = {"acp": "AirPort Utility (802.11n/ac)", "v1": "AirPort Admin Utility (Snow, 802.11g)",
           "snmp": "AirPort Admin Utility (Graphite)"}
# AirPort Admin Utility's fixed header for Snow / 802.11g files (from a real export)
V1_HEADER = bytes.fromhex("4150504c452d434f4e4649470000000000000001000000010000000000000000")


def _ip_in(text):
    try:
        return str(ipaddress.IPv4Address(str(text)))
    except (ValueError, ipaddress.AddressValueError):
        return "0.0.0.0"


def write_file(model, fmt):
    """(file bytes, [notes]) of the model in one of FORMATS. Passwords are only written where the
    model has them in plain text and the format can hold them."""
    if fmt not in FORMATS:
        raise ValueError("unknown format %s" % fmt)
    return {"acp": _write_acp, "v1": _write_v1, "snmp": _write_graphite}[fmt](model)


def _common_notes(model, fmt):
    notes = ["not included: %s" % x for x in model.get("extras", [])]
    sec = str((model.get("wifi") or {}).get("security", "0"))
    if fmt in ("v1", "snmp") and sec not in ("0", "1"):
        notes.append("%s isn't available in this format (WEP only): written as an open network" % SECURITY_NAMES.get(sec, "WPA Enterprise"))
    if fmt == "acp" and sec == "1":
        notes.append("WEP isn't available on 802.11n/ac units: written as an open network")
    return notes


def _write_acp(model):
    notes = _common_notes(model, "acp")
    w = model.get("wifi") or {}
    sec = str(w.get("security", "0"))
    radio = {"raNm": w.get("network", "AirPort Network"), "raCl": bool(w.get("hidden")), "raCh": int(w.get("channel") or 0),
             "raCA": not w.get("channel"), "raSt": 0 if w.get("enabled", True) else 3,
             "raWM": int(sec) if sec in ("0", "3", "4", "5") else 0}
    if radio["raWM"] and w.get("password"):
        radio["raCr"] = w["password"]
    elif radio["raWM"]:
        notes.append("the Wi-Fi password isn't known: the file has the security setting without it")
    r = model.get("router") or {}
    mode = r.get("mode", "bridge")
    if mode == "dhcponly":
        notes.append("'DHCP only' doesn't exist on 802.11n/ac units: written as bridge mode"); mode = "bridge"
    cfg = {"syNm": model.get("name", ""), "syCt": model.get("contact", ""), "syLo": model.get("location", ""),
           "WiFi": {"radios": [radio]}, "raNA": mode == "dhcpnat", "raDS": mode == "dhcpnat", "raWB": mode == "bridge",
           "dhBg": _ip_in(r.get("dhcpStart") or "10.0.1.2"), "dhEn": _ip_in(r.get("dhcpEnd") or "10.0.1.200"),
           "dhLe": int(r.get("leaseSeconds") or 86400)}
    entries = []
    for p in model.get("portMappings") or []:
        proto = p.get("protocol", "tcp")
        entries.append({"entryEnabled": True, "description": p.get("description") or "port %s" % p["publicPort"],
                        "hosts": [p["host"]], "tcpPublicPorts": p["publicPort"] if proto == "tcp" else "",
                        "tcpPrivatePorts": p["privatePort"] if proto == "tcp" else "",
                        "udpPublicPorts": p["publicPort"] if proto == "udp" else "", "udpPrivatePorts": p["privatePort"] if proto == "udp" else "",
                        "serviceType": "", "serviceName": "", "advertiseService": False})
    cfg["fire"] = {"firewallEnabled": False, "entries": entries}
    cfg["DRes"] = {"dhcpReservations": [{"description": x.get("description", ""), "ipv4Address": x["ip"], "macAddress": x["mac"], "type": 2}
                                        for x in model.get("reservations") or []]}
    inet = model.get("internet") or {}
    from . import router
    kind = inet.get("type", "dhcp")
    cfg["waCV"] = {"static": router.WAN_STATIC, "pppoe": router.WAN_PPPOE}.get(kind, router.WAN_DHCP)
    if kind == "static":
        cfg.update({"waIP": _ip_in(inet.get("ip")), "waSM": _ip_in(inet.get("mask")), "waRA": _ip_in(inet.get("router")),
                    "waD1": _ip_in(inet.get("dns"))})
    elif kind == "pppoe":
        cfg["peUN"] = inet.get("account", "")
        notes.append("the PPPoE password isn't known: the file has the account name only")
    elif kind not in ("dhcp",):
        cfg["waCV"] = router.WAN_DHCP
        notes.append("a %s connection can't be written for an 802.11n/ac unit: written as DHCP" % kind)
    if (model.get("macAccess") or {}).get("entries"):
        notes.append("the MAC access list isn't written (802.11n/ac units use timed access instead)")
    cfg["airportlibExport"] = {"convertedFrom": model.get("family", ""), "passwordsIncluded": bool(radio.get("raCr"))}
    return plistlib.dumps(cfg, fmt=plistlib.FMT_XML, sort_keys=True), notes


def _write_v1(model):
    from .v1 import acl_table
    notes = _common_notes(model, "v1")
    w = model.get("wifi") or {}
    sec = str(w.get("security", "0"))
    r = model.get("router") or {}
    mode = r.get("mode", "bridge")
    cfg = {"APPLE-CONFIG": V1_HEADER, "cver": 33816576, "syNm": model.get("name", ""), "syCt": model.get("contact", ""),
           "syLo": model.get("location", ""), "raNm": w.get("network", "AirPort Network"), "raCl": bool(w.get("hidden")),
           "raCh": int(w.get("channel") or 1), "raCA": not w.get("channel"), "raWM": 1 if sec == "1" and w.get("wepKey") else 0,
           "raNA": mode == "dhcpnat", "raDS": mode != "bridge", "raWB": mode != "dhcpnat",
           "dhBg": _ip_in(r.get("dhcpStart") or "10.0.1.2"), "dhEn": _ip_in(r.get("dhcpEnd") or "10.0.1.200"),
           "dhLe": int(r.get("leaseSeconds") or 14400), "laIP": "10.0.1.1", "laSM": "255.255.255.0", "pmTa": bytes(16)}
    if cfg["raWM"]:
        cfg["raWE"] = bytes.fromhex(w["wepKey"])
    elif sec == "1":
        notes.append("WEP is on but its key isn't known: written as an open network")
    if mode != "bridge":
        notes.append("router mode for the Snow / 802.11g isn't verified yet: check it after importing")
    inet = model.get("internet") or {}
    kind = inet.get("type", "dhcp")
    cfg["waCV"] = 0x400 if kind == "static" else 0x300
    if kind == "static":
        cfg.update({"waIP": _ip_in(inet.get("ip")), "waSM": _ip_in(inet.get("mask")), "waRA": _ip_in(inet.get("router")),
                    "waD1": _ip_in(inet.get("dns"))})
    elif kind != "dhcp":
        notes.append("a %s connection isn't written: written as DHCP" % kind)
    acl = model.get("macAccess") or {"enabled": False, "entries": []}
    cfg["acEn"] = bool(acl.get("enabled"))
    cfg["acTa"] = acl_table([(e["mac"], e.get("description", "")) for e in acl.get("entries", [])])
    if model.get("portMappings"):
        notes.append("%d port mapping(s) not written (the Snow's table isn't mapped yet)" % len(model["portMappings"]))
    if model.get("reservations"):
        notes.append("%d DHCP reservation(s) not written (not on this model)" % len(model["reservations"]))
    return plistlib.dumps(cfg, fmt=plistlib.FMT_XML, sort_keys=True), notes


def _write_graphite(model):
    from airport_legacy.template import BLOCK
    from airport_legacy.legacy import build_write_block, export_file, CONFIG_BLOCKS, BLOCK_SIZE
    from .manage import graphite_changes
    notes = _common_notes(model, "snmp")
    ch, _ = to_changes(model, "snmp")
    ch.pop("radios", None)
    w = model.get("wifi") or {}
    radio = {"index": 0, "network": w.get("network", "AirPort Network"), "hidden": bool(w.get("hidden"))}
    if w.get("channel"):
        radio["channel"] = int(w["channel"])
    if str(w.get("security")) == "1" and w.get("wepKey"):
        radio["wepKey"] = w["wepKey"]
    else:
        radio["security"] = "0"
        if str(w.get("security")) == "1":
            notes.append("WEP is on but its key isn't known: written as an open network")
    ch["radios"] = [radio]
    inet = model.get("internet") or {}
    kind = inet.get("type", "dhcp")
    ch["internet"] = "static" if kind == "static" else "dhcp"
    if kind == "static":
        ch.update({"staticIp": inet.get("ip"), "staticMask": inet.get("mask"), "staticRouter": inet.get("router"), "dns1": inet.get("dns")})
    elif kind != "dhcp":
        notes.append("a %s connection isn't written: written as Ethernet using DHCP" % kind)
    if ch.get("routerMode") == "dhcponly" and ch["internet"] != "static":
        notes.append("'DHCP only' needs a manual Internet address: written as DHCP and NAT"); ch["routerMode"] = "dhcpnat"
    tmpl = BLOCK + bytes(CONFIG_BLOCKS * BLOCK_SIZE - len(BLOCK))
    changes, wep, acl, pm = graphite_changes(tmpl, ch)
    block = build_write_block(tmpl, "unused", changes, wep_keys=wep, acl=acl, port_maps=pm)
    extra = [n for n in _ if "Internet connection" not in n and not n.startswith("not carried over") and "isn't available" not in n and n not in notes]
    return export_file(block), notes + extra
