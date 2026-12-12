"""Read-only device model: turn ACP properties into flat, display-ready states.

read_states(client) returns a dict suitable for Indigo device states. Common
states exist for every ACP (802.11n/ac era) unit; model extras (sensors, fan,
disks, AirPlay name) appear only when the unit reports them. Nothing secret
is ever included.
"""

import re

from .client import PropertyError
from .values import decode

COMMON = ["leAc", "syNm", "syAM", "syAP", "syVs", "sySN", "syUT", "tmpC", "sySt", "WiFi", "raSL", "raSt", "raCh", "raNm",
          "waIP", "waMA", "waRA", "waSM", "raNA", "raDS", "LEDc", "timz", "ntSV"]
EXTRAS = ["sySI", "MaSt", "auNN", "auRR", "tACL", "usbF", "syRe", "dhBg", "dhEn", "dhLe", "DRes", "fire", "naFl", "nDMZ", "waNM", "peUN", "peSC", "peAC", "peID", "waCV"]

FILE_SHARING_OFF = 0x04
FILE_SHARING_PASSWORD = 0x40

RADIO_MODES = {0: "on", 1: "joined to another network", 3: "off"}

# Verified on hardware (AirPort5,105) via the Mac's Wi-Fi scan; labels match AirPort Utility.
SECURITY = {0: "none", 1: "WEP", 2: "WEP", 3: "WPA Personal", 4: "WPA/WPA2 Personal", 5: "WPA2 Personal"}
# raMd values, as labelled by AirPort Utility (1, 2 and 6 confirmed by scan)
PHY_MODES = {1: "802.11b only", 2: "802.11b/g", 3: "802.11g only", 4: "802.11a only", 5: "802.11n (802.11a)",
             6: "802.11n (802.11b/g)", 7: "802.11n only (2.4GHz)", 8: "802.11n only (5GHz)"}
STATUS_LIGHT = {1: "always on", 2: "flash on activity"}

# sySt problem codes, with the short titles AirPort Utility uses for them;
# unknown codes are passed through as-is.
PROBLEMS = {
    '6gdn': 'IPv6 Tunnel Error',
    '6rEr': 'IPv6 Settings Incorrect',
    '6rdn': 'IPv6 Relay Error',
    'DubN': 'Double NAT',
    'Ifsc': 'Internal disk needs repair',
    'Ifsl': 'Internal disk space is low',
    'SSdF': 'AirPort Time Capsule disk is failing',
    'bsWD': 'Extended Network',
    'fsck': 'Disk needs repair',
    'fslo': 'Disk space is low',
    'mgrt': 'Migration Interrupted',
    'nDNS': 'No DNS Servers',
    'opNW': 'Unsecured Wireless Network',
    'ppBP': 'PPPoE Password',
    'ppNS': 'PPPoE Server',
    'pubP': 'Default Password',
    'raNN': 'Wireless Network',
    'rdNS': 'RADIUS Server',
    'unsD': 'Unsupported Disk',
    'upAv': 'Firmware update available',
    'usbp': 'USB Power',
    'waCF': 'Setup over WAN',
    'waNI': 'Internet Connection',
    'waRg': 'Conflicting Guest DHCP Range',
    'waRj': 'Conflicting DHCP Range',
    'waSN': 'SNMP over WAN',
    'wbAu': 'Bonjour Authentication',
    'wdsP': 'WDS Error',
}


def _signed64(n):
    n = int(n)
    return n - (1 << 64) if n >= 1 << 63 else n


def _slug(text):
    return re.sub(r"[^a-z0-9]+", "_", str(text).lower()).strip("_")


def _uptime_text(seconds):
    seconds = int(seconds)
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    return ("%dd " % days if days else "") + "%02d:%02d" % (hours, minutes)


def sensors(value):
    """sySI -> {slug: float}; absent sensors (negative sentinels) are skipped."""
    out = {}
    for entry in value or []:
        if not isinstance(entry, dict) or "name" not in entry:
            continue
        whole = _signed64(entry.get("value", 0))
        if whole < 0:
            continue
        out[_slug(entry["name"])] = round(whole + int(entry.get("thousandths", 0)) / 1000.0, 3)
    return out


_MAC_RE = re.compile(r"^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$", re.I)


def _entry_mac(entry):
    """Find the MAC address in one raSL client entry, whatever its layout."""
    if isinstance(entry, (bytes, bytearray)) and len(entry) == 6:
        return ":".join("%02x" % b for b in entry)
    if isinstance(entry, str) and _MAC_RE.match(entry):
        return entry.replace("-", ":").lower()
    if isinstance(entry, dict):
        for key in ("macAddress", "mac", "MAC", "addr", "address"):
            if key in entry:
                found = _entry_mac(entry[key])
                if found:
                    return found
        for value in entry.values():
            found = _entry_mac(value)
            if found:
                return found
    return None


def clients(value):
    """raSL -> sorted list of (interface, mac)."""
    out = []
    if isinstance(value, dict):
        for interface, entries in value.items():
            for entry in entries if isinstance(entries, list) else []:
                mac = _entry_mac(entry)
                if mac:
                    out.append((interface, mac))
    return sorted(out)


def states_from(values):
    """Build states from {name: decoded value}."""
    s = {}
    g = values.get
    s["name"] = g("syNm") or ""
    s["model"] = g("syAM") or ""
    s["productId"] = int(g("syAP") or 0)
    s["firmware"] = g("syVs") or ""
    s["serialNumber"] = g("sySN") or ""
    if g("syUT") is not None:
        s["uptimeSeconds"] = int(g("syUT"))
        s["uptime"] = _uptime_text(g("syUT"))
    if g("tmpC"):  # 0 = unit has no temperature sensor
        s["temperatureC"] = round(int(g("tmpC")) / 10.0, 1)

    problems = [p.get("code", "?") for p in (g("sySt") or {}).get("problems", []) if isinstance(p, dict)]
    s["problemCount"] = len(problems)
    s["problems"] = ", ".join("%s (%s)" % (PROBLEMS[c], c) if c in PROBLEMS else c for c in problems) or "none"

    radios = (g("WiFi") or {}).get("radios", []) if isinstance(g("WiFi"), dict) else []
    if not radios and g("raSt") is not None:
        # Older firmware (no WiFi blob): single radio described by top-level codes
        radios = [{"raSt": g("raSt"), "raCh": g("raCh"), "raNm": g("raNm")}]
    s["radioCount"] = len(radios)
    s["wifiEnabled"] = any(r.get("raSt") == 0 for r in radios)
    for i, radio in enumerate(radios, 1):
        mode = radio.get("raSt")
        s["radio%d_state" % i] = RADIO_MODES.get(mode, "mode %s" % mode)
        s["radio%d_channel" % i] = int(radio.get("raCh") or 0)
        s["radio%d_network" % i] = radio.get("raNm") or ""
        if radio.get("raWM") is not None:
            s["radio%d_security" % i] = SECURITY.get(int(radio.get("raWM")), "mode %s" % radio.get("raWM"))
            if radio.get("raEA") and int(radio.get("raWM") or 0):
                # raEA = enterprise authentication against RADIUS (verified, A1264): same raWM, servers in raI1/raI2
                s["radio%d_security" % i] = s["radio%d_security" % i].replace("Personal", "Enterprise")
                s["radio%d_radius" % i] = ", ".join(x for x in (radio.get("raI1"), radio.get("raI2")) if x and x != "0.0.0.0")
        if radio.get("raMd") is not None:
            s["radio%d_phyMode" % i] = PHY_MODES.get(int(radio.get("raMd")), "mode %s" % radio.get("raMd"))
        if radio.get("raCA") is not None:
            s["radio%d_channelMode" % i] = "automatic" if radio.get("raCA") else "fixed"
        if radio.get("raPo") is not None:
            s["radio%d_power" % i] = int(radio.get("raPo"))
    guest = [r.get("vaps")[0] for r in radios if isinstance(r.get("vaps"), list) and r.get("vaps")]
    if guest:
        if not any(g.get("raNm") for g in guest):
            s["guestNetwork"] = "not set up"
        else:
            s["guestNetwork"] = "on" if any(g.get("Enabled") for g in guest) else "off"
        s["guestNetworkName"] = next((g.get("raNm") for g in guest if g.get("raNm")), "")
    raw_clients = g("raSL")
    s["clientCount"] = (sum(len(v) for v in raw_clients.values() if isinstance(v, list))
                        if isinstance(raw_clients, dict) else 0)
    s["clientList"] = ", ".join(mac for _, mac in clients(raw_clients))
    details = []
    if isinstance(raw_clients, dict):
        for interface, entries in raw_clients.items():
            for entry in entries if isinstance(entries, list) else []:
                if not isinstance(entry, dict):
                    continue
                mac = _entry_mac(entry) or "?"
                parts = [mac]
                if entry.get("rssi") is not None:
                    parts.append("%d dBm" % _signed64(entry["rssi"]))
                if entry.get("txrate") is not None:
                    parts.append("%s Mb/s" % entry["txrate"])
                if entry.get("phy_mode"):
                    parts.append(str(entry["phy_mode"]))
                details.append(" ".join(parts))
    s["clientDetails"] = "; ".join(details) or "none"

    s["ipAddress"] = g("waIP") or ""
    s["macAddress"] = g("waMA") or ""
    s["router"] = g("waRA") or ""
    s["subnetMask"] = g("waSM") or ""
    s["natEnabled"] = bool(g("raNA"))
    s["dhcpServerEnabled"] = bool(g("raDS"))
    if g("LEDc") is not None:
        s["ledMode"] = int(g("LEDc"))
    nat, dhcp = bool(g("raNA")), bool(g("raDS"))
    s["routerMode"] = "DHCP and NAT" if nat and dhcp else ("bridge" if not nat and not dhcp else
                                                           "DHCP only" if dhcp else "NAT only")
    if g("dhBg") and g("dhEn"):
        s["dhcpRange"] = "%s - %s" % (g("dhBg"), g("dhEn")) if dhcp else ""
    if isinstance(g("dhLe"), int):
        s["dhcpLeaseHours"] = round(g("dhLe") / 3600.0, 2)
    if isinstance(g("DRes"), dict):
        items = g("DRes").get("dhcpReservations", [])
        s["dhcpReservations"] = "; ".join("%s %s -> %s" % (r.get("description", ""), r.get("macAddress", ""),
                                                           r.get("ipv4Address", "")) for r in items) or "none"
    elif nat or dhcp:
        s["dhcpReservations"] = "none"
    if isinstance(g("fire"), dict):
        items = g("fire").get("entries", [])
        def ports(e):
            out = []
            if e.get("tcpPublicPorts"):
                out.append("TCP %s->%s" % (e["tcpPublicPorts"], e.get("tcpPrivatePorts") or e["tcpPublicPorts"]))
            if e.get("udpPublicPorts"):
                out.append("UDP %s->%s" % (e["udpPublicPorts"], e.get("udpPrivatePorts") or e["udpPublicPorts"]))
            return " ".join(out)
        s["portMappings"] = "; ".join("%s: %s %s" % (e.get("description", ""), ports(e), ",".join(e.get("hosts", [])))
                                      for e in items) or "none"
    elif nat:
        s["portMappings"] = "none"
    if isinstance(g("naFl"), int):
        s["natPmp"] = bool(g("naFl"))
    s["defaultHost"] = g("nDMZ") or "" if nat else ""
    wan = g("waCV")
    wan = int(wan, 16) if isinstance(wan, str) and wan else (wan if isinstance(wan, int) else None)
    if wan is not None:
        kind = (wan >> 8) & 0xFF
        s["internetConnection"] = {0x83: "DHCP", 0x84: "static", 0x89: "PPPoE"}.get(kind, "other (0x%x)" % wan)
        if kind == 0x89:
            acct = g("peUN") or ""
            s["pppoeAccount"] = acct.decode("utf-8", "replace") if isinstance(acct, (bytes, bytearray)) else acct
            num = lambda x: int.from_bytes(x, "big") if isinstance(x, (bytes, bytearray)) and x else x
            sc, ac = num(g("peSC")), num(g("peAC"))
            s["pppoeConnection"] = ("always on" if sc in (None, 1, True) else
                                    "automatic" if ac in (None, 1, True) else "manual")
            s["pppoeIdleMinutes"] = round((num(g("peID")) or 0) / 60.0, 1)
        else:
            s["pppoeAccount"] = ""
            s["pppoeConnection"] = ""
    if g("waNM") is not None and nat:
        s["setupOverWan"] = not bool(g("waNM"))      # waNM = "disable setup over WAN"
    if isinstance(g("syRe"), int):
        from .regions import name as region_name
        s["region"] = region_name(g("syRe"))
        s["regionCode"] = g("syRe")
    if g("leAc") is not None:
        s["statusLight"] = STATUS_LIGHT.get(int(g("leAc")), "mode %s" % g("leAc"))
    s["timeZone"] = (g("timz") or {}).get("zoneName", "") if isinstance(g("timz"), dict) else ""
    s["ntpServer"] = g("ntSV") or ""

    # Model extras
    for key, reading in sensors(g("sySI")).items():
        s[key if key.startswith("sensor_") else "sensor_" + key] = reading
    disks = g("MaSt")
    if isinstance(disks, list):
        s["diskCount"] = len(disks)
        for i, disk in enumerate(disks, 1):
            s["disk%d_name" % i] = (disk.get("vendor") or "").strip()
            s["disk%d_smart" % i] = disk.get("smartStatus", "")
            parts = disk.get("partitions") or []
            size = sum(int(p.get("size", 0)) for p in parts)
            used = sum(int(p.get("sizeUsed", 0)) for p in parts)
            s["disk%d_sizeMB" % i] = size
            s["disk%d_usedMB" % i] = used
            s["disk%d_freeMB" % i] = sum(int(p.get("sizeFree", 0)) for p in parts)
            s["disk%d_usedPercent" % i] = round(100.0 * used / size, 1) if size else 0.0
    if radios:
        s["accessControl"] = "on" if any(r.get("acEn") for r in radios) else "off"
    tacl = g("tACL")
    if isinstance(tacl, dict):
        entries = [e for e in tacl.get("entries", []) if isinstance(e, dict)
                   and e.get("macAddress") != "00:00:00:00:00:00"]
        s["timedAccessCount"] = len(entries)
        s["timedAccess"] = "; ".join("%s %s (%s)" % (e.get("macAddress", "?"), e.get("description", ""),
                                     ", ".join(e.get("wirelessAccessTimes", []))) for e in entries) or "none"
    if g("auNN") is not None:
        s["airplayName"] = g("auNN") or ""
    if g("auRR") is not None:
        s["airplayEnabled"] = bool(g("auRR"))
    return s


def read_states(client):
    wanted = COMMON + EXTRAS
    raw = client.get_raw(wanted)
    values = {n: decode(n, v) for n, v in raw.items() if not isinstance(v, PropertyError)}
    states = states_from(values)
    if states.get("diskCount") and "usbF" in raw and isinstance(raw["usbF"], bytes):
        flags = int.from_bytes(raw["usbF"], "big")
        states["fileSharing"] = "off" if flags & FILE_SHARING_OFF else "on"
        if not flags & FILE_SHARING_PASSWORD:
            states["diskSecurity"] = "accounts"
        else:
            # the disk password itself never leaves here
            secret = client.get_raw(["fssp"], include_secret=True).get("fssp")
            states["diskSecurity"] = "disk password" if isinstance(secret, bytes) and secret.strip(b"\x00") else "device password"
    if "airplayName" in states or "airplayEnabled" in states:
        # Only whether a password is set; the password itself never leaves here.
        secret = client.get_raw(["auNP"], include_secret=True).get("auNP")
        # auNP is only reported while a password is set
        states["airplayPasswordSet"] = isinstance(secret, bytes) and bool(secret.strip(b"\x00"))
    return states
