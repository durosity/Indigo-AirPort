"""Read and change every setting the library knows, through one interface.

    describe(protocol, host, password)          -> {"fields": {...}, "lists": {...}, "capabilities": [...]}
    apply(protocol, host, password, changes, state_dir, log)  -> list of what was done

Used by AirPort Web. Every write goes through the verified writers (settings.write_verified,
wifi.change_wifi, v1.write_verified, the Graphite's block writer), one property per session.
Secrets (passwords, keys) are never returned by describe(); a blank secret in apply() means
"leave it as it is".
"""

import hashlib
import ipaddress
import time

from . import ACPClient, AUTH_AUTO, cflbinary, settings, wifi
from . import router, timezone as tzmod, timed_access as ta, disks
from .regions import REGIONS
from .values import decode

TOP = ["syNm", "syCt", "syLo", "leAc", "syRe", "timz", "ntSV", "SUEn", "SUFq", "snCS", "slCl", "slvl",
       "auNN", "auRR", "raNA", "raDS", "dhBg", "dhEn", "dhLe", "naFl", "nDMZ", "waNM", "waCV", "waIP", "waSM",
       "waRA", "waD1", "waD2", "waDN", "waC1", "waC2", "waCD", "usbF", "snAF", "SMBw", "SMBs", "peUN", "peSC", "peAC", "peID", "DRes", "fire", "tACL", "syAP", "syAM"]
FREQ = {86400: "daily", 604800: "weekly", 2592000: "monthly"}


# ---------------------------------------------------------------- helpers
def _ip(raw):
    return str(ipaddress.IPv4Address(raw)) if isinstance(raw, (bytes, bytearray)) and len(raw) == 4 else ""


def _num(raw):
    return int.from_bytes(raw, "big") if isinstance(raw, (bytes, bytearray)) and raw else None


def _txt(raw):
    return raw.rstrip(b"\0").decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else ""


def _width(current, value):
    n = len(current) if isinstance(current, (bytes, bytearray)) and current else 4
    return int(value).to_bytes(n, "big")


# ---------------------------------------------------------------- 802.11n/ac (ACP)
def _acp_read(host, pw):
    with ACPClient(host, pw, auth=AUTH_AUTO) as c:
        raw = c.get_raw(TOP)
    with ACPClient(host, pw, auth=AUTH_AUTO) as c:
        w = cflbinary.parse(c.get_raw(["WiFi"])["WiFi"])
    raw = {k: v for k, v in raw.items() if isinstance(v, (bytes, bytearray))}
    return raw, w


def _acp_describe(host, pw):
    raw, w = _acp_read(host, pw)
    f = {"name": _txt(raw.get("syNm")), "contact": _txt(raw.get("syCt")), "location": _txt(raw.get("syLo")),
         "statusLight": {1: "on", 2: "activity"}.get(_num(raw.get("leAc")), ""),
         "region": _num(raw.get("syRe")), "ntp": _txt(raw.get("ntSV")),
         "firmwareChecks": "off" if _num(raw.get("SUEn")) == 0 else FREQ.get(_num(raw.get("SUFq")), "weekly"),
         "snmpCommunity": _txt(raw.get("snCS")) or "public", "syslogServer": _ip(raw.get("slCl")),
         # verified with AirPort Utility 5.6 on a TimeCapsule6,113 (7.8.1): snAF 1 = SNMP on, 3 = off
         "snmpEnabled": not (_num(raw.get("snAF")) or 1) & 0x02,
         "workgroup": _txt(raw.get("SMBw")), "winsServer": _txt(raw.get("SMBs")),
         "syslogLevel": _num(raw.get("slvl")),
         "routerMode": "dhcpnat" if _num(raw.get("raNA")) else "bridge",
         "dhcpStart": _ip(raw.get("dhBg")), "dhcpEnd": _ip(raw.get("dhEn")),
         "dhcpLeaseHours": round((_num(raw.get("dhLe")) or 86400) / 3600.0, 2),
         "natPmp": bool(_num(raw.get("naFl"))), "defaultHost": _ip(raw.get("nDMZ")).replace("0.0.0.0", ""),
         "setupOverWan": not bool(_num(raw.get("waNM"))),
         "internet": {0x83: "dhcp", 0x84: "static", 0x89: "pppoe"}.get(((_num(raw.get("waCV")) or 0x8300) >> 8) & 0xFF, "dhcp"),
         "staticIp": _ip(raw.get("waIP")), "staticMask": _ip(raw.get("waSM")), "staticRouter": _ip(raw.get("waRA")),
         "dns1": _ip(raw.get("waD1")).replace("0.0.0.0", ""), "dns2": _ip(raw.get("waD2")).replace("0.0.0.0", ""),
         "domain": _txt(raw.get("waDN")), "pppoeAccount": _txt(raw.get("peUN")),
         # what DHCP handed out (shown as placeholders when no DNS is set by hand)
         "dnsAuto1": _ip(raw.get("waC1")).replace("0.0.0.0", ""), "dnsAuto2": _ip(raw.get("waC2")).replace("0.0.0.0", ""),
         "domainAuto": _txt(raw.get("waCD")),
         "pppoeMode": "alwayson" if _num(raw.get("peSC")) in (None, 1) else ("automatic" if _num(raw.get("peAC")) in (None, 1) else "manual"),
         "pppoeIdleMinutes": round((_num(raw.get("peID")) or 0) / 60.0, 1)}
    if "timz" in raw:
        try:
            f["timeZone"] = cflbinary.parse(raw["timz"]).get("zoneName", "")
        except Exception:
            f["timeZone"] = ""
    caps = ["general", "wifi", "network", "internet", "access", "advanced"]
    if "auRR" in raw:
        caps.append("airplay")
        f["airplayName"] = _txt(raw.get("auNN"))
        try:      # whether an AirPlay password is set (the password itself never leaves the server)
            with ACPClient(host, pw, auth=AUTH_AUTO) as c:
                np_ = c.get_raw(["auNP"], include_secret=True).get("auNP")
            f["airplayPasswordSet"] = isinstance(np_, (bytes, bytearray)) and bool(bytes(np_).strip(b"\0"))
        except Exception:
            pass
        f["airplayEnabled"] = bool(_num(raw.get("auRR")))
    radios = []
    for i, r in enumerate(w.get("radios", [])):
        vap = (r.get("vaps") or [{}])[0] if r.get("vaps") else {}
        radios.append({"index": i, "enabled": r.get("raSt", 0) in (0, 1), "network": r.get("raNm", ""),
                       "networkMode": "create" if r.get("raSt", 0) != 1 else ("join" if r.get("pSTA") else "extend"),
                       "security": ("e%d" % r.get("raWM")) if r.get("raEA") and r.get("raWM") else str(r.get("raWM", 0)),
                       "channel": 0 if r.get("raCA") else r.get("raCh", 0), "hidden": bool(r.get("raCl")),
                       "power": r.get("raPo", 100), "band": "5 GHz" if r.get("raMd") in (4, 5, 8) else "2.4 GHz",
                       "groupKeyHours": round((r.get("raKT") or 3600) / 3600.0, 2), "multicast": r.get("raMu"),
                       "radius1": r.get("raI1", "") if r.get("raEA") else "",
                       "radius2": (r.get("raI2", "") if r.get("raEA") else "").replace("0.0.0.0", ""),
                       "guestEnabled": bool(vap.get("Enabled")) if vap else False, "guestNetwork": vap.get("raNm", ""),
                       "guestSecurity": str(vap.get("raWM", 0)) if vap else "0", "hasGuest": bool(r.get("vaps"))})
    f["radios"] = radios
    lists = {"reservations": [], "portMappings": [], "timedAccess": []}
    if "usbF" in raw:
        # file sharing: the mode, and accounts without their passwords
        with ACPClient(host, pw, auth=AUTH_AUTO) as c:
            sec = c.get_raw(["usrd", "fssp"], include_secret=True)
        f["fileSharing"] = disks.sharing_state(raw["usbF"], sec.get("fssp") if isinstance(sec.get("fssp"), bytes) else b"")
        f["diskGuestAccess"] = disks.guest_access(_num(raw["usbF"]) or 0)
        lists["diskAccounts"] = disks.accounts(sec.get("usrd") if isinstance(sec.get("usrd"), bytes) else b"")
        caps.append("disks")
    try:
        lists["reservations"] = [{"mac": r.get("macAddress", ""), "ip": r.get("ipv4Address", ""), "description": r.get("description", "")}
                                 for r in router.reservations(raw.get("DRes"))]
    except Exception:
        pass
    try:
        lists["portMappings"] = [{"description": e.get("description", ""), "host": ",".join(e.get("hosts", [])),
                                  "tcpPublic": e.get("tcpPublicPorts", ""), "tcpPrivate": e.get("tcpPrivatePorts", ""),
                                  "udpPublic": e.get("udpPublicPorts", ""), "udpPrivate": e.get("udpPrivatePorts", "")}
                                 for e in router.port_mappings(raw.get("fire"))[1]]
    except Exception:
        pass
    try:
        lists["timedAccess"] = [{"mac": e.get("macAddress", ""), "description": e.get("description", ""),
                                 "times": " | ".join(e.get("wirelessAccessTimes", []))}
                                for e in ta.parse(raw["tACL"]).get("entries", []) if e.get("macAddress") != "00:00:00:00:00:00"]
    except Exception:
        pass
    return {"fields": f, "lists": lists, "capabilities": caps}


def _acp_apply(host, pw, ch, state_dir, log):
    done = []

    def put(code, value, label, optional=()):
        with ACPClient(host, pw, auth=AUTH_AUTO) as c:
            r = settings.write_verified(c, {code: value}, state_dir, host, "web-" + code, optional=optional or (code,))
        done.append(label if r["written"] else "%s (%s)" % (label, r["note"]))
        log(done[-1])
        time.sleep(0.5)

    with ACPClient(host, pw, auth=AUTH_AUTO) as c:
        cur = {k: v for k, v in c.get_raw(TOP).items() if isinstance(v, (bytes, bytearray))}
    # general
    for key, code in (("name", "syNm"), ("contact", "syCt"), ("location", "syLo"), ("snmpCommunity", "snCS"),
                      ("airplayName", "auNN")):
        if key in ch:
            put(code, str(ch[key]).encode("utf-8"), key)
    if "statusLight" in ch:
        put("leAc", _width(cur.get("leAc"), 2 if ch["statusLight"] == "activity" else 1), "status light")
    if ch.get("region") not in (None, ""):
        put("syRe", int(ch["region"]).to_bytes(4, "big"), "region")
    if ch.get("timeZone"):
        put("timz", tzmod.build(ch["timeZone"]), "time zone")
    if "ntp" in ch:
        put("ntSV", str(ch["ntp"]).strip().encode("utf-8"), "time server")
    if "firmwareChecks" in ch:
        if ch["firmwareChecks"] == "off":
            put("SUEn", b"\0", "firmware checks off")
        else:
            put("SUEn", b"\x01", "firmware checks on")
            put("SUFq", tzmod.FIRMWARE_CHECK[ch["firmwareChecks"]].to_bytes(4, "big"), "firmware check interval")
    if "syslogServer" in ch:
        put("slCl", ipaddress.IPv4Address(ch["syslogServer"] or "0.0.0.0").packed, "log destination")
    if "snmpEnabled" in ch:
        put("snAF", _width(cur.get("snAF"), 1 if ch["snmpEnabled"] else 3), "SNMP access")
    for key, code in (("workgroup", "SMBw"), ("winsServer", "SMBs")):
        if key in ch:
            put(code, str(ch[key]).strip().encode("utf-8"), key)
    if ch.get("syslogLevel") not in (None, ""):
        put("slvl", int(ch["syslogLevel"]).to_bytes(4, "big"), "log level")
    if "airplayEnabled" in ch:
        put("auRR", _width(cur.get("auRR") or b"\0\0", 1 if ch["airplayEnabled"] else 0), "AirPlay on/off")
    if ch.get("airplayPassword") is not None:
        put("auNP", str(ch["airplayPassword"]).encode("utf-8"), "AirPlay password")
    # Wi-Fi (one change_wifi for everything radio-related)
    wch = []
    for r in ch.get("radios", []):
        i = int(r["index"])
        if r.get("networkMode") in ("create", "join", "extend") and i == 0:
            mode = r["networkMode"]
            # what the radio is doing now: only a real change of mode is written. "create" on a unit
            # that already creates its network (Wi-Fi on or off) must not touch raSt, or Wi-Fi that's
            # off would be switched on.
            with ACPClient(host, pw, auth=AUTH_AUTO) as c:
                now = cflbinary.parse(c.get_raw(["WiFi"])["WiFi"])["radios"][0]
            current = "create" if now.get("raSt", 0) != 1 else ("join" if now.get("pSTA") else "extend")
            if mode == current:
                pass
            elif mode == "create":
                wch += [(("radios", 0, "raSt"), 0), (("radios", 0, "pSTA"), False), (("radios", 0, "dWDS"), True)]
            else:
                # verified: join = raSt 1, pSTA on, dWDS off; extend = raSt 1, pSTA off, dWDS on; the network
                # name / security / password given are the other network's
                wch += [(("radios", 0, "raSt"), 1), (("radios", 0, "pSTA"), mode == "join"), (("radios", 0, "dWDS"), mode == "extend")]
        elif "enabled" in r:
            wch += [(("radios", i, "raSt"), 0 if r["enabled"] else 3), (("radios", i, "dWDS"), bool(r["enabled"]))]
        if r.get("network"):
            wch.append((("radios", i, "raNm"), r["network"]))
        if r.get("security") not in (None, "", "enterprise"):
            wch.append((("radios", i, "raWM"), int(r["security"])))
        if r.get("password"):
            wch.append((("radios", i, "raCr"), r["password"]))
        if r.get("channel") not in (None, ""):
            ch_no = int(r["channel"])
            wch.append((("radios", i, "raCA"), ch_no == 0))
            if ch_no:
                wch.append((("radios", i, "raCh"), ch_no))
        if "hidden" in r:
            wch.append((("radios", i, "raCl"), bool(r["hidden"])))
        if r.get("power") not in (None, ""):
            wch.append((("radios", i, "raPo"), int(r["power"])))
        if r.get("groupKeyHours") not in (None, ""):
            wch.append((("radios", i, "raKT"), int(float(r["groupKeyHours"]) * 3600)))
        if r.get("multicast") not in (None, ""):
            wch.append((("radios", i, "raMu"), int(r["multicast"])))
        if r.get("hasGuest"):
            base = ("radios", i, "vaps", 0)
            if "guestEnabled" in r:
                wch.append((base + ("Enabled",), bool(r["guestEnabled"])))
            if r.get("guestNetwork"):
                wch.append((base + ("raNm",), r["guestNetwork"]))
            if r.get("guestSecurity") not in (None, ""):
                wch.append((base + ("raWM",), int(r["guestSecurity"])))
            if r.get("guestPassword"):
                wch.append((base + ("raCr",), r["guestPassword"]))
    if ch.get("enterprise"):
        e = ch["enterprise"]
        with ACPClient(host, pw, auth=AUTH_AUTO) as c:
            n = wifi.radio_count(c) or 1
        for i in range(n):
            wch += [(("radios", i, "raWM"), int(e.get("mode", 5))), (("radios", i, "raEA"), True),
                    (("radios", i, "raI1"), e["server1"]), (("radios", i, "raSe"), e["secret1"]),
                    (("radios", i, "raI2"), e.get("server2") or "0.0.0.0"), (("radios", i, "raS2"), e.get("secret2") or "")]
    if wch:
        with ACPClient(host, pw, auth=AUTH_AUTO) as c:
            r = wifi.change_wifi(c, wch, state_dir, host, "web-wifi", reboot=False)
        done.append("Wi-Fi: " + (", ".join(r.get("changed", [])) or "no change"))
        log(done[-1])
    # network
    if ch.get("routerMode"):
        for code, value in router.MODES[ch["routerMode"]].items():
            put(code, value, "router mode")
    if ch.get("dhcpStart") and ch.get("dhcpEnd"):
        for code, value in router.dhcp_range(ch["dhcpStart"], ch["dhcpEnd"], float(ch.get("dhcpLeaseHours") or 24) * 3600).items():
            put(code, value, "DHCP range")
    if "natPmp" in ch:
        put("naFl", (1 if ch["natPmp"] else 0).to_bytes(4, "big"), "NAT-PMP")
    if "defaultHost" in ch:
        put("nDMZ", ipaddress.IPv4Address(ch["defaultHost"] or "0.0.0.0").packed, "default host")
    if "setupOverWan" in ch:
        put("waNM", b"\0" if ch["setupOverWan"] else b"\x01", "setup over WAN")
    # internet
    kind = ch.get("internet")
    if kind == "dhcp":
        # DNS servers and domain can be set by hand with DHCP too (AirPort Utility allows it)
        for code, key in (("waD1", "dns1"), ("waD2", "dns2")):
            if key in ch:
                put(code, ipaddress.IPv4Address(ch.get(key) or "0.0.0.0").packed, key)
        if "domain" in ch:
            put("waDN", str(ch.get("domain") or "").encode("utf-8"), "domain")
        put("waCV", router.WAN_DHCP.to_bytes(4, "big"), "internet: DHCP")
    elif kind == "static":
        for code, key in (("waIP", "staticIp"), ("waSM", "staticMask"), ("waRA", "staticRouter"), ("waD1", "dns1"), ("waD2", "dns2")):
            put(code, ipaddress.IPv4Address(ch.get(key) or "0.0.0.0").packed, key)
        put("waDN", str(ch.get("domain") or "").encode("utf-8"), "domain")
        put("waCV", router.WAN_STATIC.to_bytes(4, "big"), "internet: static")
    elif kind == "pppoe":
        for code, value in router.MODES["dhcpnat"].items():
            put(code, value, "router mode for PPPoE")
        put("peUN", str(ch.get("pppoeAccount") or "").encode("utf-8"), "PPPoE account")
        if ch.get("pppoePassword"):
            put("pePW", ch["pppoePassword"].encode("utf-8"), "PPPoE password")
        sc, ac = router.PPPOE_MODES[ch.get("pppoeMode", "alwayson")]
        put("peSC", sc, "PPPoE mode"); put("peAC", ac, "PPPoE mode")
        idle = 0 if ch.get("pppoeMode", "alwayson") == "alwayson" else int(float(ch.get("pppoeIdleMinutes") or 0) * 60)
        put("peID", idle.to_bytes(4, "big"), "PPPoE idle")
        put("waCV", router.WAN_PPPOE.to_bytes(4, "big"), "internet: PPPoE")
    # file sharing
    if ch.get("fileSharing") or "diskAccounts" in ch:
        if "usbF" not in cur:
            raise ValueError("this base station has no file sharing")
    if "diskAccounts" in ch:
        with ACPClient(host, pw, auth=AUTH_AUTO) as c:
            current = c.get_raw(["usrd"], include_secret=True).get("usrd")
        put("usrd", disks.set_accounts(current if isinstance(current, bytes) else b"", ch["diskAccounts"]), "disk accounts")
    if ch.get("diskShareWan") in ("on", "off"):
        # aWan: "Share disks over Ethernet WAN port" (AirPort Utility 5.6, router mode only). The unit
        # won't let it be read, so this is written unchecked: NOT YET VERIFIED.
        with ACPClient(host, pw, auth=AUTH_AUTO) as c:
            c.set_raw({"aWan": b"\x01" if ch["diskShareWan"] == "on" else b"\x00"})
        done.append("share disks over the WAN port (unverified: it can't be read back)")
    if "diskGuestAccess" in ch:
        with ACPClient(host, pw, auth=AUTH_AUTO) as c:
            flags = int.from_bytes(c.get_raw(["usbF"])["usbF"], "big")
        flags = disks.set_guest_access(flags, ch["diskGuestAccess"])
        put("usbF", flags.to_bytes(len(cur["usbF"]), "big"), "disk guest access")
        cur["usbF"] = flags.to_bytes(len(cur["usbF"]), "big")
    if ch.get("fileSharing"):
        for code, value in disks.sharing_values(cur["usbF"], ch["fileSharing"], ch.get("diskPassword") or "").items():
            put(code, value, "file sharing" if code == "usbF" else "disk password")
    # lists
    if "reservations" in ch:
        items = [{"description": r.get("description") or r["mac"].upper(), "ipv4Address": r["ip"], "macAddress": r["mac"].upper(), "type": 2}
                 for r in ch["reservations"] if r.get("mac") and r.get("ip")]
        put("DRes", cflbinary.compose({"dhcpReservations": items}), "DHCP reservations")
    if "portMappings" in ch:
        raw = router.port_mappings(cur.get("fire"))[0] or {"firewallEnabled": False}
        blob = cflbinary.compose(dict(raw, entries=[]))
        for e in ch["portMappings"]:
            if e.get("host") and (e.get("tcpPublic") or e.get("udpPublic")):
                blob = router.set_port_mapping(blob, e.get("description", ""), e["host"], e.get("tcpPublic", ""),
                                               e.get("tcpPrivate", ""), e.get("udpPublic", ""), e.get("udpPrivate", ""))
        put("fire", blob, "port mappings")
    if "timedAccess" in ch and "tACL" in cur:
        value = ta.parse(cur["tACL"])
        keep = {e["mac"].lower() for e in ch["timedAccess"]}
        for entry in list(value.get("entries", [])):
            mac = entry.get("macAddress", "").lower()
            if mac != "00:00:00:00:00:00" and mac not in keep:
                value, _ = ta.remove_entry(value, mac)
        for e in ch["timedAccess"]:
            times = [t.strip() for t in str(e.get("times") or "t=0-0").split("|") if t.strip()]
            value = ta.set_entry(value, e["mac"], e.get("description", ""), times)
        put("tACL", cflbinary.compose(value), "timed access")
    return done


# ---------------------------------------------------------------- 802.11g / Snow (ACP v1)
def _v1_describe(host, pw):
    from . import v1
    c = v1.ACPv1Client(host, pw, timeout=8)
    st, _ = v1.read_states(c)
    raw = c.get_raw(["acTa", "acEn", "raCA", "syAP", "syCt", "syLo"])
    product = _num(raw.get("syAP")) if isinstance(raw.get("syAP"), bytes) else st.get("productId")
    f = {"name": st.get("name", ""), "contact": _txt(raw.get("syCt")), "location": _txt(raw.get("syLo")),
         "radios": [{"index": 0, "enabled": bool(st.get("wifiEnabled", True)), "network": st.get("networkName", ""),
                     "security": str(st.get("securityMode", 0)), "channel": 0 if _num(raw.get("raCA")) else st.get("channel", 0),
                     "band": "2.4 GHz"}],
         "macAccessControl": bool(_num(raw.get("acEn"))), "product": product}
    caps = ["general", "wifi", "access"]
    if st.get("statusLight"):
        f["statusLight"] = "activity" if st["statusLight"] == "flash on activity" else "on"
    if "airplayName" in st:
        caps.append("airplay"); f["airplayName"] = st.get("airplayName", ""); f["airplayEnabled"] = bool(st.get("airplayEnabled"))
    acl = [{"mac": m, "description": d} for m, d in v1.acl_entries(raw.get("acTa"))] if isinstance(raw.get("acTa"), bytes) else []
    return {"fields": f, "lists": {"macAccess": acl}, "capabilities": caps, "wepOnly": product == 1}


def _v1_apply(host, pw, ch, state_dir, log):
    from . import v1
    c = v1.ACPv1Client(host, pw, timeout=8)
    done = []

    def put(code, value, label):
        v1.write_verified(c, {code: value}, state_dir, host, "web-" + code)
        done.append(label); log(label); time.sleep(0.5)

    product = _num(c.get_raw(["syAP"]).get("syAP"))
    for key, code in (("name", "syNm"), ("contact", "syCt"), ("location", "syLo"), ("airplayName", "auNN")):
        if key in ch:
            put(code, str(ch[key]).encode("mac_roman", "replace"), key)
    if "statusLight" in ch:
        put("leAc", (2 if ch["statusLight"] == "activity" else 1).to_bytes(4, "big"), "status light")
    if "airplayEnabled" in ch:
        put("auRR", (1 if ch["airplayEnabled"] else 0).to_bytes(4, "big"), "AirTunes on/off")
    for r in ch.get("radios", []):
        ssid = r.get("network")
        if ssid:
            put("raNm", ssid.encode("mac_roman", "replace"), "network name")
        if r.get("channel") not in (None, ""):
            n = int(r["channel"])
            put("raCA", (0 if n else 1).to_bytes(len(c.get_raw(["raCA"]).get("raCA") or b"\0"), "big"), "automatic channel")
            if n:
                put("raCh", n.to_bytes(4, "big"), "channel")
        if r.get("wepKey") and product == 1:
            put("raWE", bytes.fromhex(r["wepKey"]), "WEP key"); put("raWM", (1).to_bytes(4, "big"), "WEP")
        elif r.get("security") not in (None, "") and product != 1:
            mode = int(r["security"])
            if mode and r.get("password"):
                name = ssid or v1.decode("raNm", c.get_raw(["raNm"])["raNm"])
                put("raCr", r["password"].encode("utf-8"), "Wi-Fi password")
                put("raWE", hashlib.pbkdf2_hmac("sha1", r["password"].encode(), name.encode(), 4096, 32), "Wi-Fi key")
            put("raWM", mode.to_bytes(4, "big"), "security")
        elif r.get("security") == "0" and product == 1:
            put("raWM", bytes(4), "WEP off"); put("raWE", b"", "WEP key cleared")
        if "enabled" in r and product != 1:
            v1.set_wifi(c, bool(r["enabled"]), state_dir, host, reboot=False)
            done.append("Wi-Fi %s" % ("on" if r["enabled"] else "off"))
    if "macAccess" in ch:
        put("acTa", v1.acl_table([(e["mac"].lower(), e.get("description", "")) for e in ch["macAccess"]]), "MAC access list")
    if "macAccessControl" in ch:
        put("acEn", b"\x01" if ch["macAccessControl"] else b"\0", "MAC access control")
    return done


# ---------------------------------------------------------------- Graphite (SNMP)
def _graphite_describe(host, pw):
    from airport_legacy.legacy import LegacyBaseStation
    st = LegacyBaseStation(host, pw)
    return graphite_describe_raw(st.read_config())


def graphite_describe_raw(raw):
    from airport_legacy.legacy import (decode_config, access_list, port_mappings, connection_type,
                                       account_settings, modem_numbers)
    cfg = decode_config(raw)
    enabled, entries = access_list(raw)
    if cfg.get("dhcpServer") and cfg.get("nat"):
        mode = "dhcpnat"
    elif cfg.get("dhcpServer"):
        mode = "dhcponly"
    else:
        mode = "bridge"
    conn = connection_type(cfg)
    acct = account_settings(raw)
    f = {"name": cfg.get("baseStationName", ""), "radios": [{"index": 0, "network": cfg.get("networkName", ""),
         "channel": cfg.get("channel", 0), "hidden": bool(cfg.get("closedNetwork")), "security": "1" if cfg.get("encryption") else "0",
         "band": "2.4 GHz"}], "macAccessControl": enabled,
         # router mode, DHCP and port mapping (verified on a Graphite, firmware 3.84)
         "routerMode": mode, "ethernetNat": not cfg.get("ethernetBridged", True),
         "dhcpStart": cfg.get("dhcpRangeStart", ""), "dhcpEnd": cfg.get("dhcpRangeEnd", ""),
         "dhcpLeaseMinutes": round(cfg.get("dhcpLeaseTime", 3600) / 60), "lanIP": cfg.get("lanIP", ""),
         # Internet side
         "connection": conn, "internet": "dhcp" if cfg.get("dhcpClient") else "static",
         "staticIp": cfg.get("configuredIP", ""), "staticMask": cfg.get("configuredMask", ""),
         "staticRouter": cfg.get("configuredRouter", ""), "dns1": cfg.get("primaryDNS", ""),
         "account": acct["account"], "accountPasswordSet": acct["passwordSet"], "pppoeService": acct["service"],
         "pppoeIdleMinutes": cfg.get("pppoeIdle", 0) * 10 / 60, "pppoeAlwaysOn": bool(cfg.get("pppoeFlags", 0) & 0x40),
         "pppoeAutoConnect": bool(cfg.get("pppoeFlags", 0) & 0x04),
         "modemIdleMinutes": cfg.get("modemTimeout", 0) * 10 / 60, "modemAutoDial": bool(cfg.get("modemFlags", 0) & 0x08),
         "modemPulse": bool(cfg.get("modemFlags", 0) & 0x02)}
    if conn.startswith(("Modem", "America Online (AOLnet")):
        nums = modem_numbers(raw)
        f.update({"modemMain": nums["main"], "modemAlternate": nums["alternate"]})
    return {"fields": f, "lists": {"macAccess": [{"mac": m, "description": d} for m, d in entries],
                                   "portMappings": port_mappings(raw)},
            "capabilities": ["general", "wifi", "access", "graphiteNetwork", "graphiteInternet"], "wepOnly": True}


def graphite_changes(current, ch):
    """(changes, wep, acl, port_maps) to give build_write_block for a set of edits."""
    from airport_legacy.legacy import access_list, decode_config
    cfg = decode_config(current)
    changes, wep, acl, pm = {}, None, None, None
    if ch.get("name"):
        changes["baseStationName"] = ch["name"]
    for r in ch.get("radios", []):
        if r.get("network"):
            changes["networkName"] = r["network"]
        if r.get("channel") not in (None, "", 0, "0"):
            changes["channel"] = int(r["channel"])
        if "hidden" in r:
            changes["closedNetwork"] = bool(r["hidden"])
        if r.get("wepKey"):
            changes.update({"encryption": True, "wepKeySelector": 0}); wep = {0: r["wepKey"]}
        elif r.get("security") == "0":
            changes["encryption"] = False
    if "macAccess" in ch or "macAccessControl" in ch:
        en, entries = access_list(current)
        acl = (bool(ch.get("macAccessControl", en)),
               [(e["mac"].lower(), e.get("description", "")) for e in ch.get("macAccess", [{"mac": m, "description": d} for m, d in entries])])
    internet = ch.get("internet", "dhcp" if cfg.get("dhcpClient") else "static")
    mode = ch.get("routerMode")
    if mode:
        if mode == "dhcponly" and internet != "static":
            raise ValueError("sharing a range of addresses (DHCP only) needs a manual Internet address, as AirPort Admin Utility requires")
        changes.update({"bridge": {"bridging": True, "dhcpServer": False, "nat": False},
                        "dhcpnat": {"bridging": False, "dhcpServer": True, "nat": True},
                        "dhcponly": {"bridging": True, "dhcpServer": True, "nat": False}}[mode])
        if mode == "dhcponly":
            pm = (cfg.get("configuredIP", "0.0.0.0"), [])          # the utility removes port mappings here
    if "ethernetNat" in ch:
        changes["ethernetBridged"] = not ch["ethernetNat"]
    for key, field in (("dhcpStart", "dhcpRangeStart"), ("dhcpEnd", "dhcpRangeEnd")):
        if ch.get(key):
            changes[field] = ch[key]
    if ch.get("dhcpLeaseMinutes") not in (None, ""):
        changes["dhcpLeaseTime"] = int(float(ch["dhcpLeaseMinutes"]) * 60)
    if "internet" in ch:
        changes["dhcpClient"] = ch["internet"] == "dhcp"
    for key, field in (("staticIp", "configuredIP"), ("staticMask", "configuredMask"), ("staticRouter", "configuredRouter"),
                       ("dns1", "primaryDNS")):
        if ch.get(key):
            changes[field] = ch[key]
    if "portMappings" in ch and pm is None:
        pm = (cfg.get("configuredIP", "0.0.0.0"), [e for e in ch["portMappings"] if e.get("publicPort")])
    return changes, wep, acl, pm


def _graphite_apply(host, pw, ch, state_dir, log):
    from airport_legacy.legacy import LegacyBaseStation, build_write_block, write_config
    station = LegacyBaseStation(host, pw)
    current = station.read_config()
    changes, wep, acl, pm = graphite_changes(current, ch)
    if not changes and wep is None and acl is None and pm is None:
        return []
    write_config(station, build_write_block(current, pw, changes, wep_keys=wep, acl=acl, port_maps=pm))
    log("written; the Graphite is saving and restarting")
    return ["Graphite settings written (it restarts by itself)"]


# ---------------------------------------------------------------- public
def describe(protocol, host, password):
    out = {"acp": _acp_describe, "v1": _v1_describe, "snmp": _graphite_describe}[protocol](host, password)
    out.setdefault("wepOnly", False)
    out["regions"] = sorted(((k, v) for k, v in REGIONS.items()), key=lambda kv: kv[1])
    return out


def apply(protocol, host, password, changes, state_dir, log=lambda text: None):
    return {"acp": _acp_apply, "v1": _v1_apply, "snmp": _graphite_apply}[protocol](host, password, changes, state_dir, log)
