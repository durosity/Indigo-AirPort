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
        return "snmp", _from_graphite(data)
    cfg = plistlib.loads(data)
    if not isinstance(cfg, dict) or "syNm" not in cfg:
        raise ValueError("not an AirPort configuration file")
    if isinstance(cfg.get("WiFi"), dict):
        return "acp", _from_acp(cfg)
    return "v1", _from_v1(cfg)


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
