"""Read-only status over SNMP (no admin password needed on 802.11n/ac units).

802.11n/ac base stations answer SNMPv1 with the community "public": MIB-II
(interfaces and their byte counters) plus Apple's enterprise MIB under
1.3.6.1.4.1.63.501.3:
  .1.1.0 name   .1.2.0 contact   .1.3.0 location   .1.4.0 uptime (s)   .1.5.0 firmware
  .2.1.0 wireless client count
  .2.2.1.<field>.<client>   1 MAC, 6 signal (dBm), 7 noise (dBm), 8 rate (Mb/s)
The Graphite and Snow answer MIB-II only with their password as the community.
"""

import re

from airport_legacy.snmp import SNMPClient, SNMPError, SNMPErrorStatus

APPLE = "1.3.6.1.4.1.63.501.3"
IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
IF_IN = "1.3.6.1.2.1.2.2.1.10"
IF_OUT = "1.3.6.1.2.1.2.2.1.16"
SKIP_INTERFACES = re.compile(r"^(lo|gif|stf|mv)\d*$")


def _text(value):
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace").rstrip("\x00")
    return "" if value is None else str(value)


def _mac(value):
    if isinstance(value, bytes) and len(value) == 6:
        return ":".join("%02x" % b for b in value)
    text = _text(value).strip().lower().replace("-", ":")
    return text if re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", text) else None


def client(host, community, timeout=3.0, retries=1):
    return SNMPClient(host, community, timeout=timeout, retries=retries)


def interfaces(snmp):
    """{name: (in_octets, out_octets)} for real interfaces (MIB-II)."""
    names = {oid.rsplit(".", 1)[1]: _text(v) for oid, v in snmp.walk(IF_DESCR)}
    out = {}
    for index, name in names.items():
        if not name or SKIP_INTERFACES.match(name):
            continue
        try:
            values = dict(snmp.get("%s.%s" % (IF_IN, index), "%s.%s" % (IF_OUT, index)))
        except SNMPErrorStatus:
            continue
        out[name] = (int(values.get("%s.%s" % (IF_IN, index)) or 0), int(values.get("%s.%s" % (IF_OUT, index)) or 0))
    return out


def apple_status(snmp):
    """Name, firmware, uptime and wireless clients from Apple's MIB (802.11n/ac units)."""
    s = {}
    base = dict(snmp.walk(APPLE + ".1"))
    if not base:
        return None
    s["name"] = _text(base.get(APPLE + ".1.1.0"))
    s["firmware"] = _text(base.get(APPLE + ".1.5.0"))
    if base.get(APPLE + ".1.4.0") is not None:
        s["uptimeSeconds"] = int(base[APPLE + ".1.4.0"])
    rows = {}
    prefix = APPLE + ".2.2.1."
    for oid, value in snmp.walk(APPLE + ".2.2.1"):
        field, _, key = oid[len(prefix):].partition(".")
        rows.setdefault(key, {})[int(field)] = value
    clients = []
    for row in rows.values():
        mac = _mac(row.get(1))
        if not mac:
            continue
        entry = {"mac": mac}
        for field, name in ((6, "signal"), (7, "noise"), (8, "rate")):
            if isinstance(row.get(field), int):
                entry[name] = row[field]
        clients.append(entry)
    clients.sort(key=lambda c: c["mac"])
    s["clientCount"] = len(clients)
    s["clientList"] = ", ".join(c["mac"] for c in clients)
    s["clientDetails"] = "; ".join(
        " ".join([c["mac"]] + (["%d dBm" % c["signal"]] if "signal" in c else []) +
                 (["%d Mb/s" % c["rate"]] if "rate" in c else [])) for c in clients) or "none"
    return s


def traffic_states(counters, previous, elapsed):
    """Byte counters and kbit/s rates (since the previous sample) as flat states."""
    states = {}
    for name, (rx, tx) in counters.items():
        key = re.sub(r"[^A-Za-z0-9]", "_", name)
        states["traffic_%s_inBytes" % key] = rx
        states["traffic_%s_outBytes" % key] = tx
        if previous and name in previous and elapsed and elapsed > 0:
            prx, ptx = previous[name]
            drx = (rx - prx) % (1 << 32)   # Counter32 wraps
            dtx = (tx - ptx) % (1 << 32)
            states["traffic_%s_inKbps" % key] = round(drx * 8 / 1000.0 / elapsed, 1)
            states["traffic_%s_outKbps" % key] = round(dtx * 8 / 1000.0 / elapsed, 1)
    return states
