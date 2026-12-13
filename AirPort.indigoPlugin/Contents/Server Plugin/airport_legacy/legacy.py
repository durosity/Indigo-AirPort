"""Original AirPort base stations (Graphite and Snow), administered over SNMPv1.

What's known about these units (from Jon Sevy's published reverse-engineering
of the AirPort Admin protocol; this is an independent implementation):

* The base station password is the SNMP community string.
* The configuration is a 17,408-byte block, read as 68 OCTET STRINGs of 256
  bytes from 1.3.6.1.4.1.762.2.2.1.1.<1..68>.  17,336 bytes are significant,
  the last two of which are a 16-bit little-endian byte-sum checksum.
* Fields are laid out in a 16-byte-wide grid: a field of R rows x C columns
  starting at offset O covers bytes O + r*16 + c.
* Associated wireless clients: count at 1.3.6.1.4.1.762.2.5.1.0, MAC of
  client n at 1.3.6.1.4.1.762.2.5.2.1.11.n.
* Discovery: a 116-byte UDP packet (first byte 0x01) to port 192; the reply
  carries MAC (0x24), IP (0x2C), name (0x30, 32 bytes), uptime (0x50) and a
  device description (0x54, 32 bytes).

Read-only for now. Writing a configuration requires re-sending all blocks
with checksums and makes the unit burn its flash and restart.
"""

import re
import socket

from .snmp import SNMPClient, SNMPError, SNMPErrorStatus, SNMPTimeout

ENTERPRISE = "1.3.6.1.4.1.762"
CONFIG_READ_OID = ENTERPRISE + ".2.2.1.1."
CLIENT_COUNT_OID = ENTERPRISE + ".2.5.1.0"
CLIENT_MAC_OID = ENTERPRISE + ".2.5.2.1.11."
CONFIG_BLOCKS = 68
BLOCK_SIZE = 256
CONFIG_SIGNIFICANT = 17336
DISCOVERY_PORT = 192

SYS_DESCR = "1.3.6.1.2.1.1.1.0"
SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
SYS_CONTACT = "1.3.6.1.2.1.1.4.0"
SYS_NAME = "1.3.6.1.2.1.1.5.0"
SYS_LOCATION = "1.3.6.1.2.1.1.6.0"


class LegacyError(Exception):
    pass


# ------------------------------------------------------------------ field table
# key, offset, rows, cols, kind, mask, secret
#   kind: str (NUL-padded text), uint (big-endian), le (little-endian),
#         ip (4 bytes), flag (bool from mask), byte (masked byte value), hex
FIELDS = [
    ("baseStationName",  0x4CC, 1, 64, "str", None, False),
    ("contact",          0x48C, 1, 64, "str", None, False),
    ("location",         0x50C, 1, 64, "str", None, False),
    ("networkName",      0x1C8, 16, 2, "str", None, False),
    ("channel",          0x178, 1, 1, "uint", None, False),
    ("closedNetwork",    0x168, 1, 1, "flag", 0x40, False),
    ("encryption",       0x158, 1, 1, "flag", 0x08, False),
    ("denyUnencrypted",  0x168, 1, 1, "flag", 0x80, False),
    ("rtsCts",           0x168, 1, 1, "flag", 0x20, False),
    ("rtsThreshold",     0x1A8, 1, 2, "le", None, False),
    ("distanceRate",     0x169, 1, 1, "byte", 0x0F, False),
    ("configuredIP",     0x46A, 1, 4, "ip", None, False),
    ("configuredRouter", 0x470, 1, 4, "ip", None, False),
    ("configuredMask",   0x474, 1, 4, "ip", None, False),
    ("dhcpClient",       0x117, 1, 1, "flag", 0x20, False),
    ("dhcpOnEthernet",   0x117, 1, 1, "flag", 0x40, False),
    ("bridging",         0x448, 1, 1, "flag", 0x01, False),
    ("accessControl",    0x448, 1, 1, "flag", 0x80, False),
    ("dhcpServer",       0x449, 1, 1, "flag", 0x80, False),
    ("nat",              0x449, 1, 1, "flag", 0x02, False),
    ("portMapping",      0x449, 1, 1, "flag", 0x04, False),
    ("wanInterface",     0x460, 1, 1, "uint", None, False),
    ("syslogHost",       0x478, 1, 4, "ip", None, False),
    ("trapHost",         0x47C, 1, 4, "ip", None, False),
    ("dhcpRangeStart",   0xCF2, 1, 4, "ip", None, False),
    ("dhcpRangeEnd",     0xCF6, 1, 4, "ip", None, False),
    ("domainName",       0xD0A, 1, 32, "str", None, False),
    ("portMapCount",     0xD62, 1, 2, "le", None, False),
    ("accessControlCount", 0xF87, 1, 2, "uint", None, False),
    ("microwaveRobustness", 0x158, 1, 1, "flag", 0x20, False),
    ("wepKeySelector",   0x169, 1, 1, "byte", 0xF0, False),
    ("syslogFacility",   0x440, 1, 1, "uint", None, False),
    ("watchdogReboot",   0x462, 1, 1, "flag", 0x01, False),
    ("defaultTTL",       0x46E, 1, 2, "le", None, False),
    ("dhcpLeaseTime",    0xD06, 1, 4, "uint", None, False),
    ("primaryDNS",       (0xCFA, 0xD00), 1, 2, "ip2", None, False),
    ("secondaryDNS",     (0xCFC, 0xD02), 1, 2, "ip2", None, False),
    ("dhcpClientId",     0x5B6, 1, 32, "str", None, False),
    ("modemTimeout",     0x17A, 1, 1, "uint", None, False),   # 10-second units (0x06 = 1 minute)
    # verified with AirPort Admin Utility on a Graphite (firmware 3.84), December 2026
    ("modemFlags",       0x17B, 1, 1, "uint", None, False),   # 0x08 automatically dial, 0x02 pulse dialing
    ("ethernetBridged",  0x117, 1, 1, "flag", 0x80, False),   # clear = Ethernet clients also share via NAT
    ("lanIP",            0xD2A, 1, 4, "ip", None, False),     # the base station's own address on its network
    ("lanMask",          0xD2E, 1, 4, "ip", None, False),
    ("pppoeIdle",        0x346, 1, 1, "uint", None, False),   # 10-second units, 0 = never
    ("pppoeFlags",       0x347, 1, 1, "uint", None, False),   # 0x40 always stay connected, 0x04 automatically connect
    ("aolConnection",    0x43AD, 1, 1, "uint", None, False),  # 1 = America Online
    ("v34Modem",         0x43AF, 1, 1, "uint", None, False),  # 1 = V.34 (adds +MS=11 to the modem string)
    ("storedChecksum",   0x43B6, 1, 2, "le", None, False),
    # secrets: decoded only for internal use, never returned by decode_config()
    ("readWriteCommunity", 0x096, 1, 16, "str", None, True),
    ("readCommunity",    0x076, 1, 16, "str", None, True),
    ("trapCommunity",    0x056, 1, 16, "str", None, True),
    ("encryptionKey1",   0x376, 1, 13, "hex", None, True),
    ("pppoeClientId",    0x3ED3, 1, 128, "str", None, True),
]

WAN_INTERFACES = {0: "Ethernet", 1: "PPPoE", 3: "modem"}


def connection_type(cfg):
    """A readable connection type from decoded fields (verified for every Admin Utility choice)."""
    wan, aol, v34 = cfg.get("wanInterface", 0), cfg.get("aolConnection", 0), cfg.get("v34Modem", 0)
    if wan == 0:
        return "Ethernet"
    if wan == 1:
        return "America Online (DSL)" if aol else "PPPoE"
    if wan == 3:
        return ("America Online (AOLnet, %s)" if aol else "Modem (%s)") % ("V.34" if v34 else "V.90")
    return "unknown (%s)" % wan


# Account settings shared by modem, PPPoE and AOL: length-prefixed strings in sequence from 0x3EAA:
# account name, password, one byte (1), three zero bytes, PPPoE service name. Read-only here.
ACCOUNT_BASE = 0x3EAA


def account_settings(raw):
    pos = ACCOUNT_BASE

    def pstr(p):
        n = raw[p]
        return raw[p + 1:p + 1 + n].decode("mac_roman", "replace"), p + 1 + n
    account, pos = pstr(pos)
    password, pos = pstr(pos)
    service = ""
    if raw[pos] == 1 and pos + 4 < len(raw):
        service, _ = pstr(pos + 4)
    return {"account": account, "passwordSet": bool(password), "service": service}


def modem_numbers(raw):
    """Main and alternate phone numbers from the modem area (2-byte columns of the 16-byte grid
    from 0x18A, read as one stream: two number lengths, the setup string's length and text, then
    the numbers as packed digits)."""
    stream = window(raw, 0x18A, 40, 2)
    n1, n2, slen = stream[0], stream[1], stream[2]
    digits = stream[3 + slen:].hex()
    return {"main": digits[:n1], "alternate": digits[n1 + (n1 % 2):n1 + (n1 % 2) + n2] if n2 else "",
            "setupString": stream[3:3 + slen].decode("ascii", "replace")}


# Port mappings (verified, one entry captured): six tables of 20 two-byte entries, entry i at
# base + 2*i: public address high/low halves, public port, private address high/low, private port.
# The count is portMapCount (0xD62, little-endian) and bit 0x04 of 0x449 turns port mapping on.
PM_TABLES = {"publicHi": 0xD72, "publicLo": 0xD9A, "publicPort": 0xDC2,
             "privateHi": 0xDEA, "privateLo": 0xE12, "privatePort": 0xE3A}
PM_MAX = 20


def port_mappings(raw):
    count = int.from_bytes(raw[0xD62:0xD64], "little")
    out = []
    for i in range(min(count, PM_MAX)):
        g = {k: int.from_bytes(raw[o + 2 * i:o + 2 * i + 2], "big") for k, o in PM_TABLES.items()}
        priv = socket.inet_ntoa(((g["privateHi"] << 16) | g["privateLo"]).to_bytes(4, "big"))
        out.append({"publicPort": g["publicPort"], "privateIP": priv, "privatePort": g["privatePort"]})
    return out


def set_port_mappings(buf, entries, public_ip):
    if len(entries) > PM_MAX:
        raise LegacyError("at most %d port mappings" % PM_MAX)
    pub = int.from_bytes(socket.inet_aton(public_ip or "0.0.0.0"), "big")
    for o in PM_TABLES.values():
        buf[o:o + 2 * PM_MAX] = bytes(2 * PM_MAX)
    for i, e in enumerate(entries):
        priv = int.from_bytes(socket.inet_aton(e["privateIP"]), "big")
        values = {"publicHi": pub >> 16, "publicLo": pub & 0xFFFF, "publicPort": int(e["publicPort"]),
                  "privateHi": priv >> 16, "privateLo": priv & 0xFFFF, "privatePort": int(e["privatePort"])}
        for k, v in values.items():
            if not 0 <= v <= 0xFFFF:
                raise LegacyError("port mapping %d: %s out of range" % (i + 1, k))
            buf[PM_TABLES[k] + 2 * i:PM_TABLES[k] + 2 * i + 2] = v.to_bytes(2, "big")
    buf[0xD62:0xD64] = len(entries).to_bytes(2, "little")
    if entries:
        buf[0x449] |= 0x04
    else:
        buf[0x449] &= ~0x04 & 0xFF


def window(raw, offset, rows, cols):
    if isinstance(offset, tuple):      # fields split across separate windows
        return b"".join(window(raw, o, rows, cols) for o in offset)
    return bytes(raw[offset + r * 16 + c] for r in range(rows) for c in range(cols))


def _decode(kind, data, mask):
    if kind == "str":
        return data.split(b"\x00", 1)[0].decode("mac_roman", "replace")
    if kind == "uint":
        return int.from_bytes(data, "big")
    if kind == "le":
        return int.from_bytes(data, "little")
    if kind in ("ip", "ip2"):
        return socket.inet_ntoa(data[:4])
    if kind == "flag":
        return bool(data[0] & mask)
    if kind == "byte":
        return data[0] & mask
    return data.hex()


def decode_config(raw, include_secrets=False):
    if len(raw) < CONFIG_SIGNIFICANT:
        raise LegacyError("configuration block too short (%d bytes)" % len(raw))
    out = {}
    for key, offset, rows, cols, kind, mask, secret in FIELDS:
        if secret and not include_secrets:
            continue
        out[key] = _decode(kind, window(raw, offset, rows, cols), mask)
    return out


def checksum(raw, length=CONFIG_SIGNIFICANT - 2):
    return sum(raw[:length]) & 0xFFFF


# ------------------------------------------------------------------ network

def discover(host="255.255.255.255", timeout=2.0):
    """Ask base stations on UDP 192 to identify themselves (no password)."""
    request = b"\x01" + bytes(115)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.settimeout(timeout)
    found = {}
    try:
        sock.sendto(request, (host, DISCOVERY_PORT))
        while True:
            try:
                data, (address, _) = sock.recvfrom(1024)
            except socket.timeout:
                break
            if len(data) < 0x74 or data[0] == 0x01 and data[1:] == bytes(len(data) - 1):
                continue
            found[address] = {
                "mac": ":".join("%02x" % b for b in data[0x24:0x2A]),
                "ip": socket.inet_ntoa(data[0x2C:0x30]),
                "name": data[0x30:0x50].split(b"\x00", 1)[0].decode("mac_roman", "replace"),
                "uptimeSeconds": int.from_bytes(data[0x50:0x54], "big") // 100,  # hundredths
                "description": data[0x54:0x74].split(b"\x00", 1)[0].decode("mac_roman", "replace"),
            }
    finally:
        sock.close()
    return found


class LegacyBaseStation:
    """Read access to a Graphite/Snow base station."""

    def __init__(self, host, password, timeout=3.0, retries=2):
        self.host = host
        self._snmp = SNMPClient(host, password, timeout=timeout, retries=retries)

    def __repr__(self):
        return "<LegacyBaseStation %s>" % self.host

    def system(self):
        values = dict(self._snmp.get(SYS_DESCR, SYS_UPTIME, SYS_CONTACT, SYS_NAME, SYS_LOCATION))
        text = lambda v: v.decode("mac_roman", "replace").rstrip("\x00") if isinstance(v, bytes) else (v or "")
        return {
            "description": text(values.get(SYS_DESCR)),
            "uptimeSeconds": int(values.get(SYS_UPTIME) or 0) // 100,
            "contact": text(values.get(SYS_CONTACT)),
            "name": text(values.get(SYS_NAME)),
            "location": text(values.get(SYS_LOCATION)),
        }

    def read_config(self):
        blocks = []
        for k in range(1, CONFIG_BLOCKS + 1):
            value = self._snmp.get_one(CONFIG_READ_OID + str(k))
            if not isinstance(value, bytes):
                raise LegacyError("block %d: unexpected value type" % k)
            blocks.append(value.ljust(BLOCK_SIZE, b"\x00")[:BLOCK_SIZE])
        return b"".join(blocks)

    def clients(self):
        try:
            count = int(self._snmp.get_one(CLIENT_COUNT_OID) or 0)
        except SNMPErrorStatus:
            return None
        macs = []
        for n in range(1, count + 1):
            try:
                value = self._snmp.get_one(CLIENT_MAC_OID + str(n))
            except SNMPErrorStatus:
                continue
            if isinstance(value, bytes) and len(value) >= 6:
                macs.append(":".join("%02x" % b for b in value[:6]))
        return macs

    def walk(self, prefix):
        return self._snmp.walk(prefix)


def read_states(station):
    """Flat states for the plugin (no secrets)."""
    s = {}
    system = station.system()
    s["description"] = system["description"]
    match = re.search(r"\bV(\d+(?:\.\d+)+)", system["description"])
    s["firmware"] = match.group(1) if match else ""
    s["uptimeSeconds"] = system["uptimeSeconds"]
    raw = station.read_config()
    cfg = decode_config(raw)
    s["name"] = cfg["baseStationName"] or system["name"]
    s["networkName"] = cfg["networkName"]
    s["channel"] = cfg["channel"]
    s["closedNetwork"] = cfg["closedNetwork"]
    s["encryption"] = cfg["encryption"]
    s["ipAddress"] = cfg["configuredIP"]
    s["router"] = cfg["configuredRouter"]
    s["subnetMask"] = cfg["configuredMask"]
    s["natEnabled"] = cfg["nat"]
    s["dhcpServerEnabled"] = cfg["dhcpServer"]
    s["bridging"] = cfg["bridging"]
    try:
        enabled, entries = access_list(raw)
        s["macAccessControl"] = enabled
        s["macAccessList"] = "; ".join("%s %s" % (d, m) for m, d in entries) or "none"
    except (IndexError, ValueError):
        pass
    s["wanInterface"] = WAN_INTERFACES.get(cfg["wanInterface"], "type %d" % cfg["wanInterface"])
    s["contact"] = cfg["contact"]
    s["location"] = cfg["location"]
    clients = station.clients()
    if clients is not None:
        s["clientCount"] = len(clients)
        s["clientList"] = ", ".join(sorted(clients))
    return s, raw


# ------------------------------------------------------------------ writing
# Facts from Sevy's configurator: blocks are written to .762.2.3.1.1.<k> (OCTET
# STRING, 256 bytes each); the configuration checksum (16-bit byte sum, little
# endian) sits at 17334; a second "transmission" checksum over the first 17336
# bytes follows the data in the last block; then writing the byte count (17336)
# as an INTEGER to .762.2.1.2.0 and .762.2.1.3.0 makes the unit burn the new
# configuration to flash and restart. The read-back copy has its SNMP
# communities blanked, so they are filled in again before writing (read/write
# community = the base station password; the others "public", as Apple's
# utility sets them).

CONFIG_WRITE_OID = ENTERPRISE + ".2.3.1.1."
WRITE_COUNT_OIDS = (ENTERPRISE + ".2.1.2.0", ENTERPRISE + ".2.1.3.0")
CHECKSUM_OFFSET = CONFIG_SIGNIFICANT - 2   # 17334

COMMUNITY_FIELDS = {"trap": (0x056, 16), "read": (0x076, 16), "readWrite": (0x096, 16),
                    "remainingCount": (0x0B6, 1), "remaining": (0x0B7, 16)}
WEP_KEYS = [(0x374, 0x376), (0x384, 0x386), (0x394, 0x396), (0x3A4, 0x3A6)]   # (size byte, key bytes)

_FIELD_INDEX = {f[0]: f for f in FIELDS}
WRITABLE = {"baseStationName", "contact", "location", "networkName", "channel", "closedNetwork",
            "denyUnencrypted", "rtsCts", "rtsThreshold", "distanceRate", "configuredIP",
            "configuredRouter", "configuredMask", "dhcpClient", "bridging", "dhcpServer", "nat",
            "syslogHost", "dhcpRangeStart", "dhcpRangeEnd", "domainName", "encryption",
            "microwaveRobustness", "wepKeySelector", "syslogFacility", "watchdogReboot", "defaultTTL",
            "dhcpLeaseTime", "primaryDNS", "secondaryDNS", "dhcpClientId", "trapHost", "modemTimeout",
            "ethernetBridged"}


def put_window(buf, offset, rows, cols, data):
    data = bytes(data).ljust(rows * cols, b"\x00")[:rows * cols]
    for i, b in enumerate(data):
        r, c = divmod(i, cols)
        buf[offset + r * 16 + c] = b


def encode_field(buf, key, value):
    _, offset, rows, cols, kind, mask, secret = _FIELD_INDEX[key]
    size = rows * cols
    if kind == "str":
        raw = str(value).encode("mac_roman", "replace")
        if len(raw) >= size:
            raise LegacyError("%s is too long (at most %d characters)" % (key, size - 1))
        put_window(buf, offset, rows, cols, raw)
    elif kind == "ip":
        put_window(buf, offset, rows, cols, socket.inet_aton(str(value)))
    elif kind == "ip2":
        packed = socket.inet_aton(str(value))
        put_window(buf, offset[0], rows, cols, packed[:2])
        put_window(buf, offset[1], rows, cols, packed[2:])
    elif kind in ("uint", "le"):
        put_window(buf, offset, rows, cols, int(value).to_bytes(size, "big" if kind == "uint" else "little"))
    elif kind == "flag":
        current = buf[offset]
        buf[offset] = (current | mask) if value else (current & ~mask & 0xFF)
    elif kind == "byte":
        buf[offset] = (buf[offset] & ~mask & 0xFF) | (int(value) & mask)
    else:
        raise LegacyError("%s cannot be written" % key)


def set_wep_key(buf, index, key_hex):
    """index 0-3; key as 10 (40-bit) or 26 (128-bit) hex digits; '' clears it."""
    size_at, key_at = WEP_KEYS[index]
    key = bytes.fromhex(key_hex) if key_hex else b""
    if len(key) not in (0, 5, 13):
        raise LegacyError("a WEP key is 10 or 26 hex digits")
    buf[size_at] = len(key)
    for i in range(13):
        buf[key_at + i] = key[i] if i < len(key) else 0


# Access control list (verified with AirPort Admin Utility on a Graphite, firmware 3.84): the
# entry count is accessControlCount (0xF87, 2 bytes), MAC addresses are 6-byte slots from 0xF8A,
# descriptions 20-byte slots from 0x1CC8, entries sorted by MAC address, and bit 0x80 of the byte
# at 0x448 turns access control on. Kept to a modest number of entries here.
ACL_FLAG_OFFSET, ACL_FLAG_BIT = 0x448, 0x80
ACL_COUNT_OFFSET, ACL_MAC_BASE, ACL_DESC_BASE = 0xF87, 0xF8A, 0x1CC8
ACL_MAC_SIZE, ACL_DESC_SIZE, ACL_MAX = 6, 20, 50


def access_list(raw):
    """(enabled, [(mac, description), ...]) from a configuration block."""
    count = int.from_bytes(raw[ACL_COUNT_OFFSET:ACL_COUNT_OFFSET + 2], "big")
    out = []
    for i in range(min(count, ACL_MAX)):
        mac = raw[ACL_MAC_BASE + i * ACL_MAC_SIZE:ACL_MAC_BASE + (i + 1) * ACL_MAC_SIZE]
        desc = raw[ACL_DESC_BASE + i * ACL_DESC_SIZE:ACL_DESC_BASE + (i + 1) * ACL_DESC_SIZE]
        out.append((":".join("%02x" % b for b in mac), desc.split(b"\0", 1)[0].decode("mac_roman", "replace")))
    return bool(raw[ACL_FLAG_OFFSET] & ACL_FLAG_BIT), out


def set_access_list(buf, entries, enabled):
    """Write the list (sorted by MAC, as AirPort Admin Utility does) and the on/off bit into buf."""
    if len(entries) > ACL_MAX:
        raise LegacyError("at most %d access control entries" % ACL_MAX)
    old = int.from_bytes(buf[ACL_COUNT_OFFSET:ACL_COUNT_OFFSET + 2], "big")
    for i in range(min(max(old, len(entries)), ACL_MAX)):
        buf[ACL_MAC_BASE + i * ACL_MAC_SIZE:ACL_MAC_BASE + (i + 1) * ACL_MAC_SIZE] = bytes(ACL_MAC_SIZE)
        buf[ACL_DESC_BASE + i * ACL_DESC_SIZE:ACL_DESC_BASE + (i + 1) * ACL_DESC_SIZE] = bytes(ACL_DESC_SIZE)
    for i, (mac, desc) in enumerate(sorted(entries, key=lambda e: e[0].lower())):
        buf[ACL_MAC_BASE + i * ACL_MAC_SIZE:ACL_MAC_BASE + (i + 1) * ACL_MAC_SIZE] = bytes.fromhex(mac.replace(":", "").replace("-", ""))
        d = (desc or "").encode("mac_roman", "replace")[:ACL_DESC_SIZE - 1]
        buf[ACL_DESC_BASE + i * ACL_DESC_SIZE:ACL_DESC_BASE + i * ACL_DESC_SIZE + len(d)] = d
    buf[ACL_COUNT_OFFSET:ACL_COUNT_OFFSET + 2] = len(entries).to_bytes(2, "big")
    if enabled:
        buf[ACL_FLAG_OFFSET] |= ACL_FLAG_BIT
    else:
        buf[ACL_FLAG_OFFSET] &= ~ACL_FLAG_BIT & 0xFF


def build_write_block(read_copy, password, changes, wep_keys=None, acl=None, port_maps=None):
    """Return the 68 x 256-byte block to send, with communities, edits and both checksums."""
    if len(read_copy) < CONFIG_SIGNIFICANT:
        raise LegacyError("configuration block too short")
    for key in changes:
        if key not in WRITABLE:
            raise LegacyError("%s is not a writable setting" % key)
    buf = bytearray(read_copy[:CONFIG_BLOCKS * BLOCK_SIZE].ljust(CONFIG_BLOCKS * BLOCK_SIZE, b"\x00"))
    pw = (password or "").encode("mac_roman")
    if not pw or len(pw) > 15:
        raise LegacyError("the base station password must be 1 to 15 characters")
    for name, value in (("readWrite", pw), ("read", b"public"), ("trap", b"public"), ("remaining", b"public")):
        off, size = COMMUNITY_FIELDS[name]
        put_window(buf, off, 1, size, value)
    buf[COMMUNITY_FIELDS["remainingCount"][0]] = 6
    for key, value in changes.items():
        encode_field(buf, key, value)
    for index, key_hex in (wep_keys or {}).items():
        set_wep_key(buf, int(index), key_hex)
    if acl is not None:
        set_access_list(buf, acl[1], acl[0])
    if port_maps is not None:
        set_port_mappings(buf, port_maps[1], port_maps[0])
    cs = checksum(buf, CHECKSUM_OFFSET)
    buf[CHECKSUM_OFFSET], buf[CHECKSUM_OFFSET + 1] = cs & 0xFF, cs >> 8
    # Sevy's transmission: data up to 17336, transmission checksum, zeros after
    for i in range(CONFIG_SIGNIFICANT, len(buf)):
        buf[i] = 0
    tx = checksum(buf, CONFIG_SIGNIFICANT)
    buf[CONFIG_SIGNIFICANT], buf[CONFIG_SIGNIFICANT + 1] = tx & 0xFF, tx >> 8
    return bytes(buf)


def write_config(station, block):
    """Send a block built by build_write_block(); the unit then burns it and restarts."""
    snmp = station._snmp
    for k in range(1, CONFIG_BLOCKS + 1):
        snmp.set(CONFIG_WRITE_OID + str(k), block[(k - 1) * BLOCK_SIZE:k * BLOCK_SIZE])
    for oid in WRITE_COUNT_OIDS:
        try:
            snmp.set(oid, CONFIG_SIGNIFICANT)
        except SNMPTimeout:
            pass   # the unit may already be restarting


# ------------------------------------------------------------------ configuration files
# AirPort Admin Utility's exported configuration for the Graphite is the raw block: the first
# 17,336 bytes (header "\xe9\xb5C\0\r\0Copyright 1991 thru 2000 by Doug Karl and The Ohio State
# University."), with the read community ("public") filled in and the read/write community (the
# admin password) left blank, exactly as an SNMP read except for those bytes (verified, 3.84).
FILE_SIZE = CONFIG_SIGNIFICANT
FILE_MAGIC = b"\xe9\xb5"
_COMPARE_SKIP = {"storedChecksum"}


def export_file(raw):
    """A configuration file in AirPort Admin Utility's format from a block read over SNMP."""
    buf = bytearray(raw[:FILE_SIZE])
    for name in ("readWrite", "read", "trap", "remaining"):
        off, size = COMMUNITY_FIELDS[name]
        put_window(buf, off, 1, size, b"")
    # the file's checksum covers the block with the communities blank (as in AirPort Admin Utility's files)
    cs = checksum(buf, CHECKSUM_OFFSET)
    buf[CHECKSUM_OFFSET], buf[CHECKSUM_OFFSET + 1] = cs & 0xFF, cs >> 8
    off, size = COMMUNITY_FIELDS["read"]
    put_window(buf, off, 1, size, b"public")
    return bytes(buf)


def load_file(data):
    """Check and return a Graphite configuration file (raises LegacyError if it isn't one)."""
    if len(data) != FILE_SIZE or not data.startswith(FILE_MAGIC) or b"Doug Karl" not in data[:80]:
        raise LegacyError("not an AirPort Base Station (Graphite) configuration file")
    return bytes(data)


def compare_file(current, data):
    """[(setting, now, in the file)] for everything that would change, secrets left out."""
    a, b = decode_config(current), decode_config(data)
    out = [(k, a.get(k), b.get(k)) for k in b if k not in _COMPARE_SKIP and a.get(k) != b.get(k)]
    if access_list(current) != access_list(data):
        out.append(("accessControlList", "%d entries" % len(access_list(current)[1]), "%d entries" % len(access_list(data)[1])))
    if port_mappings(current) != port_mappings(data):
        out.append(("portMappings", "%d mappings" % len(port_mappings(current)), "%d mappings" % len(port_mappings(data))))
    for i in range(len(WEP_KEYS)):
        size_at, key_at = WEP_KEYS[i]
        if current[size_at] != data[size_at] or current[key_at:key_at + 13] != data[key_at:key_at + 13]:
            out.append(("wepKey%d" % (i + 1), "(hidden)", "(from the file, hidden)"))
    return out


def file_write_block(data, password):
    """The block to send to apply a configuration file: the file's settings, this unit's password."""
    return build_write_block(load_file(data) + bytes(CONFIG_BLOCKS * BLOCK_SIZE - FILE_SIZE), password, {})
