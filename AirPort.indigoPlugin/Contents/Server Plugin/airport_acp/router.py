"""Router settings for 802.11n/ac units (verified on an AirPort Express 802.11n, A1264, 7.6.9).

Router mode:   bridge = raNA 0, raDS 0, raWB 1;  DHCP and NAT = raNA 1, raDS 1, raWB 0
DHCP:          dhBg / dhEn range (IPv4), dhLe lease (seconds), laIP the base station's LAN address
Reservations:  DRes = {"dhcpReservations": [{description, ipv4Address, macAddress, type: 2}]}
Port mapping:  fire = {"firewallEnabled": False, "entries": [{entryEnabled, description, tcpPublicPorts,
               tcpPrivatePorts, udpPublicPorts, udpPrivatePorts, hosts: [ip], serviceType, serviceName,
               advertiseService}]}
NAT-PMP:       naFl (1 on, 0 off);  default host (DMZ): nDMZ (IPv4, absent = none)
Setup over WAN: waNM = "disable setup over WAN" (False = allowed); only meaningful in router mode.
               Applies without a restart: with it off, a router-mode unit ignores admin connections
               from its WAN side (verified).
Writing one property per session and restarting applies them (bridge <- router verified).
"""

import ipaddress
import re

from . import cflbinary

# Internet connection (verified on the A1264, 7.8.1, against AirPort Utility):
# waCV 0x8300 = DHCP, 0x8900 = PPPoE; peUN account, pePW password (secret);
# peSC 0 + peAC 1 = Automatic, peSC 0 + peAC 0 = Manual, peSC 1 (or absent) = Always On;
# peID = disconnect if idle, in seconds (0 = never; only for Automatic and Manual).
# PPPoE needs router mode (DHCP and NAT); without a PPPoE server the unit shows 0.0.0.1.
WAN_DHCP, WAN_PPPOE = 0x8300, 0x8900
# Static (verified, A1264): waCV 0x8400, waIP / waSM / waRA, DNS servers waD1-waD3, domain waDN
WAN_STATIC = 0x8400
PPPOE_MODES = {"alwayson": (b"\x01", b"\x01"), "automatic": (b"\x00", b"\x01"), "manual": (b"\x00", b"\x00")}

MODES = {"bridge": {"raNA": b"\x00", "raDS": b"\x00", "raWB": b"\x01"},
         "dhcpnat": {"raNA": b"\x01", "raDS": b"\x01", "raWB": b"\x00"}}


def mode_of(states_raw):
    nat = states_raw.get("raNA") not in (None, b"\x00")
    dhcp = states_raw.get("raDS") not in (None, b"\x00")
    return "DHCP and NAT" if nat and dhcp else ("bridge" if not nat and not dhcp else "DHCP only" if dhcp else "NAT only")


def ip_bytes(text):
    return ipaddress.IPv4Address(text.strip()).packed


def dhcp_range(start, end, lease_seconds):
    """Values for a DHCP range in one /24; the base station takes .1 of that network."""
    a, b = ipaddress.IPv4Address(start.strip()), ipaddress.IPv4Address(end.strip())
    net = ipaddress.IPv4Network("%s/24" % a, strict=False)
    if b not in net or int(b) < int(a) or str(a).endswith(".1") or str(a).endswith(".0"):
        raise ValueError("the range must be within one x.x.x.0/24 network, from .2 upwards")
    if not 60 <= int(lease_seconds) <= 31536000:
        raise ValueError("lease time must be between a minute and a year")
    return {"dhBg": a.packed, "dhEn": b.packed, "dhLe": int(lease_seconds).to_bytes(4, "big"),
            "laIP": (net.network_address + 1).packed}


def _mac(text):
    mac = text.strip().lower().replace("-", ":")
    if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
        raise ValueError("not a MAC address: %s" % text)
    return mac.upper()


def reservations(raw):
    value = cflbinary.parse(raw) if raw else {}
    return list(value.get("dhcpReservations", []))


def set_reservation(raw, mac, ip, description=""):
    mac = _mac(mac); ipaddress.IPv4Address(ip.strip())
    items = [r for r in reservations(raw) if str(r.get("macAddress", "")).upper() != mac]
    items.append({"description": description or mac, "ipv4Address": ip.strip(), "macAddress": mac, "type": 2})
    return cflbinary.compose({"dhcpReservations": items})


def remove_reservation(raw, mac):
    mac = _mac(mac)
    items = reservations(raw)
    kept = [r for r in items if str(r.get("macAddress", "")).upper() != mac]
    return cflbinary.compose({"dhcpReservations": kept}), len(kept) != len(items)


def port_mappings(raw):
    value = cflbinary.parse(raw) if raw else {}
    return value, list(value.get("entries", []))


def _ports(text):
    text = (text or "").strip()
    if text and not re.fullmatch(r"\d+(-\d+)?(,\s*\d+(-\d+)?)*", text):
        raise ValueError("ports must be numbers, ranges or lists, e.g. 80 or 8000-8010")
    return text


def set_port_mapping(raw, description, host, tcp_public="", tcp_private="", udp_public="", udp_private=""):
    ipaddress.IPv4Address(host.strip())
    if not (tcp_public or udp_public):
        raise ValueError("enter a public TCP or UDP port")
    value, entries = port_mappings(raw)
    description = description.strip() or (tcp_public or udp_public)
    entries = [e for e in entries if e.get("description") != description]
    entries.append({"entryEnabled": True, "tcpPublicPorts": _ports(tcp_public), "description": description,
                    "serviceType": "", "udpPrivatePorts": _ports(udp_private or udp_public), "advertiseService": False,
                    "serviceName": "", "tcpPrivatePorts": _ports(tcp_private or tcp_public),
                    "udpPublicPorts": _ports(udp_public), "hosts": [host.strip()]})
    value.setdefault("firewallEnabled", False)
    value["entries"] = entries
    return cflbinary.compose(value)


def remove_port_mapping(raw, description):
    value, entries = port_mappings(raw)
    kept = [e for e in entries if e.get("description") != description.strip()]
    value["entries"] = kept
    return cflbinary.compose(value), len(kept) != len(entries)
