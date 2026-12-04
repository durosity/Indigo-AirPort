"""Timed Access Control (tACL) helpers for 802.11n/ac units.

Format captured from AirPort Utility on a TimeCapsule6,113: a CFB0 dict with an
`entries` list. AirPort Utility always keeps a catch-all first entry for
00:00:00:00:00:00 ("Unlimited", "t=0-0", expiryTime 2^64-1). Each other entry is
{macAddress, description, wirelessAccessTimes}. "Every day 09:00-17:00" is stored
as "t=9-17". Other day patterns are not mapped yet, so only every-day windows
(whole hours) are written here.
"""

from . import cflbinary
from .cflbinary import SizedInt

CATCH_ALL = "00:00:00:00:00:00"


def default_entry():
    return {"description": "Unlimited", "expiryTime": SizedInt((1 << 64) - 1, 8),
            "macAddress": CATCH_ALL, "wirelessAccessTimes": ["t=0-0"]}


def parse(raw):
    if not raw:
        return {"entries": []}
    value = cflbinary.parse(raw)
    if not isinstance(value, dict):
        raise ValueError("unexpected timed access format")
    value.setdefault("entries", [])
    return value


def normalise_mac(mac):
    mac = mac.strip().lower().replace("-", ":")
    parts = mac.split(":")
    if len(parts) != 6 or not all(len(p) == 2 and all(c in "0123456789abcdef" for c in p) for p in parts):
        raise ValueError("not a MAC address: %s" % mac)
    return mac


def window(start_hour, end_hour):
    start_hour, end_hour = int(start_hour), int(end_hour)
    if not (0 <= start_hour <= 23 and 0 <= end_hour <= 24):
        raise ValueError("hours must be 0-23 (start) and 0-24 (end)")
    return "t=%d-%d" % (start_hour, end_hour)


def set_entry(value, mac, description, times):
    """Add or replace the entry for mac; returns the new value (catch-all kept first)."""
    mac = normalise_mac(mac)
    entries = [e for e in value.get("entries", []) if isinstance(e, dict)]
    if not any(e.get("macAddress") == CATCH_ALL for e in entries):
        entries.insert(0, default_entry())
    entries = [e for e in entries if str(e.get("macAddress", "")).lower() != mac]
    entries.append({"description": description or mac, "macAddress": mac, "wirelessAccessTimes": list(times)})
    value = dict(value)
    value["entries"] = entries
    return value


def remove_entry(value, mac):
    mac = normalise_mac(mac)
    value = dict(value)
    before = len(value.get("entries", []))
    value["entries"] = [e for e in value.get("entries", []) if str(e.get("macAddress", "")).lower() != mac]
    return value, len(value["entries"]) != before
