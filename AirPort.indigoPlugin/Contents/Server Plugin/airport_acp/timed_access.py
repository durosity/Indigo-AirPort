"""Timed Access Control (tACL) helpers for 802.11n/ac units.

Format captured from AirPort Utility on a TimeCapsule6,113: a CFB0 dict with an
`entries` list. AirPort Utility always keeps a catch-all first entry for
00:00:00:00:00:00 ("Unlimited", "t=0-0", expiryTime 2^64-1). Each other entry is
{macAddress, description, wirelessAccessTimes}. "Every day 09:00-17:00" is stored
as "t=9-17"; a range limited to certain days carries a 7-character day mask first:
Saturday 10:00-12:00 is "days=-----s-;t=10-12" (positions Monday..Sunday, letter =
included, "-" = excluded; confirmed for Saturday). Times are whole hours.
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


DAY_LETTERS = "mtwtfss"   # Monday..Sunday


def day_mask(days):
    """days: iterable of 0 (Monday) .. 6 (Sunday) -> 'mtwtf--' style mask."""
    chosen = set(int(d) for d in days)
    if not chosen:
        raise ValueError("choose at least one day")
    return "".join(DAY_LETTERS[i] if i in chosen else "-" for i in range(7))


def time_range(start_hour, end_hour, days=None):
    """One wirelessAccessTimes string; days None or all seven = every day."""
    rng = window(start_hour, end_hour)
    if days is None or len(set(days)) == 7:
        return rng
    return "days=%s;%s" % (day_mask(days), rng)


def set_entry(value, mac, description, times, add=False):
    """Add or replace the entry for mac; returns the new value (catch-all kept first)."""
    mac = normalise_mac(mac)
    entries = [e for e in value.get("entries", []) if isinstance(e, dict)]
    if not any(e.get("macAddress") == CATCH_ALL for e in entries):
        entries.insert(0, default_entry())
    existing = next((e for e in entries if str(e.get("macAddress", "")).lower() == mac), None)
    if add and existing:
        times = list(existing.get("wirelessAccessTimes", [])) + [t for t in times if t not in existing.get("wirelessAccessTimes", [])]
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
