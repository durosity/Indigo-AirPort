"""Base station time zone (timz) and related settings.

timz is a CFB0 dictionary {zoneVersion, zoneName, zoneFile}: the tz database version, the zone
name (e.g. "Europe/London") and the zone's compiled TZif rules. AirPort Utility sends the rules
itself, so the unit doesn't need its own database; we build the same from the system's
/usr/share/zoneinfo (macOS and most Linux systems, including Docker images with tzdata).
Verified on an AirPort Express 802.11n (A1264, 7.6.9).

Related (verified the same way):
  ntSV  NTP server; blank = "set time automatically" off
  snCS  SNMP community (absent = the default "public")
  slvl  syslog level 0-7
  SUEn  check for firmware updates (bool); SUFq  how often, in seconds (604800 weekly, 2592000 monthly)
"""

import os

from . import cflbinary

ZONEINFO = os.environ.get("AIRPORT_ZONEINFO", "/usr/share/zoneinfo")


def zone_version():
    for name in ("+VERSION", "tzdata.zi"):
        path = os.path.join(ZONEINFO, name)
        try:
            with open(path) as fh:
                first = fh.readline().strip()
            return first.replace("# version ", "") if first else "unknown"
        except OSError:
            continue
    return "unknown"


def zone_names():
    """Zone names available on this system, e.g. 'Europe/London'."""
    names = []
    for region in ("Africa", "America", "Antarctica", "Asia", "Atlantic", "Australia", "Europe", "Indian", "Pacific"):
        base = os.path.join(ZONEINFO, region)
        for root, _, files in os.walk(base):
            for f in files:
                names.append(os.path.relpath(os.path.join(root, f), ZONEINFO))
    return sorted(names + ["UTC"])


def build(zone):
    """The timz value for a zone name, ready to write."""
    zone = zone.strip()
    path = os.path.normpath(os.path.join(ZONEINFO, zone))
    if not path.startswith(os.path.normpath(ZONEINFO) + os.sep) or not os.path.isfile(path):
        raise ValueError("unknown time zone: %s" % zone)
    with open(path, "rb") as fh:
        rules = fh.read()
    if not rules.startswith(b"TZif"):
        raise ValueError("%s is not a time zone file" % zone)
    return cflbinary.compose({"zoneVersion": zone_version(), "zoneName": zone, "zoneFile": rules})


FIRMWARE_CHECK = {"daily": 86400, "weekly": 604800, "monthly": 2592000}
