"""Compare two Graphite configuration blocks to find where a setting lives.

  python3 tools/graphite_snap.py UNIT NAME        save the current block as state/graphite-NAME.bin
  python3 tools/graphite_snap.py diff NAME1 NAME2  list the byte offsets that differ

Use it around a change made in AirPort Admin Utility (e.g. adding an access
control entry). Offsets are shown with the known field they fall in, if any.
Passwords are blank in read-back copies, so nothing secret is printed; for
unknown areas only offsets and hex are shown.
"""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "AirPort.indigoPlugin", "Contents", "Server Plugin"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import creds
from airport_legacy import LegacyBaseStation, SNMPTimeout
from airport_legacy.legacy import FIELDS

STATE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "state")


def field_at(offset):
    for key, off, rows, cols, kind, mask, secret in FIELDS:
        for base in (off if isinstance(off, tuple) else (off,)):
            if any(base + r * 16 <= offset < base + r * 16 + cols for r in range(rows)):
                return key + (" (secret)" if secret else "")
    return ""


args = sys.argv[1:]
if len(args) == 3 and args[0] == "diff":
    a = open(os.path.join(STATE, "graphite-%s.bin" % args[1]), "rb").read()
    b = open(os.path.join(STATE, "graphite-%s.bin" % args[2]), "rb").read()
    changed = [i for i in range(min(len(a), len(b))) if a[i] != b[i] and i < 17334]
    print("%d bytes differ" % len(changed))
    run = []
    for i in changed + [None]:
        if run and (i is None or i != run[-1] + 1):
            start, end = run[0], run[-1]
            label = field_at(start) or "unknown"
            secret = "secret" in label
            print("  0x%04X-0x%04X  %-24s %s -> %s" % (start, end, label,
                  "<hidden>" if secret else a[start:end + 1].hex(), "<hidden>" if secret else b[start:end + 1].hex()))
            run = []
        if i is not None:
            run.append(i)
elif len(args) == 2:
    host = creds.host(args[0])
    try:
        raw = LegacyBaseStation(host, creds.password_for(args[0], "Base station password: ")).read_config()
    except SNMPTimeout:
        sys.exit("no SNMP reply")
    os.makedirs(STATE, exist_ok=True)
    path = os.path.join(STATE, "graphite-%s.bin" % args[1])
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(raw)
    print("saved", path)
else:
    sys.exit(__doc__)
