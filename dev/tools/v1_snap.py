"""Snapshot / diff for ACP v1 units (Snow, 802.11g Express and Extreme).

  python3 tools/v1_snap.py UNIT NAME          save every readable property (secrets included, 0600)
  python3 tools/v1_snap.py diff NAME1 NAME2    list what changed (text values shown as length only)

UNIT can be "UNIT@HOST" to use UNIT's password at another address.
"""
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "AirPort.indigoPlugin", "Contents", "Server Plugin"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import creds
from airport_acp.v1 import ACPv1Client, TAGS

STATE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "state")
LIVE = {"syUT", "time", "logm", "raSL", "tmpC", "CLTM", "DynS"}


def path_for(name):
    return os.path.join(STATE, "v1snap-%s.json" % name)


def snap(target, name):
    c = ACPv1Client(creds.host(target), creds.password_for(target), timeout=8)
    codes = sorted({l.strip() for l in open(os.path.expanduser("~/acp-test/props.txt")) if len(l.strip()) == 4} | set(TAGS))
    found = {}
    for i in range(0, len(codes), 20):
        chunk = codes[i:i + 20]
        try:
            vals = c.get_raw(chunk, include_secret=True)
        except Exception:
            vals = {}
            for code in chunk:
                try:
                    vals.update(c.get_raw([code], include_secret=True))
                except Exception:
                    pass
        for k, v in vals.items():
            if isinstance(v, bytes):
                found[k] = v.hex()
    os.makedirs(STATE, exist_ok=True)
    fd = os.open(path_for(name), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(found, fh)
    print("saved %d properties to %s" % (len(found), path_for(name)))


def diff(a, b):
    before, after = json.load(open(path_for(a))), json.load(open(path_for(b)))
    changed = sorted(c for c in set(before) | set(after) if before.get(c) != after.get(c) and c not in LIVE)
    print("%d codes changed (live values ignored)" % len(changed))
    for c in changed:
        def show(h):
            if h is None:
                return "(absent)"
            raw = bytes.fromhex(h)
            if c in ("syPW", "raCr", "raWE") or (len(raw) > 3 and all(32 <= x < 127 for x in raw.rstrip(b"\0"))):
                return "<%d bytes of text>" % len(raw)
            return raw.hex() if len(raw) <= 48 else "<%d bytes> %s..." % (len(raw), raw[:48].hex())
        print("  %s  %s -> %s" % (c, show(before.get(c)), show(after.get(c))))


args = sys.argv[1:]
if len(args) == 3 and args[0] == "diff":
    diff(args[1], args[2])
elif len(args) == 2:
    snap(args[0], args[1])
else:
    sys.exit(__doc__)
