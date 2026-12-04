"""Find which property codes a setting lives in: capture before and after
changing it in AirPort Utility, then compare.

  python3 tools/capture.py HOST NAME          save every readable property
  python3 tools/capture.py diff NAME1 NAME2    list the codes that changed

Captures include secrets (they have to, to find password settings), so they
are saved to state/ with permissions only your user can read, and the diff
never prints values that look like text: for those it shows only the length.
Use --show to print the decoded values of the changed, non-secret codes.
"""
import getpass, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "AirPort.indigoPlugin", "Contents", "Server Plugin"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import creds
from airport_acp import ACPClient, ACPError, AuthenticationError, PropertyError, PROPERTIES, AUTH_AUTO, decode
from airport_acp.redact import SECRET_TOP_LEVEL, redact

# Values that change on their own (uptime, clock, logs, sensors, routes)
LIVE = {"syUT", "time", "logm", "CLTM", "sySI", "rteI", "tmpC", "raSL", "raSR", "ctim", "DynS", "waDI", "sySt"}

STATE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "state")


def path_for(name):
    return os.path.join(STATE, "capture-%s.json" % name)


def capture(host, name):
    codes = set(PROPERTIES)
    extra = os.path.expanduser("~/acp-test/props.txt")
    if os.path.exists(extra):
        codes.update(c for c in open(extra).read().split("\n") if len(c) == 4)
    codes = sorted(codes - {"syPW"})
    found = {}
    password = creds.password_for(host)
    host = creds.host(host)
    with ACPClient(host, password, auth=AUTH_AUTO) as client:
        for i in range(0, len(codes), 25):
            for code, value in client.get_raw(codes[i:i + 25], include_secret=True).items():
                if isinstance(value, bytes):
                    found[code] = value.hex()
    os.makedirs(STATE, exist_ok=True)
    fd = os.open(path_for(name), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump({"host": host, "properties": found}, fh)
    print("saved %d properties to %s" % (len(found), path_for(name)))


def looks_like_text(raw):
    return len(raw) >= 3 and all(32 <= b < 127 for b in raw.rstrip(b"\x00"))


def describe(code, raw, show):
    if code in SECRET_TOP_LEVEL or looks_like_text(raw):
        return "<%d bytes of text%s>" % (len(raw), ", secret" if code in SECRET_TOP_LEVEL else "")
    if not show:
        return raw.hex() if len(raw) <= 8 else "<%d bytes>" % len(raw)
    return str(redact(code, decode(code, raw)))[:160]


def diff(a, b, show):
    before = json.load(open(path_for(a)))["properties"]
    after = json.load(open(path_for(b)))["properties"]
    changed = sorted(c for c in set(before) | set(after) if before.get(c) != after.get(c))
    live = [c for c in changed if c in LIVE] if "--all" not in sys.argv else []
    changed = [c for c in changed if c not in live]
    print("%d codes changed between %s and %s%s" % (len(changed), a, b,
          " (ignoring live values: %s; --all to include)" % " ".join(live) if live else ""))
    if "syUT" in live and before.get("syUT") and after.get("syUT"):
        restarted = int(after["syUT"], 16) < int(before["syUT"], 16)
        print("  the base station %s between the two captures" % ("restarted" if restarted else "did NOT restart"))
    for code in changed:
        old = bytes.fromhex(before[code]) if code in before else None
        new = bytes.fromhex(after[code]) if code in after else None
        label = PROPERTIES.get(code, ("", ""))[1]
        print("  %s  %-28s %s -> %s" % (code, label[:28],
              "(absent)" if old is None else describe(code, old, show),
              "(absent)" if new is None else describe(code, new, show)))


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    try:
        if len(args) == 3 and args[0] == "diff":
            diff(args[1], args[2], "--show" in sys.argv)
        elif len(args) == 2:
            capture(args[0], args[1])
        else:
            sys.exit(__doc__)
    except AuthenticationError as err:
        sys.exit("login failed: %s" % err)
    except (ACPError, OSError) as err:
        sys.exit("error: %s" % err)
