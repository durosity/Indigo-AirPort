"""Change settings on an AirPort Graphite (SNMP) by rewriting its configuration block.

  python3 tools/graphite_write.py UNIT --set contact="Indigo test" [--set channel=6 ...] [--dry-run]
  python3 tools/graphite_write.py UNIT --restore state/legacy-HOST-YYYYmmdd-HHMMSS.bin

Steps: read the block and save it (0600, contains nothing secret: the unit blanks
its passwords on read), build the new block (communities filled in, edits, both
checksums), show the decoded differences, write all 68 chunks and trigger the
save-and-restart, wait for the unit to come back, then read it again and check
every requested setting took and nothing else changed.
"""
import os, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "AirPort.indigoPlugin", "Contents", "Server Plugin"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import creds
from airport_legacy import LegacyBaseStation, SNMPError, SNMPTimeout, decode_config
from airport_legacy.legacy import build_write_block, write_config, WRITABLE, _FIELD_INDEX, LegacyError

args = sys.argv[1:]
if not args:
    sys.exit(__doc__)
target = args[0]
host = creds.host(target)
password = creds.password_for(target, "Base station password: ")
changes, restore, dry, wep = {}, None, "--dry-run" in args, {}
i = 1
while i < len(args):
    if args[i] == "--set":
        key, _, value = args[i + 1].partition("=")
        kind = _FIELD_INDEX.get(key, (None,) * 5)[4]
        if kind in ("uint", "le", "byte"):
            value = int(value)
        elif kind == "flag":
            value = value.lower() in ("1", "true", "yes", "on")
        changes[key] = value
        i += 2
    elif args[i] == "--wep":
        index, _, key_hex = args[i + 1].partition("=")
        wep[int(index)] = key_hex
        i += 2
    elif args[i] == "--restore":
        restore = args[i + 1]
        i += 2
    else:
        i += 1
if not changes and not restore and not wep:
    sys.exit("nothing to change. Writable settings: " + ", ".join(sorted(WRITABLE)))

STATE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "state")
station = LegacyBaseStation(host, password)
try:
    before_raw = station.read_config()
except SNMPTimeout:
    sys.exit("no SNMP reply (wrong password or unit offline)")
os.makedirs(STATE, exist_ok=True)
backup = os.path.join(STATE, "legacy-%s-%s.bin" % (host, time.strftime("%Y%m%d-%H%M%S")))
fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "wb") as fh:
    fh.write(before_raw)
print("backup of the current block:", backup)

source = open(restore, "rb").read() if restore else before_raw
block = build_write_block(source, password, changes, wep_keys=wep)
before, planned = decode_config(before_raw), decode_config(block)
diff = {k: (before[k], planned[k]) for k in before if k != "storedChecksum" and before[k] != planned[k]}
print("settings that will change:")
for k, (a, b) in diff.items():
    print("   %-18s %r -> %r" % (k, a, b))
if wep:
    print("   WEP key slot(s) %s set (values not shown)" % ", ".join(str(k + 1) for k in wep))
if not diff and not wep:
    print("   (none: the requested values are already set)")
    if not restore:
        sys.exit(0)
if dry:
    sys.exit("dry run: nothing written")

start = time.time()
write_config(station, block)
print("written; waiting for the base station to save and restart...")
time.sleep(20)
after_raw = None
while time.time() - start < 240:
    try:
        uptime = station.system()["uptimeSeconds"]
        after_raw = station.read_config()
        break
    except (SNMPError, OSError):
        time.sleep(5)
if after_raw is None:
    sys.exit("the unit has not come back after 4 minutes; restore with --restore %s (or reset it)" % backup)
after = decode_config(after_raw)
print("back after %.0fs (uptime %ss)" % (time.time() - start, uptime))
problems = []
for key, value in changes.items():
    if after.get(key) != planned.get(key):
        problems.append("%s is %r, expected %r" % (key, after.get(key), planned.get(key)))
unexpected = [k for k in after if k not in changes and k != "storedChecksum" and after[k] != planned[k]]
if unexpected:
    problems.append("also changed: " + ", ".join("%s %r -> %r" % (k, planned[k], after[k]) for k in unexpected))
print("RESULT:", "all requested settings applied, nothing else changed" if not problems else "; ".join(problems))
