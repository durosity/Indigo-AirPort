"""Run on the MacIPRpi: read the Graphite's configuration block and save it. Password from stdin."""
import sys
sys.path.insert(0, "/tmp/airport-snap")
from airport_legacy.legacy import LegacyBaseStation

host, out = sys.argv[1], sys.argv[2]
password = sys.stdin.readline().rstrip("\n")
raw = LegacyBaseStation(host, password).read_config()
open(out, "wb").write(raw)
print("saved %d bytes from %s" % (len(raw), host))
