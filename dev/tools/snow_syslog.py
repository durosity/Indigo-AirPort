"""Snow syslog test: write slCl = this Mac, restart, listen on UDP 514 for 120 s. Run in the background."""
import sys, socket, select, time, tempfile
sys.path.insert(0, "/Users/Mike/Indigo-AirPort/dev/tools"); import creds
sys.path.insert(0, "/Users/Mike/Indigo-AirPort/AirPort.indigoPlugin/Contents/Server Plugin")
from airport_acp.v1 import ACPv1Client, write_verified
level = int(sys.argv[1]) if len(sys.argv) > 1 else None
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 514))
host = creds.host("Snow")
c = ACPv1Client(host, creds.password_for("Snow"), timeout=8)
values = {"slCl": socket.inet_aton("10.0.1.10")}
if level is not None:
    values["slvl"] = level.to_bytes(4, "big")
for k, v in values.items():
    r = write_verified(c, {k: v}, tempfile.mkdtemp(), "snow", "syslog-" + k)
    print("wrote", k, r["written"] or r["note"], flush=True)
    time.sleep(1)
c.set_raw({}, reboot=True)
print("restart requested", flush=True)
end = time.time() + 120; got = []
while time.time() < end and len(got) < 8:
    r, _, _ = select.select([s], [], [], 1)
    if r:
        d, a = s.recvfrom(4096)
        if a[0] == host:
            got.append(d)
print("syslog messages from Snow:", len(got), flush=True)
for g in got:
    print("   ", g[:160], flush=True)
print("done", flush=True)
