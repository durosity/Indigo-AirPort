"""Find the syslog destination setting by experiment.

  python3 tools/syslog_probe.py UNIT CODE ip|str [--no-restart]

Writes this Mac's address into CODE (as 4 IP bytes or as text), reads it back,
restarts the unit, then listens on UDP 514 for messages from it (logging in once
to provoke an "admin: Connection accepted" line). Prints what arrived.
"""
import os, select, socket, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "AirPort.indigoPlugin", "Contents", "Server Plugin"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import creds
from airport_acp import ACPClient, ACPError, AUTH_AUTO, PropertyError

target, code, form = sys.argv[1], sys.argv[2], sys.argv[3]
host, pw = creds.host(target), creds.password_for(target)
me = "10.0.1.10"
value = socket.inet_aton(me) if form == "ip" else me.encode()

listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("0.0.0.0", 514))

with ACPClient(host, pw, auth=AUTH_AUTO) as c:
    before = c.get_raw([code]).get(code)
    print("before:", before.hex() if isinstance(before, bytes) else before)
    try:
        c.set_raw({code: value})
        print("write accepted")
    except PropertyError as err:
        print("write refused:", err)
        sys.exit(0)
    except (ACPError, OSError) as err:
        print("connection dropped after write:", err)
with ACPClient(host, pw, auth=AUTH_AUTO) as c:
    after = c.get_raw([code]).get(code)
    print("read back:", after.hex() if isinstance(after, bytes) else after)
    if "--no-restart" not in sys.argv:
        c.reboot()
        print("restarting")

start, got, poked = time.time(), [], False
while time.time() - start < 150:
    if not poked and time.time() - start > 45:
        try:
            with ACPClient(host, pw, auth=AUTH_AUTO) as c:
                c.get_raw(["syNm"])
            poked = True
        except (ACPError, OSError):
            pass
    r, _, _ = select.select([listener], [], [], 1)
    if r:
        data, addr = listener.recvfrom(4096)
        if addr[0] == host:
            got.append(data)
            if len(got) >= 5 and poked:
                break
print("syslog messages from %s: %d" % (host, len(got)))
for d in got[:6]:
    print("   ", d[:140])
