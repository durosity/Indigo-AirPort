"""Security-mode experiment helper: set raWM (and a test password) on a test unit's radio 1,
restart, then report what the Mac's Wi-Fi scan says about the network on that channel.

  python3 tools/sec_probe.py UNIT RAWM [--channel 9] [--setup]

--setup also turns Wi-Fi on, fixes the channel and sets name SecProbe + password.
"""
import os, subprocess, sys, time, re
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "AirPort.indigoPlugin", "Contents", "Server Plugin"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import creds
from airport_acp import ACPClient, ACPError, AUTH_AUTO, cflbinary, wifi

target, rawm = sys.argv[1], int(sys.argv[2])
channel = int(sys.argv[sys.argv.index("--channel") + 1]) if "--channel" in sys.argv else 9
host, pw = creds.host(target), creds.password_for(target)
radio = int(sys.argv[sys.argv.index("--radio") + 1]) if "--radio" in sys.argv else 0
band = "5GHz" if radio == 1 else "2GHz"
STATE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "state")

changes = [(("radios", radio, "raWM"), rawm)]
for extra in [a for a in sys.argv if a.startswith("--field=")]:
    key, _, val = extra[len("--field="):].partition("=")
    changes.append((("radios", radio, key), int(val)))
if "--setup" in sys.argv:
    changes = [(("radios", 0, "raSt"), 0), (("radios", 0, "raCA"), False), (("radios", 0, "raCh"), channel),
               (("radios", 0, "raNm"), "SecProbe"), (("radios", 0, "raCl"), False),
               (("radios", 0, "raCr"), "SecProbe123")] + changes
start = time.time()
with ACPClient(host, pw, auth=AUTH_AUTO) as c:
    r = wifi.change_wifi(c, changes, STATE, host, "secprobe", reboot=True)
print("written:", r["changed"] if r["written"] else r.get("note"))
time.sleep(30)
while time.time() - start < 200:
    try:
        with ACPClient(host, pw, auth=AUTH_AUTO) as c:
            w = cflbinary.parse(c.get_raw(["WiFi"])["WiFi"])["radios"][radio]
        break
    except (ACPError, OSError):
        time.sleep(5)
print("unit now: raWM=%s raSt=%s raCh=%s" % (w.get("raWM"), w.get("raSt"), w.get("raCh")))
time.sleep(15)
seen = None
for attempt in range(3):
    out = subprocess.run(["system_profiler", "SPAirPortDataType"], capture_output=True, text=True).stdout
    for block in out.split("<redacted>:")[1:]:
        if re.search(r"Channel: %d \(%s" % (channel, band), block):
            seen = (re.search(r"PHY Mode: (.*)", block).group(1).strip(),
                    re.search(r"Security: (.*)", block).group(1).strip())
    if seen:
        break
    time.sleep(10)
print("Mac Wi-Fi scan, channel %d:" % channel, seen or "no network seen")
