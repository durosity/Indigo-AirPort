"""Security experiment on the AirPort Express 802.11g (ACP v1): write raWM / raCr / raWE the way the
802.11n units store them, restart, and report what the Mac's Wi-Fi scan shows on its channel.

  python3 tools/v1_security.py UNIT RAWM [PASSWORD]      (RAWM 0 restores an open network)
"""
import hashlib, os, re, subprocess, sys, tempfile, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "AirPort.indigoPlugin", "Contents", "Server Plugin"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import creds
from airport_acp import v1
from airport_acp.v1 import ACPv1Client, write_verified, decode

v1.TAGS.setdefault("raCr", ("str", True, "Wi-Fi password"))   # secret, sent obfuscated like raWE
target, mode = sys.argv[1], int(sys.argv[2])
password = sys.argv[3] if len(sys.argv) > 3 else ""
host = creds.host(target)
c = ACPv1Client(host, creds.password_for(target), timeout=8)
state = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "state")
cur = c.get_raw(["raNm", "raCh", "raWM"], include_secret=True)
ssid = decode("raNm", cur["raNm"]); channel = decode("raCh", cur["raCh"])
values = [("raWM", mode.to_bytes(len(cur["raWM"]), "big"))]
if mode:
    values += [("raCr", password.encode()), ("raWE", hashlib.pbkdf2_hmac("sha1", password.encode(), ssid.encode(), 4096, 32))]
else:
    values += [("raCr", b""), ("raWE", b"")]
for tag, value in values:
    try:
        r = write_verified(c, {tag: value}, state, "expressg", "security-" + tag)
        print("wrote", tag, "ok" if r["written"] else r["note"], flush=True)
    except Exception as err:
        print("write", tag, "FAILED:", err, flush=True)
    time.sleep(1)
c.set_raw({}, reboot=True)
print("restarting; waiting 75 s", flush=True)
time.sleep(75)
out = subprocess.run(["system_profiler", "SPAirPortDataType"], capture_output=True, text=True, timeout=60).stdout
for b in out.split("<redacted>:")[1:]:
    if re.search(r"Channel: %s \(2GHz" % channel, b) and "802.11b/g\n" in b:
        print("scan, channel %s 802.11b/g:" % channel, re.search(r"Security: (.*)", b).group(1).strip(), flush=True)
print("done", flush=True)
