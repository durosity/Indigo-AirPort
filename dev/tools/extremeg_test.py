"""Staged tests for the AirPort Extreme 802.11g (ACP v1) at a given address, using another unit's
stored password (the user says they share it). Each stage restarts the unit and checks the Mac's
Wi-Fi scan where that shows the effect.

  python3 tools/extremeg_test.py HOST STAGE
  stages: off | on | settings | security | restore
"""
import hashlib, json, os, re, subprocess, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "AirPort.indigoPlugin", "Contents", "Server Plugin"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import creds
from airport_acp import v1
from airport_acp.v1 import ACPv1Client, write_verified, decode

host, stage = sys.argv[1], sys.argv[2]
HERE = os.path.dirname(os.path.abspath(__file__))
STATE = os.path.join(HERE, "..", "state")
ORIG = os.path.join(STATE, "extremeg-%s-original.json" % host)
c = ACPv1Client(host, creds.password_for("Snow"), timeout=8)
CODES = ["syNm", "syCt", "syLo", "raNm", "raCh", "raCl", "raWM", "raSt", "raCA"]


def say(*a):
    print(*a, flush=True)


def scan(channel):
    out = subprocess.run(["system_profiler", "SPAirPortDataType"], capture_output=True, text=True, timeout=90).stdout
    hits = []
    for b in out.split("<redacted>:")[1:]:
        if re.search(r"Channel: %s \(2GHz" % channel, b) and "802.11b/g\n" in b:
            hits.append(re.search(r"Security: (.*)", b).group(1).strip())
    return hits


def restart_and_wait():
    c.set_raw({}, reboot=True)
    say("restarting...")
    time.sleep(45)
    for _ in range(30):
        try:
            return c.get_raw(["syUT"])
        except Exception:
            time.sleep(5)


def write(code, value):
    r = write_verified(c, {code: value}, STATE, "extremeg", "test-" + code)
    say("  wrote %s: %s" % (code, "ok" if r["written"] else r["note"]))
    time.sleep(1)


if not os.path.exists(ORIG):
    raw = c.get_raw(CODES, include_secret=True)
    json.dump({k: v.hex() for k, v in raw.items() if isinstance(v, bytes)}, open(ORIG, "w"))
    os.chmod(ORIG, 0o600)
    say("original values saved")
orig = {k: bytes.fromhex(v) for k, v in json.load(open(ORIG)).items()}
cur = c.get_raw(["raCh"])
channel = decode("raCh", cur["raCh"])


def s(code, text):
    return text.encode("mac_roman") + (b"\x00" if orig.get(code, b"").endswith(b"\x00") else b"")


if stage in ("off", "on"):
    r = v1.set_wifi(c, stage == "on", STATE, "extremeg", reboot=False)
    say("raSt written:", r)
    restart_and_wait(); time.sleep(20)
    say("scan, channel %s 802.11b/g:" % channel, scan(channel))
elif stage == "settings":
    write("syCt", s("syCt", "Indigo test"))
    write("syLo", s("syLo", "Test bench"))
    write("syNm", s("syNm", "Extreme G Test"))
    write("raNm", s("raNm", "ExtremeG Test"))
    write("raCA", (0).to_bytes(len(orig["raCA"]), "big"))
    write("raCh", (11).to_bytes(len(orig["raCh"]), "big"))
    restart_and_wait(); time.sleep(20)
    now = c.get_raw(["syNm", "syCt", "syLo", "raNm", "raCh"])
    say("after restart:", {k: decode(k, v) for k, v in now.items()})
    say("scan, channel 11 802.11b/g:", scan(11))
elif stage == "security":
    pw = os.environ.get("TEST_WIFI_PASSWORD") or input("Throwaway Wi-Fi password for the test: ")
    ssid = decode("raNm", c.get_raw(["raNm"])["raNm"])
    write("raWM", (5).to_bytes(len(orig["raWM"]), "big"))
    write("raCr", pw.encode())
    write("raWE", hashlib.pbkdf2_hmac("sha1", pw.encode(), ssid.encode(), 4096, 32))
    restart_and_wait(); time.sleep(20)
    say("scan, channel %s 802.11b/g:" % channel, scan(channel))
elif stage == "restore":
    for code in ("syNm", "syCt", "syLo", "raNm", "raCA", "raCh", "raCl", "raWM", "raSt"):
        if code in orig:
            write(code, orig[code])
    write("raCr", b""); write("raWE", b"")
    restart_and_wait(); time.sleep(20)
    now = c.get_raw(["syNm", "raNm", "raCh", "raWM", "raSt"])
    say("restored:", {k: decode(k, v) for k, v in now.items()})
say("done")
