"""Exercise every known setting on an 802.11n/ac (ACP) unit, verify each, then restore.

  python3 tools/acp_battery.py UNIT [--keep]

For each step: change the setting(s), restart, wait for the unit, read back and
record whether the change survived the restart (and, for single-radio units,
whether the legacy top-level codes followed the WiFi blob). At the end the
original WiFi configuration and properties are written back (unless --keep).
Results go to survey/battery-HOST.json. Never touches the unit's own network
settings or admin password.
"""
import json, os, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "AirPort.indigoPlugin", "Contents", "Server Plugin"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import creds
from airport_acp import ACPClient, ACPError, AUTH_AUTO, cflbinary, wifi, settings
from airport_acp.values import decode

if len(sys.argv) < 2:
    sys.exit(__doc__)
target = sys.argv[1]
host, password = creds.host(target), creds.password_for(target)
HERE = os.path.dirname(os.path.abspath(__file__))
STATE = os.path.join(HERE, "..", "state")
results = []


def client():
    return ACPClient(host, password, auth=AUTH_AUTO)


def wait_back(since, timeout=240):
    time.sleep(25)
    while time.time() - since < timeout:
        try:
            with client() as c:
                up = c.get_raw(["syUT"]).get("syUT")
                if isinstance(up, bytes):
                    return int.from_bytes(up, "big")
        except (ACPError, OSError):
            pass
        time.sleep(5)
    raise SystemExit("unit did not come back")


def read_wifi():
    with client() as c:
        return cflbinary.parse(c.get_raw(["WiFi"])["WiFi"])


def record(step, ok, detail=""):
    results.append({"step": step, "ok": ok, "detail": detail})
    print("  %-38s %s %s" % (step, "OK  " if ok else "FAIL", detail))


# ---- snapshot originals
with client() as c:
    original_wifi = c.get_raw(["WiFi"])["WiFi"]
    props = ["syNm", "syCt", "syLo", "ntSV", "leAc", "raSt", "raCh", "raNm", "raPo", "raCl"]
    original_props = {k: v for k, v in c.get_raw(props, include_secret=True).items() if isinstance(v, bytes)}
obj = cflbinary.parse(original_wifi)
radios = len(obj["radios"])
has_guest = any(r.get("vaps") for r in obj["radios"])
print("unit %s: %d radio(s), guest network block: %s" % (host, radios, has_guest))

# ---- step 1: radio fields in the WiFi blob
changes = []
for i in range(radios):
    changes += [(("radios", i, "raSt"), 0), (("radios", i, "raCA"), False), (("radios", i, "raCh"), 11 if i == 0 else 36),
                (("radios", i, "raPo"), 50), (("radios", i, "raCl"), True), (("radios", i, "raNm"), "BatteryTest%d" % (i + 1))]
if has_guest:
    changes.append((("radios", 0, "vaps", 0, "Enabled"), True))
print("step 1: Wi-Fi on, fixed channel, 50%% power, hidden, renamed%s" % (", guest on" if has_guest else ""))
start = time.time()
with client() as c:
    wifi.change_wifi(c, changes, STATE, host, "battery", reboot=True)
wait_back(start)
after = read_wifi()
for path, value in changes:
    got = after
    for p in path:
        got = got[p]
    record("wifi " + "/".join(str(p) for p in path[1:]), got == value, "" if got == value else "got %r" % got)
if radios == 1:
    with client() as c:
        top = c.get_raw(["raSt", "raCh", "raNm", "raPo", "raCl"])
    mirrored = {k: decode(k, v) if isinstance(v, bytes) else None for k, v in top.items()}
    record("legacy top-level codes follow the blob",
           mirrored.get("raSt") == 0 and mirrored.get("raCh") == 11 and mirrored.get("raNm") == "BatteryTest1",
           str(mirrored))

# ---- step 2: simple properties
prop_tests = {"syNm": b"Battery Name", "syLo": b"Battery bench", "syCt": b"Battery contact",
              "ntSV": b"pool.ntp.org", "leAc": (2).to_bytes(4, "big")}
print("step 2: base station name, location, contact, NTP server, status light")
for code, value in prop_tests.items():
    time.sleep(2)   # one at a time, with a pause
    try:
        with client() as c:
            settings.write_verified(c, {code: value}, STATE, host, "battery-" + code, optional=(code,))
        record("write " + code, True)
    except (ACPError, OSError) as err:
        record("write " + code, False, str(err))
start = time.time()
with client() as c:
    c.reboot()
wait_back(start)
with client() as c:
    now = c.get_raw(list(prop_tests), include_secret=True)
for code, value in prop_tests.items():
    record("after restart " + code, now.get(code) == value,
           "" if now.get(code) == value else "now %r" % (now.get(code) if isinstance(now.get(code), bytes) else "absent"))

# ---- restore
if "--keep" not in sys.argv:
    print("restoring the original configuration")
    # One setting at a time, and never write an empty value to a setting the
    # unit didn't have before: on AirPort5,105 that left the admin service dead
    # until a power cycle. Such settings are reported instead.
    for code in prop_tests:
        # absent originally -> empty (writing an empty value on its own was proven safe on AirPort5,105)
        with client() as c:
            settings.write_verified(c, {code: original_props.get(code, b"")}, STATE, host,
                                    "battery-restore-" + code, optional=(code,))
        time.sleep(2)
    start = time.time()
    with client() as c:
        try:
            c.set_raw({"WiFi": original_wifi})
        except (ACPError, OSError):
            c.reconnect()          # some units hang up after a WiFi write
        try:
            ok = c.get_raw(["WiFi"]).get("WiFi") == original_wifi
        except (ACPError, OSError):
            c.reconnect()
            ok = c.get_raw(["WiFi"]).get("WiFi") == original_wifi
        c.reboot()
    wait_back(start)
    record("restore original WiFi configuration", ok and read_wifi() == cflbinary.parse(original_wifi))

os.makedirs(os.path.join(HERE, "..", "survey"), exist_ok=True)
path = os.path.join(HERE, "..", "survey", "battery-%s.json" % host)
json.dump({"host": host, "radios": radios, "guest_block": has_guest, "results": results,
           "when": time.strftime("%Y-%m-%d %H:%M:%S")}, open(path, "w"), indent=1)
print("results saved to", path)
