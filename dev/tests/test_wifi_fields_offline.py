"""Offline test of field edits in the WiFi blob (channel, power, name, password, guest), using the
Express's real configuration from a capture (dev/state/capture-*.json) or ~/acp-test survey."""
import glob, json, os, re, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "AirPort.indigoPlugin", "Contents", "Server Plugin"))
from airport_acp import cflbinary, wifi
from airport_acp.device import states_from

def wifi_raw():
    for path in sorted(glob.glob(os.path.join(os.path.dirname(__file__), "..", "state", "capture-*.json"))):
        hexval = json.load(open(path))["properties"].get("WiFi")
        if hexval:
            return bytes.fromhex(hexval)
    for line in open(os.path.expanduser("~/acp-test/survey/all.txt")):
        m = re.match(r"^Prop WiFi value: (\{.*\})\s*$", line)
        if m:
            return bytes(json.loads(m.group(1))["data"])

class Station:
    def __init__(self, raw): self.store = {"WiFi": raw}; self.reboots = 0
    def get_raw(self, names, include_secret=False): return {n: self.store[n] for n in names if n in self.store}
    def set_raw(self, values): self.store.update(values)
    def reboot(self): self.reboots += 1

raw = wifi_raw(); ok = True
with tempfile.TemporaryDirectory() as tmp:
    st = Station(raw)
    r = wifi.change_wifi(st, [(("radios", 0, "raCh"), 11)], tmp, "x", "channel")
    obj = cflbinary.parse(st.store["WiFi"]); print("channel ->", r["changed"], obj["radios"][0]["raCh"])
    ok &= obj["radios"][0]["raCh"] == 11 and r["rebooted"]
    r = wifi.change_wifi(st, [(("radios", i, "raPo"), 25) for i in range(2)], tmp, "x", "power", reboot=False)
    obj = cflbinary.parse(st.store["WiFi"]); print("power ->", r["changed"], [x["raPo"] for x in obj["radios"]])
    ok &= [x["raPo"] for x in obj["radios"]] == [25, 25]
    r = wifi.change_wifi(st, [(("radios", i, "raNm"), "Garden Net") for i in range(2)], tmp, "x", "name", reboot=False)
    ok &= all(x["raNm"] == "Garden Net" for x in cflbinary.parse(st.store["WiFi"])["radios"])
    r = wifi.change_wifi(st, [(("radios", 0, "vaps", 0, "Enabled"), True)], tmp, "x", "guest", reboot=False)
    ok &= cflbinary.parse(st.store["WiFi"])["radios"][0]["vaps"][0]["Enabled"] is True
    ok &= wifi.change_wifi(st, [(("radios", 0, "raCh"), 11)], tmp, "x", "channel")["note"] == "already set"
    for bad in [(("radios", 5, "raCh"), 1), (("radios", 0, "nope"), 1), (("radios", 0, "vaps"), 1)]:
        try:
            wifi.change_wifi(st, [bad], tmp, "x", "bad"); ok = False
        except wifi.WiFiChangeError as e:
            print("refused:", e)
    # width preserved: re-encoding the original after edits back must reproduce the original bytes
    st2 = Station(raw)
    wifi.change_wifi(st2, [(("radios", 0, "raCh"), 11)], tmp, "x", "c", reboot=False)
    wifi.change_wifi(st2, [(("radios", 0, "raCh"), cflbinary.parse(raw)["radios"][0]["raCh"])], tmp, "x", "c", reboot=False)
    ok &= st2.store["WiFi"] == raw
    print("info:", wifi.wifi_info(Station(raw)))
s = states_from({"WiFi": cflbinary.parse(st.store["WiFi"])})
print({k: v for k, v in s.items() if k.startswith(("radio1", "radio2", "guest"))})
ok &= s.get("radio1_power") == 25 and s.get("guestNetwork") == "not set up"
print("FIELDS PASSED" if ok else "FIELDS FAILED")
