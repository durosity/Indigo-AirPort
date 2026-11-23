"""Offline tests: verified property writes (AirPlay name/password) and plugin trigger detection."""
import os, sys, tempfile, types, logging
SP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "AirPort.indigoPlugin", "Contents", "Server Plugin")
sys.path.insert(0, SP)
from airport_acp import settings
from airport_acp.client import ACPError

class Station:
    """Stores properties; optionally hangs up after a write, like real units."""
    def __init__(self, hang_up=False):
        self.store = {"auNN": b"Garden", "auNP": b"", "auRR": b"\x00\x01"}; self.hang_up = hang_up; self.reboots = 0; self.closed = False
    def get_raw(self, names, include_secret=False):
        if self.closed:
            raise ACPError("connection closed by base station")
        return {n: self.store[n] for n in names if n in self.store}
    def set_raw(self, values):
        self.store.update(values)
        if self.hang_up:
            self.closed = True
            raise ACPError("connection closed by base station")
    def reconnect(self):
        self.closed = False
    def reboot(self):
        self.reboots += 1

ok = True
with tempfile.TemporaryDirectory() as tmp:
    st = Station(hang_up=True)
    r = settings.write_verified(st, {"auNN": "Kitchen".encode()}, tmp, "x", "airplay-name", reboot=True)
    ok &= r["written"] and r["rebooted"] and st.store["auNN"] == b"Kitchen" and oct(os.stat(r["backup"]).st_mode & 0o777) == "0o600"
    r = settings.write_verified(st, {"auNP": b"s3cret"}, tmp, "x", "airplay-password")
    ok &= st.store["auNP"] == b"s3cret" and "s3cret" not in open(r["backup"]).read()  # backup holds hex of the OLD value
    r = settings.write_verified(st, {"auNP": b""}, tmp, "x", "airplay-password")
    ok &= st.store["auNP"] == b""
    ok &= settings.write_verified(st, {"auNN": b"Kitchen"}, tmp, "x", "airplay-name")["note"] == "already set"
    try:
        settings.write_verified(st, {"zzzz": b"1"}, tmp, "x", "nope"); ok = False
    except settings.SettingChangeError as e:
        print("unsupported ->", e)
    class Liar(Station):
        def set_raw(self, values):
            self.store.update({k: b"mangled" for k in values})
    lst = Liar()
    try:
        settings.write_verified(lst, {"auNN": b"New"}, tmp, "x", "airplay-name"); ok = False
    except settings.SettingChangeError as e:
        print("mismatch ->", e)
    # auNP is absent while no password is set (as on the real Express)
    st2 = Station(); del st2.store["auNP"]
    try:
        settings.write_verified(st2, {"auNP": b"pw1234"}, tmp, "x", "airplay-password"); ok = False
    except settings.SettingChangeError:
        pass
    r = settings.write_verified(st2, {"auNP": b"pw1234"}, tmp, "x", "airplay-password", optional=("auNP",))
    ok &= r["written"] and st2.store["auNP"] == b"pw1234"
    class Deleting(Station):
        def set_raw(self, values):
            for k, v in values.items():
                if v == b"":
                    self.store.pop(k, None)
                else:
                    self.store[k] = v
    st3 = Deleting(); st3.store["auNP"] = b"pw1234"
    r = settings.write_verified(st3, {"auNP": b""}, tmp, "x", "airplay-password", optional=("auNP",))
    ok &= r["written"] and "auNP" not in st3.store
    ok &= settings.write_verified(st3, {"auNP": b""}, tmp, "x", "airplay-password", optional=("auNP",))["note"] == "already set"
print("settings:", "ok" if ok else "FAILED")

# ---- trigger detection through the plugin, with a stub indigo
logging.basicConfig(level=logging.WARNING)
ind = types.ModuleType("indigo")
class PB:
    def __init__(self, *a, **k): self.logger = logging.getLogger("t"); self.pluginId = "x"
ind.PluginBase = PB; ind.Dict = dict
fired = []
ind.trigger = types.SimpleNamespace(execute=lambda t: fired.append(t.name))
sys.modules["indigo"] = ind
cwd = os.getcwd(); os.chdir(SP)
import plugin
os.chdir(cwd)
p = plugin.Plugin("x", "AirPort", "0", {})
def trig(i, event, **props):
    t = types.SimpleNamespace(id=i, name=event + str(i), pluginTypeId=event, pluginProps=dict(deviceId="any", **props))
    p.triggerStartProcessing(t)
for i, (event, props) in enumerate([("deviceOffline", {}), ("deviceOnline", {}), ("wifiChanged", {"direction": "off"}),
                                    ("problemAppeared", {"code": ""}), ("problemCleared", {}), ("restartDetected", {}),
                                    ("firmwareChanged", {}), ("diskUsage", {"threshold": "90"}), ("clientJoined", {"mac": ""}),
                                    ("clientLeft", {"mac": "AA-BB-CC-DD-EE-FF"})]):
    trig(i, event, **props)
class Dev:
    id = 1; name = "Unit"
    def __init__(s): s.states = {"status": "online", "wifiLive": "on", "problems": "none", "uptimeSeconds": 5000,
                                 "firmware": "7.8.1", "disk1_usedPercent": 85.0, "clientList": "aa:bb:cc:dd:ee:ff",
                                 "lastUpdate": "x"}
    def updateStatesOnServer(s, u):
        for x in u: s.states[x["key"]] = x["value"]
d = Dev()
p._commit(d, [{"key": "wifiLive", "value": "off"}, {"key": "problems", "value": "open wireless network (no security)"},
              {"key": "uptimeSeconds", "value": 30}, {"key": "firmware", "value": "7.9.1"},
              {"key": "disk1_usedPercent", "value": 91.0}, {"key": "clientList", "value": "11:22:33:44:55:66"}])
p._commit(d, [{"key": "status", "value": "offline"}])
p._commit(d, [{"key": "status", "value": "online"}, {"key": "problems", "value": "none"}])
expected = {"wifiChanged2", "problemAppeared3", "restartDetected5", "firmwareChanged6", "diskUsage7",
            "clientJoined8", "clientLeft9", "deviceOffline0", "deviceOnline1", "problemCleared4"}
print("fired:", sorted(fired))
ok2 = set(fired) == expected and len(fired) == len(expected)
print("triggers:", "ok" if ok2 else "FAILED (missing %s, extra %s)" % (expected - set(fired), set(fired) - expected))
print("FEATURES PASSED" if ok and ok2 else "FEATURES FAILED")
