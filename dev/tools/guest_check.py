"""Guest-network security check: change Garage's guest security with the plugin's own action,
restart, then read what the Mac's Wi-Fi scan reports on Garage's channels."""
import sys, types, logging, tempfile, time, socket, subprocess, re
sys.path.insert(0, "/Users/Mike/Indigo-AirPort/dev/tools"); import creds
sys.path.insert(0, "/Users/Mike/Indigo-AirPort/AirPort.indigoPlugin/Contents/Server Plugin")
logging.basicConfig(level=logging.INFO, format="   log: %(message)s")
ind = types.ModuleType("indigo")
class PB:
    def __init__(self, *a, **k): self.logger = logging.getLogger("t"); self.pluginId = "x"
ind.PluginBase = PB; ind.Dict = dict
STATE = "/Users/Mike/Indigo-AirPort/dev/state"
ind.server = types.SimpleNamespace(getInstallFolderPath=lambda: "/tmp/airport-guesttest")
sys.modules["indigo"] = ind
import plugin
from airport_acp import ACPClient, AUTH_AUTO, cflbinary

mode = sys.argv[1]
p = plugin.Plugin("x", "AirPort", "0", {})
p._backup_dir = lambda: STATE
p._mark_restarting = lambda d: None
pw = creds.password_for("Garage")
dev = types.SimpleNamespace(id=5, name="Garage", pluginProps={"address": "10.0.9.5", "password": pw, "authMode": "srp"}, states={})
p.action_set_guest_security(types.SimpleNamespace(props={"mode": mode, "password": "GuestTest123", "restart": True}), dev)
time.sleep(40)
for i in range(30):
    s = socket.socket(); s.settimeout(2)
    try:
        s.connect(("10.0.9.5", 5009)); s.close(); break
    except OSError:
        time.sleep(5)
time.sleep(25)
with ACPClient("10.0.9.5", pw, auth=AUTH_AUTO) as c:
    w = cflbinary.parse(c.get_raw(["WiFi"])["WiFi"])
chans = {str(r["raCh"]) for r in w["radios"]}
print("unit now:", [(r["raCh"], r["raWM"], r["vaps"][0].get("raWM")) for r in w["radios"]])
out = subprocess.run(["system_profiler", "SPAirPortDataType"], capture_output=True, text=True, timeout=60).stdout
for b in out.split("<redacted>:")[1:]:
    ch = re.search(r"Channel: (\d+) \(", b); sec = re.search(r"Security: (.*)", b)
    if ch and ch.group(1) in chans:
        print("scan: channel", ch.group(1), "|", sec.group(1).strip() if sec else "?")
