"""raWE must equal the WPA pre-shared key PBKDF2-HMAC-SHA1(password, SSID, 4096, 32) whenever a secured
network's name or password changes (verified against AirPort Utility's own writes on a TimeCapsule6,113)."""
import os, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "AirPort.indigoPlugin", "Contents", "Server Plugin"))
from airport_acp import cflbinary, wifi
from airport_acp.cflbinary import SizedInt
config = {"radios": [{"raNm": "Net", "raWM": SizedInt(5, 4), "raCr": b"Password1", "raWE": wifi.wpa_psk(b"Password1", "Net"),
                      "raSt": SizedInt(0, 4), "vaps": [{"raNm": "Guest", "raWM": SizedInt(0, 4), "Enabled": False}]},
                     {"raNm": "Open", "raWM": SizedInt(0, 4), "raCr": "", "raWE": "", "raSt": SizedInt(0, 4), "vaps": []}]}
class Station:
    def __init__(self): self.store = {"WiFi": cflbinary.compose(config)}
    def get_raw(self, names, include_secret=False): return {n: self.store[n] for n in names if n in self.store}
    def set_raw(self, values): self.store.update(values)
    def reboot(self): pass
ok, tmp, st = True, tempfile.mkdtemp(), Station()
wifi.change_wifi(st, [(("radios", 0, "raNm"), "Net2")], tmp, "x", "t", reboot=False)
r = cflbinary.parse(st.store["WiFi"])["radios"][0]; ok &= r["raWE"] == wifi.wpa_psk(b"Password1", "Net2")
wifi.change_wifi(st, [(("radios", 1, "raWM"), 5), (("radios", 1, "raCr"), "Another1")], tmp, "x", "t", reboot=False)
r = cflbinary.parse(st.store["WiFi"])["radios"][1]; ok &= r["raCr"] == b"Another1" and r["raWE"] == wifi.wpa_psk(b"Another1", "Open")
wifi.change_wifi(st, [(("radios", 0, "vaps", 0, "raWM"), 5), (("radios", 0, "vaps", 0, "raCr"), "GuestPw1"),
                      (("radios", 0, "vaps", 0, "raSk"), True), (("radios", 0, "vaps", 0, "raKT"), 3600)], tmp, "x", "t", reboot=False)
g = cflbinary.parse(st.store["WiFi"])["radios"][0]["vaps"][0]; ok &= g["raWE"] == wifi.wpa_psk(b"GuestPw1", "Guest") and g["raSk"] is True
try:
    wifi.change_wifi(st, [(("radios", 0, "notAKey"), 1)], tmp, "x", "t"); ok = False
except wifi.WiFiChangeError:
    pass
print("PSK PASSED" if ok else "PSK FAILED")
