"""First-time setup of a factory-reset 802.11n/ac base station over Ethernet (same network segment),
using only the plugin's library. One property per session, each verified.

  python3 tools/first_setup.py HOST DEFAULT_UNIT NEW_UNIT NAME NETWORK WIFI_PASSWORD
"""
import os, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "AirPort.indigoPlugin", "Contents", "Server Plugin"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import creds
from airport_acp import ACPClient, ACPError, AUTH_AUTO, settings, wifi
from airport_acp.device import read_states

host, default_unit, new_unit, name, network, wifi_pw = sys.argv[1:7]
STATE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "state")
old_pw, new_pw = creds.password_for(default_unit), creds.password_for(new_unit)


def say(*a):
    print(*a, flush=True)


def write(code, value, label):
    with ACPClient(host, old_pw, auth=AUTH_AUTO) as c:
        r = settings.write_verified(c, {code: value}, STATE, "first-setup", label)
    say("  %-28s %s" % (label, "ok" if r["written"] else r["note"]))
    time.sleep(1)


say("1. base station name")
write("syNm", name.encode("utf-8"), "name")
say("2. bridge mode (no NAT, no DHCP)")
write("raNA", b"\x00", "NAT off")
write("raDS", b"\x00", "DHCP server off")
say("3. Wi-Fi: network name, WPA2 Personal, password")
with ACPClient(host, old_pw, auth=AUTH_AUTO) as c:
    r = wifi.change_wifi(c, [(("radios", 0, "raNm"), network), (("radios", 0, "raWM"), 5),
                             (("radios", 0, "raCr"), wifi_pw)], STATE, "first-setup", "wifi", reboot=False)
say("  changed:", r["changed"])
time.sleep(1)
say("4. admin password (from the credentials file)")
with ACPClient(host, old_pw, auth=AUTH_AUTO) as c:
    try:
        c.set_raw({"syPW": new_pw.encode("utf-8")})
    except (ACPError, OSError) as err:
        say("  (connection closed after the write: %s)" % err)
say("  written")
time.sleep(2)
say("5. log in again, then restart")
for label, pw in (("new", new_pw), ("default", old_pw)):
    try:
        with ACPClient(host, pw, auth=AUTH_AUTO) as c:
            st = read_states(c)
            say("  logged in with the %s password: name=%r network=%r security=%r NAT=%s DHCP=%s problems=%r" % (
                label, st.get("name"), st.get("radio1_network"), st.get("radio1_security"), st.get("natEnabled"),
                st.get("dhcpServerEnabled"), st.get("problems")))
            c.reboot()
            say("restarting")
            break
    except (ACPError, OSError) as err:
        say("  the %s password didn't work yet: %s" % (label, err))
