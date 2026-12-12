"""First-time setup of a factory-reset 802.11n/ac base station (verified on an A1264, 7.6.9).

A reset unit advertises itself over Bonjour with "pubP" (default password) among its problems,
answers only on its own network segment (its link-local addresses work before it has a lease),
and logs in with the password "public". Settings are written one per session, each verified,
then the new admin password is set and checked, and the unit restarts.
"""

import socket
import time

from . import ACPClient, ACPError, AUTH_AUTO, settings, wifi
from . import timezone as tzmod
from .router import MODES

DEFAULT_PASSWORD = "public"


def is_reset(txt):
    return "pubP" in str(txt.get("prob", ""))


def candidate_hosts(addresses):
    """Addresses to try, most likely first: IPv4, then IPv6 link-local on each interface."""
    v4 = [a for a in addresses if "." in a and not a.startswith("169.254.")]
    ll4 = [a for a in addresses if a.startswith("169.254.")]
    v6 = []
    names = [n for _, n in socket.if_nameindex()] if hasattr(socket, "if_nameindex") else []
    for a in addresses:
        if a.lower().startswith("fe80:"):
            v6 += ["%s%%%s" % (a.split("%")[0], n) for n in names if n.startswith(("en", "eth", "bridge"))]
        elif ":" in a:
            v6.append(a)
    return v4 + v6 + ll4


def reachable(addresses, timeout=3):
    for host in candidate_hosts(addresses):
        try:
            with ACPClient(host, DEFAULT_PASSWORD, auth=AUTH_AUTO, timeout=timeout) as c:
                c.get_raw(["syNm"])
            return host
        except (ACPError, OSError):
            continue
    return None


def run(host, options, state_dir, log):
    """options: name, network, wifi_password, admin_password, mode ('bridge' or 'dhcpnat'),
    region (syRe code or None), zone (tz name or None). Returns True when the new password works."""
    def write(code, value, label, optional=()):
        with ACPClient(host, DEFAULT_PASSWORD, auth=AUTH_AUTO) as c:
            r = settings.write_verified(c, {code: value}, state_dir, "setup", label, optional=optional)
        log("%s: %s" % (label, "done" if r["written"] else r["note"]))
        time.sleep(1)

    write("syNm", options["name"].encode("utf-8"), "base station name")
    for code, value in MODES[options.get("mode", "bridge")].items():
        write(code, value, "router mode (%s)" % code)
    if options.get("region") is not None:
        write("syRe", int(options["region"]).to_bytes(4, "big"), "Wi-Fi region")
    if options.get("zone"):
        write("timz", tzmod.build(options["zone"]), "time zone", optional=("timz",))
    changes = [(("radios", 0, "raNm"), options["network"])]
    if options.get("wifi_password"):
        changes += [(("radios", 0, "raWM"), 5), (("radios", 0, "raCr"), options["wifi_password"])]
    with ACPClient(host, DEFAULT_PASSWORD, auth=AUTH_AUTO) as c:
        radios = wifi.radio_count(c) or 1
    full = []
    for i in range(radios):
        full += [((p[0], i, p[2]), v) for p, v in changes]
    with ACPClient(host, DEFAULT_PASSWORD, auth=AUTH_AUTO) as c:
        wifi.change_wifi(c, full, state_dir, "setup", "wifi", reboot=False)
    log("Wi-Fi network: done")
    time.sleep(1)
    with ACPClient(host, DEFAULT_PASSWORD, auth=AUTH_AUTO) as c:
        try:
            c.set_raw({"syPW": options["admin_password"].encode("utf-8")})
        except (ACPError, OSError):
            pass                                   # the unit may close the session after this write
    time.sleep(2)
    with ACPClient(host, options["admin_password"], auth=AUTH_AUTO) as c:
        c.get_raw(["syNm"])
        log("new admin password: works")
        c.reboot()
    log("restarting")
    return True
