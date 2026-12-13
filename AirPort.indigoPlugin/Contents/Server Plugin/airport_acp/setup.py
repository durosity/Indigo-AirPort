"""First-time setup of a factory-reset 802.11n/ac base station (verified on an A1264, 7.6.9).

A reset unit advertises itself over Bonjour with "pubP" (default password) among its problems,
answers only on its own network segment (its link-local addresses work before it has a lease),
and logs in with the password "public". Settings are written one per session, each verified,
then the new admin password is set and checked, and the unit restarts.
"""

import re
import socket
import time

from . import ACPClient, ACPError, AUTH_AUTO, settings, wifi
from . import timezone as tzmod
from .router import MODES

DEFAULT_PASSWORD = "public"


def is_reset(txt, name=""):
    """Does a Bonjour announcement look like a factory-reset unit?

    7.6.9 lists "pubP" (default password) among its problems; 7.8.1 after a reset doesn't, but
    still uses the default name "Base Station xxxxxx" (the end of its MAC address) and flags
    "waCF" (setup over WAN). Either is enough to offer it; the setup itself then checks that the
    default password works."""
    prob = str(txt.get("prob", ""))
    if "pubP" in prob:
        return True
    label = str(name).split("._airport")[0]
    return bool(re.fullmatch(r"Base Station [0-9a-fA-F]{6}", label)) or ("waCF" in prob and "opNW" in prob)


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
    wifiMode ('create', 'join' or 'extend'; for join/extend, network/wifi_password are the other network's),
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
    mode = options.get("wifiMode", "create")
    with ACPClient(host, DEFAULT_PASSWORD, auth=AUTH_AUTO) as c:
        radios = wifi.radio_count(c) or 1
    if mode in ("join", "extend"):
        # verified on the A1264 (7.8.1): raSt 1 with the other network's name, security and password;
        # join = pSTA true / dWDS false, extend = pSTA false / dWDS true. Radio mode and channel follow
        # the main network by themselves. Only the first radio changes.
        if not options.get("network"):
            raise ValueError("enter the name of the network to %s" % mode)
        full = [(("radios", 0, "raSt"), 1), (("radios", 0, "raNm"), options["network"]),
                (("radios", 0, "pSTA"), mode == "join"), (("radios", 0, "dWDS"), mode == "extend")]
        if options.get("wifi_password"):
            full += [(("radios", 0, "raWM"), int(options.get("joinSecurity", 5))),
                     (("radios", 0, "raCr"), options["wifi_password"])]
        else:
            full.append((("radios", 0, "raWM"), 0))
    else:
        changes = [(("radios", 0, "raNm"), options["network"])] if options.get("network") else []
        if options.get("wifi_password"):
            changes += [(("radios", 0, "raWM"), 5), (("radios", 0, "raCr"), options["wifi_password"])]
        full = []
        for i in range(radios):
            full += [((p[0], i, p[2]), v) for p, v in changes]
    if full:
        with ACPClient(host, DEFAULT_PASSWORD, auth=AUTH_AUTO) as c:
            wifi.change_wifi(c, full, state_dir, "setup", "wifi", reboot=False)
        log({"join": "joins %s" % options.get("network"), "extend": "extends %s" % options.get("network")}.get(
            mode, "Wi-Fi network") + ": done")
    else:
        log("Wi-Fi network: left as the base station has it")
    time.sleep(1)
    # ctim = when the unit was configured (seconds since 2001-01-01). AirPort Utility writes it at
    # the end of every setup; without it the unit flags problem "ctim", flashes amber and is shown
    # as a new base station (verified on the A1264, 7.8.1: cleared after a restart once written).
    write("ctim", int(time.time() - 978307200).to_bytes(4, "big"), "marked as configured", optional=("ctim",))
    with ACPClient(host, DEFAULT_PASSWORD, auth=AUTH_AUTO) as c:
        try:
            c.set_raw({"syPW": options["admin_password"].encode("utf-8")})
        except (ACPError, OSError):
            pass                                   # the unit may close the session after this write
    time.sleep(2)
    with ACPClient(host, options["admin_password"], auth=AUTH_AUTO) as c:
        c.get_raw(["syNm"])
        log("new admin password: works")
        if mode in ("join", "extend"):
            # never restart into join/extend while it's cabled to the same network: that makes a
            # layer-2 loop (a broadcast storm took a whole network down in testing). The person
            # unplugs the Ethernet cable and power-cycles it; the stored settings apply at boot.
            log("ready - now UNPLUG ITS ETHERNET CABLE, then unplug its power and plug it back in. "
                "It will come back over Wi-Fi (do not reconnect the cable while it %ss a network)" % mode)
            return True
        c.reboot()
    log("restarting")
    return True


# ---------------------------------------------------------------- older models
# The same first-time setup for the 802.11g AirPort Express / Extreme and the Snow (ACP v1)
# and the Graphite (SNMP). Each step uses writes verified on those models in normal use;
# running them from a factory reset hasn't been tested yet. All of them reset to "public".

def identify(host):
    """'acp', 'v1' or 'snmp' for a base station at host, or None."""
    from .scan import probe
    from .scan import GEN_SNMP
    found = probe(host, timeout=2)
    gen = found.get("generation") if isinstance(found, dict) else None
    return {"current": "acp", "v1": "v1", GEN_SNMP: "snmp"}.get(gen)


def run_v1(host, options, state_dir, log):
    import hashlib
    from . import v1
    from .v1 import ACPv1Client, write_verified as v1_write
    client = ACPv1Client(host, DEFAULT_PASSWORD, timeout=8)
    raw = client.get_raw(["syAP"]).get("syAP")
    product = int.from_bytes(raw, "big") if isinstance(raw, bytes) and raw else None

    def write(values, label):
        for code, value in values.items():                       # one property per connection
            v1_write(client, {code: value}, state_dir, "setup", label)
        log("%s: done" % label)
        time.sleep(1)

    write({"syNm": options["name"].encode("mac_roman", "replace")}, "base station name")
    if options.get("mode", "bridge") == "bridge":
        write({"raNA": b"\0", "raDS": b"\0"}, "router mode (bridge)")
    else:
        write({"raNA": b"\x01", "raDS": b"\x01"}, "router mode (DHCP and NAT)")
    ssid = options.get("network") or ""
    if ssid:
        write({"raNm": ssid.encode("mac_roman", "replace")}, "Wi-Fi network name")
    else:
        ssid = v1.decode("raNm", client.get_raw(["raNm"])["raNm"])
    if product == 1:                                              # Snow: WEP only
        if options.get("wep_key"):
            write({"raWE": bytes.fromhex(options["wep_key"])}, "WEP key")
            write({"raWM": (1).to_bytes(4, "big")}, "WEP on")
    elif options.get("wifi_password"):
        pw = options["wifi_password"].encode("utf-8")
        write({"raCr": pw}, "Wi-Fi password")
        write({"raWE": hashlib.pbkdf2_hmac("sha1", pw, ssid.encode("utf-8"), 4096, 32)}, "Wi-Fi key")
        write({"raWM": (5).to_bytes(4, "big")}, "WPA2 Personal")
    try:
        client.set_raw({"syPW": options["admin_password"].encode("utf-8")})
    except (ACPError, OSError):
        pass
    time.sleep(2)
    check = ACPv1Client(host, options["admin_password"], timeout=8)
    check.get_raw(["syNm"])
    log("new admin password: works")
    check.set_raw({}, reboot=True)
    log("restarting")
    return True


def run_graphite(host, options, state_dir, log):
    from airport_legacy.legacy import LegacyBaseStation, build_write_block, write_config
    station = LegacyBaseStation(host, DEFAULT_PASSWORD)
    current = station.read_config()
    changes = {"baseStationName": options["name"]}
    if options.get("network"):
        changes["networkName"] = options["network"]
    if options.get("mode", "bridge") == "bridge":
        changes.update({"bridging": True, "nat": False, "dhcpServer": False})
    else:
        changes.update({"bridging": False, "nat": True, "dhcpServer": True})
    wep = None
    if options.get("wep_key"):
        changes.update({"encryption": True, "wepKeySelector": 0})
        wep = {0: options["wep_key"]}
    # The admin password is the read/write community, refilled into the block we write.
    block = build_write_block(current, options["admin_password"], changes, wep_keys=wep)
    write_config(station, block)
    log("settings and new admin password written; the Graphite is saving and restarting")
    time.sleep(45)
    for _ in range(30):
        try:
            LegacyBaseStation(host, options["admin_password"]).read_config()
            log("new admin password: works")
            return True
        except Exception:
            time.sleep(5)
    raise RuntimeError("the Graphite didn't answer with the new password after its restart")


def discover_dnssd(seconds=4, only=None):
    """Find AirPort base stations with macOS's own Bonjour (dns-sd), which sometimes sees units the
    Python zeroconf browser doesn't (seen with a freshly reset unit on the Mac's own network).
    Returns {service name: {"addresses": [...], "txt": {...}}}; empty where dns-sd isn't available."""
    import shutil
    import subprocess
    if not shutil.which("dns-sd"):
        return {}

    def run(args, t):
        try:
            return subprocess.run(args, capture_output=True, text=True, timeout=t).stdout
        except subprocess.TimeoutExpired as e:
            out = e.stdout
            return out.decode("utf-8", "replace") if isinstance(out, bytes) else (out or "")
        except OSError:
            return ""

    found = {}
    names = set()
    for line in run(["dns-sd", "-B", "_airport._tcp", "local."], seconds).splitlines():
        if " Add " in line and "_airport._tcp." in line:
            names.add(line.split("_airport._tcp.")[-1].strip())
    for name in sorted(names):
        if only is not None and not only(name + "._airport._tcp.local."):
            continue                                   # resolving costs a few seconds per unit
        out = run(["dns-sd", "-L", name, "_airport._tcp", "local."], 3)
        host, txt = None, {}
        for line in out.splitlines():
            if "can be reached at" in line:
                host = line.split("can be reached at")[1].split(":")[0].strip()
            elif "=" in line and "waMA" in line:
                for part in re.split(r"(?<!\\),", line.strip()):
                    if "=" in part:
                        k, v = part.split("=", 1)
                        txt[k.strip()] = v.replace("\\ ", " ").replace("\\;", ";").replace("\\,", ",")
        addresses = []
        if host:
            for line in run(["dns-sd", "-G", "v4v6", host], 3).splitlines():
                if " Add " in line:
                    addr = line.split()[-2]
                    if addr not in addresses:
                        addresses.append(addr.split("%")[0].lower() if addr.lower().startswith("fe80") else addr)
        found[name + "._airport._tcp.local."] = {"addresses": addresses, "txt": txt}
    return found
