"""AirPort Utility configuration files (.baseconfig): read, compare, apply, and export.

AirPort Utility's File > Export Configuration File writes an XML property list whose keys are the
base station's own ACP property codes with natural values (strings, IP addresses as text, numbers,
booleans, dictionaries such as WiFi / DRes / fire / tACL / timz). Passwords and keys are NOT in
the readable part: they're in "secureProperties", encrypted by AirPort Utility, with an
"APPLE-CONFIG" signature over the file. This module never tries to decrypt them: importing a file
changes the readable settings and keeps the base station's current passwords; exported files
contain no passwords at all (and no APPLE-CONFIG, so AirPort Utility itself may not import them).
"""

import ipaddress
import plistlib
import time

from . import cflbinary
from .values import decode

# status, identity and bookkeeping: never written back
SKIP = {
    "APPLE-CONFIG", "secureProperties", "Prof", "AUVs", "lcVs", "lcVr", "lcMV", "lcmV", "cver", "minS", "srcv",
    "syAM", "syAP", "syVs", "syVr", "sySN", "syUT", "sySt", "syFl", "sySK", "syLR", "syIg", "syDN", "time", "ctim",
    "raSL", "dhSL", "LLnk", "WLnk", "PHYS", "feat", "fe01", "hw01", "isAC", "laMA", "waMA", "raMA", "MaSt", "trCo",
    "snLL", "snLW", "raTr", "raLC", "raLF", "raPx", "maAl", "maPr", "seFl", "waIn", "waSD", "waDS", "waC1", "waC2",
    "waC3", "waCD", "6Wad", "6Wgw", "6Lad", "6Wte", "wsci", "prnI", "prnR", "SMBs", "SMBw", "usrd", "fssp", "syPW",
    "raCr", "raWE", "pePW", "auNP", "wbHP", "snAF", "laIP", "laSM",
}
# what AirPort Utility (7.8.1 era) puts in the readable part of its files; exports use the same set
EXPORT_CODES = [
    '6CLa', '6CPa', '6CPl', '6CWa', '6CWg', '6CWp', '6Lad', '6Lfw', '6Lfx', '6NS1',
    '6NS2', '6NSa', '6NSb', '6PDa', '6PDl', '6Wad', '6Wfx', '6Wgw', '6Wte', '6aut',
    '6cfg', '6fwl', '6sec', '6sfw', '6trd', 'AUVs', 'DRes', 'LLnk', 'MaSt', 'PHYS',
    'SMBs', 'SMBw', 'SUEn', 'SUFq', 'SUSv', 'WLnk', 'WiFi', 'aWan', 'auHE', 'auNN',
    'auPr', 'auRR', 'ctim', 'cver', 'dh95', 'dhBg', 'dhEn', 'dhLe', 'dhMg', 'dhSL',
    'dhSN', 'fe01', 'feat', 'fire', 'gn95', 'gnBg', 'gnEn', 'gnLe', 'gnMg', 'gnRo',
    'gnSN', 'hw01', 'isAC', 'laIP', 'laMA', 'laSM', 'lcMV', 'lcVr', 'lcVs', 'lcmV',
    'leAc', 'maAl', 'maPr', 'minS', 'nDMZ', 'naAF', 'naBg', 'naEn', 'naFl', 'naRo',
    'naSN', 'ntSV', 'peAC', 'peAO', 'peID', 'peSC', 'peSN', 'peUN', 'pmPI', 'pmPR',
    'pmPS', 'prnI', 'prnR', 'raDS', 'raLC', 'raLF', 'raMA', 'raNA', 'raPx', 'raSL',
    'raTr', 'raWB', 'seFl', 'slCl', 'slvl', 'snAF', 'snLL', 'snLW', 'srcv', 'syAM',
    'syAP', 'syCt', 'syDN', 'syFl', 'syIg', 'syLR', 'syLo', 'syNm', 'syRe', 'sySK',
    'sySN', 'sySt', 'syUT', 'syVr', 'syVs', 'tACL', 'time', 'timz', 'trCo', 'usbF',
    'waC1', 'waC2', 'waC3', 'waCD', 'waCV', 'waD1', 'waD2', 'waD3', 'waDC', 'waDN',
    'waDS', 'waIP', 'waIn', 'waMA', 'waNM', 'waRA', 'waSD', 'waSM', 'wbAC', 'wbEn',
    'wbHN', 'wbHU', 'wbRD', 'wbRU', 'wsci',
]

# keys inside each radio that hold secrets or live state, kept from the base station
RADIO_KEEP = {"raCr", "raWE", "raSe", "raS2", "raMA", "phymodes", "sku", "legacywds"}
SECRET_TOP = {"usrd", "fssp", "syPW", "pePW", "auNP", "wbHP", "secureProperties"}
# Secrets an *unencrypted* AirPort Utility 5.6 export carries as plain keys (verified on a
# TimeCapsule6,113): restored only when asked to. The admin password (syPW) is never in a file.
FILE_SECRETS = {"usrd", "fssp", "pePW", "auNP", "snCS", "wbHP"}
RADIO_SECRETS = {"raCr", "raSe", "raS2"}            # raWE (the WPA key) is recomputed from raCr


def load(data):
    """Parse a .baseconfig (bytes) into a dict; raises ValueError if it isn't one."""
    try:
        cfg = plistlib.loads(data)
    except Exception as err:
        raise ValueError("not an AirPort configuration file (%s)" % err)
    if not isinstance(cfg, dict) or "syNm" not in cfg or "WiFi" not in cfg:
        raise ValueError("not an AirPort configuration file (no base station name or Wi-Fi section)")
    return cfg


def describe_file(cfg):
    """A short summary for showing before importing."""
    radio_secret = any(k in RADIO_SECRETS for r in cfg.get("WiFi", {}).get("radios", []) for k in r)
    return {"hasPlainPasswords": bool(radio_secret or any(k in cfg for k in FILE_SECRETS)),"name": cfg.get("syNm", ""), "model": cfg.get("syAM", ""), "firmware": cfg.get("syVs", ""),
            "networks": [r.get("raNm", "") for r in cfg.get("WiFi", {}).get("radios", [])],
            "fromAirPortUtility": "APPLE-CONFIG" in cfg, "hasEncryptedPasswords": "secureProperties" in cfg}


def _norm(v):
    """Comparable form of a value (CFB-decoded or plist-loaded)."""
    if isinstance(v, dict):
        return {k: _norm(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_norm(x) for x in v]
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, (bytes, bytearray)):
        return bytes(v)
    if isinstance(v, int) and v < 0:
        return v & 0xFFFFFFFFFFFFFFFF          # plist -1 == CFB 2^64-1 (e.g. tACL expiryTime)
    return v


def encode(code, value, current_raw):
    """Encode a file value in the same format as the base station's current raw value."""
    if isinstance(value, (dict, list)):
        return cflbinary.compose(value)
    if isinstance(value, bool):
        return (1 if value else 0).to_bytes(len(current_raw) or 1, "big")
    if isinstance(value, int):
        return (value & ((1 << (8 * (len(current_raw) or 4))) - 1)).to_bytes(len(current_raw) or 4, "big")
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        if len(current_raw) in (4, 16):
            try:
                ip = ipaddress.ip_address(value)
                if (ip.version == 4) == (len(current_raw) == 4):
                    return ip.packed
            except ValueError:
                pass
        raw = value.encode("utf-8")
        return raw + b"\0" if current_raw.endswith(b"\0") and not raw.endswith(b"\0") else raw
    raise ValueError("can't encode %s" % code)


def merge_wifi(current, wanted, passwords=False):
    """The file's Wi-Fi settings over the base station's, keeping its passwords (unless passwords=True
    and the file has them in plain text) and its radio identity."""
    import copy
    out = cflbinary.parse(current) if isinstance(current, (bytes, bytearray)) else copy.deepcopy(current)
    for i, radio in enumerate(wanted.get("radios", [])):
        if i >= len(out.get("radios", [])):
            break                                       # the file has more radios than this unit
        mine = out["radios"][i]
        for k, v in radio.items():
            if k in RADIO_KEEP and not (passwords and k in RADIO_SECRETS):
                continue
            if k == "vaps" and isinstance(v, list):
                for j, vap in enumerate(v):
                    if j < len(mine.get("vaps") or []):
                        for vk, vv in vap.items():
                            if vk not in RADIO_KEEP or (passwords and vk in RADIO_SECRETS):
                                mine["vaps"][j][vk] = vv
                continue
            mine[k] = v
    return out


def plan(read_raw, cfg, passwords=False, read_secret=None):
    """[(code, new_raw, before, after)] for settings that differ. read_raw(codes) -> {code: bytes}.

    passwords=True also restores the plain-text secrets an unencrypted export carries; read_secret(codes)
    (a get_raw with include_secret) is used to compare them, and they're shown only as "(changed)"."""
    codes = [k for k in cfg if k not in SKIP and len(k) == 4]
    secret_codes = [k for k in cfg if passwords and k in FILE_SECRETS]
    current = {}
    for i in range(0, len(codes), 20):
        current.update({k: v for k, v in read_raw(codes[i:i + 20]).items() if isinstance(v, (bytes, bytearray))})
    changes = []
    for code in codes:
        if code not in current:
            continue                                    # this base station doesn't have it
        raw = bytes(current[code])
        if code == "WiFi":
            before = cflbinary.parse(raw)
            if passwords and read_secret:
                full = read_secret(["WiFi"]).get("WiFi")
                if isinstance(full, (bytes, bytearray)):
                    before = cflbinary.parse(full)
            after = merge_wifi(before, cfg["WiFi"], passwords)
            paths = wifi_paths(before, after, passwords=passwords)
            if paths:
                changes.append((code, paths, "Wi-Fi settings", ", ".join(
                    ".".join(str(x) for x in p) + (" (password)" if p[-1] in RADIO_SECRETS else "")
                    for p, _ in paths[:6]) + (" ..." if len(paths) > 6 else "")))
            continue
        try:
            before = decode(code, raw)
        except Exception:
            before = raw
        if isinstance(before, (bytes, bytearray)) and isinstance(cfg[code], (dict, list)):
            try:
                before = cflbinary.parse(before)
            except Exception:
                pass
        if _norm(before) == _norm(cfg[code]) or (isinstance(before, str) and str(before).rstrip("\0") == cfg[code]):
            continue
        try:
            new_raw = encode(code, cfg[code], raw)
        except ValueError:
            continue
        if new_raw == raw:
            continue
        show = lambda v: v if isinstance(v, (str, int, bool)) else ("(%s)" % type(v).__name__)
        changes.append((code, new_raw, show(before), show(cfg[code])))
    if secret_codes and read_secret:
        current = {k: v for k, v in read_secret(secret_codes).items() if isinstance(v, (bytes, bytearray))}
        for code in secret_codes:
            raw = bytes(current.get(code, b""))
            value = cfg[code]
            try:
                new_raw = encode(code, value, raw or (b"\0" if isinstance(value, bool) else b""))
            except ValueError:
                continue
            same = new_raw == raw
            if not same and raw and isinstance(value, (dict, list)):
                try:
                    same = _norm(cflbinary.parse(raw)) == _norm(value)
                except Exception:
                    pass
            if not same:
                changes.append((code, new_raw, "(hidden)", "(from the file, hidden)"))
    return changes


def export(read_raw, codes=None, read_secret=None):
    """A configuration file (plist bytes) with AirPort Utility's settings. Without read_secret it has no
    secrets; with it (a get_raw with include_secret) it also carries the Wi-Fi, disk, PPPoE, AirPlay and
    SNMP passwords in plain text, the way AirPort Utility 5.6 does when told not to encrypt them.
    The admin password is never included."""
    codes = [c for c in (codes or EXPORT_CODES) if c not in SECRET_TOP and c != "Prof"]
    if read_secret:
        codes = codes + sorted(FILE_SECRETS)
        read_raw = read_secret
    out = {}
    for i in range(0, len(codes), 20):
        for code, raw in read_raw(codes[i:i + 20]).items():
            if (code in SECRET_TOP and not (read_secret and code in FILE_SECRETS)) or not isinstance(raw, (bytes, bytearray)):
                continue
            try:
                value = decode(code, raw)
            except Exception:
                value = bytes(raw)
            if isinstance(value, (bytes, bytearray)):
                try:
                    value = cflbinary.parse(value)
                except Exception:
                    value = bytes(value)
            if code == "WiFi" and isinstance(value, dict) and not read_secret:
                for radio in value.get("radios", []):
                    for k in ("raCr", "raWE", "raSe", "raS2"):
                        radio.pop(k, None)
                    for vap in radio.get("vaps") or []:
                        for k in ("raCr", "raWE"):
                            vap.pop(k, None)
            if value is None:
                continue
            out[code] = _plistable(value)
    out["airportlibExport"] = {"created": time.strftime("%Y-%m-%d %H:%M:%S"), "passwordsIncluded": bool(read_secret)}
    return plistlib.dumps(out, fmt=plistlib.FMT_XML, sort_keys=True)


def _plistable(v):
    if isinstance(v, dict):
        return {str(k): _plistable(x) for k, x in v.items() if x is not None}
    if isinstance(v, (list, tuple)):
        return [_plistable(x) for x in v if x is not None]
    if isinstance(v, int) and not isinstance(v, bool) and v >= 1 << 63:
        return v - (1 << 64)
    if isinstance(v, str):
        v = v.rstrip("\0")
        if any(ord(ch) < 32 and ch not in "\t\n\r" for ch in v):
            return v.encode("utf-8")              # plist strings can't hold control characters
    return v


def wifi_paths(before, after, prefix=(), passwords=False):
    """[(path, value)] of the scalar Wi-Fi settings that differ (what wifi.change_wifi takes)."""
    out = []
    if isinstance(after, dict) and isinstance(before, dict):
        for k, v in after.items():
            if k in RADIO_KEEP and not (passwords and k in RADIO_SECRETS):
                continue
            if isinstance(v, (dict, list)) and isinstance(before.get(k), type(v)):
                out += wifi_paths(before.get(k), v, prefix + (k,), passwords)
            elif _norm(before.get(k)) != _norm(v):
                out.append((prefix + (k,), v))
    elif isinstance(after, list) and isinstance(before, list):
        for i, v in enumerate(after):
            if i < len(before):
                out += wifi_paths(before[i], v, prefix + (i,), passwords)
    return out


def apply(connect, changes, state_dir, host, log=lambda text: None):
    """Write a plan from plan(): one property per session, each verified. connect() -> a fresh client."""
    from . import settings, wifi
    done = []
    for code, value, before, after in changes:
        with connect() as client:
            if code == "WiFi":
                r = wifi.change_wifi(client, value, state_dir, host, "baseconfig", reboot=False)
                done.append("Wi-Fi: %s" % ", ".join(r.get("changed", [])))
            else:
                r = settings.write_verified(client, {code: value}, state_dir, host, "baseconfig-" + code, optional=(code,))
                done.append("%s%s" % (code, "" if r["written"] else " (%s)" % r["note"]))
        log(done[-1])
        time.sleep(0.5)
    return done
