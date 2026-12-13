"""Configuration files for ACP version 1 units (the Snow, AirPort Express and Extreme 802.11g), in
AirPort Admin Utility's format: an XML property list of named settings with plain values, with a fixed
APPLE-CONFIG header (verified against a Snow export, firmware 4.0.9). Unlike AirPort Utility's files,
AirPort Admin Utility stores the passwords in plain text; exports here leave them out unless asked."""

import plistlib
import time

from . import v1
from .baseconfig import encode, _norm

HEADER = bytes.fromhex("4150504c452d434f4e4649470000000000000001000000010000000000000000")
# the settings AirPort Admin Utility writes for a Snow
FILE_CODES = [
    "Adet", "acEn", "acTa", "cver", "dhBg", "dhEn", "dhLe", "dhMg", "dhRo", "dhSN", "fe01", "hw01", "laIP", "laSM",
    "moAD", "moAP", "moCC", "moCI", "moDT", "moID", "moMF", "moMP", "moPD", "moPN", "moUN", "nDMZ", "naAF", "pdAR",
    "pdFl", "pdID", "pdMC", "pdUN", "peAC", "peAO", "peID", "peSC", "peSN", "peUN", "pmTa", "prnI", "raAu", "raCA",
    "raCh", "raCi", "raCl", "raDS", "raDe", "raF2", "raFl", "raI1", "raI2", "raMd", "raMu", "raNA", "raNm", "raPo",
    "raPx", "raRo", "raU2", "raWB", "raWM", "snAF", "syCt", "syLo", "syNm", "usbF", "waC1", "waC2", "waC3", "waCV",
    "waD1", "waD2", "waD3", "waDC", "waDN", "waDS", "waIP", "waIn", "waNM", "waRA", "waSD", "waSM", "wdFl", "wdLs"]
SECRETS = ["raWE", "moPW", "pePW", "pdPW", "raSe", "raS2", "syPR"]
# identity and status: never written back
SKIP = {"APPLE-CONFIG", "cver", "fe01", "hw01", "Adet", "waIn", "waC1", "waC2", "waC3", "waSD", "waDS", "syPR",
        "airportlibExport", "laIP", "laSM"}   # laIP / laSM read as the current address in bridge mode
IP_CODES = {"dhBg", "dhEn", "dhRo", "dhSN", "laIP", "laSM", "nDMZ", "raI1", "raI2", "waC1", "waC2", "waC3", "waD1",
            "waD2", "waD3", "waIP", "waRA", "waSM"}


def _value(code, raw):
    """A plist value from a raw v1 property, in AirPort Admin Utility's style."""
    if not raw:
        return ""
    if code in IP_CODES and len(raw) == 4:
        return ".".join(str(b) for b in raw)
    if code in ("acTa", "pmTa", "wdLs") or code in ("raWE",):
        return bytes(raw)
    kind = v1.TAGS.get(code, ("", False, ""))[0]
    if kind == "str" or (raw and all(32 <= b < 127 for b in raw.rstrip(b"\0")) and len(raw) > 4):
        return raw.rstrip(b"\0").decode("mac_roman", "replace")
    if len(raw) == 1:
        return bool(raw[0]) if raw[0] in (0, 1) and code[2:3].isupper() and code not in ("raCh",) else raw[0]
    if len(raw) in (2, 4):
        return int.from_bytes(raw, "big")
    return bytes(raw)


def export(read_raw, passwords=False):
    """A configuration file (plist bytes). read_raw(codes) -> {code: bytes} (include secrets when passwords)."""
    out = {"APPLE-CONFIG": HEADER, "cver": 33816576}
    codes = FILE_CODES + (SECRETS if passwords else [])
    for i in range(0, len(codes), 10):
        got = read_raw(codes[i:i + 10])
        for code, raw in got.items():
            if isinstance(raw, (bytes, bytearray)) and code not in ("cver",):
                out[code] = _value(code, bytes(raw))
    out["airportlibExport"] = {"created": time.strftime("%Y-%m-%d %H:%M:%S"), "passwordsIncluded": bool(passwords)}
    return plistlib.dumps(out, fmt=plistlib.FMT_XML, sort_keys=True)


def load(data):
    cfg = plistlib.loads(data)
    if not isinstance(cfg, dict) or "syNm" not in cfg or isinstance(cfg.get("WiFi"), dict) or cfg.get("APPLE-CONFIG", HEADER)[:12] != b"APPLE-CONFIG":
        raise ValueError("not a Snow / 802.11g configuration file")
    return cfg


def plan(read_raw, cfg, passwords=False):
    """[(code, new_raw, before, after)] for settings that differ (secrets shown as hidden)."""
    codes = [k for k in cfg if k not in SKIP and len(k) == 4 and (passwords or k not in SECRETS)]
    current = {}
    for i in range(0, len(codes), 10):
        current.update({k: bytes(v) for k, v in read_raw(codes[i:i + 10]).items() if isinstance(v, (bytes, bytearray))})
    changes = []
    for code in codes:
        if code not in current:
            continue
        raw, want = current[code], cfg[code]
        have = _value(code, raw)
        if _norm(have) == _norm(want) or (isinstance(want, bool) and _norm(have) == int(want)):
            continue
        if code in IP_CODES and isinstance(want, str):
            new = bytes(int(x) for x in want.split("."))
        else:
            new = encode(code, want, raw)
        if new == raw:
            continue
        secret = code in SECRETS
        changes.append((code, new, "(hidden)" if secret else have, "(from the file, hidden)" if secret else want))
    return changes


def apply(client, changes, state_dir, host_id, log=lambda text: None):
    done = []
    for code, value, before, after in changes:
        v1.write_verified(client, {code: value}, state_dir, host_id, "v1file-" + code)
        done.append(code); log(code); time.sleep(0.5)
    return done
