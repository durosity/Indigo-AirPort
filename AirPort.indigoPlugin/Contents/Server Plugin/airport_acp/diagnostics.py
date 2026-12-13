"""Diagnostic reports for untested models: everything a unit reports, safe to share.

Removed from the report: passwords and keys (as everywhere), and anything that
identifies the owner or their network: names (base station, network, AirPlay,
disk, contact, location, domain), serial numbers, MAC addresses and IP
addresses. Kept: which settings exist, their types, and every other value,
which is what's needed to support a new model or firmware.
"""

import re
import time

from .redact import REDACTED, SECRET_TOP_LEVEL, redact_value

IDENTIFYING_CODES = frozenset({"syIn", "syNm", "syCt", "syLo", "raNm", "auNN", "IDNm", "sySN", "waDN", "laDN", "syDN",
                               "dhSL", "dhLs", "DRes", "usrd", "slCl", "ntSV", "pdNm", "peUN", "moAP", "moPN",
                               "raSL", "logm", "Prof", "cloD", "tACL", "MaSt"})
IDENTIFYING_KEYS = frozenset({"raNm", "macAddress", "MAC", "raMA", "IDNm", "name", "description", "contact",
                              "location", "hostname", "serialNumber", "uuid", "authorUUID"})
MAC_RE = re.compile(r"\b([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
IP_RE = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")


def _ip(match):
    text = match.group(0)
    return text if text in ("0.0.0.0", "255.255.255.255", "255.255.255.0") else "<ip>"


def anonymise(value, key=None):
    if key in IDENTIFYING_KEYS and value not in (None, "", b"", 0):
        return REDACTED
    if isinstance(value, dict):
        return {k: anonymise(v, k) for k, v in value.items()}
    if isinstance(value, list):
        return [anonymise(v) for v in value]
    if isinstance(value, (bytes, bytearray)):
        if len(value) == 6:
            return "<6 bytes, MAC?>"
        return "<%d bytes>%s" % (len(value), (" " + value[:16].hex()) if len(value) <= 16 else "")
    if isinstance(value, str):
        return re.sub(r"SN-\S+", "SN-<redacted>", IP_RE.sub(_ip, MAC_RE.sub("<mac>", value)))
    return value


def describe(code, raw, decoded):
    """One property for the report."""
    entry = {"bytes": len(raw)}
    if code in SECRET_TOP_LEVEL:
        entry["value"] = REDACTED
    elif code in IDENTIFYING_CODES:
        entry["value"] = REDACTED
        if isinstance(decoded, (dict, list)):
            entry["shape"] = _shape(decoded)
    else:
        entry["value"] = anonymise(redact_value(decoded))
    return entry


def _shape(value, depth=0):
    """Keys and types only, for structured values whose contents identify the owner."""
    if depth > 4:
        return "..."
    if isinstance(value, dict):
        return {k: _shape(v, depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [_shape(value[0], depth + 1)] if value else []
    return type(value).__name__


def header(plugin_version, protocol, states):
    keep = ("model", "productId", "firmware", "description", "radioCount", "loginMethod", "phyMode",
            "radio1_phyMode", "radio2_phyMode", "diskCount")
    return {"created": time.strftime("%Y-%m-%d %H:%M:%S"), "pluginVersion": plugin_version, "protocol": protocol,
            "unit": {k: anonymise(states.get(k)) for k in keep if states.get(k) not in (None, "")}}


def scrub_text(text, secrets):
    """Last pass over the finished report: remove any identifying value wherever it appears."""
    for value in sorted({v for v in secrets if isinstance(v, str) and len(v) >= 4}, key=len, reverse=True):
        text = text.replace(value, "<redacted>")
    return text



def collect(protocol, host, password, version, states):
    """A full diagnostic report (dict + scrubbed JSON text) for any base station: every readable
    setting, anonymised, plus the codes the unit refused. Shared by the plugin's report and AirPort Web."""
    import json
    from .values import decode as acp_value
    from .catalogue import LABEL_ONLY, PROPERTIES
    report = header(version, protocol, states)
    found, refused = {}, {}
    scrub = {str(states.get(k) or "") for k in ("name", "networkName", "radio1_network", "radio2_network",
                                                "serialNumber", "airplayName", "contact", "location", "domainName")}
    if protocol == "snmp":
        from airport_legacy.legacy import LegacyBaseStation, decode_config
        station = LegacyBaseStation(host, password)
        system = station.system()
        report["unit"]["description"] = re.sub(r"SN-\S+", "SN-<redacted>", system.get("description", ""))
        for key, value in decode_config(station.read_config()).items():
            found[key] = {"value": REDACTED if key in ("baseStationName", "networkName", "contact", "location", "domainName")
                          else anonymise(value)}
    else:
        codes = sorted(set(PROPERTIES) | set(LABEL_ONLY))
        if protocol == "v1":
            from .v1 import ACPv1Client, TAGS as V1_TAGS, decode as v1_value
            codes = sorted(set(codes) | set(V1_TAGS))
            reader, decoder, closer = ACPv1Client(host, password), v1_value, None
        else:
            from . import ACPClient, AUTH_AUTO
            closer = ACPClient(host, password, auth=AUTH_AUTO)
            reader, decoder = closer.__enter__(), acp_value
        try:
            reader.get_raw(["syNm"])
            for i in range(0, len(codes), 20):
                try:
                    values = reader.get_raw(codes[i:i + 20])
                except Exception:
                    values = {}
                    for code in codes[i:i + 20]:
                        try:
                            values.update(reader.get_raw([code]))
                        except Exception as err:
                            values[code] = err
                for code, raw in values.items():
                    if isinstance(raw, bytes):
                        try:
                            decoded = decoder(code, raw)
                        except Exception:
                            decoded = raw
                        if code in IDENTIFYING_CODES and isinstance(decoded, str):
                            scrub.add(decoded.strip("\x00").strip())
                        found[code] = describe(code, raw, decoded)
                    else:
                        refused[code] = str(getattr(raw, "code", raw))[:40]
        finally:
            if closer is not None:
                closer.__exit__(None, None, None)
    report["readable"], report["refused"] = found, refused
    report["summary"] = "%d settings readable, %d refused" % (len(found), len(refused))
    return report, scrub_text(json.dumps(report, indent=1, default=str), scrub)
