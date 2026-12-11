"""Survey an ACP v1 unit using another unit's stored password (the user says they share it).

  python3 tools/v1_survey_as.py HOST PASSWORD_UNIT OUTNAME
"""
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "AirPort.indigoPlugin", "Contents", "Server Plugin"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import creds
from airport_acp.v1 import ACPv1Client, SECRET_TAGS, decode

host, unit, outname = sys.argv[1], sys.argv[2], sys.argv[3]
c = ACPv1Client(host, creds.password_for(unit), timeout=8)
codes = [l.strip() for l in open(os.path.expanduser("~/acp-test/props.txt")) if len(l.strip()) == 4]
codes = [x for x in codes if x not in SECRET_TAGS]
found = {}
for i in range(0, len(codes), 20):
    try:
        for k, v in c.get_raw(codes[i:i + 20]).items():
            if isinstance(v, bytes):
                found[k] = v.hex()
    except Exception as err:
        for code in codes[i:i + 20]:          # fall back to one at a time
            try:
                v = c.get_raw([code]).get(code)
                if isinstance(v, bytes):
                    found[code] = v.hex()
            except Exception:
                pass
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "survey", "%s.json" % outname)
json.dump({"host": host, "protocol": "acp-v1", "properties": found}, open(out, "w"), indent=1)
print("%d readable of %d tried; saved %s" % (len(found), len(codes), out))
for k in sorted(found):
    try:
        val = decode(k, bytes.fromhex(found[k]))
    except Exception:
        val = found[k]
    print("   %s  %s" % (k, str(val)[:70]))
