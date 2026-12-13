import json, sys
sys.path.insert(0, "/Users/Mike/AirPortLib/src"); sys.path.insert(0, "/Users/Mike/Indigo-AirPort/dev/tools")
import creds
from airport_acp import ACPClient, AUTH_AUTO

CODES = "6CLa,6CPa,6CPl,6CWa,6CWg,6CWp,6Lad,6Lfw,6Lfx,6NS1,6NS2,6NSa,6NSb,6PDa,6PDl,6Wad,6Wfx,6Wgw,6Wte,6aut,6cfg,6fwl,6pmp,6sec,6sfw,6trd,AAU ,DRes,EZCF,LLnk,MaSt,PHYS,RUdv,RUfl,SMBs,SMBw,SUEn,SUFq,SUSv,WLnk,WiFi,aWan,acEn,acTa,auJD,auNN,auPr,auRR,cver,dWDS,dh95,dhBg,dhDB,dhDE,dhDL,dhDS,dhEn,dhFl,dhLe,dhMg,dhRo,dhSN,dwFl,ezcf,fe01,feat,fire,gn95,gnBg,gnEn,gnLe,gnMg,gnRo,gnSN,hw01,isAC,laIP,laMA,laSM,lcVs,leAc,maAl,maPr,minS,moAD,moAP,moCC,moCI,moDT,moID,moMF,moMP,moPD,moPN,moUN,moVs,nDMZ,naAF,naBg,naEn,naFl,naRo,naSN,ntSV,paFR,pdAR,pdFl,pdID,pdMC,pdUN,peAC,peAO,peID,peSC,peSN,peUN,pmPI,pmPR,pmPS,pmTa,prnI,prnR,rTSN,ra1C,raAc,raAu,raC2,raCA,raCh,raCi,raCl,raDS,raDe,raEA,raF2,raFl,raI1,raI2,raKT,raLC,raLF,raMA,raMd,raMu,raNA,raNm,raPo,raPx,raR2,raRe,raRo,raSk,raSt,raT2,raTm,raTr,raU2,raWB,raWC,raWM,seFl,slCl,slvl,snAF,snLL,snLW,srcv,suPR,syAM,syAP,syCt,syDN,syFl,syLo,syNm,syRe,sySK,sySN,syVr,syVs,tACL,timz,trCo,usbF,waC1,waC2,waC3,waCD,waCV,waD1,waD2,waD3,waDC,waDN,waDS,waIP,waIn,waMA,waNM,waRA,waRO,waSD,waSM,wbAC,wbEn,wbHN,wbHU,wbRD,wbRU,wdFl,wdLs,wsci".split(",")
H, PW = creds.host("Garage"), creds.password_for("Garage")
out, missing = {}, []
for i in range(0, len(CODES), 15):
    with ACPClient(H, PW, auth=AUTH_AUTO) as c:
        r = c.get_raw(CODES[i:i + 15])
    for k in CODES[i:i + 15]:
        v = r.get(k)
        if isinstance(v, (bytes, bytearray)):
            out[k] = bytes(v).hex()
        else:
            missing.append(k)
name = sys.argv[1]
json.dump(out, open("/Users/Mike/Indigo-AirPort/dev/state/wide-%s.json" % name, "w"))
print("saved %d codes; %d not readable: %s" % (len(out), len(missing), " ".join(missing)))
