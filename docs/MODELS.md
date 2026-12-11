# AirPort models

## AirPort Base Station and AirPort Extreme

| | Model | Model no. | Years | Admin protocol | Notes |
|---|---|---|---|---|---|
| ✅ | AirPort Base Station "Graphite" | M5757 | 1999-2001 | SNMP | Tested (3.84): monitoring and settings. No software Wi-Fi off |
| ✅ | AirPort Base Station "Snow" (Dual Ethernet) | M8440 | 2001-2003 | ACP v1 | Tested (4.0.9): monitoring and settings. Stores but ignores Wi-Fi off |
| ✅ | AirPort Extreme 802.11g ("flying saucer") | A1034 | 2003-2007 | ACP v1 | Tested (product ID 3, firmware 5.7): monitoring, settings, **software Wi-Fi off/on** and **WPA2**; USB printer details reported |
| ✅ | AirPort Extreme 802.11n (1st/2nd gen) | A1143 | 2007-2009 | ACP | Tested (AirPort5,105, 7.8.1): everything, one radio |
| 🟢 | AirPort Extreme 802.11n (3rd gen) | A1301 | 2009 | ACP | Expected to work: same firmware family |
| 🟢 | AirPort Extreme 802.11n (4th gen) | A1354 | 2009-2011 | ACP | Expected to work |
| 🟢 | AirPort Extreme 802.11n (5th gen) | A1408 | 2011-2013 | ACP | Expected to work |
| 🟡 | AirPort Extreme 802.11ac | A1521 | 2013-2018 | ACP | Should work (7.9.x), untested |

## AirPort Express

| | Model | Model no. | Years | Admin protocol | Notes |
|---|---|---|---|---|---|
| ✅ | AirPort Express 1st gen (802.11g) | A1084 / A1088 | 2004-2008 | ACP v1 | Tested on an A1088 (product ID 102, firmware 6.3): monitoring, settings and **software Wi-Fi off/on works** (unlike the Snow). The A1084 is the same unit for a different region's radio channels |
| ✅ | AirPort Express 2nd gen (Apple: "802.11n 1st Generation") | A1264 | 2008-2012 | ACP | Tested (AirPort4,107) on firmware 7.6.9 and 7.8.1: encrypted login, everything including AirPlay, router mode, and first-time setup from factory reset |
| ✅ | AirPort Express 3rd gen (Apple: "802.11n 2nd Generation") | A1392 | 2012-2018 | ACP | Tested (AirPort10,115, 7.8.1): everything including AirPlay |

## Time Capsule

| | Model | Model no. | Years | Admin protocol | Notes |
|---|---|---|---|---|---|
| 🟢 | Time Capsule 802.11n (1st gen) | A1254 | 2008-2009 | ACP | Expected to work |
| 🟢 | Time Capsule 802.11n (2nd gen) | A1302 | 2009 | ACP | Expected to work |
| 🟢 | Time Capsule 802.11n (3rd gen) | A1355 | 2009-2011 | ACP | Expected to work |
| ✅ | Time Capsule 802.11n (4th gen) | A1409 | 2011-2013 | ACP | Tested (TimeCapsule6,113, 7.8.1): everything including disks and file sharing flags |
| 🟡 | AirPort Time Capsule 802.11ac | A1470 | 2013-2018 | ACP | Should work (7.9.x), untested |

✅ tested on real hardware · 🟢 expected to work (same protocol and firmware family as a tested model) · 🟡 should work, but a newer firmware we haven't tested · 🔍 needs investigation · ⏳ hardware on its way

The model number is on the bottom of the unit (moulded into the rubber base on the square models). If you try the plugin on a model that isn't marked ✅, please open an issue with the result and your unit's `model` and `firmware` states.

### Tested firmware

| Model | Firmware tested |
|---|---|
| AirPort Base Station "Graphite" (M5757) | 3.84 |
| AirPort Base Station "Snow" (M8440) | 4.0.9 |
| AirPort Extreme 802.11g (A1034) | 5.7 |
| AirPort Express 1st gen (A1088) | 6.3 |
| AirPort Express 2nd gen (A1264, AirPort4,107) | 7.6.9, 7.8.1 |
| AirPort Extreme 802.11n (A1143, AirPort5,105) | 7.8.1 |
| AirPort Express 3rd gen (A1392, AirPort10,115) | 7.8.1 |
| Time Capsule 4th gen (A1409, TimeCapsule6,113) | 7.8.1 |

Everything was tested only on the firmware versions above. **Some functionality may not work correctly on other firmware versions**, even on the same model: settings can move, change format or behave differently between releases. If something misbehaves on your unit, please open an issue with its model number and firmware version.

## Properties by tested model

Which ACP property codes each tested unit returns when asked for every known code
(firmware 7.8.1 on all three). Secrets are included in the counts but never their values.
Some codes only appear once set (for example `slCl`, `tACL`, `auNP`, `fssp`), so a code
missing here may still be supported.

| Model | Codes returned |
|---|---|
| AirPort Express 3rd gen, A1392 (AirPort10,115) | 151 |
| AirPort Extreme 802.11n (AirPort5,105) | 163 |
| Time Capsule 802.11n 4th gen (TimeCapsule6,113) | 146 |

122 codes are common to all three. The rest:

| Code | Meaning | Express 3rd gen | Extreme 802.11n | Time Capsule 802.11n 4th gen |
|---|---|---|---|---|
| `6CPa` | LAN IPv6 address | ✓ |  | ✓ |
| `6CPl` | LAN IPv6 prefix length | ✓ |  | ✓ |
| `6NSb` | IPv6 DNS server #2 |  | ✓ | ✓ |
| `6NSc` | IPv6 DNS server #3 |  | ✓ | ✓ |
| `6sfw` | Enable IPv6 firewall | ✓ |  | ✓ |
| `CLTM` | CLTM??? | ✓ |  |  |
| `IDNm` | Time Capsule disk name |  |  | ✓ |
| `MaSt` | USB Mass Storage Info |  | ✓ | ✓ |
| `TMEn` | TMEn??? | ✓ |  |  |
| `acEn` |  |  | ✓ |  |
| `adHU` |  |  |  | ✓ |
| `auCC` |  | ✓ |  |  |
| `auHE` | HomeKit pairing enabled | ✓ |  |  |
| `auHK` | AirPlay HomeKit pairing data | ✓ |  |  |
| `auJD` |  | ✓ |  |  |
| `auNN` | Speaker Name | ✓ |  |  |
| `auPr` |  | ✓ |  |  |
| `auRR` | Enable AirPlay | ✓ |  |  |
| `cloD` | ?? | ✓ |  |  |
| `dWDS` | Allow this network to be extended |  | ✓ |  |
| `ddIn` |  |  |  | ✓ |
| `ddSm` |  |  |  | ✓ |
| `diSD` |  |  | ✓ | ✓ |
| `dwFl` |  |  | ✓ |  |
| `gn6?` |  | ✓ |  | ✓ |
| `gnBg` | Guest Network DHCP server start address | ✓ |  | ✓ |
| `gnEn` | Guest Network DHCP server end address | ✓ |  | ✓ |
| `gnFl` | ?? | ✓ |  | ✓ |
| `gnLe` | Guest Network DHCP server lease time | ✓ |  | ✓ |
| `gnRo` | Guest Network DHCP server router address | ✓ |  | ✓ |
| `gnSN` | Guest Network DHCP server subnet mask | ✓ |  | ✓ |
| `laIS` |  | ✓ | ✓ |  |
| `laMA` | LAN MAC address | ✓ |  | ✓ |
| `minS` | apple-minver | ✓ |  | ✓ |
| `rTSN` |  |  | ✓ |  |
| `ra1C` |  |  | ✓ |  |
| `raAu` |  |  | ✓ |  |
| `raCA` |  |  | ✓ |  |
| `raCh` | Radio channel |  | ✓ |  |
| `raCi` |  |  | ✓ |  |
| `raCl` | Hidden Network |  | ✓ |  |
| `raDe` |  |  | ✓ |  |
| `raDt` |  |  | ✓ |  |
| `raDy` |  |  | ✓ |  |
| `raEA` |  |  | ✓ |  |
| `raEV` |  |  | ✓ |  |
| `raF2` |  |  | ✓ |  |
| `raFl` |  |  | ✓ |  |
| `raIE` |  | ✓ |  | ✓ |
| `raII` |  | ✓ |  | ✓ |
| `raKT` | Rotate WPA Key |  | ✓ |  |
| `raMd` | Radio PHY mode |  | ✓ |  |
| `raMu` | Multicast Rate |  | ✓ |  |
| `raNm` | Radio name |  | ✓ |  |
| `raPo` | Radio transmit power |  | ✓ |  |
| `raR2` |  |  | ✓ |  |
| `raRe` |  |  | ✓ |  |
| `raRo` | Use interference robustness |  | ✓ |  |
| `raSk` |  |  | ✓ |  |
| `raSt` | Radio mode (0 on, 3 off) |  | ✓ |  |
| `raT2` |  |  | ✓ |  |
| `raTm` |  |  | ✓ |  |
| `raU2` |  |  | ✓ |  |
| `raWC` | Use wide channels |  | ✓ |  |
| `raWM` |  |  | ✓ |  |
| `sPLL` | ?? | ✓ |  |  |
| `syIg` | Ignored status codes | ✓ | ✓ |  |
| `sySI` | System info blob? | ✓ |  | ✓ |
| `usbF` | File sharing flags (0x04 off, 0x40 password protected) |  | ✓ | ✓ |
| `waCD` | Domain Name | ✓ |  |  |
| `wdFl` |  |  | ✓ |  |
| `wdLs` | WDS nodes |  | ✓ |  |

## Common to all three

`6!at`, `6CLa`, `6CWa`, `6CWg`, `6CWp`, `6Lfw`, `6NSa`, `6Wad`, `6Wgw`, `6aut`, `6cfg`, `APID`, `DynS`, `FlSu`, `LEDc`, `LLnk`, `PHYS`, `Prof`, `SUEn`, `SUFq`, `USBi`, `WLnk`, `WiFi`, `acPG`, `bjSd`, `buil`, `card`, `chip`, `cks1`, `cks2`, `ctim`, `dhBg`, `dhDB`, `dhDE`, `dhDL`, `dhDS`, `dhEn`, `dhFl`, `dhLe`, `dhRo`, `dhSN`, `diag`, `dirf`, `fe01`, `feat`, `hw01`, `isAC`, `laCV`, `laDS`, `laIP`, `laNA`, `laSD`, `laSM`, `lcVs`, `leAc`, `logm`, `maAl`, `maPr`, `naFl`, `ntSV`, `nvVs`, `prnI`, `prnR`, `prni`, `prop`, `rCAL`, `raDS`, `raLC`, `raLF`, `raMA`, `raNA`, `raSL`, `raSR`, `raWB`, `rteI`, `seFl`, `slfl`, `slvl`, `snAF`, `srcv`, `ssSK`, `syAM`, `syAP`, `syAR`, `syBL`, `syDs`, `syFl`, `syIn`, `syLR`, `syNm`, `syRe`, `sySK`, `sySN`, `sySt`, `syUT`, `syVr`, `syVs`, `time`, `timz`, `tmpC`, `uuid`, `waC1`, `waC2`, `waC3`, `waCV`, `waD1`, `waD2`, `waD3`, `waDC`, `waDI`, `waDS`, `waIP`, `waIS`, `waIn`, `waLL`, `waMA`, `waNM`, `waRA`, `waRO`, `waSD`, `waSM`, `wsci`
