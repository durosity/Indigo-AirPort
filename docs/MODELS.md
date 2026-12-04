# Properties by model

Which ACP property codes each tested unit returns when asked for every known code
(firmware 7.8.1 on all three). Secrets are included in the counts but never their values.
Some codes only appear once set (for example `slCl`, `tACL`, `auNP`, `fssp`), so a code
missing here may still be supported.

| Model | Codes returned |
|---|---|
| AirPort Express 802.11n 2nd gen (AirPort10,115) | 151 |
| AirPort Extreme 802.11n (AirPort5,105) | 163 |
| Time Capsule 802.11n 4th gen (TimeCapsule6,113) | 146 |

122 codes are common to all three. The rest:

| Code | Meaning | Express 802.11n 2nd gen | Extreme 802.11n | Time Capsule 802.11n 4th gen |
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
