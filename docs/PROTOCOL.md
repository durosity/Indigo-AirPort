# AirPort base station protocols: what we know

Notes from building and testing this plugin against real hardware. Everything marked
**verified** was observed on a real unit; anything else is labelled as from another
source or unconfirmed. Corrections and reports from other models are very welcome.

## Which protocol does a unit speak?

| Generation | Admin protocol | Login | Found by |
|---|---|---|---|
| Graphite (802.11b, 1999) | SNMPv1 on UDP 161 | password = SNMP community (clear text) | UDP 192 discovery |
| Snow (802.11b, 2001-02) | ACP version 1 on TCP 5009 | password in every header, reversibly obfuscated | TCP 5009 reply has header version 1 |
| 802.11g Extreme / Express | probably ACP v1 or legacy header login (untested) | | |
| 802.11n / 802.11ac (firmware 7.x) | ACP on TCP 5009 (header version 0x00030001) | SRP-6a, then AES-128-CTR session | Bonjour `_airport._tcp`, or TCP 5009 |

A single unauthenticated "get features" request (command 0x1B) on TCP 5009 tells the two
ACP generations apart by the version in the reply header, and current units include their
MAC addresses in the reply. The Graphite doesn't listen on 5009 but answers a 116-byte UDP
packet (first byte 0x01) on port 192 with its MAC (0x24), IP (0x2C), name (0x30, 32 bytes),
uptime in hundredths of a second (0x50) and description (0x54, 32 bytes). **Verified** on all
of the above except the 802.11g units.

## Current ACP (802.11n / 802.11ac)

Messages start with a 128-byte header (`acpp`, version, Adler-32 header and body checksums,
body size, flags, command, error code, a 32-byte key field). Property requests are lists of
elements: 4-character name, flags (bit 0 = error), size, value.

**Login.** SRP-6a (SHA-1, 1536-bit group, user `admin`), then AES-128-CTR in each direction
with keys from PBKDF2-SHA1 of the SRP session key. Inside the session the header key field
is zero. Older firmware without SRP accepts the password obfuscated into the header key
field instead (the "legacy" login).

**Reading.** Up to ~25 properties per request is comfortable; some (thermal data, DHCP)
take seconds to answer, so allow ~90 s per read. Secrets come back once logged in: `syPW`
(admin password), `raCr`/`raWE` (Wi-Fi keys, inside `WiFi`), `usrd` (Time Capsule file
sharing passwords), `auNP` (AirPlay password, only present while one is set).

**Writing (verified on AirPort5,105, AirPort10,115, TimeCapsule6,113).**
- Writes are stored immediately but most only take effect after a restart (write `acRB` = 0).
- Units often close the session after a write, sometimes before replying. Log in again and
  read back to confirm.
- Exceptions that apply at once without a restart: the AirPlay password (`auNP`) and the
  status light (`leAc`). The AirPlay name (`auNN`) needs a restart, and so does turning
  AirPlay (`auRR`) back on (verified: the speaker reappeared only after a restart).
- Send the restart (`acRB`) on a fresh session: after a write, a restart request on the
  same session can be silently dropped.
- Write each property on its own session too: after one write a unit may close the
  session and drop the next request (TimeCapsule6,113).
- **Write one property per message.** A set request carrying several properties has
  twice left a 7.8.1 unit's admin service dead (TCP 5009 refused, everything else working)
  until it was power-cycled: AirPort5,105 with five properties, TimeCapsule6,113 with two
  (`usbF` + `fssp`). Single-property writes have never failed. Writing an empty value on
  its own is fine.

### Router mode, DHCP, reservations, port mapping (verified, A1264 on 7.6.9)

Mapped by changing them in AirPort Utility and comparing, then driven both ways with the library
(bridge -> DHCP and NAT -> bridge, each after a restart; the unit stayed reachable on its WAN
address with "Allow setup over WAN" on):

| Setting | Codes |
|---|---|
| Router mode | bridge: `raNA` 0, `raDS` 0, `raWB` 1; DHCP and NAT: `raNA` 1, `raDS` 1, `raWB` 0 (`LLnk`, `laIS` follow by themselves) |
| DHCP range, lease | `dhBg`, `dhEn` (IPv4), `dhLe` (seconds); `laIP` = the base station's LAN address (.1 of the range's /24) |
| DHCP reservations | `DRes` = `{"dhcpReservations": [{description, ipv4Address, macAddress, type: 2}]}`; active leases in `dhSL` |
| Port mappings | `fire` = `{"firewallEnabled": false, "entries": [{entryEnabled, description, tcpPublicPorts, tcpPrivatePorts, udpPublicPorts, udpPrivatePorts, hosts: [ip], serviceType, serviceName, advertiseService}]}` |
| NAT-PMP | `naFl` 1 on / 0 off |
| Default host (DMZ) | `nDMZ` (IPv4) |
| "Allow setup over WAN" | `waNM` = "disable setup over WAN" (False = allowed); only offered in router mode; applies without a restart. With it off, the unit ignores admin connections from its WAN side and is still reachable from its own network (**verified** by changing only this, captured from the LAN side over Wi-Fi). `syFl` bit 0x20 follows router mode, not this |

AirPort Utility also adds `syIg` (`{"problems": [{"code": "waCF"}]}`, problems it was told to ignore).
The library's reservation and port-mapping writers reproduce AirPort Utility's bytes exactly.

### Internet connection: DHCP or PPPoE (verified, A1264 on 7.8.1)

| Setting | Codes |
|---|---|
| Connect using | `waCV` 0x8300 = DHCP, 0x8900 = PPPoE (PPPoE needs router mode) |
| PPPoE account, password | `peUN`, `pePW` (secret) |
| PPPoE connection | Always On: `peSC` 1 (absent = Always On); Automatic: `peSC` 0, `peAC` 1; Manual: `peSC` 0, `peAC` 0 |
| Disconnect if idle | `peID`, seconds (0 = never; AirPort Utility offers 30 s to 30 min; not for Always On) |

Mapped one option at a time with AirPort Utility (read over the unit's own Wi-Fi, since with
PPPoE on and no PPPoE server its WAN side shows 0.0.0.1 and problems `ppNS`, `nDNS`), then
driven both ways with the plugin's action: DHCP bridge -> PPPoE Automatic with a 5-minute idle
timer -> DHCP bridge.

### IPv6 and the dynamic global hostname (verified, A1264 on 7.8.1, bridge mode)

| AirPort Utility | Codes |
|---|---|
| Configure IPv6: Link-local only | `6cfg` 0 |
| Automatically | `6cfg` 1, `6aut` 1 |
| Manually (Native) | `6cfg` 1, `6aut` 0; `6CWa` address, `6CWg` default route (16 bytes each), `6CWp` prefix length (64); the `6NSa`-`6NSc` DNS entries are removed |
| Live values | `6Wad` the WAN IPv6 address in use, `6Wgw` the route in use |
| Use dynamic global hostname | `wbEn` 1, `wbHN` hostname, `wbHU` user, `wbHP` password (secret), `wbAC` 1 |

AirPort Utility only accepts a link-local default route (e.g. `fe80::1`) in Native mode. Tunnel
mode (6in4) wouldn't accept made-up values and isn't mapped. The manual address fields could
only be cleared once IPv6 was back to link-local only.

### Static internet address, and WPA Enterprise / RADIUS (verified, A1264 on 7.8.1)

| Setting | Codes |
|---|---|
| Connect using: Static | `waCV` 0x8400 (0x8300 DHCP, 0x8900 PPPoE); `waIP`, `waSM`, `waRA` address, mask, router; DNS `waD1`-`waD3` (DNS obtained by DHCP: `waC1`-`waC3`); domain `waDN` |
| WPA2 Enterprise | the same `raWM` (5 = WPA2, 4 = WPA/WPA2) plus `raEA` true in the radio; RADIUS servers `raI1`, `raI2` (IPv4 text), shared secrets `raSe`, `raS2`; port 1812 is not stored |

Setting a password security mode later must turn `raEA` off too, or the network stays
Enterprise (the library does this automatically).

### Extend a wireless network (verified, A1264 on 7.8.1 extending a TimeCapsule6,113)

AirPort Utility's "Extend a wireless network" on the extender changed only the radio: `raSt` 0 -> 1,
`raNm` and `raWM`/`raCr` set to the **main** network's name, security and password, `raMd` 6 -> 9 and
the channel following the main unit, plus `pSTA` false and `dWDS` true. "Join a wireless network"
(**verified** the same way) is the same mode with `pSTA` **true** and `dWDS` **false**: a plain client,
which joined the main unit's 5 GHz band (channel 100) rather than extending it. On the main unit,
"allow this network to be extended" is `dWDS` true, which current AirPort Utility sets whenever it
creates a network.

| AirPort Utility network mode | `raSt` | `pSTA` | `dWDS` |
|---|---|---|---|
| Create a wireless network | 0 | - | true |
| Join a wireless network | 1 | true | false |
| Extend a wireless network | 1 | false | true |
| Off | 3 | - | false |

**Warning:** an extender (or a joined unit, which also bridges its Ethernet port) must not also be connected by Ethernet to the same network. AirPorts bridge
every interface and take no part in spanning tree, so the cable plus the wireless link through the
main unit forms a layer-2 loop the switch can't see. In testing this caused a broadcast storm that
took down the whole network (other VLANs included, through the gateway's mDNS proxy) until the
extender's switch port was disabled and it was unplugged. Switch loop protection / storm control help.

### "Configured" marker: `ctim` (verified, A1264 on 7.8.1)

`ctim` holds when the base station was configured, as seconds since 2001-01-01 (Apple's
reference date). AirPort Utility writes it at the end of every setup. A unit without it reports
the problem `ctim`, flashes its light amber and is listed by AirPort Utility as a *new* base
station, even if everything else is configured. Writing the current time and restarting clears
it (flags `syFl` 0x8a6c -> 0x8a0c). `lcVs` (AirPort Utility's version string) and `Prof` (its
saved profiles) are AirPort Utility bookkeeping and aren't needed for this.

### Settings only AirPort Utility 5.6 shows (verified, TimeCapsule6,113 on 7.8.1)

| AirPort Utility 5.6 | Code | Values |
|---|---|---|
| Allow SNMP Access | `snAF` | 1 = on, 3 = off (bit 0x02 turns it off; checked: SNMP stops answering, and answers again after writing 1) |
| WPA group key timeout | radio `raKT` | seconds (3600 = 1 hour, 7200 = 2 hours) |
| Multicast rate | radio `raMu` | 2.4 GHz: 2 = low, 85 = medium, 17 = high; 5 GHz: 6 = low, 18 = medium, 36 = high |
| Windows File Sharing: workgroup, WINS server | `SMBw`, `SMBs` | text; absent until set |
| Disk guest access | `usbF` bits 0x10 / 0x20 | 0x10 = not allowed, 0x20 = read only, neither = read and write (two captures, and written and read back) |
| Share disks over Ethernet WAN port | ? | not found in any readable setting (5.6 may not have written it; `aWan` isn't readable) |

**Warning:** saving with AirPort Utility 5.6 on a 7.8.1 Time Capsule also switched it from bridge to
"Share a public IP address" (`raNA`/`raDS` on) and turned its Wi-Fi on (`raSt` 3 -> 0), neither of
which was changed in the window. A second run pinned down why: choosing "Create a wireless network"
in 5.6 immediately switches Connection Sharing to "Share a public IP address" in the window, before
anything is saved (and fills in a default "Apple Network xxxxxx" name and a 10.0.x.2-200 DHCP range).
With the Internet tab set back to "Off (Bridge Mode)" before clicking Update, the unit stayed a bridge.
"Use wide channels" (`raWC`) didn't change even though it was unticked, and unticking "Allow this
network to be extended" changed nothing either (`dWDS` was already false), so 5.6's view of those
can't be trusted on 7.8.1. Check the Internet tab before clicking Update.

### Graphite router mode and port mapping (verified with AirPort Admin Utility, firmware 3.84)

Offsets in the 17,408-byte configuration block:

| Offset | Meaning |
|---|---|
| 0x0448 bit 0x01 | AirPort to Ethernet bridging |
| 0x0449 bit 0x80 | Distribute IP addresses (DHCP server on the AirPort side) |
| 0x0449 bits 0x04 + 0x02 | Share a single IP address (NAT); clear with 0x80 set = "share a range of IP addresses (DHCP only)" |
| 0x0117 bit 0x20 | Internet side: configure using DHCP (clear = manually) |
| 0x0117 bit 0x80 | Ethernet clients bridged; clear = "Ethernet client computers also share a single IP address (using NAT)" |
| 0x0CF4-0x0CF5 / 0x0CF8-0x0CF9 | DHCP range start / end: the last two octets (e.g. 01 02 = x.x.1.2) |
| 0x0D2A-0x0D2D / 0x0D2E | the base station's own address and mask on its network (10.0.1.1 by default; follows the DHCP range) |
| 0x0D62 | number of port mappings, little-endian (up to 20); bit 0x04 of 0x0449 turns port mapping on |
| 0x0D72, 0x0D9A | public address, high and low 16 bits (one 2-byte entry per mapping, 20 entries per table) |
| 0x0DC2 | public port |
| 0x0DEA, 0x0E12 | private address, high and low 16 bits |
| 0x0E3A | private port |

The bridge setup reads 0x0448/0x0449 = 01 00. NAT with DHCP: 00 86. DHCP range only: 01 80 (bridging is
forced on and greyed out; the utility then insists on a manual Internet address and removes port mappings).
Deleted port mappings stay in the tables; only the count changes. Turning NAT on, the utility reset the
DHCP range end to .200.

### Graphite connection types, modem and PPPoE (verified, AirPort Admin Utility, firmware 3.84)

AirPort Admin Utility only keeps the settings of the connection type selected when saving. Every
non-Ethernet type needs NAT, and the Ethernet side then answers only at its placeholder address
**192.42.249.12** (also stored as the configured IP, 0x046A and 0x0D4A, with router and DNS cleared).
Captures were taken in each mode through a host on the same segment given a 192.42.249.x address.

| Connect using | 0x0460 | 0x43AD (AOL) | 0x43AF (V.34) | notes |
|---|---|---|---|---|
| Ethernet | 00 | 0 | 0 | |
| PPPoE | 01 | 0 | - | PPPoE flags: 0x0107 = 04, 0x043D bit 0x20 |
| America Online (DSL) | 01 | 1 | - | PPPoE flags; account `aolnet/abc.prod.dsl.apple.1.AirPort` |
| Modem (V.90) | 03 | 0 | 0 | |
| Modem (V.34) | 03 | 0 | 1 | `+MS=11` added to the modem setup string |
| AOL (AOLnet, V.90) | 03 | 1 | 0 | account `aolnet/abc.prod.dlp.apple.1.AirPort`; 0x010A bit 0x02 (AOL login script); preset DNS |
| AOL (AOLnet, V.34) | 03 | 1 | 1 | as above, plus `+MS=11` |

| Offset | Meaning |
|---|---|
| 0x3EAA | account name (modem, PPPoE and AOL share it): length byte + text |
| 0x3EB4 | password (shared): length byte + text, in plain text |
| 0x3EC2 | PPPoE service name: length byte + text |
| 0x0346 | PPPoE disconnect-if-idle, 10-second units (0x1e = 5 minutes, 0 = never) |
| 0x0347 | PPPoE flags: 0x40 = always stay connected, 0x04 = automatically connect |
| 0x017A | modem disconnect-if-idle, 10-second units (0x06 = 1 min, 0x3c = 10 min, 0xb4 = 30 min) |
| 0x017B | modem flags: 0x08 = automatically dial, 0x02 = pulse dialing (0x04 and 0x01 constant) |
| 0x018A... (2 bytes every 16 bytes) | modem area, read as one stream: main and alternate number lengths (1 byte each), setup string length + Hayes string (e.g. `NC16&FX3S0=0&W`; `X3` = ignore dial tone, `NC16` probably the country), then both numbers as packed digits ending in nibble `e` |
| 0x43B1, 0x43B3 | changed with the first modem settings (probably country and dialling) |
| 0x0D08 | DHCP lease time, seconds (3600 = 60 minutes) |
| 0x0336, 0x0356 | change on entering PPPoE and stay set; not separated |

0x0449 refinement: with PPPoE it read 82 (DHCP 0x80 + NAT 0x02); the 0x04 seen with Ethernet + NAT is
something else, not NAT.

### Graphite configuration file

AirPort Admin Utility's exported configuration for the Graphite is the raw configuration block: the
first 17,336 bytes (up to and including the first checksum at 17,334). It matched a live SNMP read
byte for byte except 0x76-0x7B: the read community ("public"), which the base station blanks when read
over SNMP but the file includes. The admin password (the read/write community at 0x96) is blank in the
file, as in an SNMP read.

### Snow and 802.11g configuration files (AirPort Admin Utility, verified on the Snow, 4.0.9)

AirPort Admin Utility's export for the Snow is the same kind of XML property list as AirPort Utility's
for 802.11n/ac units: about 90 named ACP v1 settings with plain values. It starts with an
`APPLE-CONFIG` entry that is a fixed header, not a signature
(`APPLE-CONFIG` then 00 00 00 00 00 00 00 01 00 00 00 01 and zeros), and `cver` 33816576. Unlike
AirPort Utility's, passwords are not encrypted: the Wi-Fi key (`raWE`), modem, PPPoE and printer
passwords and the base station's read password (`syPR`) are stored as plain values. Defaults seen in
a factory-fresh export:

| Setting | Code | Default |
|---|---|---|
| Connection type | `waCV` | 768 (0x300) = Ethernet using DHCP; 0x400 = manual |
| DHCP range / lease | `dhBg`, `dhEn`, `dhLe` | 10.0.1.2 to 10.0.1.200, 14,400 seconds |
| The base station's own address | `laIP`, `laSM` | 10.0.1.1 / 255.255.255.0 |
| Modem idle disconnect | `moID` | 600 seconds |
| Modem country, auto-dial, pulse, ignore dial tone | `moCC`, `moAD`, `moPD`, `moDT` | 22, on, off, off |
| PPPoE always on, auto-connect, idle | `peAO`, `peAC`, `peID` | off, on, 0 |
| Port mappings, MAC access list | `pmTa`, `acTa` | empty 16-byte tables (the access list has the 802.11g layout) |

The Snow's router mode and port mapping table were captured but not decoded: in NAT mode the Snow
stopped answering configuration requests from its WAN side altogether (it only accepts them from its
private side), so later rounds need a computer on its LAN port or Wi-Fi.

### Converting between families

The three file formats share enough to convert between them, with clear losses:

- Network name, hidden network, channel, base station name / contact / location, router mode
  (bridge, DHCP and NAT), DHCP range and lease carry over everywhere. "DHCP only" (share a range)
  exists only on the Graphite.
- Security: WPA / WPA2 / Enterprise exist only on 802.11n/ac units (and WPA2 on the 802.11g units);
  the Snow and Graphite do WEP only, which 802.11n/ac units don't offer.
- Only one network converts: a separate 5 GHz network and the guest network have nowhere to go on the
  single-radio models.
- Port mappings: 802.11n/ac units map port ranges per TCP / UDP with descriptions; the Graphite maps
  one port per entry (up to 20); the Snow's table isn't decoded yet.
- Access control: timed access (802.11n/ac) and MAC lists (802.11g, Snow, Graphite) don't convert.
- The Internet connection is deliberately never applied to another unit: a static address would clash
  and PPPoE or a modem would take it off the network. Written into a file it converts as far as the
  format allows.

### AirPort Utility configuration files (.baseconfig)

File > Export Configuration File writes an XML property list. Its keys are the base station's own
ACP property codes with natural plist values: strings (IP addresses as text, IPv6 as text),
integers, booleans, and dictionaries/arrays for the structured settings (`WiFi`, `DRes`, `fire`,
`tACL`, `timz`, ...). About 155 codes on 7.8.1 units, including status and identity ones
(`syUT`, `sySN`, `raSL`, ...). Secrets are not in the readable part: `secureProperties` holds them
encrypted (a fixed-key stream cipher: three files from different units share their first 261 bytes),
and `APPLE-CONFIG` (32 bytes, different per file) looks like a signature over the file. `Prof`
(AirPort Utility's saved profiles) is binary and contains the admin password in clear inside the
base station's own copy, so exports must not include it. AirPort Utility 5.6 can export **without**
encrypting passwords: then there's no `secureProperties`, and the secrets appear as ordinary keys
instead (radio `raCr`/`raWE`/`raSe`/`raS2`, and `usrd`, `fssp`, `pePW`, `auNP`, `snCS` and its
`snR*`/`snW*` siblings, `syPR`, `moPW`, `pdPW`, `wbHP`, `wbRP`, `dMac`), which lists exactly what the
encrypted section holds. The admin password (`syPW`) is in neither. 5.6's "encrypt" choice made no
difference to an encrypted file's bytes, and 5.6 exports about 223 codes against the newer utility's
154 (the extras are older settings: modem `mo*`, DNS proxy `dhD*`, the old MAC list `acEn`/`acTa`,
the old port map `pmTa`). Comparing a unit's AirPort Utility file
with the unit itself, value by value, gives no differences, which confirms the mapping.

### First-time setup of a factory-reset unit (verified, A1264 on 7.6.9)

- A reset 802.11n unit starts in router mode with an open network "Apple Network xxxxxx" and the
  admin password `public`, and lists `pubP`, `opNW`, `waCF`, `DubN`, `waRj` as problems.
- It ignores admin connections (even ping) from other network segments, but answers anything on
  its own segment, including its IPv6 and IPv4 link-local addresses before it has a DHCP lease, so
  it can be set up over Ethernet from a computer on the same network (no need to join its Wi-Fi).
- On 7.8.1 a reset unit doesn't list `pubP`; it's recognisable by its default name "Base Station xxxxxx" and the problems `waCF` + `opNW`.
- The encrypted (SRP) login works with `public`. Writing `syNm`, `raNA` = 0 and `raDS` = 0
  (bridge mode), the Wi-Fi name/security/password, then `syPW` sets it up; the new admin
  password works immediately, and after a restart it is an ordinary bridge with a DHCP address.
- An unnamed Express advertises its base station name as its AirPlay speaker name; `auNN` only
  exists once a speaker name is set, but `auRR` is always present on an Express (never on
  Extremes or Time Capsules), which identifies it.

### Useful properties

| Code | Meaning | Notes |
|---|---|---|
| `syNm`, `syCt`, `syLo` | name, contact, location | contact/location absent until set |
| `syAM`, `syAP`, `syVs`, `sySN` | model, product ID, firmware, serial | |
| `syUT` | uptime (s) | resets on restart |
| `sySt` | problem list (the amber-light reasons) | e.g. `opNW` = open network |
| `tmpC`, `sySI` | temperature (tenths of °C), sensor list | sensor values are signed 64-bit; −255 = no sensor |
| `leAc` | status light: 1 always on, 2 flash on activity | **verified** (persists) |
| `syRe` | Wi-Fi region / country code (u32; e.g. 8 Austria, 36 United Kingdom, 0 United States) | **verified**: written and restarted, the unit sets its radios' `country`/`iso_cc` itself. Editing those in `WiFi` directly is undone at the next restart. `ssSK` is the regulatory group (e.g. ETSI) |
| `LEDc` | not the status light (reverts on restart) | |
| `ntSV` | NTP server | blank = "set time automatically" off (**verified**) |
| `timz` | time zone | CFB0 dict `{zoneVersion, zoneName, zoneFile}`: tz database version, zone name, and the compiled TZif rules (AirPort Utility sends the rules; writing one built from `/usr/share/zoneinfo` works, **verified**). Absent on a unit never given a zone |
| `snCS` | SNMP community | absent = the default `public` (**verified**) |
| `SUEn`, `SUFq` | check for firmware updates, and how often in seconds (604800 weekly, 2592000 monthly) | **verified** |
| `syDN` | local (Bonjour) hostname, e.g. `AirPort-Express-802-11n` | |
| `raSL` | wireless clients, per interface | each entry: `macAddress` (text), `rssi`/`noise` (signed 64-bit dBm), `txrate` (Mb/s), `phy_mode`, `rates`, rx/tx packets and bytes, `timeAssoc` (s), `inact` |
| `slCl` | syslog destination (4-byte IPv4) | absent until set; **verified** on all three 802.11n models: logs start arriving on UDP 514 after a restart |
| `slvl` | syslog level 0-7 | |
| `MaSt` | Time Capsule disks (size/used/free MB, SMART) | |
| `auNN`, `auNP`, `auRR` | AirPlay name, password, enabled | Express |
| `logm` | system log | |
| `WiFi` | the whole wireless configuration (CFB0 plist) | see below |

### Timed Access Control (`tACL`)

A CFB0 dictionary: `entries` is a list of `{macAddress, description, wirelessAccessTimes, expiryTime}`.
AirPort Utility always includes a catch-all entry for `00:00:00:00:00:00` ("Unlimited",
`t=0-0`, expiry 2^64-1) and sets `acEn` on each radio. Access times are strings: "every day 09:00-17:00" is `t=9-17`,
and the catch-all's unlimited access is `t=0-0`. Adding and removing entries with our
own encoder was **verified** on a TimeCapsule6,113 (the unit's bytes round-trip exactly).
A range limited to certain days has a 7-character mask first, Monday to Sunday, letter =
included and `-` = excluded: Saturday 10:00-12:00 is `days=-----s-;t=10-12` (**verified**);
weekdays is `days=mtwtf--` (both **verified**); an entry can hold several ranges. AirPort Utility also writes a `cloD` record of its changes (per-device UUIDs,
nanosecond timestamps). **The list only takes effect after a restart** (verified with a phone on a
TimeCapsule6,113: a new entry was ignored until the unit restarted; then the phone was refused
outside its window and admitted inside it). Already-connected clients are not disconnected when
the list changes. Times follow the unit's time zone (`timz`, e.g. Europe/London).

### Time Capsule file sharing

`usbF` holds file-sharing flags. Observed on a TimeCapsule6,113: 0x410 sharing on with
accounts; 0x414 file sharing turned off (bit 0x04); 0x450 sharing on, secured with a disk
password (bit 0x40). The disk password itself is `fssp` (absent until set). The "base
station password" mode hasn't been captured yet.

### SNMP on 802.11n units

All three 802.11n units tested answer SNMP with the community `public` (no password),
reporting MIB-II (interfaces with counters: `mgi0/1` Ethernet, `wlan0/1` radios, `bridge0`)
and Apple's enterprise MIB under `1.3.6.1.4.1.63.501.3`: `.1.1` name, `.1.5` firmware,
`.2.1` wireless client count, `.2.2.1.<field>.<mac>` per client (MAC, rates, signal,
noise, rate). Useful for read-only monitoring without the admin password.

### Problem codes (`sySt`)

The plugin shows each problem with the short title AirPort Utility uses, for example
`opNW` Unsecured Wireless Network, `fslo` Disk space is low, `fsck` Disk needs repair,
`SSdF` disk is failing, `upAv` Firmware update available, `nDNS` No DNS Servers,
`DubN` Double NAT, `waNL` Ethernet unplugged.

### The `WiFi` configuration

A CFB0 binary plist (`CFB0` + object + `END!`; markers 0x0x null/bool, 0x1n ints, 0x4n data,
0x70 string, 0xA0 array, 0xD0 dict). Integers must keep their original width when
re-encoded or the unit sees a different blob. `radios` is a list, one dict per radio:

| Key | Meaning | Values (verified unless noted) |
|---|---|---|
| `raSt` | network mode | 0 create a network, 1 join (label only), 3 Wi-Fi off |
| `raNm` | network name | |
| `raCh`, `raCA` | channel, automatic channel | with `raCA` true the unit picks a channel after each restart and reports it in `raCh` |
| `raPo` | transmit power % | 100, 50, 25, 10 |
| `raCl` | hidden network | |
| `raWM` | security | 0 none, 1/2 WEP, 3 WPA Personal, 4 WPA/WPA2 Personal, 5 WPA2 Personal (6, 7 seen as WPA/WPA2: unconfirmed) |
| `raCr` | Wi-Fi password | stored as data (bytes) once set; an empty string on open networks |
| `raWE` | WPA pre-shared key | **verified**: PBKDF2-HMAC-SHA1(password, network name, 4096, 32), on main and guest networks. Must be recomputed whenever a secured network's name or password changes |
| `acEn` | access control on | AirPort Utility turns it on with the first Timed Access entry |
| `raMd` | radio mode | 1 802.11b, 2 802.11b/g, 4 802.11a, 6 802.11n (b/g), 8 802.11n only (5 GHz) seen as a/n; 3 (g only) and 7 (n only, 2.4) accepted but a Wi-Fi scan can't tell them from 2 and 6; 5 is 802.11n (a) |
| `raWC` | wide channels (5 GHz) | |
| `raRo` | interference robustness | |
| `dWDS` | allow this network to be extended | AirPort Utility clears it when Wi-Fi is turned off |
| `vaps[0]` | guest network | `Enabled`, `raNm`, `raWM` (same values as the main network); securing it adds `raCr`, `raWE`, `raSk` (true), `raKT` (3600), `raEA`, `rTSN` |

Every field in this table except `raWM`/`raMd` values beyond those listed, `raWC`, `raRo` and
`dWDS` was written, survived a restart and read back correctly on AirPort5,105 (one radio),
AirPort10,115 and TimeCapsule6,113 (two radios, including guest `Enabled`), using
`dev/tools/acp_battery.py`.

Single-radio units (AirPort5,105) also expose `raSt`, `raCh`, `raNm` etc. as top-level
properties; they follow the `WiFi` blob automatically.

Security was mapped by setting `raWM` on a test unit, restarting, and reading what the
Mac's Wi-Fi scan reported for that channel.

## ACP version 1 (AirPort Snow)

Same 128-byte header with version 1; no login, the password goes in every header's key
field (XOR with a fixed keystream). One request per connection; the unit closes it after
replying. Request elements carry no value; in replies flag 2 means the value is XOR-ed
with the same keystream. Writes use a streamed body; an `acRB` element with no value
restarts the unit. **Verified** on a Snow (4.0.9): reading all settings; writing contact, location, network
name, channel, hidden network and LAN DHCP (`laDS`), all applied after a restart (the
network disappeared while hidden and reappeared on its original channel once restored);
`raSt` is stored but the Snow's radio ignores it (no software Wi-Fi off). WEP (**verified**): `raWM` 1 = WEP, 0 = none; `raWE` = the key as raw
bytes (5 for 40-bit). Writing the 10 hex digits as 5 bytes lets a device join with that hex key
(tested from an iBook). AirPort Admin Utility instead treats what you type as a password and
derives the key from it (e.g. "1A2B3C4D5E" became 61ae68c27c), and offers 40- and 128-bit.
`laDS` can be on
without the Snow handing out addresses: it only distributes them when its sharing setup
(`raDS`/`raNA`) says so, which AirPort Admin Utility confirms (a Snow with `laDS` 1 and `raDS`/`raNA` 0
shows no DHCP or NAT).

**AirPort Express 802.11g** (A1088, product ID 102, firmware 6.3, **verified**) also speaks ACP
version 1. It reports 137 of the 465 property codes tried, including some that appear on
later models: `raSt`, `raCA`, `raMd`, `raPo`, `leAc`, `slCl`/`slvl`, `syUT` and the AirTunes
speaker settings `auNN`/`auRR`. Its Wi-Fi security uses the same scheme as the 802.11n units:
`raWM` (5 = WPA2 Personal, confirmed by a Wi-Fi scan), `raCr` the password and `raWE` the
WPA key PBKDF2-HMAC-SHA1(password, network name, 4096, 32), both sent obfuscated. Unlike the Snow, writing `raSt` = 3 and restarting **turns
the Wi-Fi off** (its network disappeared from a Wi-Fi scan), and 0 turns it back on.

**AirPort Extreme 802.11g** (A1034, product ID 3, firmware 5.7, **verified**) behaves the same
way: 185 readable properties, Wi-Fi off/on via `raSt` (network gone from a Wi-Fi scan, then
back), name/contact/location/network/channel writes applied after a restart (a fixed channel
needs `raCA` = 0), and WPA2 via `raWM`/`raCr`/`raWE` (a phone joined with the password). It
adds USB printer fields (`USBi` describes what is plugged in, `USBs`, `USBo`, `usbF`) and has
no AirTunes settings. With automatic channel on it reports channel 1 while the radio is off;
its status light setting (`leAc`) reads 0: this model has no status light option at all (AirPort Utility 5.6 offers none), so the value means nothing. On the 802.11g Express, as on the 802.11n models, 1 = always on and 2 = flash on activity (verified with AirPort Utility 5.6 and by writing it back).

**MAC address access control on the 802.11g models** (verified on the AirPort Express 802.11g,
A1088, firmware 6.3, against AirPort Utility 5.6's "Access Control → Local" and with a phone):
`acEn` 1 turns it on; `acTa` is the list: a 16-byte header with the entry count (big-endian u32)
at offset 4, then one 40-byte entry per device: the 6-byte MAC address followed by a
zero-padded description. It is a plain allow-list (no times). After a restart, a device not on
the list can't join and a listed one can. A write with the count missing is ignored (the unit
keeps the old list), which is why guessing the layout failed. "RADIUS" is the alternative mode.

**Graphite access control list** (verified, firmware 3.84, against AirPort Admin Utility on an
iBook): entry count `accessControlCount` (0xF87, 2 bytes), MAC addresses in 6-byte slots from
0xF8A, descriptions in 20-byte slots from 0x1CC8, entries sorted by MAC address, and bit 0x80 of
the byte at 0x448 (which also holds the bridging flag) turns access control on. Our writer
reproduces AirPort Admin Utility's bytes exactly, and adding/removing entries through it is
verified after the restart.

The Snow also answers SNMPv1, but only with its password as the community (not `public`),
describing itself as "Base Station V3.81 Compatible". It offers MIB-II (interfaces and
counters, routing, ARP) and a Lucent/Karlnet section (`1.3.6.1.4.1.731.100`) from its
WaveLAN-based radio, but **not** the Graphite's configuration block (`.762.2.2.1.1` returns
noSuchName), so ACP v1 is its only way to change settings. Setting its log destination
(`slCl`, plus `slvl` 6) and restarting produced no syslog messages within two minutes.

## The Graphite (SNMPv1)

The whole configuration is a 17,408-byte block read as 68 OCTET STRINGs from
`1.3.6.1.4.1.762.2.2.1.1.<1..68>`. Fields sit in a 16-byte-wide grid (a field of R rows ×
C columns at offset O covers bytes O + r·16 + c). **Verified:**
- The read-back copy blanks the SNMP communities. Refilling them (read/write = the
  password, read/trap/remaining = `public`, remaining count 6 at 0xB6) reproduces the
  stored checksum exactly. WEP keys are not blanked.
- Writing: set the 16-bit little-endian byte-sum checksum of bytes 0..17333 at 17334,
  zero everything from 17336, put a second checksum of bytes 0..17335 at 17336, send the
  68 chunks to `.762.2.3.1.1.<k>`, then write INTEGER 17336 to `.762.2.1.2.0` and
  `.762.2.1.3.0`. The unit saves and restarts in about 27 seconds.
- Tested fields: name, contact, location, network name, channel, hidden network, WEP on,
  all four WEP keys and the key selector, deny unencrypted, RTS/CTS and threshold,
  distance/rate, microwave robustness, DNS servers, DHCP lease, default TTL, trap host (a
  trap arrived at the new host), syslog host (stored, but no messages arrived within two
  minutes of a restart; its default destination is the broadcast address).
- It does not answer SNMP with the community `public`.
- Wireless clients: count at `.762.2.5.1.0`, MACs at `.762.2.5.2.1.11.<n>`.

Field offsets come from Jon Sevy's published configurator; the write procedure and the
community handling were confirmed here. Still to map: access control list, port
mappings, PPPoE/modem, SNMP access list.

## Credits

The ACP implementation started as a port of [node-acp](https://github.com/samuelthomas2774/node-acp)
(MIT, Samuel Elliott), which built on [airpyrt-tools](https://github.com/x56/airpyrt-tools).
Graphite and Snow details were confirmed against Jon Sevy's AirPort configurators.
