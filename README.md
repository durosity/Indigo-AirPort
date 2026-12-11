# Indigo-AirPort

Indigo plugin for Apple AirPort base stations and Time Capsules.

Apple stopped making AirPorts in 2018 and AirPort Utility hasn't moved since, but plenty of them are still running. This plugin talks to them directly over Apple's own admin protocol (ACP, TCP port 5009), so you can monitor them and switch their Wi-Fi on and off from Indigo, HomeKit or anything else that can control an Indigo device.

The long-term aim is a replacement for AirPort Utility that covers every model Apple made. It currently monitors and controls the 802.11n/ac generation, and monitors the original Graphite and Snow base stations.

## Features

- Reads model, firmware, serial number, uptime, temperature and Apple's own status/problem list (the reasons the light goes amber)
- Wi-Fi radio state, channel and network name per radio, plus the number of wireless clients
- Network details: IP, MAC, router, NAT and DHCP status, time zone, NTP server
- Wireless client details (MAC, signal, speed, Wi-Fi type), timed access entries, access control and Time Capsule file sharing state
- Base station logs received live into Indigo, with a "Log Message Received" trigger
- Traffic per interface (byte counters and kbit/s) read over SNMP, and a read-only mode for 802.11n/ac units with no admin password stored: name, firmware, uptime, wireless clients with signal and speed, and traffic, all via SNMP "public"
- Model extras where the unit has them: sensors (temperatures, voltage, fan speed), Time Capsule disk usage and SMART status, AirPlay name on the Express
- Wi-Fi on/off: the device is a relay, so it works as a switch in HomeKit and Indigo
- Turn individual radios on or off (for example just the 5 GHz radio)
- Restart action
- Live Wi-Fi state from Bonjour without logging in, with changes picked up the moment a base station re-announces itself
- Optional auto-creation of devices for base stations found on the network
- Network scan that also finds the older units Bonjour can't see (Graphite and Snow)
- Graphite and Snow devices: name, firmware, network name, channel, closed network, WEP, IP settings, NAT/DHCP/bridging, plus uptime and wireless clients on the Graphite
- Shows "restarting" and "on (pending)" / "off (pending)" while changes take effect

## Supported models

### AirPort Base Station and AirPort Extreme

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

### AirPort Express

| | Model | Model no. | Years | Admin protocol | Notes |
|---|---|---|---|---|---|
| ✅ | AirPort Express 1st gen (802.11g) | A1084 / A1088 | 2004-2008 | ACP v1 | Tested on an A1088 (product ID 102, firmware 6.3): monitoring, settings and **software Wi-Fi off/on works** (unlike the Snow). The A1084 is the same unit for a different region's radio channels |
| ✅ | AirPort Express 2nd gen (Apple: "802.11n 1st Generation") | A1264 | 2008-2012 | ACP | Tested (AirPort4,107) on firmware 7.6.9 and 7.8.1: encrypted login, everything including AirPlay, router mode, and first-time setup from factory reset |
| ✅ | AirPort Express 3rd gen (Apple: "802.11n 2nd Generation") | A1392 | 2012-2018 | ACP | Tested (AirPort10,115, 7.8.1): everything including AirPlay |

### Time Capsule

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

## Help test other models

Only the models marked ✅ above have been tested. If you have another one (especially an **AirPort Extreme or Time Capsule 802.11ac**, or an 802.11n Extreme or Time Capsule of a different generation), you can help:

1. Add it to Indigo with **Plugins → AirPort → Scan Network for Base Stations**, and enter its admin password in the device settings.
2. Run **Plugins → AirPort → Create Diagnostic Report…** and choose the base station.
3. A report is saved to your Desktop. It lists every setting the unit reports, with passwords, names, serial numbers, MAC and IP addresses removed. Please look it over, then attach it to a [new issue](https://github.com/durosity/Indigo-AirPort/issues) with the model number from the base of the unit and anything that didn't work.

## Installation

1. Download `AirPort.indigoPlugin.zip` from the [latest release](https://github.com/durosity/Indigo-AirPort/releases/latest), unzip it and double-click the plugin to install it in Indigo.
2. Indigo installs the Python dependencies (`cryptography`, `zeroconf`) from `requirements.txt` on first start.
3. Either create an **AirPort Base Station** device and enter the base station's IP address and admin password, or tick **Auto-create devices for discovered base stations** in the plugin's configuration.

## How Wi-Fi on/off works

Turning Wi-Fi off does exactly what AirPort Utility's "Network Mode: Off" does: it changes the radio mode and the "allow this network to be extended" flag, and nothing else. Your network name, security, password and channels stay stored on the base station, so turning Wi-Fi back on brings the same network back.

AirPorts only apply configuration changes when they restart, which takes one to two minutes. With **Restart after Wi-Fi changes** ticked (the default) the plugin restarts the base station for you and shows "restarting" until it's back. Untick it and the change shows as pending until the next restart.

Every change is made carefully:

1. The current Wi-Fi configuration is read and the plugin checks it can reproduce it byte-for-byte before going any further.
2. A backup of the original is saved (in Indigo's Preferences folder, readable only by your user account).
3. Only the intended fields are changed; anything else changing aborts the write.
4. After writing, the configuration is read back and must match exactly; if it doesn't, the original is written back.
5. Then the base station is restarted.

## Devices

### AirPort Base Station

A relay device: on/off is the Wi-Fi setting.

| State | Description |
|---|---|
| `status` | online, restarting, offline, password rejected, no password |
| `credentialStatus` | ok, password rejected, not set, password changed on device |
| `name`, `model`, `productId`, `firmware`, `serialNumber` | Identity |
| `uptime`, `uptimeSeconds` | Time since last restart |
| `temperatureC` | Internal temperature, where the unit has a sensor |
| `problems`, `problemCount` | Apple's status list, e.g. "open wireless network (no security)" |
| `wifiEnabled` | Wi-Fi setting stored on the base station |
| `wifiLive` | What the radio is actually doing, from Bonjour (on, off, unknown) |
| `wifiPending` | A stored change is waiting for a restart |
| `radioCount`, `radio1_state`, `radio1_channel`, `radio1_network` (and `radio2_…`) | Per-radio details |
| `clientCount`, `clientList` | Wireless clients connected, and their MAC addresses |
| `ipAddress`, `macAddress`, `router`, `subnetMask`, `natEnabled`, `dhcpServerEnabled` | Network |
| `ledMode`, `timeZone`, `ntpServer`, `lastUpdate` | Other |

Extra states are added automatically for whatever the unit reports: `sensor_…` readings, `disk1_…` (name, SMART status, size, used, free, percent used) and, on the Express, `airplayName`, `airplayEnabled` and `airplayPasswordSet` (whether one is set; the password itself is never shown).

## Settings in the device window

Each device's settings window has a **Base station settings** section, filled in from the unit when it opens: base station name, Wi-Fi on/off, network name, a new Wi-Fi password, channels (0 = automatic) and, on an AirPort Express, the AirPlay speaker name. Anything you change is written to the base station when you save (verified, with a restart if ticked). Everything here is also available as actions.

## Actions

- **Turn On / Turn Off / Toggle**: Wi-Fi on all radios
- **Set Wi-Fi Radio On/Off**: one radio or all
- **Set AirPlay Name**, **Set or Remove AirPlay Password**, **Turn AirPlay On/Off** (AirPort Express): verified writes with a backup of the previous value, optional restart
- **Set Wi-Fi Channel** (per radio, 0 = automatic), **Set Transmit Power** (100/50/25/10%), **Set Wi-Fi Network Name**, **Set Wi-Fi Password** (networks already using WPA/WPA2), **Turn Guest Network On/Off** (once set up in AirPort Utility): edits to the Wi-Fi configuration with the same backup, read-back and restart steps as Wi-Fi on/off
- **Set Wi-Fi Security** (None, WPA, WPA/WPA2 or WPA2 Personal, with password), **Set Radio Mode** (checked against the radio's band), **Set Wi-Fi Option** (wide channels, interference robustness, allow extending), **Set Guest Network Name**
- **Set Guest Network Security**, **Add or Change Timed Access Entry** (every day between set hours, or unlimited), **Remove Timed Access Entry**
- **Set Time Capsule File Sharing**: on/off, and secured with accounts, a disk password or the device password (Time Capsules only)
- **Send System Log to Indigo**: with "Receive base station logs" on, log lines update the device and can fire a trigger
- **Set Status Light** (always on / flash on activity)
- **Change a Setting (Graphite)** and **Set WEP Key (Graphite)**: name, contact, location, network name, channel, hidden network, WEP, RTS/CTS, DNS, syslog and trap hosts, DHCP lease; each change rewrites the Graphite's configuration and is verified after its restart
- **Set Base Station Name, Contact, Location or NTP Server**, **Hide or Show Wi-Fi Network**
- **Turn LAN DHCP Server On/Off** and **Change a Setting** (Snow / early models: name, contact, location, network name, channel, hidden network)
- **Back Up Configuration**: saves every readable setting (passwords included) to a file only your user account can read
- **Write System Log to Event Log**: the most recent lines of the base station's own log
- **Set Wi-Fi On/Off (experimental, early models)**: for ACP v1 units
- **Restart Base Station**
- **Refresh Now**

## Triggers

Each can watch one base station or any of them:

- **Base Station Went Offline** / **Came Back Online**
- **Wi-Fi Turned On or Off** (uses the live Bonjour state, so changes made in AirPort Utility count too)
- **Problem Reported (amber light)**, optionally for one problem; **All Problems Cleared**
- **Base Station Restarted** (uptime went backwards)
- **Firmware Changed**
- **Time Capsule Disk Usage Above** a percentage; **Disk SMART Status Changed**
- **Wireless Client Joined** / **Left**, optionally for one MAC address (handy for presence)

## Menu items

- **Log Discovered Base Stations**: everything seen over Bonjour, with model, firmware and Wi-Fi state
- **Create Devices for Discovered Base Stations**: creates devices for any discovered unit that doesn't have one
- **Scan Network for Base Stations...**: checks every address on one or more networks (pre-filled with the ones your devices are on) and finds units Bonjour misses, including the Graphite and Snow; optionally creates devices
- **Refresh All Base Stations**

### AirPort Base Station (Graphite) and AirPort Base Station (Snow)

Custom devices whose State column shows `status` (online, offline, password rejected, no SNMP reply). States: `name`, `firmware`, `description`, `networkName`, `channel`, `closedNetwork`, `encryption`, `ipAddress`, `router`, `subnetMask`, `natEnabled`, `dhcpServerEnabled`, `bridging`, `contact`, `location`, `lastUpdate`. The Graphite adds `uptime`, `uptimeSeconds`, `clientCount` and `wanInterface`; the Snow adds `credentialStatus`, `domainName` and its MAC addresses.

These models predate encrypted admin connections: the Graphite uses SNMPv1 (the password is the community string) and the Snow sends an obfuscated password with every request. That's how Apple's own AirPort Admin Utility worked too; keep them on a network you trust.

## Bonjour and VLANs

Base stations announce themselves over Bonjour, which doesn't cross VLANs or subnets on its own. If yours are on a different network from the Indigo server, enable an mDNS proxy/reflector on your router (UniFi calls it Gateway mDNS Proxy) with both networks selected. Without it, devices still work by IP address; you just lose discovery and the live Wi-Fi state.

A base station in router (NAT) mode only announces itself on its LAN side, so it won't be discovered from its WAN side.

## Security notes

- Device passwords are stored in the Indigo database, unencrypted, and are never written to the log, even with debug logging on.
- Once logged in, base stations hand back several secrets (the admin password, Wi-Fi passwords, Time Capsule file-sharing passwords). The plugin never shows, stores or logs these.
- All communication uses the base station's encrypted session (SRP login, AES-128-CTR), the same as AirPort Utility. The old unencrypted password scheme is never used.
- Wi-Fi backups contain your Wi-Fi password and are saved with permissions that only your user account can read.

## Debugging

Turn on **Enable debug logging** in the plugin configuration. **Include ACP protocol trace** adds a line for every property sent and received (names and sizes only, never values).

The `dev` folder has the command-line tools and tests used to develop the protocol library; see `dev/README.md`.

## Protocol notes

The protocol documentation and data are also published on their own at [AirPort-Protocol](https://github.com/durosity/AirPort-Protocol), for anyone building other tools.

Everything learned about the three admin protocols (current ACP, ACP version 1 and the Graphite's SNMP configuration block), including which settings were verified on which models, is in [docs/PROTOCOL.md](docs/PROTOCOL.md), and which settings each tested model reports is in [docs/MODELS.md](docs/MODELS.md).

## Credits

The ACP protocol implementation is a Python port of parts of [node-acp](https://github.com/samuelthomas2774/node-acp) by Samuel Elliott (MIT licence), whose reverse-engineering work, building on [airpyrt-tools](https://github.com/x56/airpyrt-tools), made this possible.

## Licence

MIT. See `LICENSE`.
