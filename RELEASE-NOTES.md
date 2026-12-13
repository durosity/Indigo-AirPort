# Release notes

## v0.0.82

- Device window: network mode (create / join / extend, with the UNPLUG ETHERNET safeguard; never restarted for join / extend) and the advanced settings (SNMP access, multicast rate, WPA group key timeout; on Time Capsules disk guest access and Windows workgroup / WINS). They start at "Leave as it is", so the window still opens instantly; tested on a Time Capsule.
- Library: whether an AirPlay password is set.

## v0.0.81

The first release since v0.0.44: everything below has been tested on real hardware (Graphite 3.84, Snow 4.0.9, AirPort Extreme 802.11g 5.7, AirPort Express 802.11g 6.3, AirPort Express 802.11n A1264 7.6.9 and 7.8.1, AirPort Express A1392 7.8.1, AirPort Extreme A1143 7.8.1, Time Capsule A1409 7.8.1) unless marked otherwise.

### New: set up a new base station
- **Plugins → AirPort → Set Up New Base Station…**: first-time setup of a factory-reset unit without AirPort Utility. Base station name (Apple's default for the model, overridable), router mode, network mode (create, **join** or **extend** a network), network name and password, region, time zone and a new admin password; the device is then created in Indigo.
- Reset 802.11n/ac units are found over Bonjour (including macOS's own, for units with only a self-assigned address) and recognised on 7.6.9 and 7.8.1; older models by address.
- Marks the unit as configured (`ctim`), as AirPort Utility does; without it a set-up unit flashes amber and shows as new.
- Join and extend never restart the unit while it's cabled (a cabled extender makes a network loop): you unplug the cable and power-cycle it.
- Defaults in the plugin's configuration: admin password, Wi-Fi password, Wi-Fi region, time zone.

### New: configuration files
- **Export Configuration…** (one or all base stations) and the **Export Configuration (backup)** action for schedules, to a backup folder of your choice.
- **Import Configuration…** with a preview of every change; files from this plugin, AirPort Web, AirPort Utility 5.6/6.x and AirPort Admin Utility.
- Any format, either way: a file from one kind of base station can be imported onto another (converted, with a list of what can't be carried over), and any base station can be exported as AirPort Utility (802.11n/ac), AirPort Admin Utility (Snow, 802.11g) or (Graphite) files. Graphite files are byte-identical to AirPort Admin Utility's.
- Optional plain-text passwords in exports and restores (Wi-Fi, disk, PPPoE, AirPlay, SNMP; never the admin password).

### New settings
- **Set Network Mode (Create / Join / Extend)** for set-up 802.11n/ac units, with the same UNPLUG ETHERNET safeguard (awaiting a live test)
- Snow / 802.11g configuration files (export and import)
- Router mode, DHCP range, DHCP reservations, port mappings, NAT options, setup over WAN
- Internet connection: DHCP, static, PPPoE; WPA Enterprise (RADIUS)
- Wi-Fi region, time zone and automatic time, SNMP community, firmware update checks
- Time Capsule disk accounts (add, change, remove; passwords never shown)
- **Advanced Settings**: SNMP on/off, WPA group key timeout, multicast rate, Windows workgroup / WINS, disk guest access (the settings only AirPort Utility 5.6 shows)
- AirPort Express 802.11n (A1264) support
- 802.11g models: MAC address access control, WEP in the device window
- Graphite: router mode and DHCP, port mappings (up to 20), Internet connection, MAC access control, WEP keys; connection details (PPPoE, modem, AOL) shown

### Other changes
- Device window: base station settings greyed out until the unit has been read with its password; region and time zone added
- Default poll interval in the plugin's configuration
- Polls no longer read the admin password back from the unit
- Old device types removed (v0.0.45)
- Many fixes found while testing; see the commit history.

### Safety notes
- Join / extend: never leave the unit cabled to the same network.
- AirPort Utility 5.6 on 7.8.1 firmware switches a unit to router mode when "Create a wireless network" is chosen; check the Internet tab before saving.
