"""Verified writes of individual ACP properties (current protocol).

The same safety sequence as wifi.py, for simple properties such as the
AirPlay name and password:
  1. read the current values (secrets included, internally only)
  2. back them up to a 0600 file
  3. write the new values
  4. read them back (logging in again if the unit hung up) and require an
     exact match; otherwise write the old values back
  5. optionally restart so the base station applies them

Values never appear in exceptions or logs.
"""

import json
import logging
import os
import time

from .client import ACPError, PropertyError

log = logging.getLogger("airport_acp")


class SettingChangeError(ACPError):
    pass


def _read(client, names):
    try:
        return client.get_raw(names, include_secret=True)
    except PropertyError:
        raise
    except (ACPError, OSError) as err:
        log.debug("connection lost before read (%s); reconnecting", err)
        client.reconnect()
        return client.get_raw(names, include_secret=True)


def write_verified(client, values, state_dir, host_id, label, reboot=False, optional=()):
    """values: {name: bytes}. Returns {"written", "rebooted", "backup", "note"}.

    optional: names the base station only reports while they hold a value
    (e.g. auNP, the AirPlay password, is absent when no password is set).
    For those, "absent" counts as empty before and after the write.
    """
    names = list(values)
    before = _read(client, names)
    for n in optional:
        if n in names and not isinstance(before.get(n), bytes):
            before[n] = b""
    missing = [n for n in names if not isinstance(before.get(n), bytes)]
    if missing:
        raise SettingChangeError("this base station does not support %s" % ", ".join(missing))
    result = {"written": False, "rebooted": False, "backup": None, "note": None}
    if all(before[n] == values[n] for n in names):
        result["note"] = "already set"
        return result

    os.makedirs(state_dir, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    for n in range(1000):
        path = os.path.join(state_dir, "%s-%s-%s%s.json" % (host_id, label, stamp, "-%d" % n if n else ""))
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            break
        except FileExistsError:
            continue
    else:
        raise SettingChangeError("could not create a backup file")
    with os.fdopen(fd, "w") as fh:
        json.dump({n: before[n].hex() for n in names}, fh)
    result["backup"] = path

    # One property per message: writing two or more in a single message has twice
    # left a 7.8.1 unit's admin service dead until power-cycled (AirPort5,105 with
    # five properties, TimeCapsule6,113 with two). Single writes have never failed.
    # Each in a fresh session: after one write a unit may close the session and
    # silently drop the next request (seen on TimeCapsule6,113: fssp then usbF).
    for n, name in enumerate(names):
        if n:
            time.sleep(1)
            client.reconnect()
        for attempt in (1, 2):
            try:
                client.set_raw({name: values[name]})
                break
            except PropertyError as err:
                raise SettingChangeError("the base station refused %s (%s)" % (err.name, err.code)) from None
            except (ACPError, OSError) as err:
                # The write may or may not have landed: log in again and send it once more
                # (writing the same value twice is harmless); the read-back decides.
                log.debug("connection lost during write of %s (%s); reconnecting", name, err)
                client.reconnect()
    def check():
        after = _read(client, names)
        for n in optional:
            if n in names and not isinstance(after.get(n), bytes):
                after[n] = b""
        return [n for n in names if after.get(n) != values[n]]
    wrong = check()
    if wrong:
        # Some settings (seen with slvl) close the session and only read back the new
        # value a moment later: give the unit a few seconds before deciding.
        time.sleep(4)
        try:
            client.reconnect()
        except (ACPError, OSError):
            time.sleep(4)
            client.reconnect()
        wrong = check()
    if wrong:
        try:
            for n in names:
                client.reconnect()
                client.set_raw({n: before[n]})
        finally:
            raise SettingChangeError("read-back did not match for %s; previous values written back"
                                     % ", ".join(wrong))
    result["written"] = True
    if reboot:
        # A restart request on a session that has just carried a write can be dropped
        # (seen on AirPort10,115: the unit never restarted), so use a fresh one.
        client.reconnect()
        client.reboot()
        result["rebooted"] = True
    return result


def backup_all(client, codes, path):
    """Save every readable property (secrets included) to a 0600 JSON file."""
    found = {}
    for i in range(0, len(codes), 25):
        for name, value in client.get_raw(codes[i:i + 25], include_secret=True).items():
            if isinstance(value, bytes):
                found[name] = value.hex()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump({"saved": time.strftime("%Y-%m-%d %H:%M:%S"), "host": client.host,
                   "properties": found}, fh, indent=1)
    return len(found)
