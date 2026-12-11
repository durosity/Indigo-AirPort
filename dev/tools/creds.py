"""Stored test-unit credentials for the dev tools.

Put your test base stations in ~/.config/airport-lab/units.json (mode 0600):

  {"units": [
      {"name": "Garden",   "host": "10.0.1.151", "password": "..."},
      {"name": "Graphite", "host": "10.0.9.7",   "password": "..."}
  ]}

Every tool then accepts a unit's name or address in place of HOST and logs in
without prompting. Passwords are only ever passed to the protocol libraries:
never printed, logged or written anywhere else. Units not in the file still
prompt as before.
"""
import getpass
import json
import os
import stat
import sys

CRED_FILE = os.path.expanduser("~/.config/airport-lab/units.json")


def _units():
    if not os.path.exists(CRED_FILE):
        return []
    mode = stat.S_IMODE(os.stat(CRED_FILE).st_mode)
    if mode & 0o077:
        sys.exit("%s must be readable only by you: run  chmod 600 %s" % (CRED_FILE, CRED_FILE))
    try:
        data = json.load(open(CRED_FILE))
    except ValueError as err:
        sys.exit("%s is not valid JSON (%s)" % (CRED_FILE, err.__class__.__name__))
    return [u for u in data.get("units", []) if isinstance(u, dict) and u.get("host")]


def _find(target):
    # "UNIT@HOST" uses UNIT's password at another address (e.g. a unit whose entry says "pending")
    target = str(target).strip().lower().split("@")[0]
    for unit in _units():
        if target in (str(unit.get("name", "")).lower(), str(unit["host"]).lower()):
            return unit
    return None


def host(target):
    """A unit name or an address -> the address."""
    if "@" in str(target):
        return str(target).split("@", 1)[1]
    unit = _find(target)
    return unit["host"] if unit else target


def password_for(target, prompt="Admin password: "):
    unit = _find(target)
    if unit and unit.get("password"):
        return unit["password"]
    return getpass.getpass(prompt)


def names():
    return [(u.get("name") or u["host"], u["host"]) for u in _units()]
