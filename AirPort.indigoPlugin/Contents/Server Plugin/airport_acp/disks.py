"""Time Capsule / AirPort Disk file sharing: accounts and security (verified on a TimeCapsule6,113).

usrd = {"users": [{"name", "password", "fileSharingAccess"}]}: the accounts used when shared disks
are secured "With accounts". Passwords are stored in plain text on the base station, so they're
never returned by this module (only names and access levels). fileSharingAccess: 0 = read and write,
1 = read only, 2 = not allowed (AirPort Utility's three choices).

usbF flags: 0x04 = file sharing off; 0x40 = secured with a password (the disk password in fssp, or,
with fssp empty, the base station password) instead of accounts.
"""

from . import cflbinary

ACCESS = {0: "readwrite", 1: "readonly", 2: "none"}
ACCESS_CODE = {v: k for k, v in ACCESS.items()}
ACCESS_LABEL = {"readwrite": "Read and write", "readonly": "Read only", "none": "Not allowed"}
SHARING_OFF, SHARING_PASSWORD = 0x04, 0x40
# Guest access (verified with AirPort Utility 5.6 on a TimeCapsule6,113, 7.8.1, two captures):
# 0x10 = not allowed, 0x20 = read only, neither = read and write. "Share disks over the Ethernet WAN
# port" didn't show up in any readable setting (5.6 may not have written it), so it isn't offered.
GUEST_NONE, GUEST_READ_ONLY = 0x10, 0x20
GUEST_MASK = GUEST_NONE | GUEST_READ_ONLY


def guest_access(flags):
    return "none" if flags & GUEST_NONE else ("readonly" if flags & GUEST_READ_ONLY else "readwrite")


def set_guest_access(flags, access):
    flags &= ~GUEST_MASK
    return flags | {"none": GUEST_NONE, "readonly": GUEST_READ_ONLY}.get(access, 0)


def accounts(raw):
    """[{"name", "access"}] without passwords."""
    if not raw:
        return []
    return [{"name": u.get("name", ""), "access": ACCESS.get(u.get("fileSharingAccess", 0), "readwrite")}
            for u in cflbinary.parse(raw).get("users", [])]


def set_accounts(raw, wanted):
    """New usrd value for the list `wanted` = [{"name", "access", "password" (blank = keep)}].

    Existing accounts keep their password unless a new one is given; new accounts need one."""
    current = {u.get("name"): u for u in (cflbinary.parse(raw).get("users", []) if raw else [])}
    users, seen = [], set()
    for w in wanted:
        name = (w.get("name") or "").strip()
        if not name:
            continue
        if name in seen:
            raise ValueError("two accounts are called %s" % name)
        seen.add(name)
        password = w.get("password") or current.get(name, {}).get("password")
        if not password:
            raise ValueError("enter a password for the new account %s" % name)
        users.append({"password": password, "fileSharingAccess": ACCESS_CODE.get(w.get("access", "readwrite"), 0),
                      "name": name})
    return cflbinary.compose({"users": users})


def sharing_state(usbF_raw, fssp_raw):
    """("off" | "accounts" | "disk" | "device") from the flags and whether a disk password is set."""
    flags = int.from_bytes(usbF_raw, "big") if usbF_raw else 0
    if flags & SHARING_OFF:
        return "off"
    if flags & SHARING_PASSWORD:
        return "disk" if fssp_raw else "device"
    return "accounts"


def sharing_values(usbF_raw, mode, disk_password=""):
    """Values to write for a file sharing mode ("off", "accounts", "disk", "device")."""
    flags = int.from_bytes(usbF_raw, "big")
    if mode == "off":
        flags |= SHARING_OFF
        out = {}
    else:
        flags &= ~SHARING_OFF
        if mode == "accounts":
            flags &= ~SHARING_PASSWORD
            out = {}
        else:
            flags |= SHARING_PASSWORD
            if mode == "disk" and not disk_password:
                raise ValueError("enter a disk password")
            out = {"fssp": disk_password.encode("utf-8") if mode == "disk" else b""}
    out["usbF"] = flags.to_bytes(len(usbF_raw), "big")
    return out
