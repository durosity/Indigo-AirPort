"""Snapshot the Graphite through the Mac's Wi-Fi (en1) when it's on a private 10.0.1.x network that
clashes with the main LAN: every socket is bound to the Wi-Fi interface (macOS IP_BOUND_IF)."""
import socket, sys, subprocess
IP_BOUND_IF = 25
IFACE = sys.argv[3] if len(sys.argv) > 3 else "en1"
index = socket.if_nametoindex(IFACE)
_orig = socket.socket


class Bound(_orig):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        if self.family == socket.AF_INET:
            self.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, index)


socket.socket = Bound
host, name = sys.argv[1], sys.argv[2]
sys.argv = [sys.argv[0], "Graphite@" + host, name]
sys.path.insert(0, "/Users/Mike/Indigo-AirPort/dev/tools")
exec(open("/Users/Mike/Indigo-AirPort/dev/tools/graphite_snap.py").read(), {"__name__": "__main__"})
