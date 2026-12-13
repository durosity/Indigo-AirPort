#!/bin/zsh
# Snapshot the Graphite through the MacIPRpi at its placeholder address, then diff with a previous snapshot.
# usage: pi_snap.sh NAME PREVIOUS
cd /Users/Mike/Indigo-AirPort/dev
ssh -o BatchMode=yes root@10.0.9.2 'ip addr add 192.42.249.50/24 dev br0 2>/dev/null; ping -c 2 -W 3 192.42.249.12 | grep transmitted'
python3 -c "import sys; sys.path.insert(0,'tools'); import creds; print(creds.password_for('Graphite'))" | \
  ssh -o BatchMode=yes root@10.0.9.2 "cd /tmp/airport-snap && timeout 90 python3 pi_graphite_snap.py 192.42.249.12 /tmp/airport-snap/$1.bin"
ssh -o BatchMode=yes root@10.0.9.2 'ip addr del 192.42.249.50/24 dev br0'
scp -q root@10.0.9.2:/tmp/airport-snap/$1.bin state/graphite-$1.bin && \
  PYTHONDONTWRITEBYTECODE=1 python3 tools/graphite_snap.py diff $2 $1 2>&1 | head -40
