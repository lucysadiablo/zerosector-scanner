#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Menu, default programs, firewall settings and Ctrl+Alt+Delete. Usage: desktop-test.sh IMAGE WORKDIR
IMG=${1:?image}; T=$PWD/tests; cd "${2:?workdir}" || exit 1; . "$T/vm-gui.sh"; RC=0; PORT=18090
check() { if grep -qE -- "$2" "$1"; then echo "PASS desktop: $3"; else echo "FAIL desktop: $3"; RC=1; fi; }
send() { guest "echo $(base64 -w0 "$1") | base64 -d >/tmp/t.sh; bash /tmp/t.sh" "$2"; }
cat >d1.sh <<'G'
Z="runuser -u zero -- env DISPLAY=:0 HOME=/home/zero XDG_RUNTIME_DIR=/run/zs-user"
echo "hello" >/tmp/x; $Z sh -c 'echo "my text" >/home/zero/Desktop/readme.txt'
echo "TEXT $($Z gio mime text/plain | head -1)"
(setsid $Z pcmanfm /home/zero/Desktop >/dev/null 2>&1 &); (setsid $Z gio open /home/zero/Desktop/readme.txt >/dev/null 2>&1 &); sleep 5
echo "OPENED $(ps -eo user:12,args | grep '[m]ousepad.*readme' | head -1)"; pkill mousepad; pkill -f 'pcmanfm /home'
cd /usr/lib/zs-scanner; python3 -B - <<'PY'
import firewall as f
print("PORTS", f.ports("22, 8000-8010 8005,80"))
for bad in ("0", "70000", "9-3", "a", "22; accept"):
    try: print("BAD accepted", bad, f.ports(bad))
    except ValueError: print("BAD refused")
print("NOW", f.describe()); s = {"mode": "chosen", "tcp": "8000", "udp": ""}
print("APPLY", f.apply(s) or "ok", "SAVED", f.save(s)); print("NOW2", f.describe())
PY
(cd /tmp && setsid python3 -m http.server 8000 >/dev/null 2>&1 &); sleep 1
G
cat >d2.sh <<'G'
apt-get update >/dev/null 2>&1; apt-get install -y galculator >/dev/null 2>&1; sleep 16
tail -2 /run/zs-scanner/programs-status; grep -A5 'Installed by you' /usr/share/zs-scanner/programs.menu; echo "ASKS $(ps -eo user:12,args | grep '[a]dd-icons.py' | grep -c '^zero')"
G
cat >d3.sh <<'G'
echo "TASKMAN $(ps -eo user:12,comm | grep NeoHtop | head -1)"; pkill NeoHtop
cat >/tmp/net.py <<'PY'
import socket
try:
    socket.create_connection(("deb.debian.org", 443), 5); print("connected")
except OSError as e:
    print("blocked", e)
PY
chmod 755 /tmp/net.py; echo "NONET $(runuser -u zero -- sg nonet -c 'python3 /tmp/net.py')"; echo "NET $(runuser -u zero -- python3 /tmp/net.py)"
G
NIC="user,model=e1000e,hostfwd=tcp:127.0.0.1:$PORT-:8000" RTC=localtime LIMIT=260 vm_start t "$IMG" bios; sleep 52
send d1.sh 60 >o1.out; timeout 6 curl -s -m 5 "http://127.0.0.1:$PORT/x" >o2.out
guest 'python3 -B -c "import sys; sys.path.insert(0,\"/usr/lib/zs-scanner\"); import firewall as f; print(f.apply({\"mode\":\"block\",\"tcp\":\"\",\"udp\":\"\"}) or \"closed again\", f.describe())"' 10 >>o1.out
timeout 6 curl -s -m 5 -o /dev/null "http://127.0.0.1:$PORT/x" && echo 'STILL open' >>o2.out || echo 'THEN closed' >>o2.out
key ctrl-alt-delete; sleep 20; shot desk-1.png; send d3.sh 30 >>o1.out
colours=$(convert desk-1.png -crop 600x300+40+200 +repage -format '%k' info:); echo "COLOURS $colours" >>o1.out
guest 'cd /usr/lib/zs-scanner; echo 1.0.0 >/run/zs-scanner/neohtop-version; echo "NEO $(python3 neohtop.py update)"; ls -la /usr/local/bin/NeoHtop; echo "NEO2 $(python3 neohtop.py update)"' 40 >>o1.out
send d2.sh 90 >o3.out; shot desk-2.png; key tab; key tab; key ret; sleep 3
guest 'ls /home/zero/Desktop; grep -A6 Traceback /run/zs-desktop.log' 8 >o4.out; click 1694 164; sleep 1; shot desk-3.png; kill "$VM"; rm -f t-usb.img; cat o1.out o2.out o3.out o4.out
check o1.out '^TEXT .*mousepad' 'Mousepad is the standard program for text files'; check o1.out '^OPENED zero .*mousepad' 'a text file opens directly'
check o1.out "^PORTS \['22', '80', '8000-8010'\]" 'port lists are understood'; grep -q 'BAD accepted' o1.out && { echo 'FAIL desktop: wrong ports are refused'; RC=1; } || echo 'PASS desktop: wrong ports are refused'
check o1.out '^NOW on, nothing can connect' 'firewall blocks everything at first'; check o1.out '^NOW2 on, only the ports chosen' 'chosen ports are active'
check o2.out '^hello' 'an allowed port can be reached'; check o2.out '^THEN closed' 'and is closed again afterwards'
check o1.out '^TASKMAN zero ' 'Ctrl+Alt+Delete opens NeoHtop'; check o1.out '^COLOURS ([5-9][0-9]|[0-9]{3,})' 'NeoHtop shows its contents'
check o1.out '^NONET blocked' 'NeoHtop has no network access'; check o1.out '^NET connected' 'other programs do'
check o1.out '^NEO NeoHtop 1\.[0-9.]+ was installed\.$' 'NeoHtop is updated from GitHub'; check o1.out '^NEO2 .*already the newest' 'and only when there is something new'
check o3.out '^prog "Galculator"' 'an installed program is in the menu'; check o3.out '^ASKS [1-9]' 'the desktop icon is offered'; check o4.out 'galculator.desktop' 'the desktop icon is added when wanted'
grep -q Traceback o4.out && { echo 'FAIL desktop: no program errors'; RC=1; } || echo 'PASS desktop: no program errors'; exit $RC
