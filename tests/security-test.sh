#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Users, sudo, firewall, browser, and programs that stay on the stick. Starts the same stick twice.
# Usage: security-test.sh IMAGE WORKDIR
IMG=${1:?image}; T=$PWD/tests; cd "${2:?workdir}" || exit 1; . "$T/vm-gui.sh"; RC=0
check() { if grep -qE -- "$2" "$1"; then echo "PASS security: $3"; else echo "FAIL security: $3"; RC=1; fi; }
send() { guest "echo $(base64 -w0 "$1") | base64 -d >/tmp/t.sh; bash /tmp/t.sh" "$2"; }
PORT=18080; export NIC="user,model=e1000e,hostfwd=tcp:127.0.0.1:$PORT-:8000"
cat >sec1.sh <<'G'
export DISPLAY=:0; Z="runuser -u zero --"; W="runuser -u web --"; S=/usr/lib/zs-scanner
who() { ps -eo user:12,args | awk -v p="$1" 'index($0,p) && !/awk/{print $1; exit}'; }
echo "DESKTOP $(who 'pcmanfm --desktop') MENU $(who icewm) SCANNER $(who 'zs-scanner/main.py')"
$Z sudo -n id >/dev/null 2>&1 && echo "SUDO open" || echo "SUDO needs password"
$Z sudo -n $S/show && echo "SHOW ok"; $Z sudo -n $S/power halt 2>/dev/null && echo "POWER open" || echo "POWER fixed"
$Z sudo -n $S/browser x 2>/dev/null && echo "BROWSER-ARGS open" || echo "BROWSER-ARGS fixed"
for u in zero web; do for f in /dev/sda /run/zs-scanner/engine.log /run/zs-scanner/quarantine/README.txt /etc/shadow /root; do runuser -u $u -- head -c1 $f >/dev/null 2>&1 && echo "$u READS $f"; runuser -u $u -- ls /root >/dev/null 2>&1 && echo "$u READS root"; done; done; echo "READ-CHECK done"
$Z sh -c 'echo x >>/usr/share/zs-scanner/programs.menu' 2>/dev/null && echo "MENU writable" || echo "MENU protected"
$W ls /home/zero >/dev/null 2>&1 && echo "HOME open" || echo "HOME closed"
$Z sh -c 'echo mine >/home/zero/Desktop/own.txt' && echo "DESKTOP-WRITE ok"
python3 -B - <<'PY'
import sys; sys.path.insert(0,"/usr/lib/zs-scanner"); import password
print("PW-SHORT", password.change("abc")); print("PW-SET", password.change("correct horse 9") or "ok")
PY
echo 'correct horse 9' | $Z sudo -S -k -p '' id -un | sed 's/^/SUDO-GOOD /'; echo 'wrong wrong' | $Z sudo -S -k -p '' id -un 2>/dev/null | sed 's/^/SUDO-BAD /'; echo "SUDO-BAD refused"
(cd /tmp && setsid python3 -m http.server 8000 >/dev/null 2>&1 &); sleep 2; ss -Hltn | awk '{print "LISTEN",$4}'
G
cat >sec2.sh <<'G'
export DISPLAY=:0; curl -s -o /dev/null -w 'OUT %{http_code}\n' https://deb.debian.org/ 2>/dev/null || python3 -c "import urllib.request as u; print('OUT', u.urlopen('https://deb.debian.org/').status)"
apt-get update >/dev/null 2>&1; apt-get install -y sl >/dev/null 2>&1; sleep 14; cat /run/zs-scanner/programs-status; ls /run/zs-scanner/quarantine/Programs/debs
(setsid runuser -u zero -- env DISPLAY=:0 sudo -n /usr/lib/zs-scanner/browser >/tmp/b.log 2>&1 &); sleep 25
echo "BROWSER $(ps -eo user:12,comm | awk '/epiphany/{print $1; exit}') $(ps -eo user:12,comm | awk '/WebKitWeb/{print $1; exit}')"; tail -4 /run/zs-scanner/browser.log
G
RTC=localtime LIMIT=330 vm_start y "$IMG" uefi disks/windisk.img,snapshot=on,file.locking=off; sleep 52
send sec1.sh 60 >s1.out; timeout 6 curl -s -m 5 -o /dev/null "http://127.0.0.1:$PORT/" && echo OPEN >fw.out || echo CLOSED >fw.out
guest 'nft flush ruleset; echo flushed' 10 >/dev/null; timeout 6 curl -s -m 5 -o /dev/null "http://127.0.0.1:$PORT/" && echo "WITHOUT open" >>fw.out; guest 'nft -f /etc/nftables.conf; echo back' 10 >/dev/null
send sec2.sh 130 >s2.out; shot sec-browser.png
guest 'cd /run/zs-scanner/quarantine/Programs/debs && D=$(ls | head -1) && cp $D /tmp/ && cp $D zz_1.0_amd64.deb && printf X | dd of=zz_1.0_amd64.deb bs=1 seek=900 conv=notrunc status=none; sync; systemctl poweroff' 15 >/dev/null
wait "$VM"; cat s1.out fw.out s2.out
KEEP=1 RTC=localtime LIMIT=150 vm_start y "$IMG" uefi; sleep 60
guest 'cat /run/zs-scanner/programs-status; test -x /usr/games/sl && echo "KEPT sl"; echo "correct horse 9" | runuser -u zero -- sudo -S -k -p "" id -un | sed "s/^/PW-KEPT /"; cat /home/zero/Desktop/own.txt; nft list ruleset | grep -c "policy drop"; tail -3 /usr/share/zs-scanner/programs.menu; grep -A8 Traceback /run/zs-desktop.log' 30 >s3.out; kill "$VM"; echo '--- second start'; cat s3.out; rm -f y-usb.img
check s1.out '^DESKTOP zero MENU zero SCANNER root' 'the desktop runs as a normal user'
check s1.out '^SUDO needs password' 'sudo asks for the password'; check s1.out '^SHOW ok' 'the scanner window can be opened without it'
check s1.out '^POWER fixed' 'only the fixed commands are allowed'; check s1.out '^BROWSER-ARGS fixed' 'no extra options for them'
grep -q READS s1.out && { echo 'FAIL security: users cannot read disks, quarantine or passwords'; RC=1; } || check s1.out '^READ-CHECK done' 'users cannot read disks, quarantine or passwords'
check s1.out '^MENU protected' 'the system menu cannot be changed'; check s1.out '^HOME closed' 'the browser cannot read your files'; check s1.out '^DESKTOP-WRITE ok' 'files can be saved on the desktop'
check s1.out '^PW-SHORT Use at least' 'short password is refused'; check s1.out '^SUDO-GOOD root' 'sudo works with the right password'
grep -q 'SUDO-BAD root' s1.out && { echo 'FAIL security: wrong password is refused'; RC=1; } || echo 'PASS security: wrong password is refused'
check fw.out '^CLOSED' 'firewall blocks connections from outside'; check fw.out '^WITHOUT open' 'the firewall is what blocked it'; check s2.out '^OUT 200' 'connections to the outside work'
check s2.out '^BROWSER web web' 'the browser runs as its own limited user'
check s3.out '^KEPT sl' 'an installed program is still there after a restart'; check s3.out 'zz_1.0_amd64.deb is not a genuine' 'an altered program package is refused'
check s3.out '^PW-KEPT root' 'the password is still valid after a restart'; check s3.out '^mine' 'your files are still there after a restart'; exit $RC
