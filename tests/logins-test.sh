#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Saves a network login with the window, restarts, and connects again without typing it.
# Usage: logins-test.sh IMAGE WORKDIR      Screenshots logins-1.png ...
IMG=${1:?image}; T=$PWD/tests; cd "${2:?workdir}" || exit 1; . "$T/vm-gui.sh"; . "$T/share.sh"; share_start || exit 1; RC=0
trap 'kill $VM 2>/dev/null; share_stop' EXIT
b() { click $((210 + $1)) $((893 - $2)); }
check() { if grep -qE -- "$2" "$1"; then echo "PASS logins: $3"; else echo "FAIL logins: $3"; RC=1; fi; }
state='echo MOUNTS $(grep -c "^//10.0.2.100/test .*cifs" /proc/mounts); F=/run/zs-scanner/quarantine/system/logins.json; echo FILE $(stat -c %a $F) PLAIN $(grep -cE "zstest|pw12345|10.0.2.100" $F); grep -A8 Traceback /run/zs-desktop.log'
NIC="$SHARE_NIC" LIMIT=200 vm_start l "$IMG" uefi
sleep 45; guest 'cd /usr/lib/zs-scanner; python3 -c "import password; print(\"SET\", password.change(\"adminpass1\"))"' 20 >l0.txt
b 1110 131; sleep 9; click 700 423; sleep 6; typetext zstest; key tab; typetext pw12345; key ret; sleep 6
click 1050 423; sleep 1; shot logins-1.png; key ret; sleep 5; shot logins-2.png       # asks for the administrator password
typetext wrongpass; key ret; sleep 2; shot logins-3.png; typetext adminpass1; key ret; sleep 3; shot logins-4.png
guest "$state" 15 >l1.txt; guest 'sync; systemctl poweroff' 5 >/dev/null; wait "$VM"
KEEP=1 NIC="$SHARE_NIC" LIMIT=150 vm_start l "$IMG" uefi
sleep 45; b 1110 131; sleep 2; shot logins-5.png; typetext adminpass1; key ret; sleep 10; shot logins-6.png     # the share used before is listed
click 1050 423; sleep 1; shot logins-7.png; key ret; sleep 6; shot logins-8.png
guest "$state" 15 >l2.txt
check l1.txt '^MOUNTS 1' 'share connects'
check l1.txt '^FILE [67]00 PLAIN 0' 'login is saved, and nothing in it is readable'
check l2.txt '^MOUNTS 1' 'after a restart the share connects without typing the login'
grep -q Traceback l1.txt l2.txt && { echo 'FAIL logins: no program errors'; cat l1.txt l2.txt; RC=1; } || echo 'PASS logins: no program errors'
exit $RC
