#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Uses the window with a real mouse and keyboard and takes screenshots gui-1.png ... for review.
# Usage: gui-test.sh IMAGE WORKDIR
IMG=${1:?image}; T=$PWD/tests; cd "${2:?workdir}" || exit 1; . "$T/vm-gui.sh"
t() { click $((210 + $1)) $((167 + $2)); }; b() { click $((210 + $1)) $((912 - $2)); }     # window frame at 1920x1080
. "$T/share.sh"; share_start || exit 1
trap 'kill $VM 2>/dev/null; share_stop' EXIT
NIC="$SHARE_NIC" LIMIT=340 \
    vm_start g "$IMG" uefi disks/windisk.img,snapshot=on,file.locking=off disks/bitlocker.img,snapshot=on,file.locking=off
ready() { local i; for ((i = 0; i < ${1:-60}; i++)); do shot g-now.png; [[ $(convert g-now.png -crop 40x20+140+922 +repage -format '%k' info:) -gt 1 ]] && return; sleep 1; done; }
sleep 48; shot gui-1.png                              # message about the encrypted disk
key ret; b 951 131; sleep 1; typetext "$(cat disks/bitlocker.key)"; shot gui-2.png; key ret; sleep 7
b 1110 131; sleep 9; shot gui-3a.png                  # find computers, choose one, log in, choose a share
click 700 442; sleep 6; shot gui-3b.png; typetext zstest; key tab; typetext pw12345; key ret; sleep 6
click 1050 442; sleep 1; shot gui-3c.png; click 1294 785; sleep 6; shot gui-4.png
b 71 131; sleep 12; shot gui-5.png; sleep 28; shot gui-6.png     # scanning, then the result
key ret; sleep 1; shot gui-7.png                      # Results
t 335 105; sleep 1; t 274 217; shot gui-8.png # Quarantine, choose a file
b 124 131; sleep 1; shot gui-9.png; key tab; key ret; sleep 9; shot gui-10.png
key ret; t 463 105; sleep 1; shot gui-11.png      # Reports
t 591 105; sleep 1; shot gui-12.png               # Settings: choose another media limit and 4 threads
t 54 455; sleep 0.3; t 54 481; sleep 3; shot gui-13.png
t 1487 15; sleep 1; shot gui-14.png               # close the window, then reopen it with the icon
doubleclick 60 560; sleep 2; shot gui-15.png
t 1487 15; sleep 1; click 45 1065; sleep 1; shot gui-16.png; click 60 960; sleep 1; shot gui-18.png; key esc; key esc; sleep 0.5; click 45 1065; sleep 1; click 60 934; sleep 2; shot gui-17.png    # and with the menu
guest 'echo SETTINGS $(tr -d "\n " </run/live/medium/settings.json); echo SHARES $(cat /run/live/medium/shares.txt); cat /run/live/medium/reports/*.txt; grep -A8 Traceback /run/zs-desktop.log' 15 >gui.txt
RC=0; check() { if grep -qE -- "$1" gui.txt; then echo "PASS window: $2"; else echo "FAIL window: $2"; RC=1; fi; }
check '^SETTINGS .*"ScanPE":false.*"ScanELF":false|^SETTINGS .*"ScanELF":false.*"ScanPE":false' 'changed settings are saved on the stick'
check '^SHARES //10.0.2.100/test$' 'network share connected and remembered'
check 'share-malware.com: .*FOUND' 'network share scanned'
check 'eicar-bitlocker.com: .*FOUND' 'BitLocker unlocked and scanned'
check 'Moved to quarantine: 3$' 'three files quarantined'
check 'Large media files skipped: 1 ' 'large video skipped'
grep -q Traceback gui.txt && { echo 'FAIL window: no program errors'; grep -A8 Traceback gui.txt; RC=1; } || echo 'PASS window: no program errors'
same() { compare -metric AE "$1" "$2" null: 2>&1 | awk '{exit !($1 + 0 < 30000)}'; }     # differing pixels, may read 1.5e+06
same gui-13.png gui-14.png && { echo 'FAIL window: closes'; RC=1; } || echo 'PASS window: closes'
same gui-13.png gui-15.png && echo 'PASS window: reopens with the desktop icon' || { echo 'FAIL window: reopens with the desktop icon'; RC=1; }
same gui-13.png gui-17.png && echo 'PASS window: reopens with the menu' || { echo 'FAIL window: reopens with the menu'; RC=1; }
exit $RC
