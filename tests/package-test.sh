#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Installs a program with Synaptic on a freshly started system. Usage: package-test.sh IMAGE WORKDIR
IMG=${1:?image}; T=$PWD/tests; cd "${2:?workdir}" || exit 1; . "$T/vm-gui.sh"
RTC=localtime NIC=user,model=e1000e LIMIT=220 vm_start p "$IMG" bios; sleep 50
# Exactly what the menu starts: install a program, close, and open the window
guest 'export DISPLAY=:0 HOME=/root; printf "sl\tinstall\n" >/tmp/sel; (setsid /usr/lib/zs-scanner/packages --non-interactive --hide-main-window --set-selections-file /tmp/sel >/tmp/s.log 2>&1 &)
for i in $(seq 1 90); do dpkg -s sl 2>/dev/null | grep -q "ok installed" && break; sleep 1; done; sleep 3; dpkg -s sl 2>&1 | grep -E "^Status|not installed"; grep -vE "lsb_release|^$" /tmp/s.log | tail -8' 110 >p.out
W='export DISPLAY=:0 HOME=/root; icesh -a list 2>/dev/null | grep -i synaptic | sed "s/^/WINDOW /"'
guest "$W" 8 >>p.out; shot p1.png
guest 'pkill synaptic; sleep 2; export DISPLAY=:0 HOME=/root; (setsid /usr/lib/zs-scanner/packages >/tmp/s.log 2>&1 &); sleep 38; echo SECOND' 50 >>p.out; guest "$W" 8 >>p.out
shot p.png; kill "$VM"; rm -f p-usb.img; cat p.out
sed '/SECOND/,$d' p.out | grep -q 'WINDOW.*Changes applied' && echo 'PASS Synaptic reports success' || { echo 'FAIL Synaptic reports success'; RC=1; }
sed '1,/SECOND/d' p.out | grep -q 'WINDOW.*Synaptic Package Manager' && echo 'PASS Synaptic opens again' || { echo 'FAIL Synaptic opens again'; RC=1; }
(($(sed '/SECOND/,$d' p.out | grep -c WINDOW) == 1 && $(sed '1,/SECOND/d' p.out | grep -c WINDOW) == 1)) && echo 'PASS no error windows' || { echo 'FAIL no error windows'; RC=1; }
grep -q '^Status: install ok installed' p.out && echo 'PASS Synaptic installs a program' || { echo 'FAIL Synaptic installs a program'; RC=1; }
exit ${RC:-0}
