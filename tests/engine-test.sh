#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Engine and definition updates in a virtual machine with Internet access.
# Usage: engine-test.sh IMAGE WORKDIR
IMG=${1:?image}; T=$PWD/tests; cd "${2:?workdir}" || exit 1; . "$T/vm-gui.sh"
RC=0; check() { if grep -qE -- "$1" e.out; then echo "PASS $2"; else echo "FAIL $2"; RC=1; fi; }
EXTRA='zs.text=1' RTC=localtime NIC=user,model=e1000e LIMIT=360 vm_start e "$IMG" uefi
mcopy -o -i e-usb.img@@1M "$T/engine-in-vm.sh" ::/
sleep 40; guest 'bash /run/live/medium/engine-in-vm.sh; systemctl poweroff' 290 >e.out; wait "$VM"; cat e.out
check '^NOCHANGE The engine is already the newest' 'up-to-date engine: nothing downloaded'
check '^UPDATE The engine was updated to [0-9.]+\+dfsg[^ ]*\.$' 'newer engine: downloaded, verified and saved'
check '^APPLY Using engine .* ClamAV [0-9]' 'saved engine is used at start-up'
check '^TAMPERED-PACKAGE Engine update not used' 'altered package is refused'
check '^TAMPERED-SIGNATURE Engine update not used' 'altered signature file is refused'
check '^REPAIRED Using engine' 'intact copy is accepted again'
check '^CLOCK .* now right [0-9:]+ [-+]0?[1-9]' 'a clock in local time, as on Windows PCs, is corrected'
check '^HARDWARE-CLOCK unchanged' "the computer's own clock is not changed"
check '^INTEGRITY ok' 'genuine engine and database are accepted'
check '^CHANGED-DATABASE The virus database is damaged' 'changed database is refused'
check '^CHANGED-ENGINE The ClamAV engine is damaged' 'changed engine is refused'
check '^DEFINITIONS checked online' 'definitions downloaded'
check '^DAILY-ON-STICK daily\.c[vl]d' 'downloaded definitions are saved on the stick'
exit $RC
