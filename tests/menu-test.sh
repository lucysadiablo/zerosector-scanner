#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Drives the normal menus with real key presses: unlocks LUKS and BitLocker,
# scans, and reads the report. Usage: menu-test.sh IMAGE WORKDIR [BITLOCKER_KEY]
set -uo pipefail
IMG=${1:?image}; W=${2:?workdir}; cd "$W" || exit 1
KEY=${3:-$(cat disks/bitlocker.key)}
rm -f mon.sock menu.vga; cp --sparse=always "$IMG" menu-usb.img
export MTOOLS_SKIP_CHECK=1
mcopy -n -o -i menu-usb.img@@1M ::/EFI/debian/grub.cfg menu.cfg
sed -i "s/quiet loglevel=3/zs.text=1 quiet/; s/gfxpayload=keep/gfxpayload=text/" menu.cfg; mcopy -o -i menu-usb.img@@1M menu.cfg ::/EFI/debian/grub.cfg
# snapshot=on: guest writes go to a temporary file, so other tests can share the disks.
timeout 300 qemu-system-x86_64 -machine pc -enable-kvm -cpu host -smp 4 -m 3072 -display none -no-reboot \
    -monitor unix:mon.sock,server,nowait -device qemu-xhci \
    -drive if=none,id=u,format=raw,file=menu-usb.img -device usb-storage,drive=u,bootindex=0 -device ahci,id=sata \
    -drive if=none,id=l,format=raw,file=disks/linux.img,snapshot=on,file.locking=off -device ide-hd,bus=sata.0,drive=l \
    -drive if=none,id=b,format=raw,file=disks/bitlocker.img,snapshot=on,file.locking=off -device ide-hd,bus=sata.1,drive=b \
    -nic none 2>menu.err & vm=$!
trap 'kill $vm 2>/dev/null' EXIT
mon() { printf '%s\n' "$1" | socat - UNIX-CONNECT:mon.sock >/dev/null 2>&1; }
screen() { mon "pmemsave 0xb8000 4000 \"$W/menu.vga\""; sleep 0.3; python3 -c '
import sys
d=open(sys.argv[1],"rb").read()[::2]
print("\n".join(d[i:i+80].decode("cp437").replace("\0"," ").rstrip() for i in range(0,2000,80)))' "$W/menu.vga"; }
await() { # text seconds
    local s i
    for ((i = 0; i < $2 * 2; i++)); do s=$(screen 2>/dev/null); [[ $s == *"$1"* ]] && { echo "PASS menu: $1"; return; }; sleep 0.5; done
    echo "FAIL menu: never saw \"$1\". Screen:"; echo "$s"; exit 1
}
key() { mon "sendkey $1"; sleep 0.12; }
type_() { local c i; for ((i = 0; i < ${#1}; i++)); do c=${1:i:1}; case $c in -) key minus;; [A-Z]) key "shift-${c,,}";; *) key "$c";; esac; done; }
await 'Scan this computer' 120; key ret
unlock_luks() {
    await 'crypto_LUKS' 40; type_ wrongpass; key ret
    await 'Could not unlock' 30; key ret
    await 'crypto_LUKS' 20; type_ test1234; key ret
}
unlock_bitlocker() { await 'BitLocker DESKTOP' 40; type_ "$KEY"; await "${KEY: -6}" 10; key ret; }
await 'Unlock /dev/' 40     # disk order differs from one start to the next
if [[ $(screen) == *crypto_LUKS* ]]; then unlock_luks; unlock_bitlocker; else unlock_bitlocker; unlock_luks; fi
await 'Choose what to scan' 60; screen; key ret
await 'Saved on the USB stick' 150; key ret
await 'Report: arrow keys scroll' 10; key tab; key ret
await 'Scan this computer' 30
key end; await 'Turn off' 5; key ret
wait $vm; trap - EXIT
export MTOOLS_SKIP_CHECK=1; rm -rf menu-reports; mkdir menu-reports
mcopy -i menu-usb.img@@1M '::/reports/*' menu-reports/; cat menu-reports/*
rc=0
check() { if grep -qE "$1" menu-reports/*; then echo "PASS $2"; else echo "FAIL $2"; rc=1; fi; }
check 'eicar-luks.com: .*FOUND' 'LUKS volume unlocked and scanned'
check 'eicar-bitlocker.com: .*FOUND' 'BitLocker volume unlocked and scanned'
if grep -q INCOMPLETE menu-reports/*; then echo 'FAIL nothing left unscanned'; rc=1; else echo 'PASS nothing left unscanned'; fi
exit $rc
