#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Boots the image in two virtual machines at once and checks the scan reports.
# Usage: run-tests.sh IMAGE WORKDIR   (WORKDIR/disks comes from make-disks.sh)
set -uo pipefail
IMG=${1:?image}; W=${2:?workdir}; cd "$W" || exit 1
export MTOOLS_SKIP_CHECK=1
FAILED=0
pass() { echo "PASS $1"; }; fail() { echo "FAIL $1"; FAILED=1; }
want() { if grep -qE -- "$2" "$1"; then pass "$3"; else fail "$3"; fi; }
deny() { if [[ ! -s $1 ]] || grep -qE -- "$2" "$1"; then fail "$3"; else pass "$3"; fi; }
stick() { # copy of the image that scans automatically and logs to the serial port
    cp --sparse=always "$IMG" "$1"
    local p="$1@@1M" f
    for f in EFI/debian/grub.cfg; do
        mcopy -n -o -i "$p" "::/$f" cfg.tmp
        sed -i 's/quiet loglevel=3/zs.headless=1 zs.poweroff=1 console=tty1 console=ttyS0,115200/; s/timeout=5/timeout=0/; s/TIMEOUT 50/TIMEOUT 5/' cfg.tmp
        mcopy -o -i "$p" cfg.tmp "::/$f"; rm cfg.tmp
    done
}
stick uefi-usb.img; stick bios-usb.img
BL=disks/bitlocker.img
DISKS=(disks/win.img disks/linux.img disks/raid1.img disks/raid2.img "$BL")
sha256sum "${DISKS[@]}" >before.sha & hash_pid=$!
cp /usr/share/OVMF/OVMF_VARS_4M.ms.fd vars.fd
wait "$hash_pid"

COMMON=(-enable-kvm -cpu host -smp 4 -m 3072 -display none -monitor none -no-reboot -device qemu-xhci)
start=$SECONDS
timeout 420 qemu-system-x86_64 -machine q35,smm=on "${COMMON[@]}" -serial file:uefi.log \
    -global driver=cfi.pflash01,property=secure,value=on \
    -drive if=pflash,format=raw,unit=0,file=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd,readonly=on \
    -drive if=pflash,format=raw,unit=1,file=vars.fd \
    -drive if=none,id=u,format=raw,file=uefi-usb.img -device usb-storage,drive=u,bootindex=0 \
    -drive if=none,id=w,format=raw,file=disks/win.img -device nvme,serial=win,drive=w \
    -drive if=none,id=b,format=raw,file="$BL" -device ide-hd,drive=b \
    -nic user,model=e1000e 2>uefi.err & a=$!
timeout 420 qemu-system-x86_64 -machine pc "${COMMON[@]}" -serial file:bios.log \
    -drive if=none,id=u,format=raw,file=bios-usb.img -device usb-storage,drive=u,bootindex=0 \
    -device ahci,id=sata \
    -drive if=none,id=l,format=raw,file=disks/linux.img -device ide-hd,bus=sata.0,drive=l \
    -drive if=none,id=r1,format=raw,file=disks/raid1.img -device ide-hd,bus=sata.1,drive=r1 \
    -drive if=none,id=r2,format=raw,file=disks/raid2.img -device ide-hd,bus=sata.2,drive=r2 \
    -nic none 2>bios.err & b=$!
wait "$a"; ra=$?; wait "$b"; rb=$?
for l in uefi bios; do sed -i "s/\r//g" $l.log; done
echo "Virtual machines finished after $((SECONDS - start)) s (exit $ra, $rb)"

echo '--- UEFI, Secure Boot on, Windows disk on NVMe'
want uefi.log 'Secure Boot: on' 'starts with Secure Boot enforced'
want uefi.log 'eicar-ntfs.com: .*FOUND' 'NTFS'
want uefi.log 'eicar-compactos.tar: .*FOUND' 'NTFS CompactOS-compressed file'
want uefi.log 'eicar-fat32.com: .*FOUND' 'FAT32 (EFI partition)'
want uefi.log 'eicar-exfat.com: .*FOUND' 'exFAT'
want uefi.log 'BitLocker.*' 'BitLocker volume is listed'
want uefi.log 'encrypted and not unlocked' 'locked volume is reported as not scanned'
want uefi.log 'scan was INCOMPLETE' 'result says the scan was incomplete'
want uefi.log 'checked online' 'signature update over the network'
want uefi.log 'reports/report-' 'report saved on the stick'
echo '--- Legacy BIOS, Linux disks on SATA, no network'
want bios.log 'legacy BIOS start' 'starts in legacy BIOS mode'
for k in ext4 xfs btrfs f2fs lvm raid; do want bios.log "eicar-$k.com: .*FOUND" "$k"; done
deny bios.log 'eicar-luks.com' 'LUKS stays locked without a passphrase'
want bios.log 'no network connection' 'works offline'
for l in uefi bios; do
    deny $l.log 'could not be opened' "$l: every volume opened"
    n=$(grep -cE 'Files: .*Not scanned: 0$' $l.log); t=$(grep -cE 'Files: ' $l.log)
    if ((t && n == t)); then pass "$l: all files accounted for on $t volumes"; else fail "$l: $((t - n)) of $t volumes have unscanned files"; fi
    if [[ $(mdir -b -i "$l-usb.img@@1M" ::/reports) == *report* ]]; then pass "$l: report file is on the stick"; else fail "$l: report file is on the stick"; fi
done
if sha256sum -c --quiet before.sha; then pass 'all test disks are bit-for-bit unchanged'; else fail 'test disks were modified'; fi
exit "$FAILED"
