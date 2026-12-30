#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Two virtual machines at once: one quarantines, the other quarantines and restores.
# The disks are then checked from outside. Usage: quarantine-test.sh IMAGE WORKDIR
set -uo pipefail
IMG=${1:?image}; cd "${2:?workdir}" || exit 1; HERE=$(cd "$(dirname "$0")" 2>/dev/null && pwd || echo "$OLDPWD/$(dirname "$0")")
source "$OLDPWD/tests/vm-gui.sh" 2>/dev/null || source "$HERE/vm-gui.sh"
RC=0; pass() { echo "PASS $1"; }; fail() { echo "FAIL $1"; RC=1; }
check() { if grep -qE -- "$2" "$1"; then pass "$3"; else fail "$3"; fi; }
for v in q r; do mkdir -p $v; for d in windisk linux raid1 raid2 bitlocker; do cp --sparse=always disks/$d.img $v/; done; done
cp "$OLDPWD/tests/roundtrip.py" . 2>/dev/null

( EXTRA='zs.headless=1 zs.quarantine=1 zs.poweroff=1 console=tty1 console=ttyS0,115200' LIMIT=200
  vm_start q "$IMG" uefi q/windisk.img q/linux.img q/raid1.img q/raid2.img; wait "$VM" ) &
( EXTRA='zs.text=1' LIMIT=240; vm_start r "$IMG" bios r/windisk.img r/linux.img r/raid1.img r/raid2.img r/bitlocker.img
  mcopy -o -i r-usb.img@@1M roundtrip.py ::/ ; sleep 45
  guest "python3 /run/live/medium/roundtrip.py $(cat disks/bitlocker.key); sync; systemctl poweroff" 150 >r.out; wait "$VM" ) &
wait
sed -i 's/\r//g' q.log
echo '--- Quarantine'
check q.log 'quarantine ready' 'quarantine partition created on the stick'
check q.log 'Large media files skipped: 1 ' 'large film skipped and reported'
line() { grep -A1 -F "$1" "${2:-q.log}" | tail -1; }
check q.log 'Proven genuine Microsoft files, not scanned again: [1-9]' "Microsoft's own files are proven genuine and skipped"
grep -qF 'notepad.exe: ' q.log && fail 'genuine file is not reported' || pass 'false alarm on a genuine file is avoided'
[[ $(line '/Windows/System32/notepad.exe: ' r.out) == *'NOT MOVED'*'nmodified'* ]] && pass 'genuine Windows file, all files scanned: kept' || fail 'genuine Windows file'
[[ $(line 'renamed copy.exe' r.out) == *'NOT MOVED'*'nmodified'* ]] && pass 'renamed genuine file: recognised' || fail 'renamed genuine file'
[[ $(line '/Windows/System32/kernel32.dll') == *'NOT MOVED'*'could NOT be verified'* ]] && pass 'replaced system file: kept, user warned' || fail 'replaced system file'
[[ $(line 'notwindows.exe') == *QUARANTINED* ]] && pass 'malware hiding in System32: quarantined' || fail 'malware hiding in System32'
[[ $(line 'invoice é.exe') == *QUARANTINED* ]] && pass 'malware in Downloads: quarantined' || fail 'malware in Downloads'
[[ $(line 'mail.pst') == *'please decide'* ]] && pass 'mailbox: left for the user to decide' || fail 'mailbox'

M=$(mktemp -d); L=''
detach() { mountpoint -q "$M" && umount "$M"; [[ -n $L ]] && losetup -d "$L"; L=''; }
trap 'detach; rmdir "$M"' EXIT
attach() { L=$(losetup -fP --show "$@"); sleep 1; }
sums() { (cd "$M" && find . -type f -exec sha256sum {} +) | sort -k2; }
attach -r q/windisk.img; ntfs-3g -o ro "${L}p1" "$M"; sums >q.sums; detach
diff disks/windisk.sums q.sums | grep '^[<>]' | sed 's/  */ /' >q.diff
[[ $(wc -l <q.diff) == 2 && $(grep -c '^<.*\(notwindows.exe\|invoice é.exe\)$' q.diff) == 2 ]] && pass "Windows disk: exactly the 2 malware files are gone, $(wc -l <q.sums) other files identical" || { fail 'Windows disk contents'; cat q.diff; }
attach -r q-usb.img; mount -t exfat -o ro "${L}p2" "$M"; ls -l "$M/items"
n=$(ls "$M"/items/*.quarantined | wc -l); grep -rqa 'EICAR-STANDARD' "$M/items" && fail 'quarantined files are scrambled' || pass "quarantined files are scrambled ($n files)"; detach
for v in q r; do
    attach -r $v/windisk.img; ntfsfix -n "${L}p1" >/dev/null 2>&1 && pass "$v: NTFS healthy" || fail "$v: NTFS healthy"; detach
    cp --sparse=always $v/linux.img fsck.img; attach fsck.img
    e2fsck -fy "${L}p1" >f.log 2>&1; [[ $? -le 1 ]] && pass "$v: ext4 healthy" || { fail "$v: ext4"; tail -3 f.log; }
    xfs_repair -n "${L}p2" >f.log 2>&1 && pass "$v: XFS healthy" || { fail "$v: XFS"; tail -5 f.log; }
    btrfs check --readonly "${L}p3" >f.log 2>&1 && pass "$v: Btrfs healthy" || { fail "$v: Btrfs"; tail -3 f.log; }
    for p in 1:ext4 2:xfs 3:btrfs 4:f2fs; do mount -o ro "${L}p${p%%:*}" "$M" || { fail "$v: mount $p"; continue; }
        have=$(find "$M" -name 'eicar-*' | wc -l); clean=$(find "$M" -name 'clean file*' | wc -l); umount "$M"
        want=$([[ $v == q ]] && echo 0 || echo 1); [[ $have == "$want" && $clean == 1 ]] && pass "$v: ${p#*:} malware files: $have, other files kept" || fail "$v: ${p#*:} malware files $have, want $want"; done
    detach; rm fsck.img
done
echo '--- Quarantine and restore, including LUKS, BitLocker, LVM and RAID'
grep -E '^(UNLOCK|QUARANTINE|READONLY|RESTORE|LEFT|Traceback|.*Error)' r.out
[[ $(grep -c '^RESTORE.*-> ok$' r.out) -ge 9 && $(grep -c '^RESTORE' r.out) == $(grep -c '^RESTORE.*-> ok$' r.out) ]] && pass 'every file was restored' || fail 'every file was restored'
grep -q '^READONLY.* 0$' r.out && fail 'disks are read-only again' || pass 'disks are read-only again'
for k in lvm luks raid bitlocker; do grep -qE "eicar-$k.com .*-> ok$" r.out && pass "$k: quarantined and restored" || fail "$k: quarantined and restored"; done
attach -r r/windisk.img; ntfs-3g -o ro "${L}p1" "$M"; sums >r.sums; detach
cmp -s disks/windisk.sums r.sums && pass 'Windows disk: every file identical after restoring' || { fail 'Windows disk after restoring'; diff disks/windisk.sums r.sums | head; }
exit $RC
