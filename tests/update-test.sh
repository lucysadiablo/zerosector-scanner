#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Updates a used stick with Update-Stick.ps1 and starts it. Runs in WSL, because it needs Windows.
# Usage: update-test.sh OLD-IMAGE UPDATE.zip WORKDIR
OLD=$(readlink -f "${1:?}"); ZIP=$(readlink -f "${2:?}"); H=$PWD; cd "${3:?}" || exit 1; . "$H/tests/vm-gui.sh"
RC=0; pass() { echo "PASS update: $1"; }; fail() { echo "FAIL update: $1"; RC=1; }
D=$(sed -n 's/^WSL_DISTRO_NAME=//p' <(env)); D=${D:-ZeroSectorBuild}
win() { echo "\\\\wsl.localhost\\$D$(echo "$1" | tr / '\\')"; }
upd() { timeout "${LIMIT_S:-280}" powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$(wslpath -w "$H/Update-Stick.ps1")" -Package "$(win "$1")" -Folder "$(win "$S")" -Yes 2>&1 | tr -d '\r'; return "${PIPESTATUS[0]}"; }
# 1. Use the old version: quarantine files and write a report
mkdir -p u; cp --sparse=always disks/windisk.img u/windisk.img
EXTRA='zs.headless=1 zs.quarantine=1 zs.poweroff=1 console=ttyS0,115200' LIMIT=150 vm_start u "$OLD" bios u/windisk.img; wait "$VM"
L=$(losetup -fP --show u-usb.img); S=$PWD/stick; mkdir -p "$S" "$S.q"; sleep 1; trap 'umount "$S" "$S.q" 2>/dev/null; losetup -d "$L" 2>/dev/null' EXIT
mount -t vfat -o utf8=1 "${L}p1" "$S"; mount -t exfat "${L}p2" "$S.q"; echo 'my notes' >"$S.q/notes.txt"; echo '{"reuse_days": 30}' >"$S/settings.json"; sync
items=$(ls "$S.q"/items/*.quarantined | wc -l); before=$(cd "$S.q" && find . -type f -exec sha256sum {} + | sort | sha256sum); report=$(ls "$S/reports" | head -1); sys=$(sha256sum <"$S/live/filesystem.squashfs")
[[ $items -gt 0 && -n $report ]] && pass "old stick has $items quarantined files and a report" || fail 'old stick was not used'
# 2. A damaged package, and an interrupted copy, leave the old version alone
cp "$ZIP" bad.zip; printf 'XXXX' | dd of=bad.zip bs=1 seek=150000000 conv=notrunc status=none
upd "$PWD/bad.zip" >u1.log && fail 'damaged package is refused' || { grep -qi 'damaged' u1.log && pass 'damaged package is refused' || { fail 'damaged package'; tail -5 u1.log; }; }; rm bad.zip
LIMIT_S=6 upd "$ZIP" >u2.log; [[ $(sha256sum <"$S/live/filesystem.squashfs") == "$sys" && ! -f $S/version.txt ]] && pass 'interrupted update leaves the old version working' || fail 'interrupted update'
# 3. The real update
if upd "$ZIP" >u3.log; then pass 'update finished'; else fail 'update finished'; tail -12 u3.log; fi; grep -v '^$' u3.log | tail -7
(cd "$S" && python3 - "$ZIP" <<'PY'
import hashlib, sys, zipfile
z = zipfile.ZipFile(sys.argv[1]); bad = 0
for line in z.read("update.sha256").decode().splitlines():
    digest, name = line.split("  ", 1)
    if not name.startswith(("start-code/", "signatures/")):
        bad += hashlib.sha256(open(name, "rb").read()).hexdigest() != digest
print("PASS update: every file matches" if not bad else f"FAIL update: {bad} files differ")
PY
)
ls "$S" | grep -qE 'old|new' && fail 'nothing is left over' || pass 'nothing is left over'
[[ -f $S/reports/$report && $(cat "$S/settings.json") == '{"reuse_days": 30}' ]] && pass 'reports and settings are kept' || fail 'reports and settings are kept'
[[ $(cd "$S.q" && find . -type f -exec sha256sum {} + | sort | sha256sum) == "$before" ]] && pass 'quarantine and own files are unchanged' || fail 'quarantine and own files are unchanged'
sed -i 's/quiet loglevel=3/quiet loglevel=3 zs.headless=1 zs.poweroff=1 console=ttyS0,115200/; s/timeout=5/timeout=0/' "$S/EFI/debian/grub.cfg"
sync; umount "$S" "$S.q"; fsck.vfat -n "${L}p1" >u4.log 2>&1 && pass 'file system is healthy' || { fail 'file system'; tail -4 u4.log; }; losetup -d "$L"; trap - EXIT
# 4. Start it on both kinds of PC, without copying or changing anything else
cp --sparse=always u-usb.img v-usb.img
boot() { timeout 200 qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 3072 -display none -monitor none -no-reboot -nic none -device qemu-xhci -serial "file:$1.log" \
    -drive "if=none,id=u,format=raw,file=$1-usb.img" -device usb-storage,drive=u,bootindex=0 -device ahci,id=sata -drive "if=none,id=d,format=raw,file=disks/windisk.img,snapshot=on,file.locking=off" -device ide-hd,bus=sata.0,drive=d "${@:2}"; }
cp /usr/share/OVMF/OVMF_VARS_4M.ms.fd v-vars.fd
boot u -machine pc & boot v -machine q35,smm=on -global driver=cfi.pflash01,property=secure,value=on -drive if=pflash,format=raw,unit=0,file=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd,readonly=on -drive if=pflash,format=raw,unit=1,file=v-vars.fd & wait
new=$(cat "$H/VERSION"); grep -q "Scanner $new report" u.log && pass 'updated stick starts on an older PC' || fail 'updated stick starts on an older PC'
grep -q "Scanner $new report" v.log && grep -q 'Secure Boot: on' v.log && pass 'updated stick starts with Secure Boot' || fail 'updated stick starts with Secure Boot'
grep -q 'quarantine ready' u.log && pass 'quarantine still opens' || fail 'quarantine still opens'
rm -rf u; rm -f u-usb.img v-usb.img; exit $RC
