#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Creates test disks holding the harmless EICAR test file on every supported
# filesystem. Run as root in the build environment. Usage: make-disks.sh DIR
set -euo pipefail
D=${1:?directory}; HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$D"; cd "$D"; rm -f ./*.img
# Split so that antivirus software does not flag this script itself.
EICAR='X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS''-TEST-FILE!$H+H*'
M=$(mktemp -d); LOOPS=()
cleanup() {
    mountpoint -q "$M" && umount "$M"
    vgchange -an testvg >/dev/null 2>&1 || true
    mdadm --stop /dev/md/clamtest >/dev/null 2>&1 || true
    [[ -e /dev/mapper/t_luks ]] && cryptsetup close t_luks
    for l in "${LOOPS[@]}"; do losetup -d "$l" 2>/dev/null || true; done
    rmdir "$M"
}
trap cleanup EXIT
fill() { # name
    mkdir -p "$M/Users/Test"; printf '%s' "$EICAR" >"$M/Users/Test/eicar-$1.com"
    echo clean >"$M/Users/Test/clean file é.txt"; seq 1 200000 >"$M/big.txt"
}
part() { printf '/dev/loop%s' "${1#/dev/loop}p$2"; }
attach() { LOOP=$(losetup -fP --show "$1"); LOOPS+=("$LOOP"); udevadm settle 2>/dev/null || sleep 1; }

# Disk 1: current Windows layout, ESP, NTFS, exFAT
truncate -s 1200M win.img
printf 'label: gpt\nsize=100M,type=U\nsize=16M,type=E3C9E316-0B5C-4DB8-817D-F92DF00215AE\nsize=600M,type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7,name="Basic data partition"\ntype=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7\n' | sfdisk -q win.img
attach win.img
mkfs.vfat -n SYSTEM "$(part "$LOOP" 1)" >/dev/null; mount -o utf8=1 "$(part "$LOOP" 1)" "$M"; fill fat32; umount "$M"
mkfs.ntfs -Q -q -L Windows "$(part "$LOOP" 3)" >/dev/null
ntfs-3g -o streams_interface=windows "$(part "$LOOP" 3)" "$M"; fill ntfs
T=$(mktemp -d); printf "%s" "$EICAR" >"$T/eicar.com"; tar cf "$T/c.tar" -C "$T" eicar.com
python3 "$HERE/make-compactos.py" "$M/Users/Test/eicar-compactos.tar" "$T/c.tar"; rm -r "$T"
umount "$M"
mkfs.exfat -q -L DATA "$(part "$LOOP" 4)"; mount "$(part "$LOOP" 4)" "$M"; fill exfat; umount "$M"

# Disk 2: Linux filesystems. ext4 and XFS keep an unreplayed journal.
truncate -s 2200M linux.img
printf 'label: gpt\nsize=300M\nsize=400M\nsize=300M\nsize=300M\nsize=300M\nsize=300M\n' | sfdisk -q linux.img
attach linux.img
crash_copy() { # partition: freeze the state of a mounted filesystem, journal unreplayed
    sync -f "$M"; dd if="$1" of=dirty.tmp bs=1M iflag=direct status=none; umount "$M"
    dd if=dirty.tmp of="$1" bs=1M oflag=direct status=none; rm dirty.tmp
}
P=$(part "$LOOP" 1); mkfs.ext4 -q -L root "$P"; mount "$P" "$M"; fill ext4; crash_copy "$P"
P=$(part "$LOOP" 2); mkfs.xfs -q -L xfsdata "$P"; mount "$P" "$M"; fill xfs; crash_copy "$P"
P=$(part "$LOOP" 3); mkfs.btrfs -q -L btrfsdata "$P"; mount "$P" "$M"
btrfs -q subvolume create "$M/@home"; fill btrfs; mv "$M/Users" "$M/@home/"; umount "$M"
P=$(part "$LOOP" 4); mkfs.f2fs -q -l f2fsdata "$P" >/dev/null; mount "$P" "$M"; fill f2fs; umount "$M"
P=$(part "$LOOP" 5); pvcreate -q "$P" >/dev/null; vgcreate -q testvg "$P" >/dev/null
lvcreate -q -y -n home -l 100%FREE testvg >/dev/null; vgmknodes testvg 2>/dev/null || true
mkfs.ext4 -q -L lvmhome /dev/mapper/testvg-home; mount /dev/mapper/testvg-home "$M"; fill lvm; umount "$M"
vgchange -q -an testvg >/dev/null
P=$(part "$LOOP" 6); printf 'test1234' | cryptsetup luksFormat -q --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 5000 "$P" -
printf 'test1234' | cryptsetup open "$P" t_luks -; mkfs.ext4 -q -L secret /dev/mapper/t_luks
mount /dev/mapper/t_luks "$M"; fill luks; umount "$M"; cryptsetup close t_luks

# Disks 3 and 4: RAID 1
truncate -s 200M raid1.img raid2.img
attach raid1.img; A=$LOOP; attach raid2.img; B=$LOOP
mdadm --create /dev/md/clamtest --run --quiet --assume-clean --homehost=any --name=clamtest --metadata=1.2 --level=1 --raid-devices=2 "$A" "$B" 2>/dev/null
MD=$(readlink -f /dev/md/clamtest); mkfs.ext4 -q -L raiddata "$MD"; mount "$MD" "$M"; fill raid; umount "$M"
mdadm --stop "$MD" 2>/dev/null

# Disk 5: a real BitLocker volume from the cryptsetup project's test suite
if [[ ! -d ../bitlk ]]; then
    mkdir -p ../bitlk.tmp
    curl -fsSL --retry 3 https://gitlab.com/cryptsetup/cryptsetup/-/raw/v2.7.5/tests/bitlk-images.tar.xz | tar xJ -C ../bitlk.tmp && mv ../bitlk.tmp ../bitlk
fi
sync; ls -lsh ./*.img; find ../bitlk -type f | head -40
