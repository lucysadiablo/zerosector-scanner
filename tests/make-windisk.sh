#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# A Windows-like disk for the quarantine tests: real signed catalogs and programs from
# this PC, a replaced system file, malware (EICAR), and a false alarm on a genuine file.
# Usage: make-windisk.sh DIR
set -euo pipefail
cd "${1:?directory}"; W=/mnt/c/Windows/System32
EICAR='X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS''-TEST-FILE!$H+H*'
rm -f windisk.img; truncate -s 700M windisk.img
printf 'label: gpt\ntype=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7\n' | sfdisk -q windisk.img
L=$(losetup -fP --show windisk.img); M=$(mktemp -d)
trap 'mountpoint -q $M && umount $M; losetup -d $L; rmdir $M' EXIT
sleep 1; mkfs.ntfs -Q -q -L Windows "${L}p1" >/dev/null 2>&1; ntfs-3g "${L}p1" "$M"
mkdir -p "$M"/Windows/System32/{config,CatRoot} "$M/Users/Test/Downloads"
cp -r "$W/CatRoot/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}" "$M/Windows/System32/CatRoot/"
cp "$W/notepad.exe" "$M/Windows/System32/"; cp "$W/notepad.exe" "$M/Users/Test/Downloads/renamed copy.exe"
cp "$W/cmd.exe" "$M/Windows/System32/"
printf '%s' "$EICAR" >"$M/Windows/System32/kernel32.dll"
printf '%s' "$EICAR" >"$M/Windows/System32/notwindows.exe"
printf '%s' "$EICAR" >"$M/Users/Test/Downloads/invoice é.exe"
printf '%s' "$EICAR" >"$M/Users/Test/mail.pst"
seq 1 100000 >"$M/Users/Test/document.txt"
printf '\0\0\0\040ftypisom' >"$M/Users/Test/film.mp4"; truncate -s 510M "$M/Users/Test/film.mp4"
(cd "$M" && find . -type f -exec sha256sum {} +) | sort -k2 >windisk.sums
# A deliberately wrong signature that "detects" Windows' own Notepad
printf '%s:%s:Test.FalseAlarm\n' "$(md5sum <"$W/notepad.exe" | cut -d' ' -f1)" "$(stat -c %s "$W/notepad.exe")" >falsealarm.hdb
umount "$M"; echo 'Windows-like disk ready'
