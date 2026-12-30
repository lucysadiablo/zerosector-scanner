#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# The public BitLocker samples have had their NTFS contents partly wiped. Copy one
# and create a fresh NTFS filesystem with a test file inside the encrypted volume.
# Usage: make-bitlocker.sh DIR   (needs DIR/../bitlk from make-disks.sh)
set -euo pipefail
cd "${1:?directory}"
S=../bitlk/bitlk-images N=bitlk-aes-xts-256
KEY=$(sed -n "/^\[$N\]/,/^RP=/s/^RP=//p" $S/images.conf)
EICAR='X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS''-TEST-FILE!$H+H*'
cp $S/$N.img bitlocker.img.tmp; M=$(mktemp -d)
L=$(losetup -f --show bitlocker.img.tmp)
trap 'mountpoint -q $M && umount $M; cryptsetup close t_bitlk 2>/dev/null; losetup -d $L; rmdir $M' EXIT
echo "$KEY" | cryptsetup open --type bitlk "$L" t_bitlk
mkfs.ntfs -Q -q -F -L BitLockerTest /dev/mapper/t_bitlk >/dev/null 2>&1
ntfs-3g /dev/mapper/t_bitlk "$M"
mkdir "$M/Users"; printf '%s' "$EICAR" >"$M/Users/eicar-bitlocker.com"; seq 1 50000 >"$M/Users/big.txt"
umount "$M"; sync
echo 3 >/proc/sys/vm/drop_caches; ntfs-3g -o ro /dev/mapper/t_bitlk "$M"
[[ $(cat "$M/Users/eicar-bitlocker.com") == "$EICAR" ]] && cmp "$M/Users/big.txt" <(seq 1 50000)
umount "$M"; mv bitlocker.img.tmp bitlocker.img; echo "$KEY" >bitlocker.key
echo 'BitLocker test disk ready'
