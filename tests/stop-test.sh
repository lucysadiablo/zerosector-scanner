#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# The complaints from the first real PC: restarting during a busy scan, and files saved on the desktop.
# Usage: stop-test.sh IMAGE WORKDIR
IMG=${1:?image}; T=$PWD/tests; cd "${2:?workdir}" || exit 1; . "$T/vm-gui.sh"; RC=0
# A disk full of large archives that keep the engine busy for minutes
if [[ ! -f disks/busy.img ]]; then
    truncate -s 1500M busy.tmp; mkfs.ext4 -q -L Busy busy.tmp; M=$(mktemp -d); mount -o loop busy.tmp "$M"
    for i in 1 2 3 4 5 6 7 8; do find /usr/lib /usr/bin /root/work/build/root/usr/lib -type f -name "*.so*" -size +100k 2>/dev/null | awk "NR%8==$i-1" | head -300 | tar cf - -T - 2>/dev/null | gzip -1 >"$M/archive$i.tar.gz"; done
    umount "$M"; rmdir "$M"; mv busy.tmp disks/busy.img
fi
LIMIT=170 vm_start b "$IMG" bios disks/busy.img,snapshot=on,file.locking=off
sleep 45; shot stop-1.png; click 281 762; sleep 25; shot stop-2.png
guest 'echo "my notes" >/home/zero/Desktop/notes.txt; echo "CLAMD $(ps -C clamd -o pcpu= | tr -d " ")"; mount | grep -c "on /home/zero/Desktop type fuse"' 15 >b.out; cat b.out
s=$SECONDS; click 1648 864; sleep 1.5; shot stop-3.png; key tab; key tab; key ret; sleep 0.5       # Turn off..., during the scan
for ((i = 0; i < 60; i++)); do kill -0 "$VM" 2>/dev/null || break; sleep 1; done; took=$((SECONDS - s))
if kill -0 "$VM" 2>/dev/null; then echo 'FAIL turns off during a busy scan'; shot stop-4.png; kill "$VM"; RC=1; else echo "PASS turns off during a busy scan, in $took s"; fi
L=$(losetup -fP --show -r b-usb.img); M=$(mktemp -d); sleep 1; mount -t exfat -o ro "${L}p2" "$M"
[[ $(cat "$M/Desktop/notes.txt" 2>/dev/null) == 'my notes' ]] && echo 'PASS a file saved on the desktop is kept on the stick' || { echo 'FAIL a file saved on the desktop is kept on the stick'; ls "$M" "$M/Desktop"; RC=1; }
umount "$M"; losetup -d "$L"; rmdir "$M"; exit $RC
