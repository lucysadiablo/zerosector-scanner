#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Screenshots of the desktop at given seconds. Usage: look.sh IMAGE WORKDIR uefi|bios NAME SECONDS...
cd "${2:?}" || exit 1; . "$OLDPWD/tests/vm-gui.sh"
I=$1 F=$3 N0=$4; shift 4; LIMIT=120 vm_start "$N0" "$I" "$F" disks/windisk.img,snapshot=on,file.locking=off
p=0; for s in "$@"; do sleep $((s - p)); p=$s; shot "$N0-$s.png"; done
guest 'cat /run/zs-desktop.log | grep -iE "error|\(EE\)|warn|Traceback" | head -8; lsblk -o NAME,SIZE,RO,FSTYPE,LABEL; fbset 2>/dev/null; cat /sys/class/graphics/fb0/{name,virtual_size,bits_per_pixel}; free -m | head -2' 8
kill "$VM"
