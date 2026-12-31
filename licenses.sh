#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Collects the licences, the source offer and the exact source versions for the image.
# Called by build.sh. Usage: licenses.sh ROOT OUTPUT PLUGIN_COMMIT
set -euo pipefail
ROOT=${1:?} OUT=${2:?} COMMIT=${3:?}; HERE=$(cd "$(dirname "$0")" && pwd); WORK=$(dirname "$ROOT")
mkdir -p "$OUT/packages" "$OUT/texts"
cp -L "$ROOT"/usr/share/common-licenses/* "$OUT/texts/"
for f in "$OUT"/texts/*; do mv "$f" "$f.txt"; done
for n in $(chroot "$ROOT" dpkg-query -W -f '${Package}\n' | sort -u); do
    f=$(chroot "$ROOT" readlink -e "/usr/share/doc/$n/copyright") || { echo "No licence file for package $n"; exit 1; }
    cp "$ROOT$f" "$OUT/packages/$n.txt"
done
cp "$WORK/plugin/COPYING" "$OUT/packages/ntfs-3g-system-compression.txt"
{ cat "$WORK/neohtop/LICENSE"; printf '\nNeoHtop 1.3.0, unchanged, from https://github.com/Abdenasser/neohtop\nIt contains libraries with their own licences, listed in Cargo.lock and package.json there.\n'; } >"$OUT/packages/neohtop.txt"
for p in syslinux grub-pc-bin; do cp -L /usr/share/doc/$p/copyright "$OUT/packages/$p.txt"; done
for p in shim-signed grub-efi-amd64-signed; do cp "$WORK/boot/usr/share/doc/$p/copyright" "$OUT/packages/$p.txt"; done
sed 's/$/\r/' "$HERE/DISCLAIMER.md" >"$OUT/DISCLAIMER.txt"
cp "$OUT/packages/clamav.txt" "$OUT/ClamAV-licence.txt"; cp "$OUT/texts/GPL-2.txt" "$OUT/GPL-2.txt"

# "Built-Using" names further sources, such as the kernel behind the signed kernel package.
used() { tr ',' '\n' | sed -nE 's/^ *([^ ]+) \(= ([^)]+)\).*/\1 \2/p'; }
{
    chroot "$ROOT" dpkg-query -W -f '${source:Package} ${source:Version}\n'
    chroot "$ROOT" dpkg-query -W -f '${Built-Using}\n' | used
    dpkg-query -W -f '${source:Package} ${source:Version}\n' syslinux grub-pc-bin
    for d in "$WORK"/boot/*.deb; do
        dpkg-deb -W --showformat '${source:Package} ${source:Version}\n' "$d"; dpkg-deb -f "$d" Built-Using | used
    done
} | sort -u >"$OUT/debian-sources.txt"

contact=''
[[ -f $HERE/distributor.txt ]] && contact=$(grep -v '^#' "$HERE/distributor.txt" | sed '/^[[:space:]]*$/d')
{
    cat <<EOF
ZEROSECTOR SCANNER: LICENCES AND SOURCE CODE

ZeroSector Scanner contains free software, including the ClamAV antivirus engine,
the Linux kernel and Debian. ClamAV and the kernel are licensed under the GNU
General Public License, version 2 (GPL-2.txt). Other parts have their own
licences: see the "packages" folder, and "texts" for the full licence texts.

ClamAV is Copyright Cisco Systems, Inc. and its contributors. It is included as
packaged by Debian, without changes. ClamAV is a trademark of Cisco Systems, Inc.
ZeroSector Scanner is not affiliated with Cisco, Debian or Microsoft.

The code of ZeroSector Scanner itself is Copyright (C) 2026 lucysadiablo, licensed under
the GNU General Public License, version 2 only. Its source code is at
https://github.com/lucysadiablo/zerosector-scanner

This software comes with ABSOLUTELY NO WARRANTY, and nobody is liable for damage or lost
data caused by it. See DISCLAIMER.txt and the licences for details.

WRITTEN OFFER FOR SOURCE CODE

For at least three years after you received this copy, the distributor named below
will give anyone who asks a complete, machine-readable copy of the source code of
the software in it that is licensed under the GNU GPL, GNU LGPL or another licence
that requires source code, for no more than the cost of making and sending the copy.

Distributor:
${contact:-*** NOT FILLED IN. Put a name and contact address in distributor.txt and rebuild
*** before giving this image to anyone else.}

The exact versions are listed in debian-sources.txt. They are also available from
Debian, at https://snapshot.debian.org. The NTFS compression plugin is at
https://github.com/ebiggers/ntfs-3g-system-compression, commit
$COMMIT.
NeoHtop is under the MIT licence: https://github.com/Abdenasser/neohtop, version 1.3.0.
The build scripts of ZeroSector Scanner are part of its source code.
EOF
} | sed 's/$/\r/' >"$OUT/READ-ME-FIRST.txt"
echo "Licences for $(ls "$OUT/packages" | wc -l) packages, $(wc -l <"$OUT/debian-sources.txt") sources listed"
[[ -n $contact ]] || echo 'NOTE: distributor.txt is missing, so the source offer has no contact address yet.'
