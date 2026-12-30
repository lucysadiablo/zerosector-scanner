#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Opens every volume on real Windows dynamic disks from the libldm project, read-only.
# Usage: test-dynamic.sh WORKDIR
D=${1:?}/dynamic; H=$(cd "$(dirname "$0")" && pwd)
if [ ! -d "$D" ]; then mkdir -p "$D.tmp"; curl -fsSL --retry 3 https://deb.debian.org/debian/pool/main/libl/libldm/libldm_0.2.5.orig.tar.gz | tar xzO --wildcards '*/test/data/ldm-data.tar.xz' | tar xJ -C "$D.tmp" && mv "$D.tmp" "$D"; fi
RC=0; M=$(mktemp -d); LO=(); trap 'umount $M 2>/dev/null; dmsetup ls | grep -o "^zsldm_[^[:space:]]*" | xargs -r -n1 dmsetup remove; losetup -d "${LO[@]}"; rmdir $M' EXIT
sum=$(cat "$D"/*.img | sha256sum)
for g in 2003r2 2008r2; do
    N=(); for i in "$D"/ldm-$g-*.img; do l=$(losetup -f --show -r "$i"); N+=("$l"); LO+=("$l"); done
    while IFS=$'\t' read -r name kind table; do
        if [ "$table" = None ]; then [ "${kind,,}" = raid5 ] && echo "PASS dynamic $g $kind: reported as not supported" || { echo "FAIL dynamic $g $kind: no layout"; RC=1; }; continue; fi
        if printf '%b\n' "$table" | dmsetup create --readonly "$name" && mount -t ntfs3 -o ro "/dev/mapper/$name" "$M" 2>/dev/null || ntfs-3g -o ro "/dev/mapper/$name" "$M" 2>/dev/null
        then echo "PASS dynamic $g $kind: opened, $(find "$M" -type f | wc -l) files"; umount "$M"; else echo "FAIL dynamic $g $kind: $(blkid "/dev/mapper/$name")"; RC=1; fi
    done < <(python3 -B -c "
import sys; sys.path.insert(0, '$H/../overlay/usr/lib/zs-scanner'); import dynamic
for n, t, k in dynamic.find(sys.argv[1:]): print(n, k, str(t).replace('\n', '\\\\n'), sep='\t')" "${N[@]}")
done
[ "$sum" = "$(cat "$D"/*.img | sha256sum)" ] && echo 'PASS dynamic disks are unchanged' || { echo 'FAIL dynamic disks changed'; RC=1; }
exit $RC
