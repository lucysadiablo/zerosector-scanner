#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Installs the build and test tools in the Debian build environment.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
    mmdebstrap squashfs-tools dosfstools mtools syslinux syslinux-common grub-pc-bin grub-common sbsigntool fdisk kmod \
    xz-utils zstd curl ca-certificates clamav-freshclam file \
    gcc make autoconf automake libtool pkgconf libc6-dev ntfs-3g-dev \
    ovmf qemu-system-x86 ntfs-3g exfatprogs xfsprogs btrfs-progs f2fs-tools e2fsprogs \
    cryptsetup-bin lvm2 mdadm ldmtool socat samba osslsigncode python3-cryptography imagemagick libwim15t64 python3-minimal libpython3-stdlib >/dev/null
systemctl disable --now clamav-freshclam >/dev/null 2>&1 || true
