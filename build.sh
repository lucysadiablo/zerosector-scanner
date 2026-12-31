#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Builds zerosector-scanner.img. Run as root on Debian 13 (see Build.ps1 for Windows).
# Usage: build.sh [output.img]
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-$HERE/zerosector-scanner.img}
WORK=${WORK:-/root/work/build}
SIGS=${SIGS:-/root/work/signatures}     # kept between builds
SIZE_MB=2000        # fits a 4 GB stick, the rest becomes the quarantine
LABEL=ZS-SCANNER
ROOT=$WORK/root STAGE=$WORK/stage

step() { printf '\n[%4ds] %s\n' "$SECONDS" "$*"; }
# Only one build at a time, and never clean up while something is mounted inside:
# deleting through a mount would reach the running system.
mkdir -p "$(dirname "$WORK")"
exec 8>"$WORK.lock"
flock -n 8 || { echo 'Another build is already running. Wait for it to finish.'; exit 1; }
if grep -qF " $WORK/" /proc/mounts; then
    echo "Something is still mounted in $WORK. Run: wsl --terminate ZeroSectorBuild"; exit 1
fi
rm -rf --one-file-system "$WORK"; mkdir -p "$WORK" "$STAGE" "$SIGS"

step 'Downloading ClamAV signatures and Debian packages'
sed "s#^DatabaseDirectory .*#DatabaseDirectory $SIGS#" "$HERE/overlay/etc/clamav/freshclam.conf" >"$WORK/freshclam.conf"
freshclam --config-file="$WORK/freshclam.conf" --stdout >"$WORK/freshclam.log" 2>&1 & sig_pid=$!

# Lets ntfs-3g read files that Windows compressed with CompactOS. Not packaged in Debian.
PLUGIN_COMMIT=94d55d4196a62d257280e6405e0c4caca2f728e8
PLUGIN_SHA256=fdeeedd7aee88469c5ed5f856d35079643bf4aea02cb81675e064abb318b50b6
(
    set -e; mkdir -p "$WORK/plugin"; cd "$WORK/plugin"
    curl -fsSL --retry 3 -o p.tar.gz "https://github.com/ebiggers/ntfs-3g-system-compression/archive/$PLUGIN_COMMIT.tar.gz"
    echo "$PLUGIN_SHA256  p.tar.gz" | sha256sum -c --quiet
    tar xzf p.tar.gz --strip-components=1
    autoreconf -i; ./configure --libdir=/usr/lib/x86_64-linux-gnu; make -j8
) >"$WORK/plugin.log" 2>&1 & plugin_pid=$!

# NeoHtop, the task manager for Ctrl+Alt+Delete. MIT licence. Not packaged in Debian.
NEOHTOP=v1.3.0 NEOHTOP_COMMIT=4bcd1b9ac62c549b5e9ab023460f42f54c8958cd
NEOHTOP_SHA256=c1496f910456dedddcb58b061f4a880cec69bb7778a1906ef3222b8e9601cd60
(
    set -e; mkdir -p "$WORK/neohtop"; cd "$WORK/neohtop"
    curl -fsSL --retry 3 -o n.deb "https://github.com/Abdenasser/neohtop/releases/download/$NEOHTOP/NeoHtop_1.3.0_x86_64.deb"
    echo "$NEOHTOP_SHA256  n.deb" | sha256sum -c --quiet
    curl -fsSL --retry 3 -o LICENSE "https://raw.githubusercontent.com/Abdenasser/neohtop/$NEOHTOP_COMMIT/LICENSE"
    grep -q 'MIT License' LICENSE
) >"$WORK/neohtop.log" 2>&1 & neohtop_pid=$!

PKGS=(linux-image-amd64 initramfs-tools live-boot live-boot-initramfs-tools zstd
    systemd-sysv udev systemd-resolved iproute2 ca-certificates kmod kbd whiptail less procps
    clamav clamav-daemon clamdscan clamav-freshclam
    cryptsetup-bin dmsetup lvm2 mdadm ldmtool btrfs-progs ntfs-3g fuse3 fdisk exfatprogs cifs-utils smbclient osslsigncode
    xserver-xorg-core xserver-xorg-video-fbdev xserver-xorg-input-libinput xinit x11-xserver-utils x11-xkb-utils xkb-data
    icewm pcmanfm lxterminal mousepad synaptic gparted htop epiphany-browser nftables sudo bindfs python3-cryptography libglib2.0-bin libwebkit2gtk-4.1-0 libayatana-appindicator3-1 dosfstools e2fsprogs xfsprogs f2fs-tools tzdata python3 python3-gi gir1.2-gtk-3.0 dbus-daemon
    adwaita-icon-theme adwaita-icon-theme-legacy librsvg2-common fonts-dejavu-core)
# REUSE=1 skips the package download when nothing about the packages changed (for testing).
BASE=$WORK.base.tar KEY=$(printf "%s\n" "${PKGS[@]}" | sha256sum | cut -c1-16)
if [[ ${REUSE:-0} == 1 && -f $BASE && $(cat "$BASE.key" 2>/dev/null) == "$KEY" ]]; then
    mkdir "$ROOT"; tar xf "$BASE" --numeric-owner --xattrs -C "$ROOT"
else
mmdebstrap --mode=root --variant=minbase --architectures=amd64 \
    --aptopt='APT::Install-Recommends "false"' --dpkgopt='force-unsafe-io' --dpkgopt='force-confold' \
    --dpkgopt='path-exclude=/usr/share/man/*' --dpkgopt='path-exclude=/usr/share/locale/*' \
    --dpkgopt='path-exclude=/usr/share/doc/*' --dpkgopt='path-include=/usr/share/doc/*/copyright' \
    --essential-hook='mkdir -p "$1/etc/initramfs-tools"; printf "update_initramfs=no\n" >"$1/etc/initramfs-tools/update-initramfs.conf"' \
    --include="$(IFS=,; echo "${PKGS[*]}")" \
    trixie "$ROOT" \
    'deb https://deb.debian.org/debian trixie main' \
    'deb https://deb.debian.org/debian trixie-updates main' \
    'deb https://security.debian.org/debian-security trixie-security main' >"$WORK/bootstrap.log" 2>&1 ||
    { grep -vE '^(Get|Selecting|Preparing|Unpacking)' "$WORK/bootstrap.log" | tail -40; exit 1; }
if [[ ${REUSE:-0} == 1 ]]; then tar cf "$BASE" --numeric-owner --xattrs --exclude=./proc/* --exclude=./sys/* -C "$ROOT" . && echo "$KEY" >"$BASE.key"; fi
fi
mkdir -p "$WORK/boot" && (cd "$WORK/boot" && apt-get update -qq && apt-get download -qq shim-signed grub-efi-amd64-signed 2>/dev/null
    for d in *.deb; do dpkg-deb -x "$d" .; done)

step 'Configuring the system'
wait "$plugin_pid" || { tail -20 "$WORK/plugin.log"; echo 'NTFS plugin build failed'; exit 1; }
install -D -m 644 "$WORK/plugin/.libs/ntfs-plugin-80000017.so" "$ROOT/usr/lib/x86_64-linux-gnu/ntfs-3g/ntfs-plugin-80000017.so"
wait "$neohtop_pid" || { cat "$WORK/neohtop.log"; echo 'NeoHtop could not be downloaded'; exit 1; }
dpkg-deb -x "$WORK/neohtop/n.deb" "$ROOT"
cp -r --no-preserve=ownership,mode "$HERE/overlay/." "$ROOT/"
chroot "$ROOT" groupadd --system nonet
chroot "$ROOT" useradd --create-home --shell /bin/bash --groups nonet zero       # the desktop
chroot "$ROOT" useradd --create-home --shell /usr/sbin/nologin web        # the browser
cp -r "$ROOT/home-zero/." "$ROOT/home/zero/"; rm -r "$ROOT/home-zero"
mkdir -p "$ROOT/home/zero/Templates"; chroot "$ROOT" chown -R zero:zero /home/zero; chmod 700 "$ROOT"/home/{zero,web}
chroot "$ROOT" glib-compile-schemas --strict /usr/share/glib-2.0/schemas
chmod 440 "$ROOT/etc/sudoers.d/zerosector"; chroot "$ROOT" visudo -cq
chmod 755 "$ROOT"/usr/local/sbin/zs-scanner-text "$ROOT"/usr/local/sbin/zs-scan-batch "$ROOT"/usr/lib/zs-scanner/{start,session,show,main.py}
chmod 755 "$ROOT"/usr/lib/zs-scanner/{power,packages,editor,browser,programs.py,as-admin,askpass.py,password.py,partitions.py,user-session,taskmanager,neohtop.py,firewall.py,add-icons.py,notice.py}
chroot "$ROOT" dpkg-query -W -f '${Package}\t${Architecture}\t${Version}\n' >"$ROOT/usr/share/zs-scanner/built-in-packages"
date +%s >"$ROOT/usr/share/zs-scanner/build-date"
cp "$HERE/VERSION" "$ROOT/usr/share/zs-scanner/version"
echo "${NEOHTOP#v}" >"$ROOT/usr/share/zs-scanner/neohtop-version"
python3 -B "$ROOT/usr/lib/zs-scanner/integrity.py" "$ROOT" "$ROOT/usr/share/zs-scanner/engine.sha256"
chmod 700 "$ROOT/root"
# Desktop background, 16:9. The window is placed between its two words, see WORDS in gui.py.
image=$(find "$HERE" -maxdepth 1 -iname main.png | head -1)
[[ -n $image ]] || { echo 'Main.png, the desktop background, is missing'; exit 1; }
install -m 644 "$image" "$ROOT/usr/share/zs-scanner/background.png"
rm -f "$ROOT/usr/share/icons/hicolor/icon-theme.cache"   # would hide our own icon
python3 -m compileall -q -d /usr/lib/zs-scanner "$ROOT/usr/lib/zs-scanner"
echo zs-scanner >"$ROOT/etc/hostname"
printf '127.0.0.1 localhost\n127.0.1.1 zs-scanner\n' >"$ROOT/etc/hosts"
ln -sf /run/systemd/resolve/stub-resolv.conf "$ROOT/etc/resolv.conf"
# Nothing may touch the computer's disks on its own: no automatic RAID, LVM or swap.
echo 'AUTO -all' >"$ROOT/etc/mdadm/mdadm.conf"
rm -f "$ROOT"/usr/lib/udev/rules.d/64-md-raid-assembly.rules "$ROOT"/usr/lib/udev/rules.d/69-lvm.rules
S=/usr/bin/systemctl
chroot "$ROOT" $S -q enable zs-scanner nftables systemd-networkd systemd-resolved 2>"$WORK/enable.log" || { cat "$WORK/enable.log"; exit 1; }
chroot "$ROOT" $S -q mask getty@tty1 clamav-daemon.service clamav-daemon.socket clamav-freshclam mdmonitor \
    lvm2-monitor lvm2-lvmpolld.socket systemd-networkd-wait-online apt-daily.timer apt-daily-upgrade.timer \
    dpkg-db-backup.timer e2scrub_all.timer fstrim.timer mdcheck_start.timer mdcheck_continue.timer mdmonitor-oneshot.timer 2>/dev/null

step 'Removing unneeded kernel modules'
KV=$(basename "$ROOT"/usr/lib/modules/*); MOD=$ROOT/usr/lib/modules/$KV
before=$(du -sm "$MOD" | cut -f1)
chroot "$ROOT" depmod "$KV"
(cd "$MOD/kernel" && find . -name '*.ko*' | sed 's#^\./##' | sort) >"$WORK/all"
grep -vE '^(#|$|!)' "$HERE/modules.keep" >"$WORK/yes"; sed -n 's/^!//p' "$HERE/modules.keep" >"$WORK/no"
grep -Ef "$WORK/yes" "$WORK/all" | grep -vEf "$WORK/no" >"$WORK/wanted"
# Add every dependency. modules.dep already lists them recursively.
awk -v w="$WORK/wanted" 'BEGIN{while((getline l<w)>0)k["kernel/" l]=1}
    {m=$1;sub(/:$/,"",m);if(k[m]){print m;for(i=2;i<=NF;i++)print $i}}' "$MOD/modules.dep" |
    sed 's#^kernel/##' | sort -u >"$WORK/keep"
comm -23 "$WORK/all" "$WORK/keep" | (cd "$MOD/kernel" && xargs rm -f)
find "$MOD/kernel" -type d -empty -delete
cp "$MOD/modules.dep" "$WORK/dep.before"
chroot "$ROOT" depmod "$KV"
# Every kept module must still resolve to exactly the dependencies it had before.
norm() { perl -lane 'print join " ", $F[0], sort @F[1..$#F]' | LC_ALL=C sort; }
awk -v w="$WORK/keep" 'BEGIN{while((getline l<w)>0)k["kernel/" l ":"]=1} k[$1]' "$WORK/dep.before" | norm >"$WORK/dep.want"
norm <"$MOD/modules.dep" >"$WORK/dep.have"
cmp "$WORK/dep.want" "$WORK/dep.have" || { diff "$WORK/dep.want" "$WORK/dep.have" | head -20; echo 'Missing module dependencies'; exit 1; }
# Debian's signature must still be on every module that is left.
unsigned=$(cd "$MOD/kernel" && find . -name '*.ko*' -print0 | xargs -0 -P "$(nproc)" -n 50 modinfo -F sig_id | grep -vc '^PKCS#7$' || true)
kept=$(wc -l <"$WORK/keep")
signed=$(cd "$MOD/kernel" && find . -name '*.ko*' -print0 | xargs -0 -P "$(nproc)" -n 50 modinfo -F sig_id | grep -c '^PKCS#7$' || true)
[[ $unsigned == 0 && $signed == "$kept" ]] || { echo "Unsigned modules: $unsigned, signed $signed of $kept"; exit 1; }
echo "Kept $kept of $(wc -l <"$WORK/all") modules, $before MB -> $(du -sm "$MOD" | cut -f1) MB, all signed"

step 'Building the start-up image'
echo 'update_initramfs=yes' >"$ROOT/etc/initramfs-tools/update-initramfs.conf"
sed -i 's/^MODULES=.*/MODULES=most/; s/^#* *COMPRESS=.*/COMPRESS=zstd/' "$ROOT/etc/initramfs-tools/initramfs.conf"
# The stick itself never starts from RAID or LVM, and start-up must not assemble the computer's.
rm -f "$ROOT"/usr/share/initramfs-tools/hooks/{lvm2,mdadm} "$ROOT"/usr/share/initramfs-tools/scripts/*/{lvm2,mdadm}
for m in proc sys dev; do mount --bind /$m "$ROOT/$m"; done
trap 'umount "$ROOT/proc" "$ROOT/sys" "$ROOT/dev" 2>/dev/null || true' EXIT
chroot "$ROOT" update-initramfs -c -k "$KV" >"$WORK/initramfs.log" 2>&1 || { cat "$WORK/initramfs.log"; exit 1; }
if grep -E '^E:|failed' "$WORK/initramfs.log"; then exit 1; fi
umount "$ROOT/proc" "$ROOT/sys" "$ROOT/dev"
mkdir -p "$STAGE"/{live,signatures,reports,EFI/BOOT,EFI/debian,syslinux}
mv "$ROOT/boot/initrd.img-$KV" "$STAGE/live/initrd"
cp "$ROOT/boot/vmlinuz-$KV" "$STAGE/live/vmlinuz"
sbverify --list "$STAGE/live/vmlinuz" 2>/dev/null | grep -q 'Debian Secure Boot' || { echo 'Kernel is not signed'; exit 1; }

chroot "$ROOT" dpkg-query -W >"$STAGE/live/packages.txt"
# Licences of everything in the image, the offer of source code, and exact source versions.
bash "$HERE/licenses.sh" "$ROOT" "$STAGE/licenses" "$PLUGIN_COMMIT"
rm -rf "${ROOT:?}"/boot/* "$ROOT"/var/lib/apt/lists/* "$ROOT"/var/cache/* "$ROOT"/var/log/* "$ROOT"/var/lib/clamav/* "$ROOT"/etc/machine-id
touch "$ROOT/etc/machine-id"
# Emptied above, but the package manager needs these folders
install -d "$ROOT"/var/cache/{apt/archives/partial,debconf} "$ROOT"/var/log/apt "$ROOT"/var/lib/apt/lists/partial
chroot "$ROOT" sh -c 'chown _apt:root /var/cache/apt/archives/partial /var/lib/apt/lists/partial && chmod 700 /var/cache/apt/archives/partial /var/lib/apt/lists/partial'

step 'Compressing the system'
mksquashfs "$ROOT" "$STAGE/live/filesystem.squashfs" -comp zstd -Xcompression-level 15 -noappend -quiet -no-progress
wait "$sig_pid" || { cat "$WORK/freshclam.log"; echo 'Signature download failed'; exit 1; }
cp "$SIGS"/*.c?d "$STAGE/signatures/"

step 'Creating the USB image'
cp "$WORK/boot/usr/lib/shim/shimx64.efi.signed" "$STAGE/EFI/BOOT/BOOTX64.EFI"
cp "$WORK/boot/usr/lib/shim/mmx64.efi.signed" "$STAGE/EFI/BOOT/mmx64.efi" 2>/dev/null || true
cp "$WORK/boot/usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed" "$STAGE/EFI/BOOT/grubx64.efi"
ARGS="boot=live live-media=/dev/disk/by-label/$LABEL systemd.gpt_auto=0 noresume"
cat >"$STAGE/EFI/debian/grub.cfg" <<EOF
set timeout=5
set default=0
# Prefer Full HD in 16.7 million colours, then fall back to what the PC offers.
if [ "\$grub_platform" = efi ]; then set gfxmode=1920x1080x32,1920x1080,auto
else set gfxmode=1920x1080x32,1600x900x32,1280x1024x32,1280x800x32,1024x768x32,800x600x32,auto; fi
set gfxpayload=keep
insmod all_video
insmod gfxterm
# Secure Boot only allows the font inside the signed boot loader.
if loadfont (memdisk)/fonts/unicode.pf2; then terminal_output gfxterm
elif loadfont unicode; then terminal_output gfxterm; fi
# An update that was interrupted between two names leaves only the old folder.
set zs=live
if [ ! -f /live/vmlinuz ]; then if [ -f /live.old/vmlinuz ]; then set zs=live.old; fi; fi
menuentry "ZeroSector Scanner" {
    linux /\$zs/vmlinuz $ARGS live-media-path=/\$zs quiet loglevel=3
    initrd /\$zs/initrd
}
menuentry "Scan everything automatically (skips encrypted disks)" {
    linux /\$zs/vmlinuz $ARGS live-media-path=/\$zs quiet loglevel=3 zs.auto=1
    initrd /\$zs/initrd
}
menuentry "Text menus (if the desktop does not appear)" {
    if [ "\$grub_platform" = pc ]; then set gfxpayload=text; fi
    linux /\$zs/vmlinuz $ARGS live-media-path=/\$zs zs.text=1
    initrd /\$zs/initrd
}
if [ -f /live.old/vmlinuz ]; then
menuentry "Previous version (if the update does not work)" {
    linux /live.old/vmlinuz $ARGS live-media-path=/live.old quiet loglevel=3
    initrd /live.old/initrd
}
fi
EOF
# Legacy BIOS: SYSLINUX starts GRUB, which shows the same menu.
G=/usr/lib/grub/i386-pc
mkdir -p "$STAGE/grub/fonts"; cp /usr/share/grub/unicode.pf2 "$STAGE/grub/fonts/"
echo "search --no-floppy --label $LABEL --set=root
set prefix=(\$root)/grub
configfile (\$root)/EFI/debian/grub.cfg" >"$WORK/bios.cfg"
grub-mkimage -O i386-pc -d "$G" -p /grub -c "$WORK/bios.cfg" -o "$WORK/core.img" biosdisk part_msdos part_gpt fat normal configfile \
    linux search search_label test echo sleep all_video vbe vga video gfxterm gfxterm_background font memdisk minicmd loadenv regexp true reboot halt
cat "$G/lnxboot.img" "$WORK/core.img" >"$STAGE/syslinux/grub.img"
printf 'DEFAULT grub\nLABEL grub\n  LINUX /syslinux/grub.img\n' >"$STAGE/syslinux/syslinux.cfg"
[[ -f $HERE/README.md ]] && cp "$HERE/README.md" "$STAGE/README.txt"
cp "$HERE/VERSION" "$STAGE/version.txt"
# The same files as an update for sticks that are already in use, see Update-Stick.ps1
python3 - "$STAGE" "${OUT%.img}-update.zip" /usr/lib/syslinux/modules/bios/ldlinux.c32 <<'PY'
import hashlib, os, sys, zipfile
stage, target, start = sys.argv[1:]
names = sorted(os.path.relpath(os.path.join(d, n), stage) for d, _, files in os.walk(stage) for n in files)
def sha(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()
with zipfile.ZipFile(target + ".tmp", "w", zipfile.ZIP_STORED) as z:
    lines = [f"{sha(os.path.join(stage, n))}  {n}\n" for n in names] + [f"{sha(start)}  start-code/ldlinux.c32\n"]
    z.writestr("update.sha256", "".join(lines))
    for n in names:
        z.write(os.path.join(stage, n), n)
os.replace(target + ".tmp", target)
PY

IMG=$WORK/usb.img; OFFSET=$((1024 * 1024))
truncate -s "${SIZE_MB}M" "$IMG"
echo "start=2048, type=c, bootable" | sfdisk -q "$IMG"
dd if=/usr/lib/syslinux/mbr/mbr.bin of="$IMG" bs=440 count=1 conv=notrunc status=none
mkfs.vfat -F 32 -n "$LABEL" --offset 2048 "$IMG" $(((SIZE_MB - 1) * 1024)) >/dev/null
export MTOOLS_SKIP_CHECK=1
mcopy -s -i "$IMG@@$OFFSET" "$STAGE"/* ::/
syslinux --install --offset "$OFFSET" --directory syslinux "$IMG"
cp --sparse=always "$IMG" "$OUT.tmp"; mv -f "$OUT.tmp" "$OUT"
(cd "$(dirname "$OUT")" && sha256sum "$(basename "$OUT")" >"$(basename "$OUT").sha256")

step "Done: $OUT"
du -sh "$STAGE"/live/* "$STAGE/signatures"
