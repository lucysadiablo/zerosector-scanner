#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Helpers to drive the desktop in a virtual machine. Source this file.
# vm_start NAME IMAGE uefi|bios DISK...   key NAME   shot FILE.png   text STRING
vm_start() {
    N=$1; local img=$2 fw=$3; shift 3; rm -f "$N.sock" "$N.sh"
    if [[ -z ${KEEP:-} ]]; then      # KEEP=1 starts the same stick again
    cp --sparse=always "$img" "$N-usb.img"; truncate -s 4G "$N-usb.img"     # like a real 4 GB stick
    export MTOOLS_SKIP_CHECK=1; local f
    for f in EFI/debian/grub.cfg; do      # root shell on the second serial port, for tests only
        mcopy -n -o -i "$N-usb.img@@1M" "::/$f" "$N.cfg"
        sed -i "s/quiet loglevel=3/quiet loglevel=3 systemd.debug-shell=1 systemd.default_debug_tty=ttyS1 ${EXTRA:-}/; s/timeout=5/timeout=0/; ${MODE:+s/gfxmode=[^ ;]*/gfxmode=$MODE/g;} s/TIMEOUT 50/TIMEOUT 5/" "$N.cfg"
        mcopy -o -i "$N-usb.img@@1M" "$N.cfg" "::/$f"
    done
    printf '{"own_signatures": 1, "terms_accepted": %s, "password_asked": 1, "check_updates": %s}' "${TERMS:-1}" "${UPDATES:-0}" >"$N.json"; mcopy -o -i "$N-usb.img@@1M" "$N.json" ::/settings.json      # for the false alarm
    [[ -f disks/falsealarm.hdb ]] && mcopy -o -i "$N-usb.img@@1M" disks/falsealarm.hdb ::/signatures/
    fi
    local a=(-enable-kvm -cpu host -smp 4 -m 3072 -rtc "base=${RTC:-utc}" -display none -vga std -no-reboot -device qemu-xhci -device usb-tablet
        -monitor "unix:$N.sock,server,nowait" -qmp "unix:$N.qmp,server,nowait" -serial "file:$N.log" -serial "unix:$N.sh,server,nowait"
        -drive "if=none,id=u,format=raw,file=$N-usb.img" -device usb-storage,drive=u,bootindex=0 -device ahci,id=sata)
    if [[ $fw == uefi ]]; then
        cp /usr/share/OVMF/OVMF_VARS_4M.ms.fd "$N-vars.fd"
        a+=(-machine q35,smm=on -global driver=cfi.pflash01,property=secure,value=on
            -drive if=pflash,format=raw,unit=0,file=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd,readonly=on
            -drive "if=pflash,format=raw,unit=1,file=$N-vars.fd")
    else a+=(-machine pc); fi
    local i=0 d; for d in "$@"; do a+=(-drive "if=none,id=d$i,format=raw,file=$d" -device "ide-hd,bus=sata.$i,drive=d$i"); i=$((i + 1)); done
    timeout "${LIMIT:-300}" qemu-system-x86_64 "${a[@]}" -nic "${NIC:-none}" 2>"$N.err" & VM=$!
}
mon() { printf '%s\n' "$1" | socat - "UNIX-CONNECT:$N.sock" >/dev/null 2>&1; }
key() { local k; for k in "$@"; do mon "sendkey $k"; sleep 0.15; done; }
click() { # X Y on a 1920x1080 screen
    local x=$(($1 * 32767 / 1920)) y=$(($2 * 32767 / 1080)) m='{"type":"abs","data":{"axis":"%s","value":%d}}' b='{"type":"btn","data":{"button":"left","down":%s}}'
    { echo '{"execute":"qmp_capabilities"}'
      # shellcheck disable=SC2059
      printf "{\"execute\":\"input-send-event\",\"arguments\":{\"events\":[$m,$m]}}\n" x "$x" y "$y"; sleep 0.2
      # shellcheck disable=SC2059
      for d in ${CLICKS:-true false}; do printf "{\"execute\":\"input-send-event\",\"arguments\":{\"events\":[$b]}}\n" $d; sleep 0.06; done; sleep 0.2; } |
        socat - "UNIX-CONNECT:$N.qmp" >/dev/null 2>&1; sleep 0.6
}
doubleclick() { CLICKS='true false true false' click "$1" "$2"; }
typetext() { local c i; for ((i = 0; i < ${#1}; i++)); do c=${1:i:1}
    case $c in -) key minus;; .) key dot;; /) key slash;; ' ') key spc;; [A-Z]) key "shift-${c,,}";; *) key "$c";; esac; done; }
shot() { mon "screendump $PWD/$1.ppm"; sleep 0.5; convert "$1.ppm" "$1" && rm "$1.ppm"; }
guest() { # guest COMMAND SECONDS: run a command in the guest's root shell and print its output
    local o="$N.guest"; : >"$o"
    { printf 'stty -echo; PS1=; echo; %s; echo "@@"DONE\n' "$1"
      while ! grep -qa '^@@DONE' "$o" && kill -0 "$VM" 2>/dev/null; do sleep 0.5; done; } |
        timeout "${2:-60}" socat - "UNIX-CONNECT:$N.sh" >>"$o" 2>/dev/null
    sed -e 's/\x1b\[[0-9;?]*[a-zA-Z]//g' -e 's/\r//g' -e '/^stty -echo/d' -e '/^@@DONE/,$d' "$o"
}
