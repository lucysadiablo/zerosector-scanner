#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Programs on the stick: a complete set comes back, an incomplete or unfitting one is never installed.
# Usage: programs-test.sh IMAGE WORKDIR
IMG=${1:?image}; T=$PWD/tests; cd "${2:?workdir}" || exit 1; . "$T/vm-gui.sh"; RC=0
check() { if grep -qE -- "$2" "$1"; then echo "PASS programs: $3"; else echo "FAIL programs: $3"; RC=1; fi; }
send() { guest "echo $(base64 -w0 "$1") | base64 -d >/tmp/t.sh; bash /tmp/t.sh" "$2"; }
cat >g1.sh <<'G'
S=/run/zs-scanner/quarantine/Programs; P="python3 /usr/lib/zs-scanner/programs.py"
apt-get update >/dev/null 2>&1; apt-get install -y sl cowsay >/dev/null 2>&1; for i in $(seq 1 30); do [ -s $S/complete-set.txt ] && [ ! -e /run/zs-scanner/moving ] && break; sleep 1; done
echo "SET $(wc -l <$S/complete-set.txt) FILES $(ls $S/debs | wc -l) $(mount | grep -c 'exfat (rw.*sync')"
B() { dpkg -l | grep -cE '^i[^i]|^.i[^i]'; }; W() { icesh -a list 2>/dev/null | grep -c 'notice.py'; }; export DISPLAY=:0
# Cut off while saving: no list of the complete set
dpkg --purge sl cowsay >/dev/null 2>&1; mv $S/complete-set.txt /tmp/set; $P restore; sleep 4; which cowsay >/dev/null && echo "CUTOFF installed" || echo "CUTOFF nothing installed, broken $(apt-get check >/dev/null 2>&1 && echo 0 || echo some), told $(W)"; pkill -f notice.py
# One package missing, as after a full or damaged stick
cp /tmp/set $S/complete-set.txt; D=$(ls $S/debs/cowsay*); mv $D /tmp/; $P restore; sleep 3; test -x /usr/games/sl && echo "MISSING installed" || echo "MISSING nothing installed, told $(W)"; pkill -f notice.py; mv /tmp/cowsay*.deb $S/debs/
# A genuine package without the others it needs
cd $S/debs && apt-get download gnome-calculator >/dev/null 2>&1; G=$(ls gnome-calculator*); echo "$(sha256sum "$G")" >$S/complete-set.txt; $P restore; sleep 3; dpkg -s gnome-calculator >/dev/null 2>&1 && echo "UNFIT installed" || echo "UNFIT nothing installed, $(apt-get check >/dev/null 2>&1 && echo 'system fine')"; pkill -f notice.py; rm -f "$G"
# The complete set again
cp /tmp/set $S/complete-set.txt; $P restore; test -x /usr/games/sl && test -x /usr/games/cowsay && echo "COMPLETE installed"
tail -4 /run/zs-scanner/programs-status; $P reset; ls $S >/dev/null 2>&1 && echo "RESET failed" || echo "RESET done"; pkill -f notice.py
G
RTC=localtime NIC=user,model=e1000e LIMIT=230 vm_start o "$IMG" bios; sleep 52; send g1.sh 150 >g.out; kill "$VM"; rm -f o-usb.img; cat g.out
check g.out '^SET ([1-9][0-9]*) FILES \1 1' 'saved completely'; check g.out '^CUTOFF nothing installed, broken 0, told 1' 'a copy that was cut off is not used, and you are told'
check g.out '^MISSING nothing installed, told 1' 'a missing package stops everything'; check g.out '^UNFIT nothing installed, system fine' 'packages that do not fit are not installed'
check g.out '^COMPLETE installed' 'a complete set is installed'; check g.out '^RESET done' 'all programs can be removed'; exit $RC
