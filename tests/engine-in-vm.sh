#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Runs inside the virtual machine. Pretends the built-in engine is old, so that the real
# download, signature checks, saving and start-up path are all used.
P=/usr/lib/zs-scanner/engineupdate.py; U=/run/live/medium
rw() { mount -o remount,rw $U; }; ro() { sync; mount -o remount,ro $U; }
cp -a /var/lib/dpkg/status /tmp/status
H=$(hwclock -r --utc | cut -c1-16)
python3 - <<'PY'
import sys, time
sys.path.insert(0, "/usr/lib/zs-scanner")
import clock
moved = clock.fix()
again = clock.fix()
print("CLOCK", round(moved / 3600) if moved else moved, "hours wrong, now", "right" if again == 0 else "wrong", time.strftime("%H:%M %Z"))
PY
[[ $(hwclock -r --utc | cut -c1-15) == "${H:0:15}" ]] && echo 'HARDWARE-CLOCK unchanged' || echo "HARDWARE-CLOCK $H $(hwclock -r --utc)"
C='python3 /usr/lib/zs-scanner/main.py --check'; O=$($C); echo "INTEGRITY ${O:-ok}"
cp /var/lib/clamav/daily.cvd /tmp/d.cvd; printf 'X' | dd of=/var/lib/clamav/daily.cvd bs=1 seek=900000 conv=notrunc status=none; echo "CHANGED-DATABASE $($C)"; cp /tmp/d.cvd /var/lib/clamav/daily.cvd
cp /usr/sbin/clamd /tmp/clamd; printf 'X' >>/usr/sbin/clamd; echo "CHANGED-ENGINE $($C)"; cp /tmp/clamd /usr/sbin/clamd
echo "NOCHANGE $(python3 $P update)"
V=$(dpkg-query -W -f '${Version}' clamav-daemon)
python3 - "$V" <<'PY'
import sys
s = open("/tmp/status", encoding="utf-8").read()
open("/var/lib/dpkg/status", "w", encoding="utf-8").write(s.replace(sys.argv[1], "1.0.0-1"))
PY
echo "UPDATE $(python3 $P update)"
echo "SAVED $(ls $U/engine/debs | wc -l) packages, $(du -sm $U/engine | cut -f1) MB"
rm -f /run/zs-scanner/engine-version; pkill clamd
rm -f /usr/sbin/clamd                   # prove that the program really comes from the stick
echo "APPLY $(python3 $P apply) $(clamd --version | cut -d/ -f1)"
rm -f /run/zs-scanner/engine-version
D=$(ls $U/engine/debs/clamav-daemon*); cp "$D" /tmp/good.deb
rw; printf 'X' | dd of="$D" bs=1 seek=5000 conv=notrunc status=none; ro
echo "TAMPERED-PACKAGE $(python3 $P apply)"
rw; cp /tmp/good.deb "$D"; L=$(ls $U/engine/lists/*trixie_InRelease); cp "$L" /tmp/rel; sed -i '0,/^ [0-9a-f]\{64\}/s/^ [0-9a-f]\{8\}/ 00000000/' "$L"; ro
echo "TAMPERED-SIGNATURE $(python3 $P apply)"
rw; cp /tmp/rel "$L"; ro
echo "REPAIRED $(python3 $P apply)"
# Definitions: remove the daily file and see that the download reaches the stick.
rw; rm -f $U/signatures/daily.*; ro; rm -f /var/lib/clamav/daily.*
python3 - <<'PY'
import sys
sys.path.insert(0, "/usr/lib/zs-scanner")
import engine
e = engine.Engine(); e.protect(); e.load_signatures(); e.update_signatures()
print("DEFINITIONS", e.signature_note)
PY
echo "DAILY-ON-STICK $(cd $U/signatures && ls daily.*)"
cp -a /tmp/status /var/lib/dpkg/status
