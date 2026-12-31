#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Updates a running stick from a pretend GitHub with a test key. Needs the update zip next to the image.
# Usage: selfupdate-test.sh IMAGE WORKDIR      Screenshots update-1.png ...
IMG=${1:?image}; ZIP=${IMG%.img}-update.zip; T=$PWD/tests; cd "${2:?workdir}" || exit 1; . "$T/vm-gui.sh"; RC=0; P=8099
check() { if grep -qE -- "$2" "$1"; then echo "PASS selfupdate: $3"; else echo "FAIL selfupdate: $3"; RC=1; fi; }
send() { guest "echo $(base64 -w0 "$1") | base64 -d >/tmp/t.sh; bash /tmp/t.sh" "$2"; }
rm -rf web; mkdir web; openssl genpkey -algorithm ed25519 -out web.key 2>/dev/null
python3 - "$ZIP" $P <<'Y' || exit 1
import hashlib, json, os, subprocess, sys, zipfile
src, port = sys.argv[1:]
def release(name, version, damage=False, sign=True):
    d = "web/" + name; os.makedirs(d); path = d + "/u.zip"
    if name == "good":
        text = b"9.9.9\n"
        with zipfile.ZipFile(src) as a, zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as b:
            for i in a.infolist():
                if i.filename == "version.txt": b.writestr("version.txt", text)
                elif i.filename == "update.sha256":
                    lines = [hashlib.sha256(text).hexdigest() + "  version.txt" if x.endswith("  version.txt") else x for x in a.read(i).decode().splitlines()]
                    b.writestr(i.filename, "\n".join(lines) + "\n")
                else:
                    with a.open(i) as f, b.open(i.filename, "w", force_zip64=True) as g:
                        while block := f.read(1 << 22): g.write(block)
    else:
        os.link("web/good/u.zip", path)
    size = os.path.getsize(path)
    with open(path, "rb") as f: digest = hashlib.file_digest(f, "sha256").hexdigest()
    if damage: digest = "0" * 64
    info = json.dumps({"product": "zerosector-scanner", "version": version, "file": "u.zip", "size": size, "sha256": digest, "notes": "Test release."})
    open(d + "/release.json", "w").write(info)
    subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", "web.key", "-in", d + "/release.json", "-out", d + "/release.json.sig"], check=True)
    if not sign: open(d + "/release.json", "w").write(info.replace("Test", "Fake"))
    json.dump({"assets": [{"name": n, "browser_download_url": f"http://10.0.2.2:{port}/{name}/{n}"} for n in ("u.zip", "release.json", "release.json.sig")]}, open(d + "/latest", "w"))
release("good", "9.9.9"); release("old", "1.0.0"); release("forged", "9.9.9", sign=False); release("damaged", "9.9.9", damage=True)
Y
(cd web && exec python3 -m http.server $P --bind 127.0.0.1 >/dev/null 2>&1) & WEB=$!
trap 'kill $VM $WEB 2>/dev/null; rm -rf web web.key' EXIT
cat >s0.sh <<G
cd /usr/lib/zs-scanner; sed -i -e 's#^LATEST = .*#LATEST = "http://10.0.2.2:$P/good/latest"#' -e 's#startswith("https://")#startswith("http://")#' selfupdate.py
echo $(openssl pkey -in web.key -pubout | base64 -w0) | base64 -d >/usr/share/zs-scanner/release-key.pub
G
cat s0.sh - >s1.sh <<'G'
cat >/tmp/c.py <<'Y'
import os, signal, subprocess, sys, time
sys.path.insert(0, "/usr/lib/zs-scanner")
import engine, selfupdate, updates
good = selfupdate.LATEST
def use(name): selfupdate.LATEST = good.replace("good", name)
def state(): return selfupdate.sha256("/run/live/medium/live/filesystem.squashfs")[:16], sorted(x for x in os.listdir("/run/live/medium") if "old" in x or "new" in x), "ro" in subprocess.run(["findmnt", "-no", "OPTIONS", "/run/live/medium"], capture_output=True, text=True).stdout.strip().split(",")
e = engine.Engine(); e.discover(); before = state(); print("BEFORE", before)
use("forged"); f, p = updates.find(); print("FORGED", [k for k, *_ in f if k == "self"], p)
use("old"); f, p = updates.find(); print("OLD", [k for k, *_ in f if k == "self"], p)
use("none"); f, p = updates.find(); print("NONE", [k for k, *_ in f if k == "self"], p)
use("damaged"); f, p = updates.find(); print("DAMAGED", [k for k, *_ in f if k == "self"], updates.install({"self"}, e), state() == before, os.path.exists(selfupdate.FOLDER), os.path.exists("/run/zs-scanner/moving"))
use("good")
if os.fork() == 0:
    updates.find.release = selfupdate.latest(); updates.install({"self"}, e); os._exit(0)
for _ in range(600):
    if os.path.exists("/run/live/medium/update.new/live/filesystem.squashfs"): break
    time.sleep(0.1)
subprocess.run(["pkill", "-9", "-n", "-f", "/tmp/c.py"]); os.wait(); subprocess.run(["mount", "-o", "remount,ro", "/run/live/medium"])
now = state(); print("CUTOFF", now[0] == before[0], now[1], os.path.exists("/run/live/medium/live/vmlinuz"))
try: os.unlink("/run/zs-scanner/moving")
except OSError: pass
Y
for i in $(seq 1 60); do pgrep -x apt-get >/dev/null || break; sleep 2; done      # the check at the start
python3 /tmp/c.py 2>&1; pkill -f '^python3 /usr/lib/zs-scanner/main.py'
G
cat >s2.sh <<'G'
M=/run/live/medium; for i in $(seq 1 150); do [ -d $M/live.old ] && [ ! -d $M/update.new ] && [ ! -e /run/zs-scanner/moving ] && break; sleep 2; done
sleep 5; echo "INSTALLED $(cat $M/version.txt) $(ls $M | grep -E 'old|new' | tr '\n' ' ') $(findmnt -no OPTIONS $M | cut -c1-2) $(cat /sys/block/loop0/loop/backing_file)"
[ -e /run/zs-scanner/quarantine/Update ] && echo LEFTOVER; grep -A8 Traceback /run/zs-desktop.log
G
cat s0.sh - >s3.sh <<'G'
cat >/tmp/d.py <<'Y'
import os, sys
sys.path.insert(0, "/usr/lib/zs-scanner")
import engine, selfupdate, updates
M = "/run/live/medium"; e = engine.Engine(); e.discover(); updates.find.release = selfupdate.latest()
r = updates.install({"self"}, e)
print("AGAIN", r, selfupdate.running_old(), os.path.exists(M + "/live.old/filesystem.squashfs"), selfupdate.sha256(M + "/live.old/filesystem.squashfs") == selfupdate.sha256(M + "/live/filesystem.squashfs"))
Y
echo "RUNS $(cat /sys/block/loop0/loop/backing_file) $(tr ' ' '\n' </proc/cmdline | grep media-path)"; python3 /tmp/d.py 2>&1; findmnt -no OPTIONS /run/live/medium | grep -q '^ro' && echo READONLY
G
off() { guest 'sync; systemctl poweroff -f' 5 >/dev/null; wait "$VM"; }
patch() { export MTOOLS_SKIP_CHECK=1; mcopy -n -o -i "s-usb.img@@1M" ::/EFI/debian/grub.cfg s.cfg; cp s.cfg s-orig.cfg      # the update brought a new start menu without the test shell
    sed -i "s/quiet loglevel=3/quiet loglevel=3 systemd.debug-shell=1 systemd.default_debug_tty=ttyS1/; s/timeout=5/timeout=0/" s.cfg; [[ -n ${1:-} ]] && printf 'set default="%s"\n' "$1" >>s.cfg; mcopy -o -i "s-usb.img@@1M" s.cfg ::/EFI/debian/grub.cfg; }
N1='user,model=e1000e'
UPDATES=1 NIC=$N1 LIMIT=900 vm_start s "$IMG" uefi; sleep 50; send s1.sh 400 >s1.txt
for i in $(seq 1 40); do sleep 4; shot update-1.png; [[ $(convert update-1.png -crop 500x300+710+390 +repage -format '%k' info:) -gt 60 ]] && break; done
sleep 25; shot update-1.png; key ret; sleep 12; shot update-2.png; send s2.sh 320 >s2.txt; sleep 3; shot update-3.png; send s3.sh 300 >s3.txt; off
patch; KEEP=1 NIC=$N1 LIMIT=200 vm_start s "$IMG" uefi; sleep 45; guest 'echo "RUNS $(cat /sys/block/loop0/loop/backing_file) $(cat /run/live/medium/version.txt)"' 20 >s4.txt; shot update-4.png; off
title=$(grep -o "'[^']*[Pp]revious version[^']*'\|\"[^\"]*[Pp]revious version[^\"]*\"" s-orig.cfg | head -1 | tr -d "'\""); patch "$title"
KEEP=1 NIC=$N1 LIMIT=500 vm_start s "$IMG" uefi; sleep 45; send s3.sh 300 >s5.txt; off
mren -i "s-usb.img@@1M" ::/live ::/live.gone; patch; KEEP=1 LIMIT=150 vm_start s "$IMG" bios; sleep 45; guest 'echo "RUNS $(cat /sys/block/loop0/loop/backing_file)"' 20 >s6.txt; off
check s1.txt "^FORGED \[\] .*signature" 'a changed release is refused'
check s1.txt "^OLD \[\]" 'an older release is not offered'
check s1.txt "^NONE \[\] \[\]" 'no release yet is not an error'
check s1.txt "^DAMAGED \['self'\] .*NOT updated.* True False False" 'a damaged download changes nothing'
check s1.txt "^CUTOFF True .* True" 'an interrupted update leaves the working version'
check s2.txt '^INSTALLED 9.9.9 live.old +ro .*/live.old/' 'updated with the window, and the running version is kept'
grep -qE 'LEFTOVER|Traceback' s2.txt && { echo 'FAIL selfupdate: no leftovers or errors'; cat s2.txt; RC=1; } || echo 'PASS selfupdate: no leftovers or errors'
check s3.txt '^AGAIN .*is installed.* True True True' 'updating again before the restart is safe'
check s3.txt '^READONLY' 'the stick is read-only again'
check s4.txt '^RUNS .*/live/filesystem.squashfs 9.9.9' 'the new version starts'
check s5.txt '^RUNS .*/live.old/' 'the previous version can be started'
check s5.txt '^AGAIN .*is installed.* True True True' 'updating from the previous version is safe'
check s6.txt '^RUNS .*/live.old/' 'the previous version starts by itself if the new one is missing'
fdisk -l s-usb.img >/dev/null; L=$(losetup -fP --show s-usb.img); sleep 1; fsck.vfat -n "${L}p1" >s7.txt 2>&1 && echo 'PASS selfupdate: file system is healthy' || { echo 'FAIL selfupdate: file system'; tail -4 s7.txt; RC=1; }; losetup -d "$L"
((RC)) && tail -n 8 s?.txt; exit $RC
