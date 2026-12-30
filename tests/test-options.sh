#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Starts the real engine from the image with standard, changed and extreme settings.
# Usage: test-options.sh ROOT   (the unpacked system from the build)
R=${1:?}; RC=0; T=$R/tmp/zsopt; mkdir -p "$T/db" "$R/run/clamav" "$R/tmp/zs-unpacked"; trap 'rm -rf "$T"' EXIT
cp "${SIGS:-/root/work/signatures}/bytecode.cvd" "$T/db/"
cp overlay/usr/lib/zs-scanner/options.py overlay/etc/clamav/clamd.conf.in "$T/"
cat >"$T/run.py" <<'P'
import subprocess, sys
sys.path.insert(0, "/tmp/zsopt"); sys.dont_write_bytecode = True
import options as o
bad = 0
def check(ok, text):
    global bad
    bad += not ok; print("PASS" if ok else "FAIL", text)
missing = set(o.ALL) - o.supported()
check(not missing, f"all {len(o.ALL)} options exist in this engine {sorted(missing) or ''}")
base = open("/tmp/zsopt/clamd.conf.in").read().replace("@THREADS@", "2").replace("/var/lib/clamav", "/tmp/zsopt/db").replace("/run/clamav/clamd.ctl", "/tmp/zsopt/s")
flip = {n: not v[1] for n, v in o.ALL.items() if isinstance(v[1], bool)}
low = {n: v[4] for n, v in o.ALL.items() if not isinstance(v[1], bool)}
high = {n: v[5] for n, v in o.ALL.items() if not isinstance(v[1], bool)}
for name, changed in (("standard", {}), ("every switch reversed", flip), ("lowest numbers", low), ("highest numbers", high)):
    check(all(o.valid(n, v) for n, v in changed.items()), f"{name}: values accepted")
    open("/tmp/zsopt/c", "w").write(o.config(base, changed))
    p = subprocess.run(["clamd", "-c", "/tmp/zsopt/c"], capture_output=True, text=True, timeout=60)
    ping = subprocess.run(["clamdscan", "-c", "/tmp/zsopt/c", "--ping", "20:1"], capture_output=True, text=True)
    noise = (p.stdout + p.stderr).strip()
    check(p.returncode == 0 and ping.returncode == 0, f"{name}: engine starts {noise[-300:]}")
    subprocess.run(["pkill", "-x", "clamd"]); subprocess.run(["sleep", "1"])
for n, v in (("MaxFileSize", 0), ("MaxFileSize", 99999), ("ScanPDF", 1), ("VirusEvent", "x"), ("LocalSocket", True)):
    check(not o.valid(n, v), f"refused: {n} = {v}")
sys.exit(bad > 0)
P
mount --bind /proc "$R/proc"; chroot "$R" python3 /tmp/zsopt/run.py; RC=$?; umount "$R/proc"; exit $RC
