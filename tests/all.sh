#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Runs every test, at most two virtual machines at a time. Usage: all.sh IMAGE WORKDIR
IMG=${1:?image}; W=${2:?workdir}; RC=0
free_memory() { sync; echo 3 >/proc/sys/vm/drop_caches; }
show() { # name exit-code: print the results of one test
    grep -E '^(PASS|FAIL)' "$W/$1.out"; (($2)) && { RC=1; echo "FAILED: $1"; tail -15 "$W/$1.out"; }; }
mkdir -p "$W/disks"
bash tests/make-disks.sh "$W/disks" >"$W/disks.out" 2>&1 && bash tests/make-bitlocker.sh "$W/disks" >>"$W/disks.out" 2>&1 &&
    bash tests/make-windisk.sh "$W/disks" >>"$W/disks.out" 2>&1 || { tail -15 "$W/disks.out"; echo 'FAILED: test disks'; exit 1; }
python3 -B tests/test-systemfiles.py >"$W/systemfiles.out" 2>&1; show systemfiles $?
python3 tests/test-media.py >"$W/media.out" 2>&1; show media $?
python3 tests/test-network.py >"$W/network.out" 2>&1; show network $?
bash tests/test-options.sh /root/work/build/root >"$W/options.out" 2>&1; show options $?
free_memory; bash tests/run-tests.sh "$IMG" "$W" >"$W/readonly.out" 2>&1; show readonly $?
free_memory; bash tests/menu-test.sh "$IMG" "$W" >"$W/menu.out" 2>&1 & a=$!
bash tests/engine-test.sh "$IMG" "$W" >"$W/engine.out" 2>&1; b=$?; wait $a; show menu $?; show engine $b
free_memory; bash tests/quarantine-test.sh "$IMG" "$W" >"$W/quarantine.out" 2>&1; show quarantine $?
bash tests/test-dynamic.sh "$W" >"$W/dynamic.out" 2>&1; show dynamic $?
free_memory; bash tests/stop-test.sh "$IMG" "$W" >"$W/stop.out" 2>&1; show stop $?
free_memory; bash tests/gui-test.sh "$IMG" "$W" >"$W/gui.out" 2>&1; show gui $?
rm -f "$W"/*-usb.img; rm -rf "$W/q" "$W/r"
((RC)) && echo 'SOME TESTS FAILED' || echo 'ALL TESTS PASSED'
exit $RC
