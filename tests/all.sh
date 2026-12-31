#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Runs every test, at most two virtual machines at a time. Usage: all.sh IMAGE WORKDIR [NAME...]
# With names, only these tests run, for example: all.sh IMAGE WORKDIR package gui
IMG=${1:?image}; W=${2:?workdir}; RC=0; shift 2; ONLY=" $* "
want() { [[ $ONLY == "  " || $ONLY == *" $1 "* ]]; }
free_memory() { sync; echo 3 >/proc/sys/vm/drop_caches; }
show() { # name exit-code: print the results of one test
    grep -E '^(PASS|FAIL)' "$W/$1.out"; (($2)) && { RC=1; echo "FAILED: $1"; tail -15 "$W/$1.out"; }; }
mkdir -p "$W/disks"
if [[ $ONLY == "  " || ! -f $W/disks/windisk.img ]]; then
bash tests/make-disks.sh "$W/disks" >"$W/disks.out" 2>&1 && bash tests/make-bitlocker.sh "$W/disks" >>"$W/disks.out" 2>&1 &&
    bash tests/make-windisk.sh "$W/disks" >>"$W/disks.out" 2>&1 || { tail -15 "$W/disks.out"; echo 'FAILED: test disks'; exit 1; }
fi
if want systemfiles; then python3 -B tests/test-systemfiles.py >"$W/systemfiles.out" 2>&1; show systemfiles $?; fi
if want media; then python3 tests/test-media.py >"$W/media.out" 2>&1; show media $?; fi
if want cooling; then python3 tests/test-cooling.py >"$W/cooling.out" 2>&1; show cooling $?; fi
if want network; then python3 tests/test-network.py >"$W/network.out" 2>&1; show network $?; fi
if want options; then bash tests/test-options.sh /root/work/build/root >"$W/options.out" 2>&1; show options $?; fi
if want vault; then python3 -B tests/test-vault.py >"$W/vault.out" 2>&1; show vault $?; fi
if want signers; then python3 -B tests/test-signers.py >"$W/signers.out" 2>&1; show signers $?; fi
if want readonly; then free_memory; bash tests/run-tests.sh "$IMG" "$W" >"$W/readonly.out" 2>&1; show readonly $?; fi
if want menu || want engine; then free_memory
    bash tests/menu-test.sh "$IMG" "$W" >"$W/menu.out" 2>&1 & a=$!
    bash tests/engine-test.sh "$IMG" "$W" >"$W/engine.out" 2>&1; b=$?; wait $a; show menu $?; show engine $b
fi
if want quarantine; then free_memory; bash tests/quarantine-test.sh "$IMG" "$W" >"$W/quarantine.out" 2>&1; show quarantine $?; fi
if want dynamic; then bash tests/test-dynamic.sh "$W" >"$W/dynamic.out" 2>&1; show dynamic $?; fi
if want security; then free_memory; bash tests/security-test.sh "$IMG" "$W" >"$W/security.out" 2>&1; show security $?; fi
if want desktop; then free_memory; bash tests/desktop-test.sh "$IMG" "$W" >"$W/desktop.out" 2>&1; show desktop $?; fi
if want programs; then free_memory; bash tests/programs-test.sh "$IMG" "$W" >"$W/programs.out" 2>&1; show programs $?; fi
if want package; then free_memory; bash tests/package-test.sh "$IMG" "$W" >"$W/package.out" 2>&1; show package $?; fi
if want logins; then free_memory; bash tests/logins-test.sh "$IMG" "$W" >"$W/logins.out" 2>&1; show logins $?; fi
if want selfupdate; then free_memory; bash tests/selfupdate-test.sh "$IMG" "$W" >"$W/selfupdate.out" 2>&1; show selfupdate $?; fi
if want stop; then free_memory; bash tests/stop-test.sh "$IMG" "$W" >"$W/stop.out" 2>&1; show stop $?; fi
if want gui; then free_memory; bash tests/gui-test.sh "$IMG" "$W" >"$W/gui.out" 2>&1; show gui $?; fi
rm -f "$W"/*-usb.img; rm -rf "$W/q" "$W/r"
((RC)) && echo 'SOME TESTS FAILED' || echo 'ALL TESTS PASSED'
exit $RC
