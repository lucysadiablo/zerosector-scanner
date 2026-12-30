#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# A temporary network share for the tests. Source it: share_start, share_stop. User zstest, password pw12345.
share_start() {
    S=$(mktemp -d); chmod 755 "$S"; mkdir "$S/data" "$S/priv"; chmod 700 "$S/priv"
    printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS''-TEST-FILE!$H+H*' >"$S/data/share-malware.com"; echo ok >"$S/data/fine.txt"
    { printf '[global]\nserver role = standalone\nmap to guest = never\nrestrict anonymous = 2\nsmb ports = 4450\nbind interfaces only = yes\ninterfaces = lo\nlog file = %s/log\n' "$S"
      for k in 'pid directory' 'private dir' 'state directory' 'cache directory' 'lock directory' 'ncalrpc dir'; do echo "$k = $S/priv"; done
      printf '[test]\ncomment = Test files\npath = %s/data\n[photos]\npath = %s/data\n' "$S" "$S"; } >"$S.conf"
    id zstest >/dev/null 2>&1 || useradd -M -s /usr/sbin/nologin zstest 2>/dev/null
    printf 'pw12345\npw12345\n' | smbpasswd -c "$S.conf" -a -s zstest >/dev/null 2>&1
    pkill -x smbd; sleep 1
    setsid smbd -F --no-process-group -s "$S.conf" >/dev/null 2>&1 & SMB=$!
    sleep 2; ss -ltn | grep -q 127.0.0.1:4450 || { echo 'FAIL test share did not start'; return 1; }
}
share_stop() { kill "$SMB" 2>/dev/null; userdel zstest 2>/dev/null; rm -rf "$S" "$S.conf"; }
SHARE_NIC='user,model=e1000e,guestfwd=tcp:10.0.2.100:445-cmd:socat - TCP:127.0.0.1:4450'
