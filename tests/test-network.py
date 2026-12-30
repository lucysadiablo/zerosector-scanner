# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Name lookups and share lists, with made-up answers from this computer."""
import os, socket, struct, subprocess, sys, threading
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)) + "/../overlay/usr/lib/zs-scanner")
import network as n
bad = 0
def check(got, want, text):
    global bad
    bad += got != want; print("PASS" if got == want else "FAIL", text, "" if got == want else f"got {got!r}")
def answer(reply):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 0))
    def serve():
        q, who = s.recvfrom(999); s.sendto(reply(q), who); s.close()
    threading.Thread(target=serve, daemon=True).start(); return s.getsockname()[1]
def nb(*names):
    return lambda q: b"\0" * 56 + bytes([len(names)]) + b"".join(a.ljust(15).encode() + bytes([k, f, 0]) for a, k, f in names)
check(n.netbios_name("127.0.0.1", answer(nb(("WORKGROUP", 0, 0x80), ("PC", 0, 4), ("NAS-BOX", 0x20, 4)))), "NAS-BOX", "Windows-style name")
check(n.netbios_name("127.0.0.1", answer(nb(("<b>x|\x07", 0x20, 4)))), "bx", "dangerous characters in a name are removed")
check(n.netbios_name("127.0.0.1", answer(lambda q: b"\xff" * 57)), "", "nonsense answer is ignored")
ptr = lambda q: q[:4] + struct.pack(">HHHH", 1, 1, 0, 0) + q[12:] + b"\xc0\x0c" + struct.pack(">HHIH", 12, 1, 9, 15) + b"\x07storage\x05local\0"
check(n.mdns_name("127.0.0.1", answer(ptr)), "storage", "Apple/Linux-style name")
loop = lambda q: q[:4] + struct.pack(">HHHH", 0, 1, 0, 0) + b"\xc0\x0c" + struct.pack(">HHIH", 12, 1, 9, 2) + b"\xc0\x18"
check(n.mdns_name("127.0.0.1", answer(loop)), "", "endless name loop is ignored")
real = subprocess.run
def smb(out, code=0):
    n.subprocess.run = lambda *a, **k: subprocess.CompletedProcess(a, code, out.encode(), b""); r = n.list_shares("10.0.0.1"); n.subprocess.run = real; return r
check(smb("Disk|dev|my files\nIPC|IPC$|x\nDisk|C$|\nPrinter|p|\nDisk|Movies 2|\n"), ([("dev", "my files"), ("Movies 2", "")], ""), "shared folders only")
check(smb("session setup failed: NT_STATUS_LOGON_FAILURE", 1)[1], "login", "login needed is recognised")
check(n.list_shares("x -U a")[1], "This address is not valid.", "invalid address is refused")
sys.exit(bad > 0)
