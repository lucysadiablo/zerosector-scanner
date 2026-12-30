# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Checks the system file detection against the Windows installation of this PC."""
import os, shutil, sys, tempfile, time
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here + "/../overlay/usr/lib/zs-scanner")
import systemfiles as s
s.ROOTS, s.LIST = (here + "/../overlay/usr/share/zs-scanner/" + n for n in ("microsoft-roots.pem", "windows-system-files.txt"))
W = "/mnt/c/Windows/"
t = tempfile.mkdtemp()
os.makedirs(t + "/Windows/System32/config"); os.makedirs(t + "/Windows/System32/drivers"); os.makedirs(t + "/Users/me/Downloads")
print("copying catalogs"); shutil.copytree(W + "System32/CatRoot", t + "/Windows/System32/CatRoot")
def put(src, dst, change=False):
    data = bytearray(open(src, "rb").read())
    if change: data[len(data) // 2] ^= 1
    open(f"{t}/{dst}", "wb").write(data)
put(W + "System32/notepad.exe", "Windows/System32/notepad.exe")
put(W + "System32/kernel32.dll", "Windows/System32/kernel32.dll")
put(W + "System32/notepad.exe", "Users/me/Downloads/renamed.exe")
put(W + "System32/cmd.exe", "Windows/System32/cmd.exe", True)
put(W + "System32/cmd.exe", "Users/me/Downloads/patched.exe", True)
put("/mnt/c/Program Files/qemu/qemu-img.exe", "Windows/System32/evil.exe")
open(t + "/Users/me/Downloads/a.txt", "w").write("hello")
c = s.Checker(t); full = dict(c.known), set(c.digests); bad = 0
def expect(path, kind, how=""):
    global bad
    start = time.time(); got = c.classify(path); ok = got[0] == kind; bad += not ok
    print("PASS" if ok else "FAIL", how, path, got, f"{time.time() - start:.1f}s")
expect("Windows/System32/notepad.exe", s.GENUINE, "list:")
expect("Windows/System32/cmd.exe", s.SYSTEM, "one byte changed:")
expect("Users/me/Downloads/patched.exe", s.OTHER, "one byte changed, elsewhere:")
expect("Users/me/Downloads/a.txt", s.OTHER)
expect("Windows/System32/evil.exe", s.OTHER, "not Microsoft's, in System32:")
c.digests = set()   # as on another Windows version: only signatures can help
for p in ("Windows/System32/notepad.exe", "Windows/System32/kernel32.dll", "Users/me/Downloads/renamed.exe"):
    expect(p, s.GENUINE, "signature only:")
shutil.rmtree(t); sys.exit(bad > 0)
