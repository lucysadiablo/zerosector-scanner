#!/usr/bin/python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Saved network logins: encrypted, kept, and closed without the right password."""
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../overlay/usr/lib/zs-scanner"))
from vault import Vault  # noqa: E402

bad = 0


def check(good, text):
    global bad
    bad += not good
    print(("PASS" if good else "FAIL") + " vault: " + text)


with tempfile.TemporaryDirectory() as d:
    path = d + "/system/logins.json"
    v = Vault(path)
    check(not v.exists() and not v.unlock("x") and v.get("nas") == ("", ""), "empty at first")
    v.create("first password")
    check(v.put("NAS", "bob", "geheim-ü\"\\") == "" and os.path.exists(path), "login is saved")
    with open(path, "rb") as f:
        raw = f.read()
    check(b"bob" not in raw and b"geheim" not in raw and b"nas" not in raw.lower(), "nothing readable in the file")
    w = Vault(path)
    check(not w.unlock("wrong password") and not w.unlocked and w.get("nas") == ("", ""), "wrong password opens nothing")
    check(w.unlock("first password") and w.get("nas") == ("bob", "geheim-ü\"\\"), "right password after a restart")
    w.wrap("second password")
    w.save()
    x = Vault(path)
    check(not x.unlock("first password") and x.unlock("second password") and x.get("nas")[0] == "bob", "password change keeps the logins")
    x.forget("Nas")
    y = Vault(path)
    check(y.unlock("second password") and y.get("nas") == ("", ""), "a login can be forgotten")
    with open(path, "wb") as f:
        f.write(raw[:len(raw) // 2])
    check(not Vault(path).unlock("first password"), "a damaged file is refused without a crash")
    y.delete()
    check(not y.exists() and not y.unlocked, "all logins can be deleted")
sys.exit(bool(bad))
