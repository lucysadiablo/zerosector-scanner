#!/usr/bin/python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Signature check and byte comparison of detected programs, with certificates made for this test."""
import os
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../overlay/usr/lib/zs-scanner"))
import signers as s  # noqa: E402

SIGNED, PROGRAM = "/root/work/build/stage/EFI/BOOT/grubx64.efi", "plain.exe"      # any program will do
bad = 0


def check(good, text):
    global bad
    bad += not good
    print(("PASS" if good else "FAIL") + " signers: " + text)


def run(*cmd):
    subprocess.run(cmd, check=True, capture_output=True)


def change(name, new, edit):
    with open(name, "rb") as f:
        data = bytearray(f.read())
    edit(data)
    with open(new, "wb") as f:
        f.write(data)
    return new


with tempfile.TemporaryDirectory() as d:
    os.chdir(d)
    run("osslsigncode", "remove-signature", "-in", SIGNED, "-out", PROGRAM)
    for ca in ("good", "evil"):
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", ca + ".key", "-out", ca + ".pem", "-days", "30", "-subj", f"/CN={ca} CA")
        run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", ca + "s.key", "-out", ca + ".csr", "-subj", "/O=Test/CN=Honest Games Ltd")
        with open("ext", "w") as f:
            f.write("extendedKeyUsage=codeSigning\n")
        run("openssl", "x509", "-req", "-in", ca + ".csr", "-CA", ca + ".pem", "-CAkey", ca + ".key", "-CAcreateserial", "-days", "20", "-extfile", "ext", "-out", ca + "s.pem")
        run("osslsigncode", "sign", "-certs", ca + "s.pem", "-key", ca + "s.key", "-in", PROGRAM, "-out", ca + ".exe")

    def who(path):
        return s.signer(path, d + "/good.pem", d + "/good.pem")
    check(who("good.exe") == "Honest Games Ltd", "valid signature is recognised")
    check(who("evil.exe") == "", "home-made certificate is refused")
    check(s.signer("good.exe") == "", "certificates on the stick decide, not those in the file")
    check(who(PROGRAM) == "", "unsigned program")

    def flip(data):
        data[len(data) // 2] ^= 1
    check(who(change("good.exe", "changed.exe", flip)) == "", "changed program is refused")
    check(who(change("good.exe", "longer.exe", lambda b: b.extend(b"hidden payload!!"))) == "", "data added at the end is refused")

    def stuff(data):        # enlarge the signature area, which the signature does not cover
        _, pointer, start, size = s.layout(data)
        extra = b"hidden payload!!" * 4
        data.extend(extra)
        struct.pack_into("<I", data, pointer + 4, size + len(extra))
        struct.pack_into("<I", data, start, size + len(extra))
    change("good.exe", "stuffed.exe", stuff)
    trick = s._verify("stuffed.exe", "good.pem", "good.pem", "-ignore-cdp", "-ignore-crl")[0]
    check(who("stuffed.exe") == "", f"data hidden behind the signature is refused (the signature alone {'would accept' if trick else 'refuses'} it)")
    with open("text.exe", "wb") as f:
        f.write(b"MZ" + b"x" * 300)
    open("empty.exe", "wb").close()
    check(who("text.exe") == who("empty.exe") == who("missing.exe") == "", "damaged, empty and missing files cause no error")
    check(s.same_program(PROGRAM, "good.exe") and s.same_program("good.exe", "evil.exe"), "same program with and without signature")
    check(not s.same_program("changed.exe", "good.exe"), "one changed bit is noticed")
    check(not s.same_program(change(PROGRAM, "tail.exe", lambda b: b.extend(b"x" * 9)), "good.exe"), "extra data is noticed")
    check(not s.same_program("text.exe", "good.exe"), "something that is no program is not the same")
sys.exit(bool(bad))
