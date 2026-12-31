# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Recognises probable false alarms among detected Windows programs.

A valid signature proves who made a program and that nobody changed it. It does not prove that
the program is harmless, because malware has been signed too. So a signed file is still reported,
but it stays in place until the user decides.
"""
import mmap
import re
import struct
import subprocess

DATA = "/usr/share/zs-scanner"
ROOTS, STAMPS = DATA + "/signer-roots.pem", DATA + "/timestamp-roots.pem"
BLOCK = 1 << 20


def layout(data):
    """(position of the checksum, of the pointer to the signature, start and size of the signature)."""
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[:2] != b"MZ" or data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("not a Windows program")
    opt = pe + 24
    pointer = opt + (112 if struct.unpack_from("<H", data, opt)[0] == 0x20B else 96) + 32
    start, size = struct.unpack_from("<II", data, pointer)
    if start and not (pointer + 8 <= start and start + size <= len(data)):
        raise ValueError("damaged program")
    return opt + 64, pointer, start if size else 0, size


def nothing_hidden(data):
    """False if there is anything behind the signature, which the signature would not cover."""
    _, _, start, size = layout(data)
    if not start or start + size != len(data):
        return False
    entry = struct.unpack_from("<I", data, start)[0]
    if not 16 <= entry <= size or size - entry >= 8:
        return False
    der = data[start + 8:start + size]
    if der[0] != 0x30 or not 0x81 <= der[1] <= 0x84:
        return False
    n = der[1] & 0x7F
    end = 2 + n + int.from_bytes(der[2:2 + n], "big")
    return end <= len(der) and len(der) - end < 16 and not any(der[end:])


def _verify(path, roots, stamps, *more):
    run = subprocess.run(["osslsigncode", "verify", *more, "-CAfile", roots, "-TSA-CAfile", stamps, "-in", path], capture_output=True, timeout=120)
    return run.returncode == 0, (run.stdout + run.stderr).decode("utf-8", "replace")


def signer(path, roots=ROOTS, stamps=STAMPS):
    """Name in the valid signature of an unchanged Windows program, or an empty string."""
    try:
        with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
            if not nothing_hidden(data):
                return ""
        good, text = _verify(path, roots, stamps, "-ignore-cdp", "-ignore-crl")
        if not good or "Signature verification: ok" not in text:
            return ""
        name = re.search(r"Subject:.*?/CN=([^/\n]+)", text.partition("Signer's certificate:")[2])
    except (OSError, ValueError, IndexError, struct.error, subprocess.TimeoutExpired):
        return ""
    try:                            # needs a network. Without one, only a withdrawn certificate goes unnoticed
        if re.search(r"error[^\n]*revoked", _verify(path, roots, stamps)[1], re.I):
            return ""
    except (OSError, subprocess.TimeoutExpired):
        pass
    return "".join(c for c in name.group(1) if c.isprintable()).strip()[:80] if name else ""


def same_program(one, other):
    """True if two programs are the same, byte for byte, apart from their signatures."""
    try:
        with open(one, "rb") as f, open(other, "rb") as g, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as a, \
                mmap.mmap(g.fileno(), 0, access=mmap.ACCESS_READ) as b:
            checksum, pointer, start, _ = layout(a)
            if (checksum, pointer) != layout(b)[:2]:
                return False
            end_a, end_b = start or len(a), layout(b)[2] or len(b)
            end = min(end_a, end_b)
            if max(end_a, end_b) - end >= 8 or any(a[end:end_a]) or any(b[end:end_b]):      # only filler before a signature
                return False
            for at, to in ((0, checksum), (checksum + 4, pointer), (pointer + 8, end)):
                for i in range(at, to, BLOCK):
                    if a[i:min(i + BLOCK, to)] != b[i:min(i + BLOCK, to)]:
                        return False
            return True
    except (OSError, ValueError, IndexError, struct.error):
        return False
