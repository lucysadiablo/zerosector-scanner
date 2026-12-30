# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Proves that files are unmodified Microsoft files, so they need no virus scan.

Windows keeps signed catalogs with the checksums of its own files. A catalog counts only if
its signature verifies against Microsoft's root certificates on the USB stick and was made by
one of Microsoft's signers for Windows itself. Checksums are read only from the signed part of
a catalog, because other parts can be changed without breaking the signature.
"""
import hashlib
import mmap
import os
import re
from concurrent.futures import ThreadPoolExecutor

import systemfiles

LARGEST = 1 << 30
# In a catalog, a checksum is stored as: algorithm SHA-1 or SHA-256, no parameters, then the value
DIGEST = re.compile(rb"\x30\x21\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00\x04\x14(.{20})"
                    rb"|\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20(.{32})", re.S)


def element(data, at):
    """(tag, start of contents, end) of the DER element at a position."""
    tag, size, at = data[at], data[at + 1], at + 2
    if size & 0x80:
        n = size & 0x7F
        if not 0 < n <= 4:
            raise ValueError("bad length")
        size, at = int.from_bytes(data[at:at + n], "big"), at + n
    if at + size > len(data):
        raise ValueError("too short")
    return tag, at, at + size


def signed_part(data):
    """The catalog list inside a signed file: SignedData > encapContentInfo > content."""
    _, at, _ = element(data, 0)                 # ContentInfo
    _, _, at = element(data, at)                # its type
    tag, at, _ = element(data, at)              # [0]
    if tag != 0xA0:
        raise ValueError("not signed data")
    _, at, _ = element(data, at)                # SignedData
    _, _, at = element(data, at)                # version
    _, _, at = element(data, at)                # digest algorithms
    tag, at, _ = element(data, at)              # encapContentInfo
    kind, start, end = element(data, at)        # its type: certificate trust list
    if tag != 0x30 or kind != 0x06 or data[start:end] != b"\x2b\x06\x01\x04\x01\x82\x37\x0a\x01":
        raise ValueError("not a catalog")
    tag, start, end = element(data, end)
    if tag != 0xA0:
        raise ValueError("no contents")
    return data[start:end]


def read_catalog(path):
    """Checksums in one catalog, or an empty set if it is not genuinely Microsoft's."""
    try:
        with open(path, "rb") as f:
            data = f.read(64 << 20)
        digests = {a or b for a, b in DIGEST.findall(signed_part(data))}
    except (OSError, ValueError, IndexError):
        return set()
    # The signature is checked last, and on the file that was read: disks are read-only here.
    return digests if digests and systemfiles.verify(path) else set()


class Trust:
    def __init__(self, root, stop=None, threads=8):
        self.digests, self.catalogs, self.genuine = set(), 0, 0
        with open(systemfiles.LIST, encoding="utf-8") as f:
            self.plain = {bytes.fromhex(line[:64]) for line in f if line[0] != "#"}
        paths = []
        for windows in ("windows", "windows.old/windows"):
            base = systemfiles.find_nocase(root, windows + "/system32/catroot")
            for folder, _, names in os.walk(base) if base else ():
                paths += [os.path.join(folder, n) for n in names if n.lower().endswith(".cat")]
        self.enabled = bool(paths)
        with ThreadPoolExecutor(threads) as pool:
            for found in pool.map(lambda p: set() if stop and stop.is_set() else read_catalog(p), paths):
                self.digests |= found
                self.catalogs += bool(found)

    def proves(self, data, digest):
        """True if these contents are certainly an unmodified Microsoft file."""
        if digest in self.plain:
            return True
        if data[:2] == b"MZ":
            return not systemfiles.has_signature_area(data) and any(d in self.digests for d in systemfiles.pe_digests(data))
        return digest in self.digests or hashlib.sha1(data).digest() in self.digests


def check(fd, proof):
    """(SHA-256 of an open file, whether it is proven genuine)."""
    with mmap.mmap(fd, 0, access=mmap.ACCESS_READ) as data:
        digest = hashlib.sha256(data).digest()
        return digest, bool(proof and proof.proves(data, digest))
