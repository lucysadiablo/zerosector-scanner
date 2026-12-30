# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Decide whether a detected file belongs to the operating system.

A file is GENUINE only if Microsoft's signature on it (inside the file, or in the
signed catalogs of the scanned Windows) verifies against Microsoft's root
certificates kept on the USB stick. A name or location alone never proves that,
but it is enough to stop a file from being moved automatically.
"""
import hashlib
import mmap
import os
import re
import struct
import subprocess

DATA = "/usr/share/zs-scanner"
ROOTS = DATA + "/microsoft-roots.pem"
LIST = DATA + "/windows-system-files.txt"

GENUINE = "genuine"      # Windows file, signature or checksum verified
SYSTEM = "system"        # system file name or location, contents not verified
OTHER = "other"          # not a system file

# Signers of Windows itself. The hardware (WHQL) publisher is left out on purpose:
# it signs other companies' drivers, and malicious ones have been signed that way.
SIGNERS = {"Microsoft Windows", "Microsoft Windows Publisher", "Microsoft Corporation"}

# Needed to start or run Windows, whatever the version. Paths are lower case.
WINDOWS_PATTERNS = re.compile(
    r"^(bootmgr|bootnxt|bootstat\.dat|pagefile\.sys|swapfile\.sys|hiberfil\.sys)$"
    r"|^(boot|recovery|efi/microsoft|efi/boot)/"
    r"|^system volume information/"
    r"|^windows/(winsxs|servicing|boot|system32/config|system32/catroot|system32/driverstore|installer)/"
    r"|^(users/[^/]+/ntuser\.dat[^/]*|users/[^/]+/appdata/local/microsoft/windows/usrclass\.dat)$")
LINUX_PATTERNS = re.compile(r"^(@[^/]*/)?(usr|bin|sbin|lib|lib32|lib64|boot|etc|efi)/")


def find_nocase(root, relative):
    """Path of a file below root, ignoring upper and lower case, or None."""
    path = root
    for part in relative.split("/"):
        exact = os.path.join(path, part)
        if os.path.lexists(exact):
            path = exact
            continue
        try:
            match = next((n for n in os.listdir(path) if n.lower() == part.lower()), None)
        except OSError:
            return None
        if match is None:
            return None
        path = os.path.join(path, match)
    return path


def pe_digests(data):
    """Authenticode digests of a Windows program, or [] if it is not one."""
    try:
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[:2] != b"MZ" or data[pe:pe + 4] != b"PE\0\0":
            return []
        opt = pe + 24
        dirs = opt + (112 if struct.unpack_from("<H", data, opt)[0] == 0x20B else 96)
        cert_off, cert_len = struct.unpack_from("<II", data, dirs + 32)
        end = cert_off if cert_off and cert_len else len(data)
        parts = [(0, opt + 64), (opt + 68, dirs + 32), (dirs + 40, end)]
        if parts[-1][0] > end or end > len(data):
            return []
        digests = []
        for pad in {0, -end % 8}:
            for algorithm in (hashlib.sha256, hashlib.sha1):
                h = algorithm()
                for a, b in parts:
                    h.update(memoryview(data)[a:b])
                h.update(b"\0" * pad)
                digests.append(h.digest())
        return digests
    except (struct.error, IndexError):
        return []


def has_signature_area(data):
    """True if a program carries data after its checked part. Something can be hidden there
    without breaking the signature, so such a file is not proven by a catalog alone."""
    try:
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        opt = pe + 24
        dirs = opt + (112 if struct.unpack_from("<H", data, opt)[0] == 0x20B else 96)
        return struct.unpack_from("<II", data, dirs + 32) != (0, 0)
    except struct.error:
        return True


def verify(path, catalog=None):
    """Name of the trusted Microsoft signer of a file, or None."""
    cmd = ["osslsigncode", "verify", "-ignore-cdp", "-ignore-crl", "-CAfile", ROOTS, "-TSA-CAfile", ROOTS]
    if catalog:
        cmd += ["-catalog", catalog]
    try:
        run = subprocess.run(cmd + ["-in", path], capture_output=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return None
    out = run.stdout.decode("utf-8", "replace")
    if run.returncode or "Signature verification: ok" not in out:
        return None
    signer = out.partition("Signer's certificate:")[2]
    match = re.search(r"Subject:.*?/CN=([^/\n]+)", signer)
    name = match.group(1).strip() if match else ""
    return name if name in SIGNERS else None


class Checker:
    """Classifies files on one mounted volume."""

    def __init__(self, root):
        self.root = root
        self.windows = find_nocase(root, "windows/system32/config") is not None
        self.linux = any(os.path.exists(os.path.join(root, p, "etc/os-release")) or
                         os.path.lexists(os.path.join(root, p, "usr/lib/os-release")) for p in ("", "@", "root"))
        self.known = {}
        with open(LIST, encoding="utf-8") as f:
            for line in f:
                if line[0] != "#":
                    digest, _, name = line.rstrip("\n").partition("  ")
                    self.known[name] = digest
        self.digests = set(self.known.values())
        self.catalogs = None

    def _catalogs(self):
        if self.catalogs is None:
            self.catalogs = []
            base = find_nocase(self.root, "windows/system32/catroot") if self.windows else None
            for folder, _, names in os.walk(base) if base else ():
                self.catalogs += [os.path.join(folder, n) for n in names if n.lower().endswith(".cat")]
        return self.catalogs

    def _in_signed_catalog(self, path, digests):
        for catalog in self._catalogs():
            try:
                with open(catalog, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
                    hit = any(m.find(d) >= 0 for d in digests)
            except (OSError, ValueError):
                continue
            # Finding the checksum is only a hint. The catalog's own signature decides.
            if hit:
                signer = verify(path, catalog)
                if signer:
                    return signer
        return None

    def classify(self, relative):
        """(kind, explanation) for a path relative to the volume."""
        path, low = os.path.join(self.root, relative), relative.lower()
        try:
            with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
                plain = hashlib.sha256(data)
                if plain.hexdigest() in self.digests:
                    return GENUINE, "Unmodified Windows file (matches the Windows file list)"
                digests = pe_digests(data)
                if not digests and self.windows:
                    digests = [plain.digest(), hashlib.sha1(data).digest()]
        except (OSError, ValueError):
            digests = []
        signer = verify(path) if digests else None
        if not signer and digests:
            signer = self._in_signed_catalog(path, digests)
        if signer:
            return GENUINE, f"Unmodified file signed by {signer}"
        if low in self.known and (self.windows or low.startswith("windows/")):
            return SYSTEM, "Windows system file, but its contents could NOT be verified"
        if WINDOWS_PATTERNS.match(low):
            return SYSTEM, "In a protected Windows location, contents not verified"
        if self.linux and LINUX_PATTERNS.match(low):
            return SYSTEM, "In a Linux system folder"
        return OTHER, "Not a system file"
