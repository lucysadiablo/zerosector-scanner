# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Remembers the checksums of files that ClamAV found clean, on the USB stick.

Only the exact contents count, never a name or date, so a changed file is always scanned.
A result expires, because newer virus definitions may recognise what older ones missed.
"""
import hashlib
import json
import os
import struct
import threading
import time

MAGIC = b"ZSKNOWN1"
ENTRY = struct.Struct("<16sH")      # first half of the SHA-256, and the day it was scanned
PARTLY = 0x8000                     # added to the day of files that are too complex to scan completely
MOST = 4_000_000


def today():
    return int(time.time() // 86400)


class Known:
    def __init__(self, path, setup, days):
        """setup: text describing the engine and its settings. Results from another setup do not count."""
        self.path, self.setup, self.days = path, hashlib.sha256(setup.encode()).hexdigest(), days
        self.files, self.changed, self.lock = {}, False, threading.Lock()
        if days:
            try:
                self._load()
            except (OSError, ValueError, KeyError, struct.error):
                self.files = {}

    def _load(self):
        with open(self.path, "rb") as f:
            data = f.read()
        if data[:8] != MAGIC or hashlib.sha256(data[:-32]).digest() != data[-32:]:
            return                      # damaged, for example because the stick was pulled out
        size = struct.unpack_from("<I", data, 8)[0]
        if json.loads(data[12:12 + size])["setup"] != self.setup:
            return
        now = today()
        self.files = {digest: day for digest, day in ENTRY.iter_unpack(data[12 + size:-32]) if 0 <= now - (day & ~PARTLY) < self.days}

    def has(self, digest):
        """None, "clean" or "partly"."""
        day = self.files.get(digest[:16])
        return None if day is None else "partly" if day & PARTLY else "clean"

    def add(self, digest, partly=False):
        if self.days:
            with self.lock:
                self.files[digest[:16]] = today() | (PARTLY if partly else 0)
                self.changed = True

    def save(self):
        """Replaces the file only when the new one is complete."""
        if not self.changed or not self.days:
            return
        with self.lock:
            items = list(self.files.items())
            self.changed = False
        if len(items) > MOST:           # keep the newest
            items = sorted(items, key=lambda x: -(x[1] & ~PARTLY))[:MOST]
        head = json.dumps({"setup": self.setup}).encode()
        data = MAGIC + struct.pack("<I", len(head)) + head + b"".join(ENTRY.pack(*i) for i in items)
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        with open(self.path + ".new", "wb") as f:
            f.write(data + hashlib.sha256(data).digest())
            f.flush()
            os.fsync(f.fileno())
        os.replace(self.path + ".new", self.path)
