# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Write a file the way Windows CompactOS stores it (WOF, XPRESS4K).

Usage: make-compactos.py PATH SOURCE, where PATH is on an ntfs-3g mount that uses
streams_interface=windows. Uses wimlib for the compression.
"""
import ctypes
import os
import struct
import sys

path = sys.argv[1]
with open(sys.argv[2], "rb") as f:
    data = f.read()

lib = ctypes.CDLL("libwim.so.15")
comp = ctypes.c_void_p()
XPRESS, CHUNK = 1, 4096
if lib.wimlib_create_compressor(XPRESS, ctypes.c_size_t(CHUNK), 50, ctypes.byref(comp)):
    sys.exit("cannot create compressor")
lib.wimlib_compress.restype = ctypes.c_size_t

chunks = []
for pos in range(0, len(data), CHUNK):
    raw = data[pos:pos + CHUNK]
    buf = ctypes.create_string_buffer(CHUNK)
    n = lib.wimlib_compress(raw, ctypes.c_size_t(len(raw)), buf, ctypes.c_size_t(len(raw) - 1), comp)
    chunks.append(buf.raw[:n] if n else raw)  # chunks that do not shrink are stored as is

# Table: end offset of every chunk but the last, counted from the end of the table.
table, end = b"", 0
for c in chunks[:-1]:
    end += len(c)
    table += struct.pack("<I", end)
stored = table + b"".join(chunks)

with open(path, "wb") as f:
    f.truncate(len(data))
with open(path + ":WofCompressedData", "wb") as f:
    f.write(stored)
# Reparse tag WOF: version 1, file provider 2, provider version 1, XPRESS4K 0.
payload = struct.pack("<IIII", 1, 2, 1, 0)
os.setxattr(path, "system.ntfs_reparse_data", struct.pack("<IHH", 0x80000017, len(payload), 0) + payload)
print(f"CompactOS file: {len(data)} bytes, {len(chunks)} chunks, stored as {len(stored)}")
