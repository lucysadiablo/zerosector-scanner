# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Which large files count as media? Run in the build environment."""
import os, sys, tempfile
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)) + "/../overlay/usr/lib/zs-scanner")
import engine
e = engine.Engine(); d = tempfile.mkdtemp(); bad = 0
def case(name, start, mb, limit, want):
    global bad
    p = os.path.join(d, name)
    with open(p, "wb") as f:
        f.write(start); f.truncate(mb << 20)
    e.settings["media_limit_mb"] = limit
    ok = e._is_large_media(p) == want; bad += not ok; os.unlink(p)
    print("PASS" if ok else "FAIL", f"{name}, {mb} MB, limit {limit or 'none'}: {'skipped' if want else 'scanned'}")
mp4 = b"\0\0\0\x20ftypisom"
case("film.mp4", mp4, 600, 500, True); case("FILM.MKV", b"\x1a\x45\xdf\xa3", 600, 500, True)
case("tv.ts", (b"\x47" + b"\0" * 187) * 4, 600, 500, True); case("old.avi", b"RIFF\0\0\0\0AVI LIST", 80, 50, True)
case("song.mp3", b"ID3\x04\0", 60, 50, True); case("disc.vob", b"\0\0\x01\xba", 600, 500, True)
case("film.mp4", mp4, 400, 500, False); case("film.mp4", mp4, 600, 0, False)
case("virus.mp4", b"MZ\x90\0", 600, 500, False); case("archive.mp4", b"PK\x03\x04", 600, 500, False)
case("setup.exe", mp4, 600, 500, False); case("empty.mkv", b"", 600, 500, False)
sys.exit(bad > 0)
