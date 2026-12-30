# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Runs inside the virtual machine: unlock everything, quarantine, then restore it all."""
import sys
sys.path.insert(0, "/usr/lib/zs-scanner")
import engine as core
e = core.Engine()
e.discover(); e.load_signatures()
for v in list(e.locked):
    print("UNLOCK", v.fs, e.unlock(v, sys.argv[1] if v.fs == "BitLocker" else "test1234") or "ok")
e.discover()
e.settings["skip_genuine"] = 0      # so that the false alarm on a genuine file is seen
print("QUARANTINE", e.prepare_quarantine() or "ready")
e.scan(e.volumes, quarantine=True)
print(e.last_report[1])
for v in e.volumes:
    print("READONLY", v.dev, core.run("blockdev", "--getro", v.dev)[1].strip())
for item in e.items():
    print("RESTORE", item["path"], "from", item["volume"], "->", e.restore(item) or "ok")
print("LEFT", len(e.items()))
e.close()
