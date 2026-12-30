# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Windows dynamic disks: volumes that Windows spreads over one or more disks.

ldmtool reads their layout. The volumes are then put together here, because ldmtool itself
can only open them writable, and disks must stay read-only during a scan.
"""
import json
import re
import subprocess

# Partition types that hold dynamic volumes: the GPT types and the MBR type
PARTS = {"5808c8aa-7e8f-42e0-85d2-e1e90434cfb3", "af9b60a0-1431-4f62-bc68-3311714a69ad", "0x42"}


def ask(devices, commands):
    """Answers of ldmtool, as a list of JSON values."""
    text = "".join(c + "\n" for c in [f"scan {' '.join(devices)}", *commands])
    run = subprocess.run(["ldmtool"], input=text.encode(), capture_output=True, timeout=60)
    out, answers = run.stdout.decode("utf-8", "replace"), []
    decoder = json.JSONDecoder()
    at = 0
    while True:
        found = re.compile(r"^[\[{]", re.M).search(out, at)
        if not found:
            return answers
        try:
            value, at = decoder.raw_decode(out, found.start())
            answers.append(value)
        except ValueError:
            at = found.end()


def table(volume, parts, disks):
    """Device-mapper table for a volume, or None if this type is not supported or a disk is missing."""
    places = []
    for name in volume["partitions"]:
        part = parts.get(name)
        disk = disks.get(part["disk"]) if part else None
        usable = bool(disk and disk.get("present") and disk.get("device"))
        places.append((disk["device"], disk["data-start"] + part["start"], part["size"]) if usable else None)
    kind = volume["type"]
    if kind == "mirrored":              # every half is complete, so one is enough for reading
        places = [p for p in places if p][:1]
    if not places or None in places:
        return None
    if kind in ("simple", "spanned", "mirrored"):
        lines, at = [], 0
        for device, start, size in places:
            lines.append(f"{at} {size} linear {device} {start}")
            at += size
        return "\n".join(lines)
    if kind == "striped":
        chunk = volume["chunk-size"]
        size = min(p[2] for p in places) // chunk * chunk * len(places)
        return f"0 {size} striped {len(places)} {chunk} " + " ".join(f"{d} {s}" for d, s, _ in places)
    return None


def find(devices):
    """[(name, table or None, type)] of all dynamic volumes on these disks."""
    if not devices:
        return []
    try:
        groups = ask(devices, [])
        groups = groups[0] if groups and isinstance(groups[0], list) else []
        result = []
        for guid in groups:
            if not re.fullmatch(r"[0-9a-fA-F-]{36}", guid):
                continue
            info = ask(devices, [f"show diskgroup {guid}"])[1]
            safe = [n for n in info["volumes"] + info["disks"] if re.fullmatch(r"[\w -]+", n)]
            volumes = ask(devices, [f"show volume {guid} {n}" for n in info["volumes"] if n in safe])[1:]
            names = [p for v in volumes for p in v["partitions"]]
            parts = {p["name"]: p for p in ask(devices, [f"show partition {guid} {n}" for n in names])[1:]}
            disks = {d["name"]: d for d in ask(devices, [f"show disk {guid} {n}" for n in info["disks"] if n in safe])[1:]}
            for v in volumes:
                result.append((f"zsldm_{guid[:8]}_{re.sub(r'[^A-Za-z0-9]', '', v['name'])}", table(v, parts, disks), v["type"]))
        return result
    except (OSError, subprocess.TimeoutExpired, KeyError, IndexError, TypeError):
        return []
