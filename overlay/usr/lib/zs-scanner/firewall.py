#!/usr/bin/python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Firewall settings. "firewall.py load" applies the saved choice at start-up."""
import json
import os
import re
import subprocess
import sys

KEPT = "/run/zs-scanner/quarantine/system/firewall.json"
RULES = "/etc/nftables.conf"
BLOCK, CHOSEN, OFF = "block", "chosen", "off"


def ports(text):
    """'22, 8000-8010' as a list of ports and ranges. Raises ValueError with an explanation."""
    result = []
    for part in re.split(r"[,\s]+", text.strip()):
        if not part:
            continue
        match = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", part)
        low, high = (int(match[1]), int(match[2] or match[1])) if match else (0, 0)
        if not 1 <= low <= high <= 65535:
            raise ValueError(f"'{part}' is not a port. Use numbers from 1 to 65535, such as 22 or 8000-8010.")
        result.append((low, high))
    merged = []                                 # the firewall does not accept overlapping ranges
    for low, high in sorted(result):
        if merged and low <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(high, merged[-1][1]))
        else:
            merged.append((low, high))
    return [str(a) if a == b else f"{a}-{b}" for a, b in merged]


def apply(settings):
    """Always starts from the strict rules, so that a mistake leaves the computer closed. Returns the problem."""
    text = f'include "{RULES}"\n'
    if settings["mode"] == CHOSEN:
        for kind in ("tcp", "udp"):
            chosen = ports(settings[kind])
            if chosen:
                text += f"add element inet zerosector allowed_{kind} {{ {', '.join(chosen)} }}\n"
    elif settings["mode"] == OFF:
        text += "chain inet zerosector input { policy accept; }\n"
    run = subprocess.run(["nft", "-f", "-"], input=text.encode(), capture_output=True, timeout=20)
    if run.returncode:
        subprocess.run(["nft", "-f", RULES], check=False, timeout=20)
        return run.stderr.decode("utf-8", "replace").strip()[-300:] or "The rules could not be set."
    return ""


def load():
    settings = {"mode": BLOCK, "tcp": "", "udp": ""}
    try:
        with open(KEPT, encoding="utf-8") as f:
            saved = json.load(f)
        if saved.get("mode") in (BLOCK, CHOSEN, OFF):
            candidate = {k: str(saved.get(k, "")) for k in settings}
            ports(candidate["tcp"])
            ports(candidate["udp"])
            settings = candidate
    except (OSError, ValueError, AttributeError):
        pass
    return settings


def save(settings):
    if not os.path.ismount("/run/zs-scanner/quarantine"):
        return False
    os.makedirs(os.path.dirname(KEPT), exist_ok=True)
    with open(KEPT, "w", encoding="utf-8") as f:
        json.dump(settings, f)
    return True


def describe():
    """What the firewall really does now, for the report."""
    try:
        run = subprocess.run(["nft", "-j", "list", "table", "inet", "zerosector"], capture_output=True, timeout=20)
        items = json.loads(run.stdout)["nftables"]
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
        return "OFF"
    chain = next((i["chain"] for i in items if i.get("chain", {}).get("name") == "input"), {})
    if chain.get("policy") != "drop":
        return "OFF"
    if any(i.get("set", {}).get("elem") for i in items):
        return "on, only the ports chosen by the user are open"
    return "on, nothing can connect to this computer"


def window():
    import gi
    gi.require_version("Gtk", "3.0")
    from gi.repository import Gtk
    settings = load()
    w = Gtk.Dialog(title="Firewall settings")
    w.set_icon_name("security-high")
    w.add_button("Close", Gtk.ResponseType.CLOSE)
    w.add_button("Apply", Gtk.ResponseType.APPLY)
    area = w.get_content_area()
    area.set_spacing(10)
    area.set_border_width(14)

    def text(value):
        area.add(Gtk.Label(label=value, xalign=0, wrap=True, max_width_chars=64))
    text("Connections that this computer makes itself, such as updates and web pages, always work. These settings are about others connecting to it.")
    block = Gtk.RadioButton(label="Block all incoming connections (recommended)")
    chosen = Gtk.RadioButton(group=block, label="Allow only these ports:")
    off = Gtk.RadioButton(group=block, label="Off: anyone on the network can connect (not recommended)")
    grid = Gtk.Grid(column_spacing=10, row_spacing=6, margin_start=28)
    entries = {}
    for i, (kind, name) in enumerate((("tcp", "TCP"), ("udp", "UDP"))):
        entries[kind] = Gtk.Entry(text=settings[kind], width_chars=36, placeholder_text="for example 22, 8000-8010")
        grid.attach(Gtk.Label(label=name, xalign=0), 0, i, 1, 1)
        grid.attach(entries[kind], 1, i, 1, 1)
    for x in (block, chosen, grid, off):
        area.add(x)
    {BLOCK: block, CHOSEN: chosen, OFF: off}[settings["mode"]].set_active(True)
    chosen.connect("toggled", lambda b: grid.set_sensitive(b.get_active()))
    grid.set_sensitive(settings["mode"] == CHOSEN)
    state = Gtk.Label(xalign=0, wrap=True, max_width_chars=64)
    area.add(state)
    w.show_all()
    while w.run() == Gtk.ResponseType.APPLY:
        new = {"mode": CHOSEN if chosen.get_active() else OFF if off.get_active() else BLOCK, "tcp": entries["tcp"].get_text(), "udp": entries["udp"].get_text()}
        try:
            problem = apply(new)
        except ValueError as err:
            state.set_text(str(err))
            continue
        if problem:
            state.set_text("This did not work, so everything is blocked: " + problem)
        else:
            state.set_text("The new settings are active" + (" and saved on the stick." if save(new) else ". They could not be saved on the stick."))


if __name__ == "__main__":
    if sys.argv[1:] == ["load"]:
        apply(load())
    else:
        window()
