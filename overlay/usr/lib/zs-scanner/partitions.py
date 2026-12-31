#!/usr/bin/python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Starts GParted after a warning. Disks are write-protected again when it closes."""
import os
import subprocess
import sys

import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine as core  # noqa: E402


def ask(kind, title, text, button=None):
    d = Gtk.MessageDialog(message_type=kind, text=title, buttons=Gtk.ButtonsType.CANCEL if button else Gtk.ButtonsType.CLOSE)
    d.format_secondary_text(text)
    d.set_title("GParted")
    if button:
        d.add_button(button, Gtk.ResponseType.OK)
    answer = d.run()
    d.destroy()
    while Gtk.events_pending():
        Gtk.main_iteration()
    return answer == Gtk.ResponseType.OK


if os.path.exists(core.RUN + "/scanning"):
    ask(Gtk.MessageType.INFO, "A scan is running", "Stop the scan first, because disks must not change while they are scanned.")
elif ask(Gtk.MessageType.WARNING, "GParted can erase your disks",
         "GParted changes partitions. A mistake can delete everything on a disk, including Windows. Back up important files first.\n\n"
         "The write protection of this computer's disks is off while GParted is open.", "Open GParted"):
    e = core.Engine()
    e.protect(writable=True)
    try:
        subprocess.run(["gparted"], check=False)
    finally:
        e.protect()
