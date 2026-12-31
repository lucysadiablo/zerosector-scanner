#!/usr/bin/python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Asks whether newly installed programs should get a desktop icon. Runs as the desktop user."""
import os
import shutil
import sys

import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gio, Gtk  # noqa: E402

programs = []
for path in sys.argv[1:]:
    info = Gio.DesktopAppInfo.new_from_filename(path)
    if info:
        programs.append((path, info.get_display_name()))
if programs:
    d = Gtk.MessageDialog(message_type=Gtk.MessageType.QUESTION, text="Add desktop icons?", buttons=Gtk.ButtonsType.NONE)
    d.format_secondary_text("New programs are in the menu under Programs. Tick the ones that should also get an icon on the desktop.")
    d.set_title("Programs installed")
    d.add_button("No icons", Gtk.ResponseType.CANCEL)
    d.add_button("Add icons", Gtk.ResponseType.OK)
    boxes = []
    for path, name in programs:
        box = Gtk.CheckButton(label=name, active=True)
        d.get_message_area().add(box)
        boxes.append((box, path))
    d.show_all()
    if d.run() == Gtk.ResponseType.OK:
        for box, path in boxes:
            if box.get_active():
                shutil.copyfile(path, os.path.join("/home/zero/Desktop", os.path.basename(path)))
