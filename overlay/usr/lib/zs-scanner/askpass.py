#!/usr/bin/python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Password window for sudo."""
import sys

import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk  # noqa: E402

d = Gtk.MessageDialog(message_type=Gtk.MessageType.QUESTION, text="Administrator password", buttons=Gtk.ButtonsType.CANCEL)
d.format_secondary_text("This program can change the whole system and your disks.\n\nIf you have not chosen a password yet, "
                        "do that first in ZeroSector Scanner: Settings, 'Administrator password...'.")
d.set_title("ZeroSector Scanner")
d.set_keep_above(True)
d.add_button("Continue", Gtk.ResponseType.OK)
d.set_default_response(Gtk.ResponseType.OK)
entry = Gtk.Entry(visibility=False, activates_default=True)
d.get_message_area().add(entry)
entry.show()
if d.run() != Gtk.ResponseType.OK:
    sys.exit(1)
print(entry.get_text())
