#!/usr/bin/python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""A message window for scripts without one: notice.py TITLE TEXT"""
import sys

import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk  # noqa: E402

d = Gtk.MessageDialog(message_type=Gtk.MessageType.INFO, text=sys.argv[1], buttons=Gtk.ButtonsType.CLOSE)
d.format_secondary_text(sys.argv[2])
d.set_title("ZeroSector Scanner")
d.set_keep_above(True)
d.run()
