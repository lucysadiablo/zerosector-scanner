# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Fits the background image to the height of the screen, so both of its words always show."""
import sys
import gi
gi.require_version("Gdk", "3.0")
gi.require_version("GdkPixbuf", "2.0")
from gi.repository import Gdk, GdkPixbuf  # noqa: E402

size = Gdk.Display.get_default().get_monitor(0).get_geometry()
image = GdkPixbuf.Pixbuf.new_from_file(sys.argv[1])
width = image.get_width() * size.height // image.get_height()
image = image.scale_simple(width, size.height, GdkPixbuf.InterpType.BILINEAR)
screen = GdkPixbuf.Pixbuf.new(GdkPixbuf.Colorspace.RGB, False, 8, size.width, size.height)
screen.fill(0x07121AFF)
part = min(width, size.width)
image.add_alpha(False, 0, 0, 0).composite(screen, (size.width - part) // 2, 0, part, size.height, (size.width - width) / 2, 0, 1, 1,
                                          GdkPixbuf.InterpType.BILINEAR, 255)
screen.savev(sys.argv[2], "png", ["compression"], ["1"])
