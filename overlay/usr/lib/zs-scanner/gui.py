# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""ZeroSector Scanner window."""
import os
import signal
import subprocess
import threading
import time

import gi
gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk, Pango  # noqa: E402

import engine as core  # noqa: E402
import network  # noqa: E402
import options  # noqa: E402
import password  # noqa: E402
import systemfiles  # noqa: E402

NAME = "ZeroSector Scanner"
WORDS = (0.155, 0.845)       # free space between the words in the background image, as parts of its height
ICONS = 125                  # width of the desktop icons
LAYOUTS = [("us", "English (US)"), ("gb", "English (UK)"), ("de", "German"), ("fr", "French"), ("es", "Spanish"),
           ("latam", "Spanish (Latin America)"), ("it", "Italian"), ("pt", "Portuguese"), ("br", "Portuguese (Brazil)"),
           ("nl", "Dutch"), ("be", "Belgian"), ("ch", "Swiss"), ("dk", "Danish"), ("no", "Norwegian"), ("se", "Swedish"),
           ("fi", "Finnish"), ("pl", "Polish"), ("cz", "Czech"), ("hu", "Hungarian"), ("tr", "Turkish"), ("ca", "Canadian")]
KINDS = {systemfiles.GENUINE: "Genuine system file", systemfiles.SYSTEM: "SYSTEM FILE, not verified", systemfiles.OTHER: "Not a system file"}
STATES = {core.NOTIFY: "Left in place", core.ASK: "Left in place, please decide", core.MOVE: "Ready to quarantine",
          core.MOVED: "In quarantine", core.FAILED: "NOT moved", core.RESTORED: "Restored"}


def label(text, **props):
    return Gtk.Label(label=text, xalign=0, wrap=True, **props)


def button(text, action, icon=None):
    b = Gtk.Button(label=text)
    if icon:
        b.set_image(Gtk.Image.new_from_icon_name(icon, Gtk.IconSize.BUTTON))
        b.set_always_show_image(True)
    b.connect("clicked", lambda _: action())
    return b


def row(*widgets, end=()):
    box = Gtk.Box(spacing=8)
    for w in widgets:
        box.pack_start(w, False, False, 0)
    for w in end:
        box.pack_end(w, False, False, 0)
    return box


class Table(Gtk.ScrolledWindow):
    """A list with (title, kind, expand) columns. Column 0 of the store holds the object."""

    def __init__(self, columns, toggled=None):
        super().__init__()
        types = {"text": str, "check": bool, "progress": int}
        self.store = Gtk.ListStore(object, str, *[types[k] for _, k, _ in columns])
        self.view = Gtk.TreeView(model=self.store)
        for i, (title, kind, expand) in enumerate(columns, 2):
            if kind == "check":
                cell = Gtk.CellRendererToggle()
                cell.connect("toggled", lambda _, path: toggled(self.store[path][0]))
                col = Gtk.TreeViewColumn(title, cell, active=i)
            elif kind == "progress":
                col = Gtk.TreeViewColumn(title, Gtk.CellRendererProgress(), value=i)
                col.set_min_width(110)
            else:
                cell = Gtk.CellRendererText(ellipsize=Pango.EllipsizeMode.MIDDLE if expand else Pango.EllipsizeMode.NONE)
                col = Gtk.TreeViewColumn(title, cell, text=i, foreground=1)
                if expand:
                    col.set_min_width(180)
            col.set_resizable(True)
            col.set_expand(expand)
            self.view.append_column(col)
        self.add(self.view)

    def fill(self, rows):
        """rows: (object, colour, values...). Updates in place to keep the selection."""
        rows = [[r[0], r[1] or "#1a1a1a", *r[2:]] for r in rows]
        for i, new in enumerate(rows):
            if i >= len(self.store):
                self.store.append(new)
            elif list(self.store[i]) != new:
                self.store[i] = new
        while len(self.store) > len(rows):
            self.store.remove(self.store.get_iter(len(rows)))

    def chosen(self):
        model, it = self.view.get_selection().get_selected()
        return model[it][0] if it else None


class SharePicker(Gtk.Dialog):
    """Find computers on the network, list their shares and choose one."""

    def __init__(self, parent, engine):
        super().__init__(title="Add network share", transient_for=parent, modal=True)
        self.e, self.computer, self.turn, self.open = engine, None, 0, True
        self.set_keep_above(True)
        self.set_default_size(780, 460)
        self.add_button("Cancel", Gtk.ResponseType.CANCEL)
        self.connect_btn = self.add_button("Connect", Gtk.ResponseType.OK)
        self.computers = Table([("Computer", "text", True), ("Address", "text", False)])
        self.shares = Table([("Shared folder", "text", True), ("Description", "text", False)])
        self.computers.view.get_selection().connect("changed", lambda _: self.pick_computer())
        self.shares.view.get_selection().connect("changed", lambda _: self.pick_share())
        self.shares.view.connect("row-activated", lambda *_: self.response(Gtk.ResponseType.OK))
        self.again = button("Search again", self.search, "view-refresh")
        self.user = Gtk.Entry(placeholder_text="User name (empty for guest)", width_chars=24)
        self.password = Gtk.Entry(placeholder_text="Password", visibility=False, width_chars=18)
        self.list_btn = button("Show shares", self.list)
        for entry in (self.user, self.password):
            entry.connect("activate", lambda _: self.list())
        self.address = Gtk.Entry(activates_default=True, hexpand=True)
        self.address.connect("changed", lambda a: self.connect_btn.set_sensitive(bool(a.get_text().strip())))
        self.spinner, self.info = Gtk.Spinner(), label("")
        lists = Gtk.Box(spacing=8, homogeneous=True)
        for table in (self.computers, self.shares):
            frame = Gtk.Frame()
            frame.add(table)
            lists.pack_start(frame, True, True, 0)
        address = Gtk.Box(spacing=8)
        address.pack_start(label("Share address:"), False, False, 0)
        address.pack_start(self.address, True, True, 0)
        area = self.get_content_area()
        area.set_spacing(8)
        area.set_border_width(10)
        area.pack_start(row(self.spinner, self.info, end=(self.again,)), False, False, 0)
        area.pack_start(lists, True, True, 0)
        area.pack_start(row(self.user, self.password, self.list_btn), False, False, 0)
        area.pack_start(address, False, False, 0)
        area.pack_start(label("You can also type an address, such as \\\\server\\share. Shares are only read. The address is remembered on the USB stick, the password is not."), False, False, 0)
        self.set_default_response(Gtk.ResponseType.OK)
        self.connect_btn.set_sensitive(False)
        self.show_all()
        self.fill_shares([(s, "used before") for s in engine.saved_shares()])

    def ask(self):
        self.search()
        answer = self.run()
        self.open = False
        values = (self.address.get_text().strip(), self.user.get_text().strip(), self.password.get_text()) \
            if answer == Gtk.ResponseType.OK else ("", "", "")
        self.destroy()
        return values

    def background(self, text, job, then):
        """Only the newest request may change the window."""
        self.turn += 1
        turn = self.turn
        self.info.set_text(text)
        self.spinner.start()

        def body():
            try:
                result = job()
            except Exception as err:
                result = err
            GLib.idle_add(finish, result)

        def finish(result):
            if self.open and turn == self.turn:
                self.spinner.stop()
                if isinstance(result, Exception):
                    self.info.set_text(f"This did not work: {result}")
                else:
                    then(result)
        threading.Thread(target=body, daemon=True).start()

    def search(self):
        def found(computers):
            self.computers.fill((c, None, c[1] or "(unnamed)", c[0]) for c in computers)
            self.computers.view.get_selection().unselect_all()
            self.info.set_text(f"{len(computers)} computer(s) with shared folders found. Choose one." if computers else
                               "No computers with shared folders were found. Check the network cable, or type the address.")
        self.background("Searching the network...", network.find_computers, found)

    def pick_computer(self):
        chosen = self.computers.chosen()
        if chosen and chosen != self.computer:
            self.computer = chosen
            self.list()

    def list(self):
        if not self.computer:
            self.info.set_text("Choose a computer first.")
            return
        address, name = self.computer
        user, password = self.user.get_text().strip(), self.password.get_text()
        self.fill_shares([])

        def listed(result):
            shares, reason = result
            self.fill_shares([(f"//{address}/{share}", comment) for share, comment in shares])
            if reason == "login":
                self.info.set_text("Wrong user name or password." if user else "This computer needs a user name and password. Enter them below, then choose 'Show shares'.")
                (self.password if user else self.user).grab_focus()
            else:
                self.info.set_text(reason or f"{len(shares)} shared folder(s) on {name or address}. Choose one, then 'Connect'.")
        self.background(f"Asking {name or address} for its shared folders...", lambda: self.e.list_shares(address, user, password), listed)

    def fill_shares(self, shares):
        self.shares.fill((s, None, s[0] if s[1] == "used before" else s[0].split("/", 3)[3], s[1]) for s in shares)
        self.shares.view.get_selection().unselect_all()

    def pick_share(self):
        chosen = self.shares.chosen()
        if chosen:
            self.address.set_text(chosen[0].replace("/", "\\"))


class Window(Gtk.Window):
    def __init__(self, engine, autostart=False):
        super().__init__(title=NAME)
        self.e, self.busy, self.autostart, self.picked, self.date = engine, False, autostart, set(), ""
        self.set_icon_name("zerosector-scanner")
        self.place()
        self.connect("delete-event", self.on_close)

        head = label("")
        head.set_markup(f"<span size='x-large' weight='bold'>{NAME}</span>  <span size='small'>{core.version()}</span>")
        self.sigs = label("")
        self.sigs.set_line_wrap(False)
        self.update_btn = button("Update signatures", self.update_signatures, "view-refresh")

        self.engine_btn = button("Update programs", self.update_engine, "software-update-available")

        self.disks = Table([("Scan", "check", False), ("Disk", "text", True), ("Size", "text", False), ("Type", "text", False),
                            ("Progress", "progress", False), ("Files", "text", False), ("Detected", "text", False), ("Status", "text", False)],
                           self.toggle_disk)
        self.auto = Gtk.CheckButton(label="Move malware to quarantine when the scan ends. System files are never moved.", active=True)
        self.start = button("Start scan", self.start_scan, "media-playback-start")
        self.start.get_style_context().add_class("suggested-action")
        self.stop = button("Stop", self.stop_scan, "media-playback-stop")
        self.unlock_btn = button("Unlock disk...", self.unlock, "changes-allow")
        self.share_btn = button("Add network share...", self.add_share, "network-server")
        self.unshare_btn = button("Remove share", self.remove_share)
        self.refresh_btn = button("Find disks again", self.refresh, "view-refresh")
        self.kind = Gtk.ComboBoxText()
        for value, text in ((core.FULL, "Full scan: every file"), (core.QUICK, "Quick scan: where malware usually hides"),
                            (core.RECENT, f"Files changed in the last {core.RECENT_DAYS} days")):
            self.kind.append(str(value), text)
        self.kind.set_active_id(str(self.e.settings["scan_type"]))
        self.kind.connect("changed", lambda c: self.change_setting("scan_type", c))
        scan = self.page(label("Tick what to scan. Disks are read-only during the scan."), self.disks, row(self.kind, self.auto),
                         row(self.start, self.stop, end=(self.refresh_btn, self.unshare_btn, self.share_btn, self.unlock_btn)))

        self.notice = label("Nothing has been scanned yet.")
        self.results = Table([("", "check", False), ("What it is", "text", False), ("File", "text", True), ("Malware name", "text", False),
                              ("What happened", "text", False), ("Details", "text", True)], self.toggle_result)
        self.move_btn = button("Move ticked files to quarantine", self.quarantine, "user-trash")
        results = self.page(self.notice, self.results, row(self.move_btn))

        self.qinfo = label("")
        self.store = Table([("File", "text", True), ("Malware name", "text", False), ("From disk", "text", False), ("Date", "text", False), ("Size", "text", False)])
        self.restore_btn = button("Restore to its original place", self.restore, "edit-undo")
        self.delete_btn = button("Delete permanently", self.delete, "edit-delete")
        quarantine = self.page(self.qinfo, self.store, row(self.restore_btn, self.delete_btn))

        self.report = Gtk.TextView(editable=False, monospace=True, left_margin=8, top_margin=8)
        scroller = Gtk.ScrolledWindow()
        scroller.add(self.report)
        self.reports = Gtk.ComboBoxText()
        self.reports.connect("changed", self.show_report)
        reports = self.page(row(label("Report:"), self.reports), scroller)

        media = Gtk.ComboBoxText()
        for mb, text in ((50, "Skip media files over 50 MB"), (100, "Skip media files over 100 MB"), (250, "Skip media files over 250 MB"),
                         (500, "Skip media files over 500 MB (recommended)"), (0, "Never skip media files (slowest)")):
            media.append(str(mb), text)
        media.set_active_id(str(self.e.settings["media_limit_mb"]))
        threads = Gtk.ComboBoxText()
        cores = os.cpu_count() or 1
        threads.append("0", "Automatic (recommended)")
        for n in (1, 2, 4, 8, 16, 32):
            if n <= max(cores, 1):
                threads.append(str(n), f"{n} file{'s' if n > 1 else ''} at the same time")
        threads.set_active_id(str(self.e.settings["threads"]))
        if threads.get_active_id() is None:     # saved on a computer with more cores
            threads.set_active_id("0")
        media.connect("changed", lambda c: self.change_setting("media_limit_mb", c))
        threads.connect("changed", lambda c: self.change_setting("threads", c))
        genuine = Gtk.CheckButton(label="Skip proven genuine Microsoft files", active=bool(self.e.settings["skip_genuine"]))
        genuine.connect("toggled", lambda b: self.change_number("skip_genuine", int(b.get_active())))
        own = Gtk.CheckButton(label="Use my own signature files", active=bool(self.e.settings["own_signatures"]))
        own.connect("toggled", lambda b: self.change_number("own_signatures", int(b.get_active())))
        reuse = Gtk.ComboBoxText()
        for days, text in ((0, "Scan every file again"), (1, "For 1 day"), (7, "For 7 days (recommended)"), (30, "For 30 days")):
            reuse.append(str(days), text)
        reuse.set_active_id(str(self.e.settings["reuse_days"]))
        reuse.connect("changed", lambda c: self.change_setting("reuse_days", c))
        self.more = {"skip_genuine": genuine, "own_signatures": own, "reuse_days": reuse}
        self.choices = [media, threads, self.kind, genuine, own, reuse]
        self.saved = label("")
        inner = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14, margin=10)
        inner.add(self.section("Speed", "", [
            (label("Large music and video files"), media, "Skipped only if the contents really are music or video. A program that is renamed to look like a video is still scanned."),
            (label("Files scanned at the same time"), threads, f"This computer has {cores} processor threads. Each file needs about 300 MB of memory, so fewer are used "
             "when memory is short. On an older hard disk, 2 or 4 can be faster."),
            (genuine, None, "Files that match Microsoft's signed lists need no virus scan. This saves the most time."),
            (label("Remember clean files"), reuse, "Files whose contents did not change since a clean result are not scanned again. "
             "Results expire, because newer definitions can find more."),
            (own, None, "Extra signature files in the 'signatures' folder of the stick. They are not signed by ClamAV, so nobody can check them.")]))
        self.option_widgets = {}
        for title, note, group in options.GROUPS:
            rows = []
            for o in group:
                value = self.e.settings["engine"].get(o[0], o[1])
                if isinstance(o[1], bool):
                    w = Gtk.CheckButton(label=o[2], active=value)
                    w.connect("toggled", lambda b, n=o[0]: self.change_option(n, b.get_active()))
                    rows.append((w, None, o[3]))
                else:
                    w = Gtk.SpinButton.new_with_range(o[4], o[5], 1)
                    w.set_value(value)
                    w.connect("value-changed", lambda b, n=o[0]: self.change_option(n, b.get_value_as_int()))
                    w.connect("scroll-event", lambda b, _: b.stop_emission_by_name("scroll-event"))    # scrolling the page must not change values
                    rows.append((label(o[2]), w, (o[3] + " " if o[3] else "") + f"Standard: {o[1]}"))
                self.option_widgets[o[0]] = w
                self.choices.append(w)
            inner.add(self.section(title, note, rows))
        self.reset_btn = button("Back to standard settings", self.reset_settings, "edit-undo")
        self.choices.append(self.reset_btn)
        scroll = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER)
        scroll.add(inner)
        settings = self.page(label("Changes are saved on the USB stick and used from the next scan."), scroll, row(self.reset_btn, button("Administrator password...", self.ask_password, "dialog-password"), self.saved))
        self.media_box, self.threads_box, self.save_timer = media, threads, 0

        self.tabs = Gtk.Notebook()
        for child, title in ((scan, "Scan"), (results, "Results"), (quarantine, "Quarantine"), (reports, "Reports"), (settings, "Settings")):
            self.tabs.append_page(child, Gtk.Label(label=title, width_chars=12))

        keyboard = Gtk.ComboBoxText()
        for code, name in LAYOUTS:
            keyboard.append(code, "Keyboard: " + name)
        keyboard.set_active_id("us")
        keyboard.connect("changed", lambda c: subprocess.run(["setxkbmap", c.get_active_id()], check=False))
        self.bar = Gtk.ProgressBar(show_text=True)
        self.state = label("")
        self.state.set_line_wrap(False)
        self.state.set_ellipsize(Pango.EllipsizeMode.MIDDLE)
        off = button("Turn off...", self.power, "system-shutdown")
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=10)
        logo = Gtk.Image.new_from_icon_name("zerosector-scanner", Gtk.IconSize.DIALOG)
        logo.set_pixel_size(40)
        box.pack_start(row(logo, head, end=(self.engine_btn, self.update_btn, self.sigs)), False, False, 0)
        box.pack_start(self.tabs, True, True, 0)
        box.pack_start(self.bar, False, False, 0)
        box.pack_start(self.state, False, False, 0)
        box.pack_start(row(keyboard, end=(off,)), False, False, 0)
        self.add(box)
        self.show_all()
        self.start.grab_focus()
        if not autostart and not self.e.settings["terms_accepted"]:
            GLib.idle_add(self.ask_terms)
        elif not autostart:
            GLib.idle_add(self.first_password)
        GLib.timeout_add(400, self.tick)
        GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, signal.SIGUSR1, self.bring_back)     # see the script "show"
        self.work(self.prepare, self.prepared)

    def place(self):
        """Fit the window between the words 'ZeroSector' and 'Scanner' of the background image."""
        screen = Gdk.Display.get_default().get_monitor(0)
        size, area = screen.get_geometry(), screen.get_workarea()
        top = int(size.height * WORDS[0])                   # background.py fits the image to the height of the screen
        bottom = min(area.y + area.height, int(size.height * WORDS[1]))
        width = min(size.width - ICONS - 10, 1500)
        if size.width < 1000:                               # small screen: smaller text instead of hiding the words
            css = Gtk.CssProvider()
            css.load_from_data(b"* { font-size: 8pt; } button { padding: 2px 6px; }")
            Gtk.StyleContext.add_provider_for_screen(Gdk.Screen.get_default(), css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION + 1)
        if bottom - top < 400:                              # nothing would fit in between
            self.maximize()
            return
        self.set_default_size(width - 4, bottom - top - 32)  # without the frame and title bar
        self.move(max(ICONS, (size.width - width) // 2), top)

    @staticmethod
    def page(*widgets):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=8)
        for w in widgets:
            box.pack_start(w, isinstance(w, Gtk.ScrolledWindow), True, 0)
        return box

    @staticmethod
    def section(title, note, rows):
        """A titled block of (name or switch, control, explanation) rows."""
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        head = label("")
        head.set_markup(f"<b><big>{GLib.markup_escape_text(title)}</big></b>")
        box.add(head)
        if note:
            box.add(label(note))
        grid = Gtk.Grid(column_spacing=16, row_spacing=4, margin_start=12)
        for i, (name, control, text) in enumerate(rows):
            grid.attach(name, 0, i, 1 if control else 2, 1)
            if control:
                control.set_halign(Gtk.Align.START)
                grid.attach(control, 1, i, 1, 1)
            about = label(text, hexpand=True)
            about.get_style_context().add_class("dim-label")
            grid.attach(about, 2, i, 1, 1)
        box.add(grid)
        return box

    # --- Background work ---------------------------------------------------------

    def work(self, job, then=None):
        """Run job outside the window's thread, then call then(result) inside it."""
        self.busy = True

        def body():
            try:
                result = job()
            except Exception as err:
                self.e.message = "Failed"
                GLib.idle_add(failed, f"{type(err).__name__}: {err}")
            else:
                GLib.idle_add(finish, result)

        def failed(text):
            self.busy = False
            self.tell("Something went wrong", text, Gtk.MessageType.ERROR)

        def finish(result):
            self.busy = False
            if then:
                then(result)
        threading.Thread(target=body, daemon=True).start()

    def tell(self, title, text="", kind=Gtk.MessageType.INFO, ask=None):
        d = Gtk.MessageDialog(transient_for=self, modal=True, message_type=kind, text=title,
                              buttons=Gtk.ButtonsType.CLOSE if not ask else Gtk.ButtonsType.CANCEL)
        d.format_secondary_text(text)
        d.set_title(NAME)
        d.set_keep_above(True)
        if ask:
            d.add_button(ask, Gtk.ResponseType.OK)
        answer = d.run()
        d.destroy()
        return answer == Gtk.ResponseType.OK

    # --- Start --------------------------------------------------------------------

    def first_password(self):
        if self.e.settings["password_asked"] or password.is_set():
            return False
        self.e.settings["password_asked"] = 1
        self.save_soon()
        self.ask_password("The desktop runs with limited rights. Choose an administrator password to install programs, change partitions and use 'sudo' "
                          "in the terminal. Scanning works without it, and you can also do this later in Settings.\n\n")
        return False

    def ask_password(self, text=""):
        values = self.form("Administrator password", text + "At least 8 characters. Do not use a password you use elsewhere. There is no way to recover it, "
                           "but you can choose a new one in Settings at any time.", [("New password", True), ("Repeat it", True)], "Save")
        if not values:
            return
        reason = "The two passwords are different." if values[0] != values[1] else password.change(values[0])
        self.tell("Administrator password", reason or "The password is saved. Use it for 'sudo', the package manager and GParted.",
                  Gtk.MessageType.WARNING if reason else Gtk.MessageType.INFO)

    def ask_terms(self):
        """Once per stick. The scanner cannot be used without agreeing."""
        d = Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.WARNING, text="Use at your own risk", buttons=Gtk.ButtonsType.NONE)
        d.format_secondary_text(
            "ZeroSector Scanner is free software (GNU GPL version 2) and comes with NO WARRANTY, to the extent permitted by law.\n\n"
            "Its authors and distributors are NOT LIABLE for any damage. This includes lost or erased data, a computer that no longer starts, "
            "and malware that was not found. It includes tools that can erase entire disks.\n\n"
            "Back up your important files first. The full text is in 'Licences' on the desktop.")
        d.set_title(NAME)
        d.set_keep_above(True)
        d.add_button("Turn off", Gtk.ResponseType.CANCEL)
        d.add_button("I understand and accept", Gtk.ResponseType.OK)
        answer = d.run()
        d.destroy()
        if answer == Gtk.ResponseType.OK:
            self.e.settings["terms_accepted"] = 1
            self.save_soon()
            self.first_password()
        else:
            threading.Thread(target=lambda: subprocess.run(["/usr/lib/zs-scanner/power", "poweroff"], check=False), daemon=True).start()
        return False


    def prepare(self):
        self.e.message = "Finding disks..."
        self.e.discover()
        self.e.load_signatures()
        problem = self.e.prepare_quarantine()
        self.e.update_signatures()
        self.date = self.e.signature_date()
        self.e.message = "Ready"
        return problem

    def prepared(self, problem):
        self.show_signatures()
        self.list_reports()
        self.show_quarantine(problem)
        if self.e.engine_status():
            self.tell("The saved ClamAV engine was refused", self.e.engine_status() + "\n\nThe built-in engine is used instead.", Gtk.MessageType.WARNING)
        if self.autostart:
            self.auto.set_active(False)     # nobody is watching, so only report
            self.start_scan()
        elif self.e.locked:
            self.tell("Encrypted disks found", "Use 'Unlock disk...' to include them in the scan. For BitLocker you need the 48-digit recovery key.")

    def show_signatures(self):
        self.sigs.set_text(f"ClamAV engine {self.e.engine_version()}\nSignatures: {self.date}\n{self.e.signature_note}")

    def update_signatures(self):
        def job():
            self.e.update_signatures()
            self.date = self.e.signature_date()
            self.e.message = "Ready"
        self.work(job, lambda _: self.show_signatures())

    def update_engine(self):
        def job():
            result = self.e.update_engine()
            self.e.message = "Ready"
            return result

        def done(result):
            self.show_signatures()
            self.tell("Programs are up to date" if result[0] else "Not everything was updated", result[1],
                      Gtk.MessageType.INFO if result[0] else Gtk.MessageType.ERROR)
        self.work(job, done)

    def refresh(self):
        def job():
            self.e.message = "Finding disks..."
            self.e.discover()
            self.e.message = "Ready"
        self.work(job)

    # --- Regular refresh ------------------------------------------------------------

    def tick(self):
        e = self.e
        rows = []
        for v in e.volumes:
            files = f"{v.done} / {v.total}" + ("" if v.counted else "+") if v.started else ""
            rows.append((v, "#b00020" if v.detections else None, v.selected, v.name if not v.share else v.dev, core.human(v.size) if v.size else "",
                         v.fs, v.percent, files, str(len(v.detections)) if v.started else "", v.status or ("Ready" if v.selected else "")))
        rows += [(v, "#8a6d00", False, v.name, core.human(v.size), v.fs, 0, "", "", "Locked. Unlock it to scan.") for v in e.locked]
        rows += [(v, "#777777", False, v.name, core.human(v.size), v.fs or "unknown", 0, "", "", "Cannot be read") for v in e.unsupported]
        self.disks.fill(rows)

        found = [d for v in e.volumes for d in v.detections]
        colours = {systemfiles.SYSTEM: "#b00020", systemfiles.GENUINE: "#00629b", systemfiles.OTHER: None}
        self.results.fill((d, colours[d.kind], d in self.picked, KINDS[d.kind], "/" + core.show(d.path) + f"  ({d.volume.name})", d.malware,
                           STATES[d.state], d.note or d.why) for d in found)

        active = [v for v in e.volumes if v.started or v.status == "Waiting"]
        if e.scanning and active:
            done = sum(v.percent for v in active) / len(active)
            self.bar.set_fraction(done / 100)
            self.bar.set_text(f"{done:.0f}%   {len(found)} detected")
            now = [f"{v.name}: /{core.show(v.current)}" for v in active if v.started and not v.finished and v.current]
            running = [v for v in active if v.began and not v.finished and v.counted and v.done > 500]
            if running:
                seconds = max((v.total - v.done) * (time.time() - v.began) / v.done for v in running)
                self.bar.set_text(f"{done:.0f}%   {len(found)} detected   " + (f"about {seconds / 60:.0f} minutes left" if seconds > 90 else "almost done"))
            self.state.set_text(e.message if e.message != "Scanning" else "   ".join(now) or "Scanning...")
        else:
            self.state.set_text(e.message)
            if self.busy:
                self.bar.pulse()
                self.bar.set_text(" ")
            else:
                self.bar.set_fraction(0)
        idle = not self.busy
        for b in (self.start, self.unlock_btn, self.share_btn, self.unshare_btn, self.refresh_btn, self.update_btn, self.engine_btn,
                  self.restore_btn, self.delete_btn, self.auto, *self.choices):
            b.set_sensitive(idle)
        self.move_btn.set_sensitive(idle and bool(self.picked))
        self.stop.set_sensitive(e.scanning and not e.stop.is_set())
        return True

    # --- Scan -----------------------------------------------------------------------

    def toggle_disk(self, vol):
        if vol.supported and not self.busy:
            vol.selected = not vol.selected

    def start_scan(self):
        chosen = [v for v in self.e.volumes if v.selected]
        if not chosen:
            self.tell("Tick at least one disk to scan.")
            return
        self.picked.clear()
        move = self.auto.get_active()
        screen, (x, y), (w, h) = Gdk.Display.get_default().get_monitor(0).get_geometry(), self.get_position(), self.get_size()
        self.e.screen = f"{screen.width}x{screen.height}, window {w}x{h} at {x},{y}"
        self.work(lambda: self.e.scan(chosen, quarantine=move), self.finished)

    def stop_scan(self):
        threading.Thread(target=self.e.request_stop, daemon=True).start()

    def finished(self, good):
        if not good:
            self.tell("The scan could not be started", self.e.message + ("\n\nTry 'Back to standard settings' in Settings." if self.e.settings["engine"] else ""), Gtk.MessageType.ERROR)
            return
        self.list_reports()
        self.show_quarantine()
        s = self.e.summary()
        genuine, known = sum(v.genuine for v in self.e.volumes), sum(v.known for v in self.e.volumes)
        self.picked = {d for d in s["left"] if d.state == core.MOVE}
        lines = []
        if s["moved"]:
            lines.append(f"{len(s['moved'])} file(s) moved to quarantine on the USB stick.")
        if s["system"]:
            lines.append(f"{len(s['system'])} SYSTEM FILE(S) were detected and could not be verified. They may be infected or replaced. They were NOT moved, "
                         "because the computer may not start without them. To repair Windows, run 'sfc /scannow' as administrator.")
        if s["genuine"]:
            lines.append(f"{len(s['genuine'])} detected file(s) are genuine, unmodified Microsoft files. This is almost certainly a false alarm. They were NOT moved.")
        if s["left"]:
            lines.append(f"{len(s['left'])} other file(s) are still on the disk. See the reason in the list.")
        if genuine or known:
            lines.append(f"{genuine} files are proven genuine Microsoft files, and {known} did not change since they were found clean.")
        skipped = sum(v.skipped for v in self.e.volumes)
        if skipped:
            lines.append(f"{skipped} large media file(s) were skipped, as chosen in Settings.")
        unread = sum(v.failed for v in self.e.volumes)
        if unread or self.e.locked or self.e.unsupported or self.e.stop.is_set():
            lines.append("The scan was INCOMPLETE. The report lists what was not scanned.")
        name, _, saved = self.e.last_report
        where = f"Report saved on the USB stick: reports/{name}" if saved else "The report could NOT be saved to the USB stick."
        title = f"{len(s['found'])} detection(s)" if s["found"] else "No known malware found in the files that were scanned"
        self.notice.set_markup(f"<b>{title}.</b>\n" + GLib.markup_escape_text("\n".join(lines)))
        if s["found"]:
            self.tabs.set_current_page(1)
        self.tell(title, "\n\n".join(lines + [where]), Gtk.MessageType.WARNING if s["found"] else Gtk.MessageType.INFO)

    def change_setting(self, name, combo):
        self.change_number(name, int(combo.get_active_id()))

    def change_number(self, name, value):
        self.e.settings[name] = value
        self.save_soon()

    def change_option(self, name, value):
        self.e.set_option(name, value)
        self.save_soon()

    def save_soon(self):
        """Save once after a series of changes, to spare the USB stick."""
        if self.save_timer:
            GLib.source_remove(self.save_timer)
        self.saved.set_text("Saving...")
        self.save_timer = GLib.timeout_add(1200, self.save_now)

    def save_now(self):
        if self.busy:
            return True         # try again a little later
        self.save_timer = 0

        def body():
            good = self.e.save_settings()
            GLib.idle_add(self.saved.set_text, "Saved on the USB stick." if good else "Used now, but could NOT be saved on the USB stick.")
        threading.Thread(target=body, daemon=True).start()
        return False

    def reset_settings(self):
        if self.tell("Go back to the standard settings?", "", Gtk.MessageType.QUESTION, "Use standard settings"):
            self.media_box.set_active_id(str(core.DEFAULTS["media_limit_mb"]))
            self.threads_box.set_active_id(str(core.DEFAULTS["threads"]))
            for name, w in self.more.items():        # the accepted terms stay accepted
                w.set_active_id(str(core.DEFAULTS[name])) if isinstance(w, Gtk.ComboBoxText) else w.set_active(bool(core.DEFAULTS[name]))
            for name, w in self.option_widgets.items():
                standard = options.ALL[name][1]
                w.set_active(standard) if isinstance(standard, bool) else w.set_value(standard)

    # --- Results and quarantine --------------------------------------------------------

    def toggle_result(self, d):
        if self.busy:
            return
        if d.kind != systemfiles.OTHER:
            self.tell("System files are not moved", d.why + ".\n\nMoving it could stop the computer from starting.")
        elif d.volume.share:
            self.tell("Network shares are only read", "Remove this file on the computer that shares it.")
        elif d.state in (core.ASK, core.MOVE, core.FAILED):
            self.picked.symmetric_difference_update({d})

    def quarantine(self):
        chosen = list(self.picked)
        names = "\n".join("/" + core.show(d.path) for d in chosen[:8]) + ("\n..." if len(chosen) > 8 else "")
        if self.tell(f"Move {len(chosen)} file(s) to quarantine?", names + "\n\nYou can restore them later.", Gtk.MessageType.QUESTION, "Move to quarantine"):
            def job():
                self.e.quarantine(chosen)
                self.e.message = "Ready"

            def done(_):
                self.picked.clear()
                self.show_quarantine()
                failed = [d for d in chosen if d.state == core.FAILED]
                if failed:
                    self.tell(f"{len(failed)} file(s) could not be moved", failed[0].note, Gtk.MessageType.ERROR)
            self.work(job, done)

    def show_quarantine(self, problem=""):
        items = self.e.items()
        self.store.fill((i, None, "/" + i["path"], i["malware"], i["volume"], i["date"], core.human(i["size"])) for i in items)
        if problem:
            self.qinfo.set_text(problem)
        elif os.path.ismount(core.QUARANTINE):
            free = os.statvfs(core.QUARANTINE)
            self.qinfo.set_text(f"{len(items)} file(s) isolated on the USB stick, scrambled so they cannot run. {core.human(free.f_bavail * free.f_frsize)} free.")
        else:
            self.qinfo.set_text("The quarantine is not available.")

    def restore(self):
        item = self.store.chosen()
        if not item:
            self.tell("Click a file in the list first.")
        elif self.tell("Restore this file?", f"/{item['path']}\n\nIt was detected as {item['malware']}. Only restore it if you are sure it is a false alarm.",
                       Gtk.MessageType.WARNING, "Restore"):
            def job():
                self.e.message = "Restoring..."
                reason = self.e.restore(item)
                self.e.message = "Ready"
                return reason

            def done(reason):
                self.show_quarantine()
                self.tell("The file was not restored" if reason else "The file is back in its original place", reason or "")
            self.work(job, done)

    def delete(self):
        item = self.store.chosen()
        if not item:
            self.tell("Click a file in the list first.")
        elif self.tell("Delete this file permanently?", f"/{item['path']}\n\nThis cannot be undone.", Gtk.MessageType.WARNING, "Delete"):
            self.work(lambda: self.e.delete(item), lambda _: self.show_quarantine())

    # --- Unlock and shares ----------------------------------------------------------------

    def form(self, title, text, fields, action):
        d = Gtk.Dialog(title=title, transient_for=self, modal=True)
        d.set_keep_above(True)
        d.add_button("Cancel", Gtk.ResponseType.CANCEL)
        d.add_button(action, Gtk.ResponseType.OK)
        d.set_default_response(Gtk.ResponseType.OK)
        area = d.get_content_area()
        area.set_spacing(8)
        area.set_border_width(12)
        info = label(text)
        info.set_max_width_chars(70)
        area.add(info)
        entries = []
        for name, hidden in fields:
            area.add(label(name))
            entry = Gtk.Entry(activates_default=True, visibility=not hidden, width_chars=60)
            area.add(entry)
            entries.append(entry)
            if hidden:
                show = Gtk.CheckButton(label="Show")
                show.connect("toggled", lambda s, e=entry: e.set_visibility(s.get_active()))
                area.add(show)
        d.show_all()
        entries[0].grab_focus()
        values = [e.get_text() for e in entries] if d.run() == Gtk.ResponseType.OK else None
        d.destroy()
        return values

    def unlock(self):
        chosen = self.disks.chosen()
        queue = [chosen] if chosen in self.e.locked else list(self.e.locked)
        if not queue:
            self.tell("There are no locked disks.")
            return
        vol = queue[0]
        bit = vol.fs == "BitLocker"
        values = self.form("Unlock disk", f"{vol.name}, {core.human(vol.size)}, {vol.fs}\n\n" + (
            "Enter the 48-digit BitLocker recovery key, with dashes, or the disk password. A Windows PIN will not work. "
            "Find the key on another device at aka.ms/myrecoverykey" if bit else "Enter the disk passphrase. Check the keyboard layout first."),
            [("Recovery key or password" if bit else "Passphrase", not bit)], "Unlock")
        if not values or not values[0]:
            return

        def job():
            self.e.message = "Unlocking..."
            reason = self.e.unlock(vol, values[0].strip() if bit else values[0])
            if not reason:
                self.e.discover()
            self.e.message = "Ready"
            return reason
        self.work(job, lambda reason: self.tell("The disk could not be unlocked", reason, Gtk.MessageType.ERROR) if reason else None)

    def add_share(self):
        address, user, password = SharePicker(self, self.e).ask()
        if address:
            self.work(lambda: self.e.add_share(address, user, password),
                      lambda reason: self.tell("The share was not added", reason, Gtk.MessageType.ERROR) if reason else None)

    def remove_share(self):
        vol = self.disks.chosen()
        if vol in self.e.shares:
            self.work(lambda: self.e.remove_share(vol))
        else:
            self.tell("Click a network share in the list first.")

    # --- Reports and power ------------------------------------------------------------------

    def list_reports(self):
        folder = core.USB + "/reports"
        names = sorted(os.listdir(folder), reverse=True) if os.path.isdir(folder) else []
        self.reports.remove_all()
        for name in names:
            self.reports.append_text(name)
        if names:
            self.reports.set_active(0)
        elif self.e.last_report:
            self.report.get_buffer().set_text(self.e.last_report[1])

    def show_report(self, _):
        name = self.reports.get_active_text()
        if name:
            with open(f"{core.USB}/reports/{name}", encoding="utf-8", errors="replace") as f:
                self.report.get_buffer().set_text(f.read())

    def on_close(self, *_):
        self.iconify()      # closing would lose the results, so only hide the window
        return True

    def bring_back(self):
        self.show()
        self.deiconify()
        self.present()
        return True

    def power(self):
        if os.path.exists(core.RUN + "/moving"):
            self.tell("Files are being moved", "Please wait a moment until this is finished.")
            return
        d = Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.QUESTION, text="Finished?", buttons=Gtk.ButtonsType.CANCEL)
        d.format_secondary_text(("The scan will be stopped. What was found clean is remembered for the next scan.\n\n" if self.e.scanning else "")
                                + "Remove the USB stick when the screen goes dark.")
        d.set_keep_above(True)
        d.add_button("Restart", 1)
        d.add_button("Turn off", 2)
        answer = d.run()
        d.destroy()
        if answer not in (1, 2):
            return
        self.busy, self.e.message = True, "Stopping and locking disks..."

        def close():
            if self.save_timer:         # a change made a moment ago
                self.e.save_settings()
            self.e.close()

        def body():
            tidy = threading.Thread(target=close, daemon=True)
            tidy.start()
            tidy.join(20)               # go on even if something hangs
            subprocess.run(["/usr/lib/zs-scanner/power", "reboot" if answer == 1 else "poweroff"], check=False)
        threading.Thread(target=body, daemon=True).start()


def main(engine, autostart):
    css = Gtk.CssProvider()
    css.load_from_data(b"progressbar text { font-weight: bold; }")
    Gtk.StyleContext.add_provider_for_screen(Gdk.Screen.get_default(), css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
    Window(engine, autostart)
    Gtk.main()
