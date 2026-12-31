# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""ZeroSector Scanner engine: disks, scanning, quarantine and reports.

Disks are read-only in the kernel while they are scanned. A disk is made writable
only while files are moved to quarantine or restored, and only that disk.
"""
import errno
import hashlib
import contextlib
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import clock
import cooling
import dynamic
import engineupdate
import firewall
import integrity
import known
import network
import options
import signers
import systemfiles
import trust

LABEL = "ZS-SCANNER"
QLABEL = "ZS-QUARANT"
RUN = "/run/zs-scanner"
DB = "/var/lib/clamav"
USB = "/run/live/medium"
QUARANTINE = RUN + "/quarantine"
CLAMD = "/run/clamav/clamd.ctl"
UNPACKED = "/tmp/zs-unpacked"      # where the engine unpacks archives, in memory
SAFE = "nosuid,nodev,noexec"
AT_ONCE = 3                     # disks scanned at the same time
MIB = 1 << 20

SCANNABLE = {"ntfs", "vfat", "exfat", "ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs"}
ENCRYPTED = {"crypto_LUKS", "BitLocker"}
IGNORED = re.compile(r"^(swap|swsuspend|LVM2_member|.*_raid_member)$")
# Moving one of these would take a whole mailbox or virtual machine with it.
CONTAINERS = re.compile(r"\.(pst|ost|dbx|edb|mbox|vhdx?|avhdx?|vmdk|vdi|qcow2?)$|/(thunderbird|mail)/.*/(mail|imapmail)/", re.I)

# Music and video. A large one is skipped only if its contents are media too, not just its name.
MEDIA = re.compile(rb"\.(mp4|m4v|m4a|m4b|mov|3gp|mkv|mka|webm|avi|wav|wma|wmv|asf|flv|mp3|flac|ogg|oga|ogv|opus|mpg|mpeg|vob|ts|m2ts|mts)$", re.I)
MEDIA_START = re.compile(rb"....(ftyp|moov|mdat|wide|free)|\x1a\x45\xdf\xa3|(RIFF|RF64)....(AVI |WAVE)|\x30\x26\xb2\x75\x8e\x66\xcf\x11|FLV\x01"
                         rb"|ID3[\x02-\x04]|\xff[\xe2-\xff][^\xf0-\xff]|fLaC|OggS|\x00\x00\x01[\xba\xb3]|\x47.{187}\x47.{187}\x47|.{4}\x47.{191}\x47.{191}\x47", re.S)
# 0 means no limit, automatic, full scan, and never reuse results
DEFAULTS = {"media_limit_mb": 500, "threads": 0, "scan_type": 0, "skip_genuine": 1, "reuse_days": 7, "own_signatures": 0, "terms_accepted": 0, "password_asked": 0, "power": cooling.BALANCED, "hottest": 85, "check_updates": 1}
FULL, QUICK, RECENT = 0, 1, 2
RECENT_DAYS = 30
BIG = 32 * MIB                  # scanned last, so that a few huge files do not hold up all others
MEMORY_FILES = {"pagefile.sys", "hiberfil.sys", "swapfile.sys"}     # Windows' memory on disk, huge and not scannable
QUICK_WINDOWS = ("users", "programdata", "windows/system32", "windows/syswow64", "windows/temp", "windows/tasks")
QUICK_LINUX = ("home", "root", "tmp", "var/tmp", "var/www", "etc", "opt", "usr/local", "@home", "@root")
# Types of files that can carry malware, for the quick scan
RISKY = set("""exe dll sys scr com cpl ocx drv msi msp msix appx bat cmd ps1 psm1 psd1 vbs vbe js jse wsf wsh hta lnk url pif reg inf chm
    jar class py pyc sh so elf bin run deb rpm apk app doc docm docx dot dotm dotx xls xlsm xlsx xlsb xlt xltm xll ppt pptm pptx pps ppsm rtf one
    pdf iso img vhd vhdx zip rar 7z cab gz tgz tar xz bz2 z ace arj html htm mht svg eml msg swf php asp aspx jsp tmp dat""".split())
MAX_THREADS = 32
KNOWN_FILE = "known-clean.bin"

# What happened, or should happen, to a detected file
NOTIFY, ASK, MOVE, MOVED, FAILED, RESTORED = "notify", "ask", "move", "moved", "failed", "restored"


def run(*cmd, data=None, timeout=300):
    try:
        p = subprocess.run(cmd, input=data, capture_output=True, timeout=timeout)
        out, err, code = p.stdout, p.stderr, p.returncode
    except subprocess.TimeoutExpired:
        out, err, code = b"", b"timed out", 124
    except OSError as e:
        out, err, code = b"", str(e).encode(), 127
    with open(RUN + "/engine.log", "ab") as log:
        log.write(f"$ {' '.join(cmd[:8])} -> {code}\n".encode() + err[-600:])
    return code, out.decode("utf-8", "replace"), err.decode("utf-8", "replace").strip()


def ok(*cmd, **kw):
    return run(*cmd, **kw)[0] == 0


def show(path):
    """File names may hold any bytes. Make them printable, on one line."""
    text = os.fsencode(path).decode("utf-8", "replace")
    return "".join(c if c.isprintable() else "\N{REPLACEMENT CHARACTER}" for c in text)


def version():
    try:
        with open("/usr/share/zs-scanner/version", encoding="ascii") as f:
            return f.read().strip()
    except OSError:
        return "unknown"


def human(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if n >= 10 or unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


class Detection:
    def __init__(self, volume, path, malware):
        self.volume, self.path, self.malware = volume, path, malware
        self.kind, self.why, self.state, self.note = systemfiles.OTHER, "", ASK, ""
        self.signer = ""        # who signed it, if the signature is valid


class Volume:
    def __init__(self, dev, size=0, fs="", name="", uuid="", disk="", parents=()):
        self.dev, self.size, self.fs, self.name, self.uuid = dev, size, fs, name or "(no name)", uuid
        self.disk, self.parents = disk, list(parents)
        self.locked = fs in ENCRYPTED
        self.share = fs == "cifs"
        self.supported = fs in SCANNABLE or self.share
        self.selected = self.supported
        self.reset()

    def reset(self):
        self.status, self.started, self.finished = "", False, False
        self.total, self.counted = 0, False
        self.done = self.clean = self.partial = self.failed = self.skipped = self.genuine = self.known = 0
        self.special, self.links, self.began, self.took = [], {}, 0, 0
        self.detections, self.partials, self.errors, self.warnings = [], [], [], []
        self.current = ""

    @property
    def title(self):
        return f"{self.dev} ({human(self.size)} {self.fs} {self.name})" if not self.share else self.dev

    @property
    def percent(self):
        if self.finished:
            return 100
        return min(99, self.done * 100 // self.total) if self.counted and self.total else 0


class Engine:
    def __init__(self):
        os.makedirs(RUN + "/mnt", exist_ok=True)
        os.makedirs("/run/clamav", exist_ok=True)
        self.volumes, self.locked, self.unsupported, self.shares = [], [], [], []
        self.secrets = {}           # device -> (type, passphrase), in memory only
        self.usb_dev = self.usb_disk = ""
        self.signature_note = "from the USB stick"
        self.message = ""
        self.scanning = False
        self.stop = threading.Event()
        self.threads = 1
        self.last_report = None
        self.clamd_setting = None
        self.cooling = cooling.Cooling()
        self.dynamic, self.mirrored, self.known, self.screen = {}, set(), None, ""
        self.settings = self._load_settings()
        self.lock = threading.Lock()

    # --- Settings ------------------------------------------------------------

    @staticmethod
    def _load_settings():
        values = dict(DEFAULTS)
        try:
            with open(USB + "/settings.json", encoding="utf-8") as f:
                saved = json.load(f)
            values.update({k: int(saved[k]) for k in DEFAULTS if 0 <= int(saved.get(k, -1)) <= 100000})
            values["engine"] = {k: v for k, v in dict(saved.get("engine", {})).items() if options.valid(k, v) and v != options.ALL[k][1]}
        except (OSError, ValueError, TypeError, AttributeError):
            pass
        values.setdefault("engine", {})
        return values

    def set_option(self, name, value):
        """Change a ClamAV option. Only values that differ from the standard are kept."""
        if options.valid(name, value):
            self.settings["engine"].pop(name, None)
            if value != options.ALL[name][1]:
                self.settings["engine"][name] = value

    def save_settings(self):
        def write():
            with open(USB + "/settings.json", "w", encoding="utf-8") as f:
                json.dump(self.settings, f, indent=1)
        return self._on_usb(write)

    def _is_large_media(self, path):
        limit = self.settings["media_limit_mb"] * MIB
        if not limit or not MEDIA.search(os.fsencode(path)) or os.lstat(path).st_size <= limit:
            return False
        with open(path, "rb") as f:
            return bool(MEDIA_START.match(f.read(600)))

    # --- Disks ---------------------------------------------------------------

    def _lsblk(self):
        _, out, _ = run("lsblk", "-J", "-b", "-o", "NAME,PATH,TYPE,SIZE,FSTYPE,LABEL,PARTLABEL,UUID,PARTTYPE,RO,MODEL")
        return json.loads(out or '{"blockdevices":[]}')["blockdevices"]

    def _find_usb(self, tree):
        dev = os.path.realpath("/dev/disk/by-label/" + LABEL)
        for disk in tree:
            if disk["path"] == dev or any(c["path"] == dev for c in disk.get("children", [])):
                self.usb_dev, self.usb_disk = dev, disk["path"]

    def protect(self, writable=False):
        """Mark every disk but the USB stick read-only in the kernel."""
        tree = self._lsblk()
        self._find_usb(tree)

        def walk(node):
            if node["type"] in ("disk", "part") and not node["path"].startswith(("/dev/zram", "/dev/loop")):
                run("blockdev", "--setrw" if writable else "--setro", node["path"])
            for child in node.get("children", []):
                walk(child)
        for disk in tree:
            if disk["path"] != self.usb_disk:
                walk(disk)
        if not self.usb_disk:
            self.message = "The ZeroSector Scanner stick was not found."

    def _activate(self):
        run("mdadm", "--assemble", "--scan", "--readonly", "--config=partitions")
        groups = sorted(set(run("vgs", "--noheadings", "-o", "vg_name")[1].split()))
        if groups:
            names = ",".join(f'"{g}"' for g in groups)
            run("vgchange", "-ay", "--config", "activation{read_only_volume_list=[" + names + "]}")
        run("btrfs", "device", "scan")
        # Windows dynamic disks
        tree = [d for d in self._lsblk() if d["path"] != self.usb_disk]
        parts = [d["path"] for d in tree if any((c.get("parttype") or "").lower() in dynamic.PARTS for c in d.get("children", []))]
        self.unopened = []
        for name, table, kind in dynamic.find(parts):
            if table and not os.path.exists("/dev/mapper/" + name):
                if not ok("dmsetup", "create", "--readonly", name, data=table.encode()):
                    table = None
            if table:
                self.dynamic[name] = table
                if kind == "mirrored":
                    self.mirrored.add("/dev/mapper/" + name)
            else:
                self.unopened.append(kind)
        run("udevadm", "settle", "--timeout=15")

    def discover(self):
        self.protect()
        self._activate()
        volumes, locked, unsupported, seen = [], [], [], {}

        def walk(node, disk, parents):
            dev, fs, size = node["path"], node["fstype"] or "", int(node["size"] or 0)
            children = node.get("children", [])
            if node["type"] != "rom" and not dev.startswith(("/dev/loop", "/dev/zram")):
                name = (node["label"] or node["partlabel"] or "").strip()
                vol = Volume(dev, size, fs, name, node["uuid"] or "", disk, parents)
                key = vol.uuid if fs == "btrfs" and vol.uuid else dev
                if key in seen:                 # a RAID or multi-disk volume shows up once per disk
                    if seen[key]:
                        seen[key].parents += [p for p in parents + [dev] if p not in seen[key].parents and p != seen[key].dev]
                elif (node["parttype"] or "").lower() in dynamic.PARTS and (self.dynamic or self.unopened):
                    pass                        # its volumes are listed on their own
                elif fs in SCANNABLE:
                    seen[key] = vol
                    volumes.append(vol)
                elif fs in ENCRYPTED:
                    seen[key] = None
                    if not children:
                        locked.append(vol)
                elif not IGNORED.match(fs) and not children and size > 256 * MIB:
                    seen[key] = None
                    if fs or not node["parttype"] or node["type"] != "disk":
                        unsupported.append(vol)
            for child in children:
                walk(child, disk, parents + [dev])

        for disk in self._lsblk():
            if disk["path"] != self.usb_disk:
                walk(disk, disk["path"], [])
        unsupported += [Volume("dynamic volume", 0, kind, "Windows dynamic disk") for kind in self.unopened]
        self.volumes = volumes + self.shares
        self.locked, self.unsupported = locked, unsupported

    @staticmethod
    def _mapname(dev):
        return "zs_" + dev[5:].replace("/", "_")

    def _open_crypt(self, dev, writable=False):
        kind, secret = self.secrets[dev]
        mode = [] if writable else ["--readonly"]
        return run("cryptsetup", "open", *mode, "--type", kind, dev, self._mapname(dev), data=secret.encode() + b"\n")

    def unlock(self, volume, secret):
        """Empty string on success, else the reason."""
        self.secrets[volume.dev] = ("bitlk" if volume.fs == "BitLocker" else "luks", secret)
        code, _, err = self._open_crypt(volume.dev)
        if code:
            del self.secrets[volume.dev]
            return err or "The passphrase or recovery key was not accepted."
        run("udevadm", "settle", "--timeout=15")
        return ""

    # --- Network shares --------------------------------------------------------

    def saved_shares(self):
        try:
            with open(USB + "/shares.txt", encoding="utf-8") as f:
                return [line.strip() for line in f if line.startswith("//")]
        except OSError:
            return []

    @staticmethod
    @contextlib.contextmanager
    def _login_file(user, password):
        """A file in memory with the login, only for as long as it is needed."""
        if not user:
            yield None
            return
        domain, _, name = user.rpartition("\\")
        path = f"{RUN}/login-{os.urandom(4).hex()}"
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
            f.write(f"username={name}\npassword={password}\n" + (f"domain={domain}\n" if domain else ""))
        try:
            yield path
        finally:
            os.unlink(path)

    def list_shares(self, address, user="", password=""):
        if "\n" in user + password:
            return [], "The user name or password is not valid."
        with self._login_file(user, password) as login:
            return network.list_shares(address, login)

    def add_share(self, path, user="", password=""):
        """Connect read-only. The address is remembered on the stick. See vault.py for logins."""
        path = "/" + "/".join(p for p in path.strip().replace("\\", "/").split("/") if p)
        path = "/" + path
        if not re.match(r"^//[^/,\s]+/[^,]+$", path):
            return "Enter the share as \\\\server\\share."
        if any(s.dev == path for s in self.shares):
            return "This share is already in the list."
        vol = Volume(path, 0, "cifs", "network share")
        vol.mount = f"{RUN}/mnt/share{len(self.shares)}_{int(time.time())}"
        os.makedirs(vol.mount)
        options = f"ro,{SAFE},iocharset=utf8"
        with self._login_file(user, password) as login:
            options += ",credentials=" + login if login else ",guest"
            code, _, err = run("mount", "-t", "cifs", "-o", options, path, vol.mount, timeout=60)
        if code:
            os.rmdir(vol.mount)
            return err.splitlines()[0] if err else "The share could not be opened."
        self.shares.append(vol)
        self.volumes.append(vol)
        self._save_shares(set(self.saved_shares()) | {path})
        return ""

    def remove_share(self, vol):
        run("umount", vol.mount)
        self.shares.remove(vol)
        self.volumes.remove(vol)
        self._save_shares(set(self.saved_shares()) - {vol.dev})

    def _save_shares(self, paths):
        def write():
            with open(USB + "/shares.txt", "w", encoding="utf-8") as f:
                f.writelines(p + "\n" for p in sorted(paths))
        self._on_usb(write)

    # --- Mounting --------------------------------------------------------------

    def _mount(self, vol):
        """Mount read-only for scanning. Returns the folder, or None."""
        if vol.share:
            return vol.mount
        name = vol.dev[5:].replace("/", "_")
        mp = f"{RUN}/mnt/{name}"
        os.makedirs(mp, exist_ok=True)
        ro = "ro," + SAFE
        if vol.fs == "ntfs":        # ntfs-3g with its plugin reads CompactOS-compressed files
            good = ok("ntfs-3g", "-o", ro, vol.dev, mp) or ok("mount", "-t", "ntfs3", "-o", ro + ",iocharset=utf8", vol.dev, mp)
        elif vol.fs == "vfat":
            good = ok("mount", "-t", "vfat", "-o", ro + ",utf8=1", vol.dev, mp)
        elif vol.fs == "exfat":
            good = ok("mount", "-t", "exfat", "-o", ro + ",iocharset=utf8", vol.dev, mp)
        elif vol.fs == "btrfs":
            good = ok("mount", "-t", "btrfs", "-o", ro + ",subvolid=5", vol.dev, mp) or \
                ok("mount", "-t", "btrfs", "-o", ro + ",subvolid=5,rescue=nologreplay", vol.dev, mp)
        else:
            kind, extra, plain = {"xfs": ("xfs", ",nouuid", ",norecovery,nouuid"),
                                  "f2fs": ("f2fs", "", ",norecovery")}.get(vol.fs, ("ext4", "", ",noload"))
            layer = self._add_layer(vol.dev, name)
            good = bool(layer) and ok("mount", "-t", kind, "-o", ro + extra, layer, mp)
            if not good:
                self._drop_layer(name)
                good = ok("mount", "-t", kind, "-o", ro + plain, vol.dev, mp)
                if good:
                    vol.warnings.append("The journal could not be replayed, so recent files may be missing.")
        return mp if good else None

    def _unmount(self, vol, mp):
        if vol.share:
            return
        for _ in range(10):
            if ok("umount", mp):
                break
            time.sleep(0.5)
        self._drop_layer(vol.dev[5:].replace("/", "_"))

    def _add_layer(self, dev, name):
        """Copy-on-write layer in memory, to replay a journal without touching the disk."""
        cow = f"{RUN}/cow_{name}"
        with open(cow, "wb") as f:
            f.truncate(512 * MIB)
        loop = run("losetup", "-f", "--show", cow)[1].strip()
        sectors = run("blockdev", "--getsz", dev)[1].strip()
        if loop and ok("dmsetup", "create", "zslayer_" + name, "--table", f"0 {sectors} snapshot {dev} {loop} N 8"):
            run("udevadm", "settle", "--timeout=15")
            return "/dev/mapper/zslayer_" + name
        self._drop_layer(name)
        return None

    def _drop_layer(self, name):
        cow = f"{RUN}/cow_{name}"
        if os.path.exists("/dev/mapper/zslayer_" + name):
            run("dmsetup", "remove", "--retry", "zslayer_" + name)
        loop = run("losetup", "-nO", "NAME", "-j", cow)[1].strip() if os.path.exists(cow) else ""
        if loop:
            run("losetup", "-d", loop)
        if os.path.exists(cow):
            os.unlink(cow)

    def _set_writable(self, vol, writable):
        """Switch one volume and everything below it between read-only and writable."""
        flag = "--setrw" if writable else "--setro"
        _, out, _ = run("lsblk", "-J", "-s", "-o", "NAME,PATH,TYPE,FSTYPE", vol.dev)
        order = []

        def walk(node):             # deepest device first
            for child in node.get("children", []):
                walk(child)
            if node["path"] not in [n["path"] for n in order]:
                order.append(node)
        for node in json.loads(out or '{"blockdevices":[]}')["blockdevices"]:
            walk(node)
        for extra in vol.parents:   # other disks of a multi-disk volume
            if extra not in [n["path"] for n in order]:
                order.insert(0, {"path": extra, "type": "part"})
        groups = []
        for node in reversed(order):
            if node["type"] == "lvm":
                group = run("lvs", "--noheadings", "-o", "vg_name", node["path"])[1].strip()
                if group and group not in groups:
                    groups.append(group)
                    run("vgchange", "-an", group)
        spread = [n["path"][12:] for n in order if n["path"][12:] in self.dynamic]
        for name in spread:
            run("dmsetup", "remove", "--retry", name)
        crypts = [n["path"] for n in order if n["path"] in self.secrets]
        for dev in reversed(crypts):
            run("cryptsetup", "close", self._mapname(dev))
        if not writable:            # arrays must stop writing before their disks are locked
            for node in order:
                if node["type"].startswith("raid"):
                    run("mdadm", "--readonly", node["path"])
        for node in order:
            if node["type"] in ("disk", "part"):
                run("blockdev", flag, node["path"])
        for name in spread:
            run("dmsetup", "create", *([] if writable else ["--readonly"]), name, data=self.dynamic[name].encode())
        for node in order:
            if node["type"].startswith("raid") and writable:
                run("mdadm", "--readwrite", node["path"])
            if node["path"] in crypts:
                self._open_crypt(node["path"], writable)
        for group in groups:
            extra = [] if writable else ["--config", 'activation{read_only_volume_list=["' + group + '"]}']
            run("vgchange", "-ay", group, *extra)
        run("udevadm", "settle", "--timeout=15")

    def _mount_rw(self, vol):
        """(folder, '') or (None, reason)."""
        if vol.dev in self.mirrored:
            return None, "This is a mirrored Windows dynamic disk. Changing one half would damage it."
        mp = RUN + "/mnt/writable"
        os.makedirs(mp, exist_ok=True)
        options = {"vfat": ",utf8=1", "exfat": ",iocharset=utf8", "btrfs": ",subvolid=5"}.get(vol.fs, "")
        if vol.fs == "ntfs":
            code, _, err = run("ntfs-3g", "-o", "rw," + SAFE, vol.dev, mp)
        else:
            kind = "ext4" if vol.fs.startswith("ext") else vol.fs
            code, _, err = run("mount", "-t", kind, "-o", "rw," + SAFE + options, vol.dev, mp)
        if code:
            return None, (err.splitlines() or ["The disk could not be opened for writing."])[0]
        with open("/proc/mounts", encoding="utf-8", errors="replace") as f:
            mode = next((line.split()[3].split(",")[0] for line in f if line.split()[1] == mp), "ro")
        if mode != "rw":            # ntfs-3g falls back to read-only on a hibernated Windows
            run("umount", mp)
            return None, "Windows is hibernated or was not shut down fully. Start Windows, choose Restart, then try again."
        return mp, ""

    # --- USB stick -------------------------------------------------------------

    def _on_usb(self, action):
        with self.lock:
            if not self.usb_dev or not ok("mount", "-o", "remount,rw", USB):
                return False
            try:
                action()
                return True
            except OSError:
                return False
            finally:
                os.sync()
                run("mount", "-o", "remount,ro", USB)

    def prepare_quarantine(self):
        """Mount the quarantine partition. On first start, create it in the stick's free space."""
        self.protect()
        os.makedirs(QUARANTINE, exist_ok=True)
        if os.path.ismount(QUARANTINE):
            return ""
        if not self.usb_dev or self.usb_dev == self.usb_disk:
            return "The ZeroSector Scanner stick was not found, so there is no quarantine."

        def parts():
            disk = next((d for d in self._lsblk() if d["path"] == self.usb_disk), {})
            return disk.get("children", []), int(disk.get("size") or 0)
        children, size = parts()
        found = next((c["path"] for c in children if c["label"] == QLABEL), None)
        if not found and len(children) == 1:
            start = int(run("lsblk", "-dnbro", "START", self.usb_dev)[1].strip() or 0) * 512
            free = size - start - int(children[0]["size"])
            if free < 64 * MIB:
                return "The USB stick has no free space for a quarantine. Use a stick of 4 GB or more."
            if not ok("sfdisk", "--append", "--no-reread", "--force", self.usb_disk, data=b",,7\n"):
                return "The quarantine partition could not be created."
            run("partx", "-a", self.usb_disk)
            run("udevadm", "settle", "--timeout=15")
            new = [c["path"] for c in parts()[0] if c["path"] != self.usb_dev]
            if len(new) != 1 or not ok("mkfs.exfat", "-L", QLABEL, new[0]):
                return "The quarantine partition could not be formatted."
            found = new[0]
        if not found:
            return "The USB stick has an unknown second partition, so there is no quarantine."
        if not ok("mount", "-t", "exfat", "-o", "rw,sync,uid=0,gid=0,fmask=0077,dmask=0077," + SAFE, found, QUARANTINE):
            return "The quarantine partition could not be opened."
        os.makedirs(QUARANTINE + "/items", exist_ok=True)
        with open(QUARANTINE + "/README.txt", "w", encoding="utf-8") as f:
            f.write("ZeroSector Scanner quarantine\r\n\r\nThe files in 'items' are suspected malware, scrambled so that they cannot run.\r\n"
                    "Restore or delete them from ZeroSector Scanner. The .json files say where they came from.\r\n")
        return ""

    # --- Signatures ------------------------------------------------------------

    def signature_date(self):
        for name in ("daily.cld", "daily.cvd"):
            if os.path.exists(f"{DB}/{name}"):
                match = re.search(r"^Build time: (.*)$", run("sigtool", "--info", f"{DB}/{name}")[1], re.M)
                return match.group(1) if match else "unknown"
        return "none"

    def load_signatures(self):
        for name in os.listdir(USB + "/signatures") if os.path.isdir(USB + "/signatures") else ():
            if not os.path.exists(f"{DB}/{name}") and (name.endswith(".cvd") or self.settings["own_signatures"]):
                shutil.copy(f"{USB}/signatures/{name}", DB)

    def engine_version(self):
        return engineupdate.current().partition("+")[0]

    def engine_status(self):
        """Reason why a saved engine was refused at start-up, if it was."""
        try:
            with open(RUN + "/engine-status", encoding="utf-8") as f:
                text = f.read().strip()
        except OSError:
            return ""
        return text if "not used" in text else ""

    def update_signatures(self):
        def state():
            return {n: (os.stat(f"{DB}/{n}").st_size, os.stat(f"{DB}/{n}").st_mtime)
                    for n in os.listdir(DB) if n.endswith((".cvd", ".cld"))}
        self.message = "Looking for a network connection..."
        for _ in range(15):
            if run("ip", "route", "show", "default")[1].strip():
                break
            time.sleep(1)
        else:
            self.signature_note = "not updated: no network connection"
            return
        clock.fix()
        self.message = "Updating virus signatures. This can take a few minutes..."
        before = state()
        if not ok("freshclam", "--stdout", timeout=600):
            self.signature_note = "update FAILED, using the signatures on the USB stick"
            return
        self.signature_note = "checked online at this start"
        if state() == before:
            return
        self.stop_clamd()

        def save():
            folder = USB + "/signatures"
            for name in state():
                shutil.copy(f"{DB}/{name}", folder + "/new.tmp")
                os.replace(folder + "/new.tmp", f"{folder}/{name}")
            for name in os.listdir(folder):
                if name.endswith((".cvd", ".cld", ".tmp")) and name not in state():
                    os.unlink(f"{folder}/{name}")
        if not self._on_usb(save):
            self.signature_note += " (could not be saved to the USB stick)"

    @staticmethod
    def _ping():
        try:
            with socket.socket(socket.AF_UNIX) as s:
                s.settimeout(5)
                s.connect(CLAMD)
                s.sendall(b"zPING\0")
                return s.recv(16).startswith(b"PONG")
        except OSError:
            return False

    @staticmethod
    def stop_clamd():
        run("pkill", "-x", "clamd")
        for _ in range(50):
            if not ok("pgrep", "-x", "clamd"):
                return
            time.sleep(0.2)

    def check_integrity(self):
        """Empty string if the engine and the database are genuine, else the reason."""
        self.message = "Checking the engine and the virus database..."
        problem = integrity.engine_problem()
        if problem:
            return "The ClamAV engine is damaged or was tampered with: " + problem + ". Do not use this stick. Write it again."
        bad, self.checked = [], []
        for name in sorted(os.listdir(DB)):
            path = f"{DB}/{name}"
            if name.endswith(".cvd"):
                if integrity.database_signed(path):
                    self.checked.append(f"{name} SHA-256 {integrity.sha256(path)}")
                    continue
            elif not name.endswith((".cld", ".cud", ".cdiff")) and (name == "freshclam.dat" or self.settings["own_signatures"]):
                if name != "freshclam.dat":
                    self.checked.append(f"{name} (your own file, not verified) SHA-256 {integrity.sha256(path)}")
                continue
            os.unlink(path)
            bad.append(name)
        have = {c.split(".")[0] for c in self.checked}
        if not {"main", "daily"} <= have:
            return ("The virus database is damaged or was changed" + (f" ({', '.join(bad)})" if bad else "") +
                    ". It was not used. Connect a network cable and choose 'Update signatures'.")
        return ""

    def _engine_setting(self):
        return self.settings["threads"], self.settings["power"], tuple(sorted(self.settings["engine"].items()))

    def start_clamd(self):
        problem = self.check_integrity()
        if problem:
            self.stop_clamd()
            return problem
        if self._ping():
            if self.clamd_setting == self._engine_setting():
                return ""
            self.stop_clamd()
        self.message = "Loading virus signatures into memory..."
        with open("/proc/meminfo", encoding="ascii") as f:
            free = next(int(line.split()[1]) // 1024 for line in f if line.startswith("MemAvailable"))
        # The signatures need about 1.5 GB, then allow about 300 MB per scanning thread.
        wanted = self.settings["threads"] or cooling.threads(self.settings["power"])
        self.threads = max(1, min(wanted, (free - 1500) // 300, MAX_THREADS))
        self.clamd_setting = self._engine_setting()
        with open("/etc/clamav/clamd.conf.in", encoding="utf-8") as f:
            text = options.config(f.read().replace("@THREADS@", str(self.threads)), self.settings["engine"])
        with open("/etc/clamav/clamd.conf", "w", encoding="utf-8") as f:
            f.write(text)
        self._clear_unpacked()
        code, out, err = run("nice", "-n", "10", "clamd", timeout=300)      # the desktop comes first
        for _ in range(120):
            if self._ping():
                return ""
            time.sleep(0.5)
        return (err or out or "ClamAV did not start.")[-400:] if code else "ClamAV did not answer."

    # --- Scanning --------------------------------------------------------------

    def _choose(self, root):
        """(folders to start in or None for all, test for each file or None) for the chosen scan type."""
        kind = self.settings["scan_type"]
        if kind == RECENT:
            since = time.time() - RECENT_DAYS * 86400

            def recent(entry):
                info = entry.stat(follow_symlinks=False)
                return max(info.st_mtime, info.st_ctime) > since    # the second is harder to fake
            return None, recent
        if kind == QUICK:
            def risky(entry):
                stem, dot, end = entry.name.rpartition(".")
                return not dot or not stem or end.lower() in RISKY
            for sign, folders in (("windows/system32", QUICK_WINDOWS), ("etc", QUICK_LINUX), ("@/etc", tuple("@/" + f for f in QUICK_LINUX) + QUICK_LINUX)):
                if systemfiles.find_nocase(root, sign):
                    found = [systemfiles.find_nocase(root, f) for f in folders]
                    return [os.path.relpath(f, root) for f in found if f], risky
            return None, risky
        return None, None

    def _walk(self, root, vol=None):
        """Regular files to scan below root, as paths relative to it."""
        folders, test = self._choose(root)
        stack = [""] if folders is None else [*folders, ""]
        while stack:
            folder = stack.pop()
            if self.stop.is_set():
                return
            try:
                with os.scandir(os.path.join(root, folder)) as entries:
                    for e in entries:
                        rel = os.path.join(folder, e.name)
                        try:
                            if e.is_symlink():
                                if vol and os.readlink(e.path).startswith("unsupported reparse"):
                                    vol.failed += 1
                                    vol.errors.append((rel, "online-only or unsupported file type"))
                            elif e.is_dir(follow_symlinks=False):
                                if e.name != ".snapshots" and (folders is None or folder):
                                    stack.append(rel)
                            elif e.is_file(follow_symlinks=False):
                                if not folder and e.name.lower() in MEMORY_FILES:
                                    if vol:
                                        vol.special.append(rel)
                                elif not test or test(e):
                                    yield rel
                        except OSError as err:
                            if vol:
                                vol.failed += 1
                                vol.errors.append((rel, err.strerror))
            except OSError as err:
                if vol:
                    vol.failed += 1
                    vol.errors.append((folder + "/", err.strerror))

    @staticmethod
    def _ask_clamd(fd):
        """clamd's verdict for one open file: 'OK', '<name> FOUND' or '... ERROR'."""
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(900)
            s.connect(CLAMD)
            s.sendall(b"zFILDES\0")
            socket.send_fds(s, [b"\0"], [fd])
            reply = b""
            while not reply.endswith(b"\0"):
                part = s.recv(4096)
                if not part:
                    break
                reply += part
        return reply.rstrip(b"\0").decode("utf-8", "replace").partition(": ")[2] or "no answer ERROR"

    def _judge(self, vol, rel, fd, info, proof):
        """'genuine', 'known', 'media' or clamd's verdict."""
        size = info.st_size
        if not size:
            return "OK"
        limit = self.settings["media_limit_mb"] * MIB
        if limit and size > limit and MEDIA.search(os.fsencode(rel)) and MEDIA_START.match(os.pread(fd, 600, 0)):
            return "media"
        if size > self.settings["engine"].get("MaxFileSize", options.ALL["MaxFileSize"][1]) * MIB:
            return "Heuristics.Limits.Exceeded.MaxFileSize FOUND"       # the engine would refuse it, so do not even read it
        digest = None
        if (proof or self.known) and size <= trust.LARGEST:
            digest, genuine = trust.check(fd, proof)
            if genuine:
                return "genuine"
            before = self.known.has(digest) if self.known else None
            if before:
                return "known" if before == "clean" else "Heuristics.Limits.Exceeded.Before FOUND"
        answer = self._ask_clamd(fd)
        if answer == "OK" and digest and self.known:
            self.known.add(digest)
        elif digest and self.known and answer.startswith("Heuristics.Limits.Exceeded"):
            self.known.add(digest, partly=True)
        return answer

    def _scan_file(self, vol, root, rel, slots, proof, later):
        try:
            while not self.cooling.go.wait(1):          # too hot
                if self.stop.is_set():
                    return
            if self.stop.is_set():
                return
            vol.current = rel
            try:
                fd = os.open(os.path.join(root, rel), os.O_RDONLY | os.O_NOFOLLOW)
                try:
                    info = os.fstat(fd)
                    if later is not None and info.st_size >= BIG:
                        later.append(rel)
                        return
                    # One file can have several names in Windows. Its contents need only one look.
                    link = info.st_ino if info.st_nlink > 1 else None
                    answer = vol.links.get(link) if link else None
                    if answer is None:
                        answer = self._judge(vol, rel, fd, info, proof)
                        if link:
                            vol.links[link] = answer
                finally:
                    os.close(fd)
            except (OSError, ValueError) as err:
                answer = f"{getattr(err, 'strerror', None) or err} ERROR"
            if self.stop.is_set() and answer.endswith("ERROR"):
                return              # interrupted, so it counts as not scanned
            with self.lock:
                vol.done += 1
                if answer == "OK":
                    vol.clean += 1
                elif answer == "genuine":
                    vol.genuine += 1
                elif answer == "known":
                    vol.known += 1
                elif answer == "media":
                    vol.skipped += 1
                elif answer.endswith(" FOUND"):
                    name = answer[:-6]
                    if name.startswith("Heuristics.Limits.Exceeded"):
                        vol.partial += 1
                        vol.partials.append(rel)
                    else:
                        vol.detections.append(Detection(vol, rel, name))
                else:
                    vol.failed += 1
                    vol.errors.append((rel, answer))
        finally:
            slots.release()

    def request_stop(self):
        """Stop at once. The engine may be minutes into a large file, so it is ended too."""
        self.message = "Stopping..."
        self.stop.set()
        run("pkill", "-9", "-x", "clamd", timeout=10)
        self._clear_unpacked()

    @staticmethod
    def _clear_unpacked():
        """An engine that was ended leaves its unpacked files behind, which would fill the memory."""
        shutil.rmtree(UNPACKED, ignore_errors=True)
        os.makedirs(UNPACKED, exist_ok=True)

    def _scan_volume(self, vol, pool):
        vol.started, vol.status, vol.began = True, "Opening...", time.time()
        root = self._mount(vol)
        if not root:
            vol.status, vol.finished = "Could not be opened", True
            return
        try:
            def count():
                n = 0
                for n, _ in enumerate(self._walk(root), 1):
                    if n % 500 == 0:
                        vol.total = n
                        if self.stop.is_set():
                            return
                vol.total, vol.counted = n, True
            counter = threading.Thread(target=count, daemon=True)
            counter.start()
            vol.status = "Scanning"
            proof = None
            if self.settings["skip_genuine"] and vol.fs == "ntfs":
                vol.status = "Reading Microsoft's lists of genuine files..."
                proof = trust.Trust(root, self.stop, self.threads)
                proof = proof if proof.enabled else None
                vol.status = "Scanning"
            later = []

            def send(files, later, most):
                slots = threading.Semaphore(most)
                for rel in files:
                    if self.stop.is_set():
                        break
                    slots.acquire()
                    pool.submit(self._scan_file, vol, root, rel, slots, proof, later)
                for _ in range(most):       # wait for all of them
                    slots.acquire()
            send(self._walk(root, vol), later, self.threads * 4)
            # Unpacking a huge file can need more than 500 MB of memory
            room = shutil.disk_usage(UNPACKED).free // (700 * MIB)
            send(later, None, max(1, min(self.threads, room)))
            counter.join()
            if vol.detections:
                vol.status = "Checking detected files..."
                checker = systemfiles.Checker(root)
                for d in vol.detections:
                    d.kind, d.why = checker.classify(d.path)
                    if d.kind == systemfiles.OTHER:
                        d.signer = signers.signer(os.path.join(root, d.path))
                        if d.signer:
                            d.why = f"Unchanged program with a valid signature by {d.signer}"
                self._compare(vol.detections, root)
                for d in vol.detections:
                    self._decide(d, os.path.join(root, d.path))
            vol.status = "Stopped" if self.stop.is_set() else (f"{len(vol.detections)} detected" if vol.detections else "Nothing found")
        except Exception as err:        # never let one disk end the whole scan silently
            vol.status = "Failed: " + str(err)
            vol.errors.append(("", str(err)))
            vol.failed += 1
        finally:
            self._unmount(vol, root)
            vol.took, vol.finished = time.time() - vol.began, True

    @staticmethod
    def _compare(detections, root):
        """Games often have unsigned copies of a program that another company ships signed."""
        signed = [d for d in detections if d.signer]
        for d in detections:
            if d.kind == systemfiles.OTHER and not d.signer:
                twin = next((s for s in signed if s.malware == d.malware and signers.same_program(os.path.join(root, d.path), os.path.join(root, s.path))), None)
                if twin:
                    d.signer = twin.signer
                    d.why = f"Byte for byte the same program as /{show(twin.path)}, which has a valid signature by {twin.signer}"

    @staticmethod
    def _doubt(detections):
        """An alarm that also hits validly signed programs is not reliable enough to move files."""
        for d in detections:
            if d.state == MOVE:
                names = sorted({s.signer for s in detections if s.signer and s.malware == d.malware})
                if names:
                    d.state, d.note = ASK, "Maybe a false alarm, because the same alarm also hit signed programs by " + ", ".join(names[:3])

    @staticmethod
    def _decide(d, path):
        if d.kind != systemfiles.OTHER:
            d.state = NOTIFY
        elif d.volume.share:
            d.state, d.note = NOTIFY, "On a network share, which is only read"
        elif CONTAINERS.search("/" + d.path):
            d.state, d.note = ASK, "Mailbox or virtual disk: moving it would take everything in it"
        elif d.malware.startswith(("Heuristics.", "PUA.")):
            d.state, d.note = ASK, "Only suspicious, more likely to be a false alarm"
        elif d.signer:
            d.state, d.note = ASK, "Probably a false alarm. A signature does not prove that a program is harmless"
        else:
            d.state = MOVE
        try:
            if d.state == MOVE and os.path.getsize(path) > 2 << 30:
                d.state, d.note = ASK, "Very large file"
        except OSError:
            pass

    def scan(self, volumes, quarantine=False):
        """Scan, classify, optionally quarantine, and write the report."""
        self.stop.clear()
        self.scanning = True
        self._flag("scanning", True)
        try:
            for vol in self.volumes:
                vol.reset()
            for vol in volumes:
                vol.status = "Waiting"
            error = self.start_clamd()
            if error:
                self.message = error
                return False
            setup = f"{self.engine_version()} {sorted(self.settings['engine'].items())}"
            place = QUARANTINE + "/results" if os.path.ismount(QUARANTINE) else RUN
            self.known = known.Known(f"{place}/{KNOWN_FILE}", setup, self.settings["reuse_days"]) if self.settings["reuse_days"] else None
            self.message = "Scanning"
            self.cooling.begin(self.settings["power"], self.settings["hottest"])
            saver = threading.Thread(target=self._save_results, daemon=True)
            saver.start()
            # Partitions of one disk take turns. Different disks run side by side.
            queues = {}
            for vol in volumes:
                queues.setdefault(vol.disk or vol.dev, []).append(vol)

            def one_disk(queue):
                for vol in queue:
                    if self.stop.is_set():
                        vol.status = "Not scanned: stopped"
                    else:
                        self._scan_volume(vol, pool)
            with ThreadPoolExecutor(self.threads) as pool, ThreadPoolExecutor(AT_ONCE) as disks:
                for job in [disks.submit(one_disk, q) for q in queues.values()]:
                    job.result()
            self._doubt([d for v in volumes for d in v.detections])
            if quarantine:
                self.quarantine([d for v in volumes for d in v.detections if d.state == MOVE])
            self.message = "Scan stopped" if self.stop.is_set() else "Scan finished"
            self._report(volumes)
            return True
        finally:
            self.cooling.end()
            self.scanning = False
            self._flag("scanning", False)
            self._save_known()

    def _save_known(self):
        try:
            if self.known:
                self.known.save()
        except OSError as err:
            with open(RUN + "/engine.log", "a", encoding="utf-8") as log:
                log.write(f"results not saved: {err}\n")

    def _save_results(self):
        """Every few minutes, so that little is lost if the power fails."""
        while self.scanning:
            for _ in range(300):
                time.sleep(1)
                if not self.scanning:
                    return
            self._save_known()

    @staticmethod
    def _flag(name, on):
        """Tells the scripts for restarting and for GParted what is going on."""
        if on:
            open(f"{RUN}/{name}", "w", encoding="ascii").close()
        elif os.path.exists(f"{RUN}/{name}"):
            os.unlink(f"{RUN}/{name}")

    # --- Quarantine ------------------------------------------------------------

    @staticmethod
    def _scramble(src, dst, key):
        """Copy with a repeating key. Returns the SHA-256 of what was read."""
        digest = hashlib.sha256()
        pad = int.from_bytes(key * (MIB // len(key)), "little")
        while True:
            block = src.read(MIB)
            if not block:
                return digest.hexdigest()
            digest.update(block)
            mixed = int.from_bytes(block, "little") ^ (pad & ((1 << 8 * len(block)) - 1))
            if dst:
                dst.write(mixed.to_bytes(len(block), "little"))

    @classmethod
    def _unscrambled_hash(cls, path, key):
        digest = hashlib.sha256()

        class Sink:
            write = staticmethod(digest.update)
        with open(path, "rb") as f:
            cls._scramble(f, Sink, key)
        return digest.hexdigest()

    @staticmethod
    def _metadata(path):
        info = os.lstat(path)
        extra = {}
        for name in ("system.ntfs_acl", "system.ntfs_attrib", "system.ntfs_times"):
            try:
                extra[name] = os.getxattr(path, name).hex()
            except OSError:
                pass
        return {"mode": stat.S_IMODE(info.st_mode), "uid": info.st_uid, "gid": info.st_gid,
                "mtime": info.st_mtime, "size": info.st_size, "xattrs": extra}

    def _isolate(self, d, root):
        path = os.path.join(root, d.path)
        # Every folder on the way must be a real one, so nothing outside the disk is touched.
        if os.path.realpath(path) != os.path.join(os.path.realpath(root), d.path) or not stat.S_ISREG(os.lstat(path).st_mode):
            raise OSError("not a regular file")
        checker_kind, why = self._checker.classify(d.path)
        if checker_kind != systemfiles.OTHER:
            d.kind, d.why, d.state = checker_kind, why, NOTIFY
            return
        meta = self._metadata(path)
        if meta["size"] + 16 * MIB > shutil.disk_usage(QUARANTINE).free:
            raise OSError("not enough space in the quarantine")
        name = f"{QUARANTINE}/items/{time.strftime('%Y%m%d-%H%M%S')}-{os.urandom(4).hex()}"
        key = os.urandom(32)
        try:
            with open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as src, open(name + ".part", "wb") as dst:
                sha = self._scramble(src, dst, key)
                dst.flush()
                os.fsync(dst.fileno())
                os.posix_fadvise(dst.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
            if self._unscrambled_hash(name + ".part", key) != sha:
                raise OSError("the quarantine copy did not verify")
            meta.update(path=show(d.path), path_hex=os.fsencode(d.path).hex(), malware=d.malware, sha256=sha, key=key.hex(),
                        volume=d.volume.name, uuid=d.volume.uuid, fs=d.volume.fs, date=time.strftime("%Y-%m-%d %H:%M"))
            with open(name + ".json", "w", encoding="utf-8") as f:
                json.dump(meta, f, indent=1)
                f.flush()
                os.fsync(f.fileno())
            os.rename(name + ".part", name + ".quarantined")
            os.sync()
        except OSError:
            for end in (".part", ".json", ".quarantined"):
                if os.path.exists(name + end):
                    os.unlink(name + end)
            raise
        try:
            os.unlink(path)             # only after the copy is verified and saved
        except OSError as err:
            raise OSError(f"copied to quarantine, but NOT removed from the disk: {err.strerror}") from err
        d.state, d.note = MOVED, "Moved to quarantine"

    def quarantine(self, detections):
        by_volume = {}
        for d in detections:
            if d.kind == systemfiles.OTHER and not d.volume.share and d.state in (MOVE, ASK, FAILED):
                by_volume.setdefault(d.volume, []).append(d)
        if not by_volume:
            return
        problem = self.prepare_quarantine()
        self._flag("moving", True)
        try:
            self._quarantine(by_volume, problem)
        finally:
            self._flag("moving", False)

    def _quarantine(self, by_volume, problem):
        for vol, items in by_volume.items():
            self.message = f"Moving {len(items)} file(s) from {vol.name} to quarantine..."
            root, reason = None, problem
            if not problem:
                self._set_writable(vol, True)
                root, reason = self._mount_rw(vol)
            try:
                if root:
                    self._checker = systemfiles.Checker(root)
                for d in items:
                    try:
                        if not root:
                            raise OSError(reason)
                        self._isolate(d, root)
                    except OSError as err:
                        d.state, d.note = FAILED, "Still on the disk: " + (err.strerror or str(err))
            finally:
                if root:
                    os.sync()
                    run("umount", root)
                if not problem:
                    self._set_writable(vol, False)

    def items(self):
        result = []
        folder = QUARANTINE + "/items"
        for name in sorted(os.listdir(folder)) if os.path.isdir(folder) else ():
            if name.endswith(".json"):
                try:
                    with open(f"{folder}/{name}", encoding="utf-8") as f:
                        item = json.load(f)
                    item["file"] = f"{folder}/{name[:-5]}"
                    if os.path.exists(item["file"] + ".quarantined"):
                        result.append(item)
                except (OSError, ValueError):
                    pass
        return result

    def restore(self, item):
        """Put a file back where it was. Empty string on success, else the reason."""
        self._flag("moving", True)
        try:
            return self._restore(item)
        finally:
            self._flag("moving", False)

    def _restore(self, item):
        vol = next((v for v in self.volumes if v.uuid and v.uuid == item["uuid"]), None)
        if not vol:
            return "The disk this file came from is not connected, or is still locked."
        key, source = bytes.fromhex(item["key"]), item["file"] + ".quarantined"
        if self._unscrambled_hash(source, key) != item["sha256"]:
            return "The quarantined copy is damaged."
        self._set_writable(vol, True)
        root, reason = self._mount_rw(vol)
        try:
            if not root:
                return reason
            path = os.path.join(root, os.fsdecode(bytes.fromhex(item["path_hex"])))
            parent = os.path.dirname(path)
            if os.path.realpath(parent) != parent.replace(root, os.path.realpath(root), 1).rstrip("/"):
                return "The original folder no longer exists."
            if os.path.lexists(path):
                return "There is already a file with that name in the original folder."
            if not os.path.isdir(parent):
                return "The original folder no longer exists."
            temp = path + ".zs-restore"
            with open(source, "rb") as src, open(temp, "xb") as dst:
                self._scramble(src, dst, key)
                dst.flush()
                os.fsync(dst.fileno())
            with open(temp, "rb") as f:
                if self._scramble(f, None, key) != item["sha256"]:
                    os.unlink(temp)
                    return "The restored copy did not verify."
            for name, value in item["xattrs"].items():
                try:
                    os.setxattr(temp, name, bytes.fromhex(value))
                except OSError:
                    pass
            for change in (lambda: os.chown(temp, item["uid"], item["gid"]), lambda: os.chmod(temp, item["mode"]),
                           lambda: os.utime(temp, (item["mtime"], item["mtime"]))):
                try:
                    change()
                except OSError:
                    pass
            os.rename(temp, path)
            os.sync()
        except OSError as err:
            return err.strerror or str(err)
        finally:
            if root:
                run("umount", root)
            self._set_writable(vol, False)
        self.delete(item)
        return ""

    @staticmethod
    def delete(item):
        for end in (".quarantined", ".json"):
            try:
                os.unlink(item["file"] + end)
            except OSError as err:
                if err.errno != errno.ENOENT:
                    raise
        os.sync()

    # --- Reports ---------------------------------------------------------------

    @staticmethod
    def secure_boot():
        if not os.path.isdir("/sys/firmware/efi"):
            return "no (legacy BIOS start)"
        if not os.path.ismount("/sys/firmware/efi/efivars"):
            run("mount", "-t", "efivarfs", "-o", "ro", "efivarfs", "/sys/firmware/efi/efivars")
        try:
            with open("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c", "rb") as f:
                return "on" if f.read()[4] == 1 else "off"
        except (OSError, IndexError):
            return "unknown"

    def summary(self):
        found = [d for v in self.volumes for d in v.detections]
        return {
            "found": found,
            "moved": [d for d in found if d.state == MOVED],
            "system": [d for d in found if d.kind == systemfiles.SYSTEM],
            "genuine": [d for d in found if d.kind == systemfiles.GENUINE],
            "signed": [d for d in found if d.signer and d.state != MOVED],
            "left": [d for d in found if d.kind == systemfiles.OTHER and d.state != MOVED],
        }

    def _report(self, volumes):
        s = self.summary()
        incomplete = self.stop.is_set() or self.locked or self.unsupported or \
            any(v.failed or v.warnings or not v.counted for v in volumes)
        result = f"{len(s['found'])} DETECTION(S)." if s["found"] else "No known malware found in the files that were scanned."
        out = [f"ZeroSector Scanner {version()} report", time.strftime("%Y-%m-%d %H:%M (computer clock)"), "",
               "RESULT: " + result + (" The scan was INCOMPLETE." if incomplete else "")]
        if s["found"]:
            out += [f"  Moved to quarantine: {len(s['moved'])}",
                    f"  System files, NOT moved: {len(s['system'])} unverified, {len(s['genuine'])} genuine",
                    f"  Other files still on the disk: {len(s['left'])}, of which {len(s['signed'])} are probably false alarms (valid signature)"]
        out += ["", "Engine: ClamAV " + run("clamd", "--version")[1].strip().replace("ClamAV ", ""),
                f"Signatures: {self.signature_date()} ({self.signature_note})", "Integrity: the engine files match their SHA-256 checksums, and ClamAV's signature on the database is valid",
                *("  " + c for c in self.checked), "Secure Boot: " + self.secure_boot(),
                f"Scanning threads: {self.threads}",
                "Processor temperature: " + self.cooling.describe(),
                "Firewall: " + firewall.describe(),
                "Scan type: " + ("full", "quick, only the places and file types malware usually uses", f"only files changed in the last {RECENT_DAYS} days")[self.settings["scan_type"]]]
        if self.screen:
            out.append("Screen: " + self.screen)
        if self.settings["engine"]:
            out += ["Changed ClamAV settings: " + "; ".join(options.describe(self.settings["engine"]))]
        for v in volumes:
            out += ["", f"== {v.title} =="]
            if not v.counted and not v.done and v.status != "Stopped":
                out.append("NOT SCANNED: " + ("could not be opened." if "opened" in v.status else v.status))
                continue
            unread = v.failed + max(0, v.total - v.done)
            out.append(f"Files: {v.total}   Clean: {v.clean}   DETECTED: {len(v.detections)}   "
                       f"Too large or complex to scan fully: {v.partial}   Not scanned: {unread}")
            out.append(f"Time: {int(v.took // 60)} min {int(v.took % 60)} s, {v.done / max(v.took, 1):.0f} files per second")
            if v.genuine:
                out.append(f"Proven genuine Microsoft files, not scanned again: {v.genuine}")
            if v.known:
                out.append(f"Unchanged since a clean result in the last {self.settings['reuse_days']} days: {v.known}")
            if v.special:
                out.append("Skipped, Windows memory files: " + ", ".join(show(x) for x in v.special))
            if v.skipped:
                out.append(f"Large media files skipped: {v.skipped} (over {self.settings['media_limit_mb']} MB, see Settings)")
            out += ["WARNING: " + w for w in v.warnings]
            for d in v.detections:
                action = {NOTIFY: "NOT MOVED", ASK: "NOT MOVED, please decide", MOVE: "NOT MOVED", MOVED: "QUARANTINED",
                          FAILED: "NOT MOVED", RESTORED: "RESTORED"}[d.state]
                out += [f"  /{show(d.path)}: {d.malware} FOUND", f"      {action}. {d.why}." + (f" {d.note}." if d.note else "")]
            if v.partials:
                out += ["Not fully scanned (size or complexity limit):"] + ["  /" + show(p) for p in v.partials[:1000]]
            if v.errors:
                out += ["Could not be scanned (first 200):"] + [f"  /{show(p)}: {e}" for p, e in v.errors[:200]]
        for v in self.volumes:
            if v not in volumes:
                out += ["", f"== {v.title} ==", "NOT SCANNED: not selected."]
        for v in self.locked:
            out += ["", f"== {v.title} ==", "NOT SCANNED: encrypted and not unlocked."]
        for v in self.unsupported:
            out += ["", f"== {v.title} ==", "NOT SCANNED: unsupported or unrecognised format."]
        text = "\n".join(out) + "\n"
        name = time.strftime("report-%Y-%m-%d_%H%M%S.txt")

        def save():
            os.makedirs(USB + "/reports", exist_ok=True)
            with open(f"{USB}/reports/{name}", "w", encoding="utf-8") as f:
                f.write(text)
        saved = self._on_usb(save)
        self.last_report = (name, text, saved)

    def close(self):
        """Lock everything again before the computer is turned off."""
        self.request_stop()
        for _ in range(20):
            if not self.scanning:
                break
            time.sleep(0.5)
        for vol in list(self.shares):
            run("umount", vol.mount, timeout=10)
        if os.path.ismount(QUARANTINE):
            run("umount", QUARANTINE, timeout=10)
        run("vgchange", "-an", timeout=10)
        for name in list(self.dynamic):
            run("dmsetup", "remove", name, timeout=10)
        for dev in list(self.secrets):
            run("cryptsetup", "close", self._mapname(dev), timeout=10)
        self.secrets.clear()
        run("mdadm", "--stop", "--scan", timeout=10)
        os.sync()
