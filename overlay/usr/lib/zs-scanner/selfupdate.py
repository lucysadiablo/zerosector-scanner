# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Updates ZeroSector Scanner itself from its releases on GitHub.

A release has a small file, release.json, with the version and the SHA-256 of the update. It is
signed with a key that is not on GitHub, so a stolen GitHub account is not enough to change it.
The previous version stays on the stick and can be chosen in the start menu.
"""
import glob
import hashlib
import json
import os
import re
import shutil
import struct
import urllib.error
import urllib.request
import zipfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import load_pem_public_key

LATEST = "https://api.github.com/repos/lucysadiablo/zerosector-scanner/releases/latest"
KEY = "/usr/share/zs-scanner/release-key.pub"
VERSION = "/usr/share/zs-scanner/version"
USB = "/run/live/medium"
PLACE = "/run/zs-scanner/quarantine"
FOLDER = PLACE + "/Update"
NAME = re.compile(r"[A-Za-z0-9][\w ./+@~-]*")


class Problem(Exception):
    pass


def number(text):
    match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", str(text).strip())
    if not match:
        raise Problem("unexpected version number")
    return tuple(int(x) for x in match.groups())


def current():
    with open(VERSION, encoding="ascii") as f:
        return f.read().strip()


def fetch(url):
    if not url.startswith("https://"):
        raise Problem("not a secure address")
    return urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "ZeroSector"}), timeout=60)


def small(url, most=1 << 20):
    with fetch(url) as reply:
        data = reply.read(most + 1)
    if len(data) > most:
        raise Problem("a file of the release is too large")
    return data


def latest():
    """Signed description of a newer release, or None if there is none."""
    try:
        release = json.loads(small(LATEST, 4 << 20))
    except urllib.error.HTTPError as err:
        if err.code == 404:             # no release has been published yet
            return None
        raise
    files = {a["name"]: a["browser_download_url"] for a in release["assets"]}
    if "release.json" not in files or "release.json.sig" not in files:
        return None
    text = small(files["release.json"])
    with open(KEY, "rb") as f:
        key = load_pem_public_key(f.read())
    try:
        key.verify(small(files["release.json.sig"], 64), text)
    except InvalidSignature as err:
        raise Problem("the signature of the release is not valid, so it was ignored") from err
    info = json.loads(text)
    if info.get("product") != "zerosector-scanner" or not re.fullmatch(r"[0-9a-f]{64}", info["sha256"]) or info["file"] not in files:
        raise Problem("the release is not complete")
    info["url"] = files[info["file"]]
    return info if number(info["version"]) > number(current()) else None


def download(info, progress=lambda part: None):
    """Path of the checked update file."""
    if not os.path.ismount(PLACE):
        raise Problem("the stick has no space for the download")
    os.makedirs(FOLDER, exist_ok=True)
    if shutil.disk_usage(PLACE).free < info["size"] + (100 << 20):
        raise Problem("the second partition of the stick is full")
    path, digest, done = FOLDER + "/update.zip", hashlib.sha256(), 0
    with fetch(info["url"]) as reply, open(path, "wb") as f:
        while True:
            block = reply.read(1 << 20)
            if not block:
                break
            done += len(block)
            if done > info["size"]:
                break
            digest.update(block)
            f.write(block)
            progress(done / info["size"])
        f.flush()
        os.fsync(f.fileno())
    if done != info["size"] or digest.hexdigest() != info["sha256"]:
        os.unlink(path)
        raise Problem("the download is not complete or was changed")
    return path


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def database_version(head):
    fields = head[:512].split(b":")
    return int(fields[2]) if fields[0] == b"ClamAV-VDB" and len(fields) > 3 and fields[2].isdigit() else 0


def running_old():
    """True if the files in live.old are in use: 'Previous version' was started, or an update was just installed."""
    for name in glob.glob("/sys/block/loop*/loop/backing_file"):
        with open(name, encoding="utf-8", errors="replace") as f:
            if "/live.old/" in f.read():
                return True
    return False


def apply(path, root=USB, progress=lambda part: None):
    """Put a checked update on the stick, whose first partition must be writable now."""
    with zipfile.ZipFile(path) as z:
        wanted = {}
        for line in z.read("update.sha256").decode("utf-8").splitlines():
            digest, _, name = line.partition("  ")
            if not re.fullmatch(r"[0-9a-f]{64}", digest) or not NAME.fullmatch(name) or ".." in name.split("/"):
                raise Problem("unexpected file in the update")
            wanted[name] = digest
        # The start code sits outside the files, so only a new image can replace it.
        if wanted.get("start-code/ldlinux.c32") != sha256(root + "/syslinux/ldlinux.c32"):
            raise Problem("this version has new start code. Write the full image to the stick this time")
        names = [n for n in wanted if not n.startswith("start-code/")]
        work, old = root + "/update.new", root + "/live.old"
        shutil.rmtree(work, ignore_errors=True)
        # Make space, but never delete the version that is running. The start menu uses live.old if live is missing.
        spare = running_old()
        shutil.rmtree(root + "/live" if spare else old, ignore_errors=True)
        total, done = sum(z.getinfo(n).file_size for n in names), 0
        if shutil.disk_usage(root).free < total + (30 << 20):
            raise Problem("the first partition of the stick is full")
        keep = []
        try:
            for name in names:
                if name.startswith("signatures/") and os.path.exists(f"{root}/{name}"):
                    with z.open(name) as new, open(f"{root}/{name}", "rb") as here:
                        if database_version(new.read(512)) <= database_version(here.read(512)):
                            done += z.getinfo(name).file_size
                            continue            # the one on the stick is as new
                target = f"{work}/{name}"
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with z.open(name) as source, open(target, "wb") as f:
                    while True:
                        block = source.read(4 << 20)
                        if not block:
                            break
                        f.write(block)
                        done += len(block)
                        progress(done / total)
                    f.flush()
                    os.fsync(f.fileno())
                    os.posix_fadvise(f.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
                if sha256(target) != wanted[name]:
                    raise Problem(f"the copy of {name} is damaged")
                keep.append(name)
        except BaseException:
            shutil.rmtree(work, ignore_errors=True)
            raise
        os.sync()
        # From here only names change.
        if not spare:
            os.rename(root + "/live", old)
        os.rename(work + "/live", root + "/live")
        os.sync()
        shutil.rmtree(root + "/licenses", ignore_errors=True)
        for name in keep:
            if not name.startswith("live/"):
                os.makedirs(os.path.dirname(f"{root}/{name}") or root, exist_ok=True)
                os.replace(f"{work}/{name}", f"{root}/{name}")
        shutil.rmtree(work, ignore_errors=True)
        os.sync()
        for name in keep:
            if sha256(f"{root}/{name}") != wanted[name]:
                raise Problem(f"{name} is damaged on the stick. Do not restart, and try again")


def clean():
    shutil.rmtree(FOLDER, ignore_errors=True)
