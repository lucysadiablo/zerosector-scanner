#!/usr/bin/python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Updates the ClamAV engine on the USB stick without rebuilding it.

  engineupdate.py update   download the newest engine from Debian and save it on the stick
  engineupdate.py apply    at start-up: use the saved engine if it is newer than the built-in one

The packages are checked against Debian's signature when they are downloaded and again
at every start, because anything could have changed the stick in between.
"""
import glob
import hashlib
import os
import re
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import clock  # noqa: E402
import integrity  # noqa: E402

STORE = "/run/live/medium/engine"
WORK = "/run/zs-scanner/engine-update"
KEYRING = "/usr/share/keyrings/debian-archive-keyring.pgp"
PACKAGES = ["clamav", "clamav-base", "clamav-daemon", "clamav-freshclam", "clamdscan"]
USED = "/run/zs-scanner/engine-version"


class Problem(Exception):
    pass


def run(*cmd, timeout=600, cwd=None):
    p = subprocess.run(cmd, capture_output=True, timeout=timeout, cwd=cwd, env={**os.environ, "LC_ALL": "C.UTF-8"})
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def installed():
    return run("dpkg-query", "-W", "-f", "${Version}", "clamav-daemon")[1].strip()


def current():
    """Version in use now."""
    try:
        with open(USED, encoding="ascii") as f:
            return f.read().strip()
    except OSError:
        return installed()


def newer(a, b):
    return run("dpkg", "--compare-versions", a, "gt", b)[0] == 0


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def trusted_packages(folder, digests):
    """The given SHA-256 digests that Debian signed for, as digest -> (name, version)."""
    result = {}
    for release in glob.glob(folder + "/*_InRelease"):
        # sqv writes out only the text that is covered by a good signature. Read nothing else.
        os.makedirs(WORK, exist_ok=True)
        verified = WORK + "/verified-release"
        if os.path.exists(verified):
            os.unlink(verified)
        code, _, err = run("sqv", "--keyring", KEYRING, "--cleartext", "--output", verified, release)
        if code or not os.path.exists(verified):
            raise Problem("Debian's signature is not valid: " + err.strip()[-200:])
        with open(verified, encoding="utf-8") as f:
            signed = f.read()
        sums = {m[1]: m[0] for m in re.findall(r"^ ([0-9a-f]{64}) +\d+ (\S+)$", signed.partition("\nSHA256:")[2], re.M)}
        index = next(iter(glob.glob(glob.escape(release[:-len("InRelease")]) + "main_binary-amd64_Packages*")), None)
        if not index:
            continue
        data = subprocess.run(["/usr/lib/apt/apt-helper", "cat-file", index], capture_output=True, timeout=120).stdout
        if sums.get("main/binary-amd64/Packages") != hashlib.sha256(data).hexdigest():
            raise Problem("a package list does not match Debian's signature")
        for digest in digests:
            at = data.find(b"\nSHA256: " + digest.encode())
            if at >= 0:
                block = data[data.rfind(b"\n\n", 0, at) + 1:data.find(b"\n\n", at)].decode("utf-8", "replace")
                fields = dict(re.findall(r"^(Package|Version): (.*)$", block, re.M))
                result[digest] = (fields.get("Package"), fields.get("Version"))
    return result


def check(folder):
    """Verify every saved package. Returns the engine version."""
    debs = {deb: sha256(deb) for deb in glob.glob(folder + "/debs/*.deb")}
    trusted = trusted_packages(folder + "/lists", debs.values())
    version = None
    for deb, digest in debs.items():
        found = trusted.get(digest)
        if not found:
            raise Problem(os.path.basename(deb) + " is not a genuine Debian package")
        if found[0] == "clamav-daemon":
            version = found[1]
    if not version:
        raise Problem("no engine package found")
    return version


def install(folder):
    """Unpack the programs over the built-in ones, in memory. Settings are left alone."""
    target = WORK + "/files"
    shutil.rmtree(target, ignore_errors=True)
    for deb in glob.glob(folder + "/debs/*.deb"):
        code, _, err = run("dpkg-deb", "-x", deb, target)
        if code:
            raise Problem(err.strip())
    for part in ("bin", "sbin", "lib"):
        source = f"{target}/usr/{part}"
        if os.path.isdir(source):
            code, _, err = run("cp", "-a", "--remove-destination", source + "/.", f"/usr/{part}/")
            if code:
                raise Problem(err.strip()[-300:])
    integrity.record(target, integrity.UPDATED)
    run("ldconfig")
    shutil.rmtree(target, ignore_errors=True)
    code, out, err = run("clamd", "--version")
    if code or "ClamAV" not in out:
        raise Problem("the new engine does not start: " + (err or out).strip()[-300:])


def apply():
    if not os.path.isdir(STORE + "/debs"):
        return "The built-in engine is used."
    os.makedirs(WORK, exist_ok=True)
    clock.not_before(STORE + "/time")
    version = check(STORE)
    if not newer(version, installed()):
        return "The built-in engine is as new as the saved one."
    install(STORE)
    with open(USED, "w", encoding="ascii") as f:
        f.write(version)
    return f"Using engine {version} from the USB stick."


def update(on_usb):
    """on_usb(action) runs action while the stick is writable. Returns (changed, message)."""
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK + "/debs/partial")
    os.makedirs(WORK + "/lists/partial")
    if not run("ip", "route", "show", "default")[1].strip():
        raise Problem("There is no network connection.")
    clock.fix()         # otherwise fresh signatures can seem to come from the future
    options = ["-o", f"Dir::State::lists={WORK}/lists", "-o", f"Dir::Cache::archives={WORK}/debs", "-o", "APT::Sandbox::User=root",
               "-o", "Acquire::GzipIndexes=true", "-o", "Acquire::Languages=none",
               "-o", "Acquire::PDiffs=false", "-o", "APT::Update::Error-Mode=any", "-o", "Acquire::Retries=3"]
    code, _, err = run("apt-get", *options, "update")
    if code:
        raise Problem("Debian could not be reached: " + err.strip()[-300:])
    policy = run("apt-cache", *options, "policy", "clamav-daemon")[1]
    match = re.search(r"Candidate: (\S+)", policy)
    if not match or not newer(match.group(1), current()):
        return False, f"The engine is already the newest version ({current()})."
    wanted, queue = [], list(PACKAGES)
    while queue:                    # the ClamAV packages, and libraries that are not on the stick yet
        name = queue.pop()
        if name in wanted:
            continue
        wanted.append(name)
        depends = run("apt-cache", *options, "show", "--no-all-versions", name)[1]
        for group in re.findall(r"^(?:Pre-)?Depends: (.*)$", depends, re.M):
            for item in group.split(","):
                other = re.split(r"[ :(|]", item.strip())[0]
                present = run("dpkg-query", "-W", "-f", "${db:Status-Status}", other)[1].startswith("installed")
                if other.startswith("libclamav") or (other.startswith("lib") and not present):
                    queue.append(other)
    code, _, err = run("apt-get", *options, "download", *wanted, cwd=WORK + "/debs")
    if code:
        raise Problem("The download failed: " + err.strip()[-300:])
    shutil.rmtree(WORK + "/debs/partial", ignore_errors=True)
    version = check(WORK)
    run("pkill", "-x", "clamd")
    install(WORK)

    def save():
        new = STORE + ".new"
        shutil.rmtree(new, ignore_errors=True)
        os.makedirs(new + "/debs")
        os.makedirs(new + "/lists")
        for path in glob.glob(WORK + "/debs/*.deb"):
            shutil.copyfile(path, new + "/debs/" + os.path.basename(path).replace("%3a", "_"))
        for path in glob.glob(WORK + "/lists/*_InRelease") + glob.glob(WORK + "/lists/*_Packages*"):
            shutil.copyfile(path, new + "/lists/" + os.path.basename(path))
        clock.remember(new + "/time")
        os.sync()
        check(new)
        shutil.rmtree(STORE, ignore_errors=True)
        os.rename(new, STORE)
    with open(USED, "w", encoding="ascii") as f:
        f.write(version)
    saved = on_usb(save)
    shutil.rmtree(WORK, ignore_errors=True)
    return True, f"The engine was updated to {version}." + ("" if saved else " It could NOT be saved on the USB stick, so it will be gone after a restart.")


if __name__ == "__main__":
    os.makedirs("/run/zs-scanner", exist_ok=True)
    try:
        if sys.argv[1:] == ["apply"]:
            print(apply())
        else:
            sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
            import engine
            e = engine.Engine()
            e.protect()
            print(update(e._on_usb)[1])
    except (Problem, OSError, subprocess.TimeoutExpired) as err:
        print(f"Engine update not used: {err}")
        sys.exit(1)
