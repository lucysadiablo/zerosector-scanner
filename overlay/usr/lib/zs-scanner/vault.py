# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Logins for network shares, encrypted on the USB stick with the administrator password.

A random key encrypts the logins (AES-256-GCM). That key is itself encrypted with a key made
from the administrator password (scrypt), so the password is needed once after every start.
"""
import base64
import hashlib
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PLACE = "/run/zs-scanner/quarantine"
PATH = PLACE + "/system/logins.json"


def _seal(key, data, kind):
    nonce = os.urandom(12)
    return base64.b64encode(nonce + AESGCM(key).encrypt(nonce, data, kind)).decode()


def _open(key, text, kind):
    raw = base64.b64decode(text, validate=True)
    return AESGCM(key).decrypt(raw[:12], raw[12:], kind)


def _from_password(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=1 << 16, r=8, p=1, maxmem=128 << 20, dklen=32)


class Vault:
    def __init__(self, path=PATH):
        self.path, self.key, self.wrapped, self.logins = path, None, None, {}

    def exists(self):
        return os.path.exists(self.path)

    @property
    def unlocked(self):
        return self.key is not None

    def create(self, password):
        self.key, self.logins = os.urandom(32), {}
        self.wrap(password)

    def wrap(self, password):
        """Encrypt the key with a new password."""
        salt = os.urandom(16)
        self.wrapped = {"salt": base64.b64encode(salt).decode(), "key": _seal(_from_password(password, salt), self.key, b"key")}

    def unlock(self, password):
        try:
            with open(self.path, encoding="ascii") as f:
                saved = json.load(f)
            wrapped = {"salt": saved["salt"], "key": saved["key"]}
            key = _open(_from_password(password, base64.b64decode(saved["salt"], validate=True)), saved["key"], b"key")
            logins = json.loads(_open(key, saved["logins"], b"logins"))
        except (OSError, ValueError, KeyError, TypeError, InvalidTag):
            return False
        self.key, self.wrapped, self.logins = key, wrapped, logins
        return True

    def save(self):
        """Empty string on success, else the reason."""
        if self.path == PATH and not os.path.ismount(PLACE):
            return "The login could not be saved, because the stick has no space for it."
        try:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            with open(os.open(self.path + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="ascii") as f:
                json.dump({**self.wrapped, "logins": _seal(self.key, json.dumps(self.logins).encode(), b"logins")}, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(self.path + ".new", self.path)
        except OSError as err:
            return f"The login could not be saved on the stick: {err.strerror}."
        return ""

    def get(self, server):
        return tuple(self.logins.get(server.lower(), ("", "")))

    def put(self, server, user, password):
        self.logins[server.lower()] = [user, password]
        return self.save()

    def forget(self, server):
        if self.logins.pop(server.lower(), None):
            self.save()

    def delete(self):
        self.key, self.logins = None, {}
        if self.exists():
            os.unlink(self.path)
