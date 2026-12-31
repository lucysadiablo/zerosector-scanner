#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Signs an update for GitHub. Usage: release.sh KEY-FOLDER UPDATE.zip OUTPUT-FOLDER NOTES-FILE
set -euo pipefail
KEYS=${1:?} ZIP=${2:?} OUT=${3:?} NOTES=${4:?}; HERE=$(cd "$(dirname "$0")" && pwd); PUB=$HERE/overlay/usr/share/zs-scanner/release-key.pub
if [[ ! -f $KEYS/release.key ]]; then
    [[ ! -f $PUB ]] || { echo "The signing key is missing from $KEYS. Restore it from your backup. Sticks accept only updates signed with it."; exit 1; }
    mkdir -p "$KEYS"; (umask 077; openssl genpkey -algorithm ed25519 -out "$KEYS/release.key")
    openssl pkey -in "$KEYS/release.key" -pubout -out "$PUB"; echo "A new signing key was made in $KEYS. Keep a backup of it, and never publish it."
fi
cmp -s "$PUB" <(openssl pkey -in "$KEYS/release.key" -pubout) || { echo 'The signing key does not match release-key.pub.'; exit 1; }
[[ $ZIP == key-only ]] && exit 0
mkdir -p "$OUT"; cp "$ZIP" "$OUT/zerosector-scanner-update.zip"
python3 - "$OUT" "$NOTES" <<'P'
import hashlib, json, os, sys, time, zipfile
out, notes = sys.argv[1:]; path = out + "/zerosector-scanner-update.zip"
with open(path, "rb") as f: digest = hashlib.file_digest(f, "sha256").hexdigest()
info = {"product": "zerosector-scanner", "version": zipfile.ZipFile(path).read("version.txt").decode().strip(), "file": os.path.basename(path),
        "size": os.path.getsize(path), "sha256": digest, "date": time.strftime("%Y-%m-%d"), "notes": open(notes, encoding="utf-8").read().strip()}
open(out + "/release.json", "w", encoding="utf-8").write(json.dumps(info, indent=1, ensure_ascii=False) + "\n"); print("Version", info["version"])
P
openssl pkeyutl -sign -rawin -inkey "$KEYS/release.key" -in "$OUT/release.json" -out "$OUT/release.json.sig"
openssl pkeyutl -verify -rawin -pubin -inkey "$PUB" -in "$OUT/release.json" -sigfile "$OUT/release.json.sig"
