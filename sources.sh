#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Fetches the source code that the written offer promises, in the exact versions used.
# Run it for every image you give to others, and keep the result for three years.
# Usage: sources.sh LICENSES-FOLDER OUTPUT-FOLDER [--check]   (--check only tests availability)
set -euo pipefail
LIST=$(readlink -f "${1:?}/debian-sources.txt"); OUT=${2:?}; mkdir -p "$OUT"; OUT=$(readlink -f "$OUT"); T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/lists/partial" "$T/cache"
for s in 'deb.debian.org/debian trixie' 'deb.debian.org/debian trixie-updates' 'security.debian.org/debian-security trixie-security'; do
    echo "deb-src [signed-by=/usr/share/keyrings/debian-archive-keyring.pgp] https://$s main"; done >"$T/sources.list"
A=(-o "Dir::Etc::sourcelist=$T/sources.list" -o Dir::Etc::sourceparts=/dev/null -o "Dir::State::lists=$T/lists" -o "Dir::Cache=$T/cache" -o APT::Sandbox::User=root)
apt-get "${A[@]}" -qq update
mapfile -t WANT < <(tr ' ' '=' <"$LIST"); missing=()
cd "$OUT"
if ! apt-get "${A[@]}" -qq --only-source --print-uris source "${WANT[@]}" >"$T/uris" 2>"$T/err"; then
    for w in "${WANT[@]}"; do apt-get "${A[@]}" -qq --only-source --print-uris source "$w" >>"$T/uris" 2>/dev/null || missing+=("$w"); done
fi
echo "${#WANT[@]} sources, $((${#WANT[@]} - ${#missing[@]})) available from Debian, $(sort -u "$T/uris" | awk '{s+=$3}END{printf "%.1f GB", s/1e9}')"
((${#missing[@]})) && printf 'Get this version from https://snapshot.debian.org: %s\n' "${missing[@]}"
[[ ${3:-} == --check ]] && exit $((${#missing[@]} > 0))
for w in "${WANT[@]}"; do [[ " ${missing[*]} " == *" $w "* ]] || apt-get "${A[@]}" -qq --only-source --download-only source "$w"; done
echo "Saved in $OUT. Add the ZeroSector Scanner build folder and the NTFS plugin source to it."
