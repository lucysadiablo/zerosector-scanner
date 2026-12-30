# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
"""Finds computers with shared folders on the local network, and lists their shares.

Only the network the computer is directly connected to is searched, only for the Windows
file sharing port, and only when the user opens the window for adding a share.
"""
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
from concurrent.futures import ThreadPoolExecutor

SMB = 445
LARGEST = 1024      # addresses. In a larger network, only the 254 nearest are searched


def networks():
    """(own address, network to search) for every connected network card."""
    out = subprocess.run(["ip", "-j", "-4", "addr", "show", "up", "scope", "global"], capture_output=True, timeout=10).stdout
    result = []
    for card in json.loads(out or "[]"):
        for a in card.get("addr_info", []):
            if "local" in a:
                own = ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}")
                net = own.network if own.network.num_addresses <= LARGEST else ipaddress.ip_network(f"{own.ip}/24", strict=False)
                result.append((own.ip, net))
    return result


def shares_files(ip, timeout=1.0):
    try:
        with socket.create_connection((ip, SMB), timeout):
            return True
    except OSError:
        return False


def ask(ip, port, packet, timeout=1.0):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        try:
            s.sendto(packet, (ip, port))
            return s.recv(4096)
        except OSError:
            return b""


def netbios_name(ip, port=137):
    """Name that Windows and most storage boxes give themselves."""
    reply = ask(ip, port, struct.pack(">HHHHHH", 0x5A53, 0, 1, 0, 0, 0) + b"\x20CK" + b"A" * 30 + b"\0" + struct.pack(">HH", 0x21, 1))
    if len(reply) < 57:
        return ""
    names = [reply[57 + 18 * i:75 + 18 * i] for i in range(reply[56])]
    for wanted in (0x20, 0x00):         # file server name first, then computer name
        for n in names:
            if len(n) == 18 and n[15] == wanted and not n[16] & 0x80:       # 0x80 marks a workgroup
                return clean(n[:15])
    return ""


def dns_name(packet, at):
    """Text of a DNS name, following compression pointers a limited number of times."""
    parts, jumps = [], 0
    while at < len(packet) and packet[at]:
        size = packet[at]
        if size >= 0xC0:
            if jumps > 10 or at + 1 >= len(packet):
                return ""
            at, jumps = struct.unpack_from(">H", packet, at)[0] & 0x3FFF, jumps + 1
            continue
        parts.append(packet[at + 1:at + 1 + size].decode("utf-8", "replace"))
        at += 1 + size
    return ".".join(parts)


def mdns_name(ip, port=5353):
    """Name of Apple, Linux and many storage devices."""
    question = b"".join(bytes([len(p)]) + p.encode() for p in (*reversed(ip.split(".")), "in-addr", "arpa")) + b"\0"
    reply = ask(ip, port, struct.pack(">HHHHHH", 0x5A53, 0, 1, 0, 0, 0) + question + struct.pack(">HH", 12, 0x8001))
    try:
        questions, answers = struct.unpack_from(">HH", reply, 4)
        at = 12
        for i in range(questions + answers):
            while reply[at] and reply[at] < 0xC0:
                at += 1 + reply[at]
            at += 2 if reply[at] >= 0xC0 else 1
            if i < questions:
                at += 4
                continue
            kind, size = struct.unpack_from(">H", reply, at)[0], struct.unpack_from(">H", reply, at + 8)[0]
            if kind == 12:
                return clean(dns_name(reply, at + 10).removesuffix(".local"))
            at += 10 + size
    except (IndexError, struct.error):
        pass
    return ""


def router_name(ip):
    try:
        run = subprocess.run(["getent", "hosts", ip], capture_output=True, timeout=3)
        return clean(run.stdout.split()[1].decode("utf-8", "replace").split(".")[0])
    except (OSError, IndexError, subprocess.TimeoutExpired):
        return ""


def clean(name):
    """Names come from other devices, so allow only harmless characters."""
    if isinstance(name, bytes):
        name = name.decode("cp437", "replace")
    return re.sub(r"[^\w .-]", "", name).strip()[:40]


def find_computers():
    """[(address, name)] of computers that share files."""
    addresses, own = [], set()
    for ip, net in networks():
        own.add(str(ip))
        addresses += [str(h) for h in net.hosts()]
    addresses = [a for a in dict.fromkeys(addresses) if a not in own]
    if not addresses:
        return []
    with ThreadPoolExecutor(128) as pool:
        found = [a for a, yes in zip(addresses, pool.map(shares_files, addresses)) if yes]
        asked = {a: [pool.submit(way, a) for way in (netbios_name, mdns_name, router_name)] for a in found}     # best name first
        names = {a: next((x.result() for x in answers if x.result()), "") for a, answers in asked.items()}
        return sorted(names.items(), key=lambda x: (not x[1], x[1].lower(), ipaddress.ip_address(x[0])))


def list_shares(address, credentials=None):
    """([(share, comment)], reason). reason is 'login' if a user name and password are needed."""
    if not re.fullmatch(r"[\w.-]+", address):
        return [], "This address is not valid."
    login = ["-A", credentials] if credentials else ["-N"]
    try:
        run = subprocess.run(["smbclient", "-g", "-L", "//" + address, *login], capture_output=True, timeout=25,
                             env={**os.environ, "LC_ALL": "C.UTF-8"})
    except subprocess.TimeoutExpired:
        return [], "The computer did not answer."
    out = run.stdout.decode("utf-8", "replace") + run.stderr.decode("utf-8", "replace")
    shares = []
    for line in out.splitlines():
        kind, _, rest = line.partition("|")
        name, _, comment = rest.partition("|")
        if kind == "Disk" and name and not name.endswith("$"):      # $ marks hidden, administrative shares
            shares.append((name, "".join(c for c in comment if c.isprintable())[:80]))
    if shares:
        return shares, ""
    if re.search(r"NT_STATUS_(ACCESS_DENIED|LOGON_FAILURE|ACCOUNT_RESTRICTION|INVALID_ACCOUNT_NAME|NO_SUCH_USER|WRONG_PASSWORD)", out):
        return [], "login"
    if run.returncode:
        error = re.search(r"NT_STATUS_\w+", out)
        return [], "The shares could not be listed" + (f" ({error.group()})." if error else ".")
    return [], "This computer shows no shared folders." + ("" if credentials else " It may need a user name and password.")
