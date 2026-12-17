#!/usr/bin/env python3
"""Read 8-byte kernel variables of a running guest through /proc/kcore.

Usage: read_kvar.py <kallsyms-name> [<name> ...]
Run as root inside the guest.
"""
import struct
import sys


def read_kcore(vaddr, size=8):
    with open("/proc/kcore", "rb") as f:
        hdr = f.read(64)
        if hdr[:4] != b"\x7fELF":
            raise SystemExit("not an ELF")
        e_phoff = struct.unpack_from("<Q", hdr, 0x20)[0]
        e_phentsize = struct.unpack_from("<H", hdr, 0x36)[0]
        e_phnum = struct.unpack_from("<H", hdr, 0x38)[0]
        f.seek(e_phoff)
        phdrs = f.read(e_phentsize * e_phnum)
        for i in range(e_phnum):
            base = i * e_phentsize
            p_type = struct.unpack_from("<I", phdrs, base)[0]
            p_offset = struct.unpack_from("<Q", phdrs, base + 0x8)[0]
            p_vaddr = struct.unpack_from("<Q", phdrs, base + 0x10)[0]
            p_filesz = struct.unpack_from("<Q", phdrs, base + 0x20)[0]
            if p_type != 1 or not (p_vaddr <= vaddr < p_vaddr + p_filesz):
                continue
            f.seek(p_offset + (vaddr - p_vaddr))
            return f.read(size)
    raise SystemExit(f"address {vaddr:#x} not in /proc/kcore")


def lookup(name):
    with open("/proc/kallsyms") as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 3 and parts[2] == name:
                return int(parts[0], 16)
    raise SystemExit(f"symbol {name} not found")


for arg in sys.argv[1:]:
    addr = lookup(arg)
    value = struct.unpack("<Q", read_kcore(addr))[0]
    print(f"{arg} @ {addr:#x} = {value:#x}")
