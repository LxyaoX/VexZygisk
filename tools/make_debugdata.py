#!/usr/bin/env python3
"""Build synthetic ELF fixtures carrying compressed .gnu_debugdata for host tests.

Usage: make_debugdata.py <output-prefix>
Produces <prefix>-plain.elf (raw XZ) and <prefix>-crc.elf (4-byte LE CRC32 + XZ).
"""

from __future__ import annotations

import lzma
import struct
import sys
import zlib
from pathlib import Path

ELFCLASS64 = 2
ELFDATA2LSB = 1
EV_CURRENT = 1
ET_EXEC = 2
EM_X86_64 = 62

SHT_NULL = 0
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3

STB_GLOBAL = 1
STT_OBJECT = 1
STT_FUNC = 2
SHN_INDEX = 1

EHDR_SIZE = 64
SHDR_SIZE = 64
SYMENT = 24

SYMBOLS = [
    ("zygote_probe_alpha", STT_FUNC, 0x1000, 0x40),
    ("zygote_probe_beta", STT_FUNC, 0x2000, 0x80),
    ("zygote_probe_object", STT_OBJECT, 0x3000, 0x10),
]


def build_strtab(names: list[str]) -> tuple[bytes, list[int]]:
    blob = bytearray(b"\x00")
    offsets: list[int] = []
    for name in names:
        offsets.append(len(blob))
        blob.extend(name.encode("utf-8"))
        blob.append(0)
    return bytes(blob), offsets


def elf_header(shoff: int, shnum: int, shstrndx: int) -> bytes:
    ident = b"\x7fELF" + bytes([ELFCLASS64, ELFDATA2LSB, EV_CURRENT]) + b"\x00" * 9
    return ident + struct.pack(
        "<HHIQQQIHHHHHH",
        ET_EXEC,
        EM_X86_64,
        EV_CURRENT,
        0,
        0,
        shoff,
        0,
        EHDR_SIZE,
        0,
        0,
        SHDR_SIZE,
        shnum,
        shstrndx,
    )


def shdr(name_off: int, kind: int, offset: int, size: int, link: int, entsize: int) -> bytes:
    return struct.pack(
        "<IIQQQQIIQQ",
        name_off,
        kind,
        0,
        0,
        offset,
        size,
        link,
        0,
        1,
        entsize,
    )


def build_inner() -> bytes:
    strtab, sym_offs = build_strtab([s[0] for s in SYMBOLS])
    symtab = bytearray(SYMENT)
    for ( _, kind, val, size), off in zip(SYMBOLS, sym_offs):
        info = (STB_GLOBAL << 4) | kind
        symtab.extend(struct.pack("<IBBHQQ", off, info, 0, SHN_INDEX, val, size))

    shstrtab, sh_offs = build_strtab([".symtab", ".strtab", ".shstrtab"])
    strtab_off = EHDR_SIZE
    symtab_off = strtab_off + len(strtab)
    shstrtab_off = symtab_off + len(symtab)
    shoff = shstrtab_off + len(shstrtab)

    shdrs = (
        shdr(0, SHT_NULL, 0, 0, 0, 0)
        + shdr(sh_offs[0], SHT_SYMTAB, symtab_off, len(symtab), 2, SYMENT)
        + shdr(sh_offs[1], SHT_STRTAB, strtab_off, len(strtab), 0, 0)
        + shdr(sh_offs[2], SHT_STRTAB, shstrtab_off, len(shstrtab), 0, 0)
    )
    return elf_header(shoff, 4, 3) + strtab + bytes(symtab) + shstrtab + shdrs


def build_outer(payload: bytes) -> bytes:
    shstrtab, sh_offs = build_strtab([".gnu_debugdata", ".shstrtab"])
    data_off = EHDR_SIZE
    shstr_off = data_off + len(payload)
    shoff = shstr_off + len(shstrtab)

    shdrs = (
        shdr(0, SHT_NULL, 0, 0, 0, 0)
        + shdr(sh_offs[0], SHT_PROGBITS, data_off, len(payload), 0, 0)
        + shdr(sh_offs[1], SHT_STRTAB, shstr_off, len(shstrtab), 0, 0)
    )
    return elf_header(shoff, 3, 2) + payload + shstrtab + shdrs


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: make_debugdata.py <output-prefix>", file=sys.stderr)
        return 1

    prefix = Path(sys.argv[1])
    inner = build_inner()
    stream = lzma.compress(inner, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32)
    crc = zlib.crc32(inner) & 0xFFFFFFFF

    for suffix, payload in (
        ("-plain.elf", stream),
        ("-crc.elf", struct.pack("<I", crc) + stream),
    ):
        out_path = prefix.parent / (prefix.name + suffix)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(build_outer(payload))
        print(f"wrote {out_path} ({EHDR_SIZE + len(payload)} bytes, payload {len(payload)})")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
