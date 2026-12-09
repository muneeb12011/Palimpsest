"""Format detection and loading."""
from __future__ import annotations

from .formats.binary import Binary, FormatError


def load(path: str) -> Binary:
    with open(path, "rb") as fh:
        data = fh.read()
    if data[:4] == b"\x7fELF":
        from .formats.elf import parse_elf
        return parse_elf(path, data)
    if data[:2] == b"MZ":
        from .formats.pe import parse_pe
        return parse_pe(path, data)
    raise FormatError(f"{path}: not an ELF or PE file (magic {data[:4].hex()})")
