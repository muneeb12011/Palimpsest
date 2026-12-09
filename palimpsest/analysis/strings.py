"""String recovery: ASCII, UTF-16LE, and stack-built strings (immediate stores into a frame)."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional

from ..formats.binary import Binary

_ASCII = re.compile(rb"[\x20-\x7e\t]{%d,}")
_UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}")


@dataclass
class FoundString:
    addr: int
    text: str
    encoding: str            # ascii | utf16 | stack
    section: str = ""
    function: int = 0        # for stack strings: owning function


def find_strings(b: Binary, min_len: int = 5, sections: Optional[Iterable[str]] = None) -> List[FoundString]:
    out: List[FoundString] = []
    ascii_re = re.compile(rb"[\x20-\x7e\t]{%d,}" % min_len)
    wide_re = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
    for s in b.sections:
        if not s.addr or s.kind == "nobits" or not s.size or s.executable or s.name in (".dynstr", ".strtab", ".shstrtab"):
            continue
        if sections and s.name not in sections:
            continue
        data = b.section_bytes(s)
        for m in ascii_re.finditer(data):
            out.append(FoundString(s.addr + m.start(), m.group().decode("ascii"), "ascii", s.name))
        for m in wide_re.finditer(data):
            out.append(FoundString(s.addr + m.start(), m.group().decode("utf-16le"), "utf16", s.name))
    out.sort(key=lambda x: x.addr)
    return out


def find_stack_strings(analysis, min_len: int = 4) -> List[FoundString]:
    """Strings assembled with `mov [rsp/rbp+disp], imm` / `movabs reg, imm; mov [..], reg` sequences, as malware does to
    hide text from `strings`. Runs per basic block; stores are ordered by displacement and joined when contiguous."""
    out: List[FoundString] = []
    for fn in analysis.functions.values():
        for blk in fn.blocks.values():
            stores: Dict[int, bytes] = {}
            regs: Dict[str, int] = {}
            for ins in blk.insns:
                ops = ins.operands
                if ins.mnemonic in ("mov", "movabs") and len(ops) == 2:
                    d, s = ops
                    if d.kind == "reg" and s.kind == "imm":
                        regs[d.reg] = s.value
                    elif d.kind == "mem" and d.base in ("rsp", "rbp", "esp", "ebp") and d.index is None:
                        val = None
                        if s.kind == "imm":
                            val = s.value
                        elif s.kind == "reg" and s.reg in regs:
                            val = regs[s.reg]
                        nb = d.size // 8 if d.size >= 8 else d.size
                        if val is not None and nb in (1, 2, 4, 8):
                            stores[d.disp] = (val & ((1 << (8 * nb)) - 1)).to_bytes(nb, "little")
                    elif d.kind == "reg":
                        regs.pop(d.reg, None)
            if len(stores) < 2:
                continue
            for text, addr_disp in _join(stores, min_len):
                out.append(FoundString(blk.start, text, "stack", fn.name, fn.start))
    return out


def _join(stores: Dict[int, bytes], min_len: int):
    keys = sorted(stores)
    run = bytearray()
    start = None
    nxt = None
    runs = []
    for k in keys:
        if nxt is None or k != nxt:
            if run:
                runs.append((start, bytes(run)))
            run = bytearray()
            start = k
        run += stores[k]
        nxt = k + len(stores[k])
    if run:
        runs.append((start, bytes(run)))
    for st, data in runs:
        data = data.split(b"\x00")[0]
        if len(data) >= min_len and all(32 <= c < 127 for c in data):
            yield data.decode("ascii"), st
