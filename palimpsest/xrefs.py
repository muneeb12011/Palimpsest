"""Cross-references: code->code from the recovered flow, code->data from RIP-relative / absolute memory operands."""
from __future__ import annotations

from collections import defaultdict
from typing import Dict, List, Tuple

from .analysis.functions import Analysis


def build_xrefs(a: Analysis) -> Dict[int, List[Tuple[int, str, str]]]:
    """target address -> [(from address, kind, function name)] with kind in call|jump|cjump|tail|switch|read|lea|data."""
    refs: Dict[int, List[Tuple[int, str, str]]] = defaultdict(list)
    for fn in a.functions.values():
        for blk in fn.blocks.values():
            for ins in blk.insns:
                if ins.flow in ("call", "jmp", "cjmp") and ins.target is not None:
                    kind = {"call": "call", "jmp": "jump", "cjmp": "cjump"}[ins.flow]
                    refs[ins.target].append((ins.addr, kind, fn.name))
                for op in ins.operands:
                    t = op.rip_target if op.kind == "mem" else None
                    if t is None and op.kind == "mem" and op.base is None and op.index is None and op.disp and a.bin.is_mapped(op.disp & 0xFFFFFFFFFFFFFFFF):
                        t = op.disp & 0xFFFFFFFFFFFFFFFF
                    if t is not None and ins.flow not in ("call", "jmp", "cjmp"):
                        kind = "lea" if ins.mnemonic == "lea" else "data"
                        refs[t].append((ins.addr, kind, fn.name))
        for site, targets in fn.switches.items():
            for t in targets:
                refs[t].append((site, "switch", fn.name))
    return refs


def string_xrefs(a: Analysis, strings, refs=None):
    """Which functions reference each recovered string (via lea/mov of its address)."""
    refs = refs or build_xrefs(a)
    out = {}
    for s in strings:
        users = sorted({(fn, addr) for addr, kind, fn in refs.get(s.addr, []) if kind in ("lea", "data")})
        if users:
            out[s.addr] = users
    return out
