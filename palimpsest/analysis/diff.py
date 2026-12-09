"""Binary diffing: match functions between two builds by name, by structural hash, and by call-graph neighbourhood.

A function's *fingerprint* is the sequence of mnemonics per basic block in reverse post-order, with addresses and immediates
discarded, so it survives relocation and recompilation at the same optimisation level. A weaker *shape* hash (block and edge
counts, call count, set of imported callee names) is used to pair functions that changed slightly.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from .functions import Analysis, Function


def fingerprint(f: Function) -> str:
    h = hashlib.sha1()
    for a in f.reverse_postorder() if f.blocks else []:
        blk = f.blocks[a]
        h.update(b"|")
        for ins in blk.insns:
            h.update(ins.mnemonic.encode() + b";")
    return h.hexdigest()


def shape(f: Function) -> Tuple:
    callees = tuple(sorted(k.split(":", 1)[1] for _, _, k in f.calls if ":" in k))
    return (len(f.blocks), f.edge_count, len(f.calls), callees)


@dataclass
class Match:
    a: Function
    b: Function
    how: str
    similarity: float


@dataclass
class DiffResult:
    identical: List[Match] = field(default_factory=list)
    changed: List[Match] = field(default_factory=list)
    only_a: List[Function] = field(default_factory=list)
    only_b: List[Function] = field(default_factory=list)


def similarity(a: Function, b: Function) -> float:
    """Jaccard similarity over block-level mnemonic shingles."""
    def grams(f):
        out = set()
        for blk in f.blocks.values():
            ms = [i.mnemonic for i in blk.insns]
            out.update(tuple(ms[i:i + 3]) for i in range(max(len(ms) - 2, 1)))
        return out
    ga, gb = grams(a), grams(b)
    if not ga and not gb:
        return 1.0
    return len(ga & gb) / len(ga | gb)


def diff(A: Analysis, B: Analysis) -> DiffResult:
    fa = [f for f in A.functions.values() if not f.imported and f.blocks]
    fb = [f for f in B.functions.values() if not f.imported and f.blocks]
    res = DiffResult()
    used_a, used_b = set(), set()
    by_name_b = {f.name: f for f in fb if not f.name.startswith("sub_")}
    for f in fa:
        g = by_name_b.get(f.name)
        if g is not None and g.start not in used_b:
            used_a.add(f.start); used_b.add(g.start)
            same = fingerprint(f) == fingerprint(g)
            (res.identical if same else res.changed).append(Match(f, g, "name", 1.0 if same else similarity(f, g)))
    fp_b: Dict[str, List[Function]] = {}
    for g in fb:
        if g.start not in used_b:
            fp_b.setdefault(fingerprint(g), []).append(g)
    for f in fa:
        if f.start in used_a:
            continue
        cands = fp_b.get(fingerprint(f))
        if cands:
            g = cands.pop(0)
            used_a.add(f.start); used_b.add(g.start)
            res.identical.append(Match(f, g, "fingerprint", 1.0))
    rest_b = [g for g in fb if g.start not in used_b]
    for f in fa:
        if f.start in used_a:
            continue
        best, score = None, 0.0
        for g in rest_b:
            if g.start in used_b:
                continue
            if shape(f)[3] != shape(g)[3] and abs(len(f.blocks) - len(g.blocks)) > max(2, len(f.blocks) // 2):
                continue
            s = similarity(f, g)
            if s > score:
                best, score = g, s
        if best is not None and score >= 0.55:
            used_a.add(f.start); used_b.add(best.start)
            res.changed.append(Match(f, best, "similarity", score))
    res.only_a = [f for f in fa if f.start not in used_a]
    res.only_b = [g for g in fb if g.start not in used_b]
    return res
