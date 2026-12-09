"""Entropy profiling and packer detection."""
from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass, field
from typing import List, Tuple

from ..formats.binary import Binary


def shannon(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def profile(data: bytes, window: int = 256) -> List[Tuple[int, float]]:
    return [(i, shannon(data[i:i + window])) for i in range(0, max(len(data) - window + 1, 1), window)]


PACKER_SECTIONS = {
    "UPX0": "UPX", "UPX1": "UPX", "UPX2": "UPX", ".upx": "UPX", ".aspack": "ASPack", ".adata": "ASPack",
    ".themida": "Themida", ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".petite": "Petite", ".nsp0": "NsPack",
    ".nsp1": "NsPack", ".mpress1": "MPRESS", ".mpress2": "MPRESS", "pec1": "PECompact", "PEC2": "PECompact",
    ".enigma1": "Enigma", ".yp": "Y0da", ".MaskPE": "MaskPE", ".packed": "generic",
}


@dataclass
class Finding:
    packer: str
    confidence: str      # high | medium | low
    evidence: List[str] = field(default_factory=list)


def detect_packers(b: Binary) -> Tuple[List[Finding], List[dict]]:
    findings: List[Finding] = []
    rows = []
    high_exec = []
    for s in b.sections:
        if not s.size or s.kind == "nobits":
            continue
        data = b.section_bytes(s)
        e = shannon(data)
        rows.append({"name": s.name, "size": s.size, "entropy": round(e, 3), "perms": s.perms})
        if s.executable and e > 7.0 and s.size > 512:
            high_exec.append((s.name, e))
        if s.name in PACKER_SECTIONS:
            findings.append(Finding(PACKER_SECTIONS[s.name], "high", [f"section name {s.name!r}"]))
    data = b.data
    if b"UPX!" in data[:0x2000] or data.count(b"UPX!") >= 2 or b"$Id: UPX" in data:
        findings.append(Finding("UPX", "high", ["UPX! marker / banner present"]))
    if high_exec:
        findings.append(Finding("unknown packer or encrypted code", "medium",
                                [f"executable section {n} has entropy {e:.2f} (>7.0)" for n, e in high_exec]))
    # structural hints
    wx = [s.name for s in b.sections if s.writable and s.executable]
    if wx:
        findings.append(Finding("self-modifying layout", "low", [f"section(s) both writable and executable: {', '.join(wx)}"]))
    if b.format == "ELF" and not b.sections and b.segments:
        findings.append(Finding("stripped section table", "low", ["no section headers (common after packing, e.g. UPX or sstrip)"]))
    if b.format == "ELF" and b.imports == [] and b.kind == "executable" and not b.info.get("static", False):
        findings.append(Finding("no imports", "low", ["dynamic executable without any imported symbols"]))
    if b.format == "PE" and len(b.imports) < 6 and any(i.name in ("LoadLibraryA", "GetProcAddress", "LoadLibraryW") for i in b.imports):
        findings.append(Finding("import-resolving stub", "medium", ["only LoadLibrary/GetProcAddress-style imports (typical packer stub)"]))
    return findings, rows
