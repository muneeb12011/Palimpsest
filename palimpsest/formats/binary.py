"""Format-independent view of an executable: what the analyses need and nothing more."""

from __future__ import annotations

import bisect
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


class FormatError(Exception):
    """The file is not a well-formed instance of the format it claims to be."""


@dataclass
class Section:
    name: str
    addr: int          # virtual address (0 when the section is not loaded)
    offset: int        # file offset
    size: int
    flags: int = 0
    kind: str = ""     # progbits | nobits | symtab | strtab | ... (format specific)
    readable: bool = True
    writable: bool = False
    executable: bool = False

    @property
    def end(self) -> int:
        return self.addr + self.size

    @property
    def loaded(self) -> bool:
        return self.addr != 0 and self.kind != "nobits-file"

    @property
    def perms(self) -> str:
        return ("r" if self.readable else "-") + ("w" if self.writable else "-") + ("x" if self.executable else "-")


@dataclass
class Segment:
    kind: str
    vaddr: int
    offset: int
    filesz: int
    memsz: int
    readable: bool
    writable: bool
    executable: bool

    @property
    def perms(self) -> str:
        return ("r" if self.readable else "-") + ("w" if self.writable else "-") + ("x" if self.executable else "-")


@dataclass
class Symbol:
    name: str
    addr: int
    size: int = 0
    kind: str = "notype"        # func | object | notype | section | file | tls
    bind: str = "global"        # local | global | weak
    section: str = ""
    imported: bool = False      # undefined here, provided by another module
    source: str = "symtab"      # symtab | dynsym | plt | export | eh_frame | heuristic


@dataclass
class Import:
    name: str
    library: str = ""           # DLL name on PE, "" on ELF (symbols are not bound to a library)
    slot: int = 0               # address of the GOT/IAT slot the loader fills
    stub: int = 0               # address of the PLT stub that jumps through that slot (ELF)
    ordinal: Optional[int] = None


@dataclass
class Export:
    name: str
    addr: int
    ordinal: Optional[int] = None
    forwarder: str = ""


@dataclass
class Binary:
    path: str
    data: bytes
    format: str                                 # "ELF" | "PE"
    bits: int = 64
    machine: str = "x86-64"
    kind: str = "executable"                    # executable | shared object | relocatable | core
    entry: int = 0
    image_base: int = 0
    sections: List[Section] = field(default_factory=list)
    segments: List[Segment] = field(default_factory=list)
    symbols: List[Symbol] = field(default_factory=list)
    imports: List[Import] = field(default_factory=list)
    exports: List[Export] = field(default_factory=list)
    libraries: List[str] = field(default_factory=list)
    function_hints: List[Tuple[int, int, str]] = field(default_factory=list)   # (start, size, source) from unwind tables
    security: Dict[str, object] = field(default_factory=dict)
    info: Dict[str, object] = field(default_factory=dict)                       # format specific extras
    warnings: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self._map: Optional[List[Tuple[int, int, int, int]]] = None
        self._sym_by_addr: Optional[Dict[int, Symbol]] = None
        self._sorted_syms: Optional[List[Symbol]] = None
        self._sorted_keys: Optional[List[int]] = None

    # ---- address space -----------------------------------------------------------------------------------------
    def _build_map(self) -> List[Tuple[int, int, int, int]]:
        """(va_start, va_end, file_offset, file_bytes_available) for everything the loader maps."""
        out = []
        if self.segments:
            for s in self.segments:
                if s.kind == "LOAD" and s.memsz:
                    out.append((s.vaddr, s.vaddr + s.memsz, s.offset, s.filesz))
        else:
            for sec in self.sections:
                if sec.addr and sec.size and sec.kind != "nobits":
                    out.append((sec.addr, sec.addr + sec.size, sec.offset, sec.size))
        out.sort()
        return out

    def read(self, addr: int, n: int) -> bytes:
        """Bytes at a virtual address as the loader would lay them out (zero-filled past the file part of a segment)."""
        if self._map is None:
            self._map = self._build_map()
        out = bytearray()
        while n > 0:
            for lo, hi, off, avail in self._map:
                if lo <= addr < hi:
                    take = min(n, hi - addr)
                    rel = addr - lo
                    real = max(0, min(take, avail - rel))
                    if real:
                        out += self.data[off + rel: off + rel + real]
                    out += b"\x00" * (take - real)
                    addr += take
                    n -= take
                    break
            else:
                break
        return bytes(out)

    def is_mapped(self, addr: int) -> bool:
        if self._map is None:
            self._map = self._build_map()
        return any(lo <= addr < hi for lo, hi, _, _ in self._map)

    def va_to_offset(self, addr: int) -> Optional[int]:
        if self._map is None:
            self._map = self._build_map()
        for lo, hi, off, avail in self._map:
            if lo <= addr < hi and addr - lo < avail:
                return off + addr - lo
        return None

    def section_at(self, addr: int) -> Optional[Section]:
        for s in self.sections:
            if s.addr and s.addr <= addr < s.addr + s.size:
                return s
        return None

    def is_code(self, addr: int) -> bool:
        s = self.section_at(addr)
        if s is not None:
            return s.executable
        return any(g.executable and g.vaddr <= addr < g.vaddr + g.memsz for g in self.segments)

    def code_sections(self) -> List[Section]:
        return [s for s in self.sections if s.executable and s.addr and s.size and s.kind != "nobits"]

    def section(self, name: str) -> Optional[Section]:
        for s in self.sections:
            if s.name == name:
                return s
        return None

    def section_bytes(self, sec: Section) -> bytes:
        return self.data[sec.offset: sec.offset + sec.size] if sec.kind != "nobits" else b""

    # ---- symbols -------------------------------------------------------------------------------------------------
    def _index_symbols(self) -> None:
        by_addr: Dict[int, Symbol] = {}
        rank = {"symtab": 0, "export": 1, "dynsym": 2, "plt": 3, "eh_frame": 9, "heuristic": 9}
        for s in sorted((x for x in self.symbols if x.addr and not x.imported and x.kind in ("func", "object", "notype")),
                        key=lambda x: (rank.get(x.source, 5), x.bind != "global")):
            by_addr.setdefault(s.addr, s)
        self._sym_by_addr = by_addr
        self._sorted_syms = sorted(by_addr.values(), key=lambda x: x.addr)
        self._sorted_keys = [s.addr for s in self._sorted_syms]

    def symbol_at(self, addr: int) -> Optional[Symbol]:
        if self._sym_by_addr is None:
            self._index_symbols()
        return self._sym_by_addr.get(addr)

    def nearest_symbol(self, addr: int) -> Optional[Tuple[Symbol, int]]:
        """(symbol, offset) of the closest function or object symbol at or below `addr` within its size."""
        if self._sym_by_addr is None:
            self._index_symbols()
        i = bisect.bisect_right(self._sorted_keys, addr) - 1
        while i >= 0:
            s = self._sorted_syms[i]
            if s.kind in ("func", "notype") and (s.size == 0 or addr < s.addr + max(s.size, 1)):
                return s, addr - s.addr
            if addr - s.addr > 0x10000:
                break
            i -= 1
        return None

    def label(self, addr: int) -> Optional[str]:
        """'name' or 'name+0x10' for use in disassembly output."""
        sym = self.symbol_at(addr)
        if sym:
            return sym.name
        near = self.nearest_symbol(addr)
        if near:
            return f"{near[0].name}+0x{near[1]:x}"
        return None

    def invalidate_symbols(self) -> None:
        self._sym_by_addr = None
        self._sorted_syms = None
        self._sorted_keys = None
