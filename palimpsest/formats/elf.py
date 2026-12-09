"""ELF64 / ELF32 parser written from the System V gABI and the x86-64 psABI (no pyelftools, no readelf).

Beyond the headers it recovers what a reverse engineer actually needs from an executable:
  * symbols (static and dynamic), imports with their PLT stubs and GOT slots (stubs are decoded, not guessed)
  * function boundaries from .eh_frame, which survive stripping
  * the security posture (PIE, NX, RELRO, stack canary, FORTIFY, CET) and the build identity
"""

from __future__ import annotations

import struct
from typing import Dict, List, Optional, Tuple

from ..x86 import decode
from .binary import Binary, Export, FormatError, Import, Section, Segment, Symbol

ET = {0: "none", 1: "relocatable", 2: "executable", 3: "shared object", 4: "core"}
EM = {3: "x86", 62: "x86-64", 40: "ARM", 183: "AArch64", 8: "MIPS", 243: "RISC-V", 20: "PowerPC", 21: "PowerPC64"}
PT = {0: "NULL", 1: "LOAD", 2: "DYNAMIC", 3: "INTERP", 4: "NOTE", 5: "SHLIB", 6: "PHDR", 7: "TLS",
      0x6474E550: "GNU_EH_FRAME", 0x6474E551: "GNU_STACK", 0x6474E552: "GNU_RELRO", 0x6474E553: "GNU_PROPERTY"}
SHT = {0: "null", 1: "progbits", 2: "symtab", 3: "strtab", 4: "rela", 5: "hash", 6: "dynamic", 7: "note", 8: "nobits",
       9: "rel", 10: "shlib", 11: "dynsym", 14: "init_array", 15: "fini_array", 16: "preinit_array", 17: "group",
       0x6FFFFFF6: "gnu_hash", 0x6FFFFFFD: "gnu_verdef", 0x6FFFFFFE: "gnu_verneed", 0x6FFFFFFF: "gnu_versym"}
STT = {0: "notype", 1: "object", 2: "func", 3: "section", 4: "file", 5: "common", 6: "tls", 10: "func"}  # 10 = GNU ifunc
STB = {0: "local", 1: "global", 2: "weak"}
DT_NEEDED, DT_SONAME, DT_RPATH, DT_RUNPATH, DT_FLAGS, DT_FLAGS_1, DT_BIND_NOW = 1, 14, 15, 29, 30, 0x6FFFFFFB, 24
DT_STRTAB, DT_SYMTAB, DT_INIT, DT_FINI, DT_INIT_ARRAY, DT_INIT_ARRAYSZ = 5, 6, 12, 13, 25, 27
R_JUMP_SLOT, R_GLOB_DAT, R_64, R_IRELATIVE = 7, 6, 1, 37
SHF_WRITE, SHF_ALLOC, SHF_EXECINSTR = 1, 2, 4

# DW_EH_PE pointer encodings used by .eh_frame
PE_OMIT, PE_PCREL, PE_DATAREL = 0xFF, 0x10, 0x30


def _cstr(buf: bytes, off: int) -> str:
    if off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\x00", off)
    return buf[off: end if end >= 0 else len(buf)].decode("utf-8", "replace")


def _uleb(buf: bytes, p: int) -> Tuple[int, int]:
    r = s = 0
    while True:
        b = buf[p]
        p += 1
        r |= (b & 0x7F) << s
        if not b & 0x80:
            return r, p
        s += 7


def _sleb(buf: bytes, p: int) -> Tuple[int, int]:
    r = s = 0
    while True:
        b = buf[p]
        p += 1
        r |= (b & 0x7F) << s
        s += 7
        if not b & 0x80:
            if b & 0x40:
                r -= 1 << s
            return r, p


def is_elf(data: bytes) -> bool:
    return data[:4] == b"\x7fELF"


def parse_elf(path: str, data: bytes) -> Binary:
    if len(data) < 64 or not is_elf(data):
        raise FormatError("not an ELF file")
    cls, endian = data[4], data[5]
    if cls not in (1, 2):
        raise FormatError(f"unknown ELF class {cls}")
    if endian != 1:
        raise FormatError("big-endian ELF is not supported")
    is64 = cls == 2
    if is64:
        (etype, machine, _ver, entry, phoff, shoff, _flags, _ehsize, phentsize, phnum, shentsize, shnum, shstrndx) = \
            struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
    else:
        (etype, machine, _ver, entry, phoff, shoff, _flags, _ehsize, phentsize, phnum, shentsize, shnum, shstrndx) = \
            struct.unpack_from("<HHIIIIIHHHHHH", data, 16)
    b = Binary(path=path, data=data, format="ELF", bits=64 if is64 else 32, machine=EM.get(machine, f"machine {machine}"),
               kind=ET.get(etype, f"type {etype}"), entry=entry)
    if machine not in (62, 3):
        b.warnings.append(f"machine {b.machine}: the loader works, but the x86 decoder only understands x86/x86-64")

    # ---- program headers ---------------------------------------------------------------------------------------
    phsz = 56 if is64 else 32
    if phoff and phnum:
        if phoff + phnum * phsz > len(data):
            raise FormatError("program header table runs past the end of the file")
        for i in range(phnum):
            o = phoff + i * phsz
            if is64:
                p_type, p_flags, p_off, p_va, _pa, p_filesz, p_memsz, _al = struct.unpack_from("<IIQQQQQQ", data, o)
            else:
                p_type, p_off, p_va, _pa, p_filesz, p_memsz, p_flags, _al = struct.unpack_from("<IIIIIIII", data, o)
            b.segments.append(Segment(PT.get(p_type, f"0x{p_type:x}"), p_va, p_off, p_filesz, p_memsz,
                                      bool(p_flags & 4), bool(p_flags & 2), bool(p_flags & 1)))
    loads = [s for s in b.segments if s.kind == "LOAD"]
    b.image_base = min((s.vaddr for s in loads), default=0)

    # ---- section headers ---------------------------------------------------------------------------------------
    raw_sections: List[tuple] = []
    shsz = 64 if is64 else 40
    if shoff and shnum:
        if shoff + shnum * shsz > len(data):
            b.warnings.append("section header table runs past the end of the file (truncated or tampered)")
            shnum = max(0, (len(data) - shoff) // shsz)
        for i in range(shnum):
            o = shoff + i * shsz
            if is64:
                raw_sections.append(struct.unpack_from("<IIQQQQIIQQ", data, o))
            else:
                raw_sections.append(struct.unpack_from("<IIIIIIIIII", data, o))
    names_blob = b""
    if raw_sections and shstrndx < len(raw_sections):
        so, ss = raw_sections[shstrndx][4], raw_sections[shstrndx][5]
        names_blob = data[so: so + ss]
    for (name, typ, flags, addr, off, size, link, info, _al, entsize) in raw_sections:
        kind = SHT.get(typ, f"0x{typ:x}")
        b.sections.append(Section(_cstr(names_blob, name), addr if flags & SHF_ALLOC else 0, off, size, flags, kind,
                                  True, bool(flags & SHF_WRITE), bool(flags & SHF_EXECINSTR)))
    b.info["section_links"] = [(r[6], r[7], r[9]) for r in raw_sections]
    b.info["section_types"] = [r[1] for r in raw_sections]
    for s in b.sections:
        if s.kind != "nobits" and s.offset + s.size > len(data) and s.size:
            b.warnings.append(f"section {s.name or '?'} extends past the end of the file")
            break

    _read_symbols(b, raw_sections, is64)
    _read_dynamic(b, raw_sections, is64)
    _read_relocs_and_plt(b, raw_sections, is64)
    _read_eh_frame(b, is64)
    _read_notes(b)
    _security(b)
    _comment(b)
    b.invalidate_symbols()
    return b


# ------------------------------------------------------------------------------------------------------------------
def _read_symbols(b: Binary, raw: List[tuple], is64: bool) -> None:
    data = b.data
    for idx, r in enumerate(raw):
        typ = r[1]
        if typ not in (2, 11):                    # SHT_SYMTAB, SHT_DYNSYM
            continue
        _, _, _, _, off, size, link, _, _, entsize = r
        ent = entsize or (24 if is64 else 16)
        if link >= len(raw):
            continue
        stroff, strsz = raw[link][4], raw[link][5]
        strtab = data[stroff: stroff + strsz]
        source = "symtab" if typ == 2 else "dynsym"
        for i in range(size // ent):
            o = off + i * ent
            if o + ent > len(data):
                break
            if is64:
                name, info, _other, shndx, value, sz = struct.unpack_from("<IBBHQQ", data, o)
            else:
                name, value, sz, info, _other, shndx = struct.unpack_from("<IIIBBH", data, o)
            if i == 0:
                continue
            nm = _cstr(strtab, name)
            kind = STT.get(info & 0xF, "notype")
            if kind in ("section", "file") or (not nm):
                continue
            sec = b.sections[shndx].name if 0 < shndx < len(b.sections) else ""
            undefined = shndx == 0
            b.symbols.append(Symbol(nm, value, sz, kind, STB.get(info >> 4, "global"), sec, imported=undefined and not value,
                                    source=source))
            if source == "dynsym" and not undefined and kind in ("func", "object") and (info >> 4) in (1, 2):
                b.exports.append(Export(nm, value))


def _read_dynamic(b: Binary, raw: List[tuple], is64: bool) -> None:
    dyn = next((r for r in raw if r[1] == 6), None)
    if dyn is None:
        return
    _, _, _, _, off, size, link, _, _, _ = dyn
    if link >= len(raw):
        return
    strtab = b.data[raw[link][4]: raw[link][4] + raw[link][5]]
    ent = 16 if is64 else 8
    fmt = "<qQ" if is64 else "<iI"
    flags = flags1 = 0
    bind_now = False
    for i in range(size // ent):
        tag, val = struct.unpack_from(fmt, b.data, off + i * ent)
        if tag == 0:
            break
        if tag == DT_NEEDED:
            b.libraries.append(_cstr(strtab, val))
        elif tag == DT_SONAME:
            b.info["soname"] = _cstr(strtab, val)
        elif tag in (DT_RPATH, DT_RUNPATH):
            b.info["runpath" if tag == DT_RUNPATH else "rpath"] = _cstr(strtab, val)
        elif tag == DT_FLAGS:
            flags = val
        elif tag == DT_FLAGS_1:
            flags1 = val
        elif tag == DT_BIND_NOW:
            bind_now = True
        elif tag == DT_INIT:
            b.info["init"] = val
        elif tag == DT_FINI:
            b.info["fini"] = val
    b.info["dt_flags"] = flags
    b.info["dt_flags_1"] = flags1
    b.info["bind_now"] = bind_now or bool(flags & 8) or bool(flags1 & 1)
    b.info["pie_flag"] = bool(flags1 & 0x08000000)
    interp = next((s for s in b.segments if s.kind == "INTERP"), None)
    if interp:
        b.info["interpreter"] = _cstr(b.data, interp.offset)


def _read_relocs_and_plt(b: Binary, raw: List[tuple], is64: bool) -> None:
    """Imports: pair every JUMP_SLOT / GLOB_DAT relocation with the symbol it binds, then find the PLT stub for each slot."""
    data = b.data
    dynsyms = [s for s in b.symbols if s.source == "dynsym"]
    # symbol index -> Symbol, in table order (index 0 was skipped, so shift by one)
    by_index = {i + 1: s for i, s in enumerate(dynsyms)}
    # dynsym entries skipped as unnamed would break the index mapping, so rebuild it from the table itself
    table = next((r for r in raw if r[1] == 11), None)
    names: Dict[int, str] = {}
    if table is not None:
        _, _, _, _, off, size, link, _, _, entsize = table
        ent = entsize or (24 if is64 else 16)
        stroff, strsz = raw[link][4], raw[link][5]
        strtab = data[stroff: stroff + strsz]
        for i in range(1, size // ent):
            nm = struct.unpack_from("<I", data, off + i * ent)[0]
            names[i] = _cstr(strtab, nm)
    slots: Dict[int, Import] = {}
    relents: List[Tuple[int, int, int, int]] = []
    for r in raw:
        if r[1] not in (4, 9):                    # RELA / REL
            continue
        _, _, _, _, off, size, _link, _info, _, entsize = r
        ent = entsize or (24 if is64 else 8)
        for i in range(size // ent):
            o = off + i * ent
            if o + ent > len(data):
                break
            if is64 and ent >= 24:
                r_off, r_info, addend = struct.unpack_from("<QQq", data, o)
                relents.append((r_off, r_info >> 32, r_info & 0xFFFFFFFF, addend))
            elif not is64:
                r_off, r_info = struct.unpack_from("<II", data, o)
                relents.append((r_off, r_info >> 8, r_info & 0xFF, 0))
    for r_off, symidx, rtype, addend in relents:
        if rtype in (R_JUMP_SLOT, R_GLOB_DAT, 6, 7) and symidx in names and names[symidx]:
            slots[r_off] = Import(names[symidx], slot=r_off)
        elif rtype == R_IRELATIVE:
            slots[r_off] = Import(f"ifunc_{addend:x}", slot=r_off)
    b.info["relocation_count"] = len(relents)

    # decode PLT stubs: each 16-byte stub contains `jmp [rip+disp]` naming its GOT slot
    for sec in b.sections:
        if sec.name not in (".plt", ".plt.sec", ".plt.got", ".plt.bnd") or not sec.size:
            continue
        stub_size = 8 if sec.name == ".plt.got" and sec.size % 16 else 16
        if sec.name == ".plt.got":
            stub_size = 16 if sec.size % 16 == 0 else 8
        blob = data[sec.offset: sec.offset + sec.size]
        for start in range(0, len(blob) - stub_size + 1, stub_size):
            pos = start
            end = start + stub_size
            while pos < end:
                ins = decode(blob, pos, sec.addr + pos)
                if ins.bad:
                    break
                tgt = ins.mem_target
                if ins.mnemonic == "jmp" and tgt is not None and tgt in slots:
                    slots[tgt].stub = sec.addr + start
                    break
                pos += ins.size
    for imp in slots.values():
        b.imports.append(imp)
        if imp.stub:
            b.symbols.append(Symbol(imp.name + "@plt", imp.stub, 16, "func", "global", ".plt", source="plt"))
    # undefined dynamic symbols that never got a slot still count as imports (e.g. data imports)
    have = {i.name for i in b.imports}
    for s in dynsyms:
        if s.imported and s.name not in have:
            b.imports.append(Import(s.name))
            have.add(s.name)
    del by_index


def _read_eh_frame(b: Binary, is64: bool) -> None:
    """Function ranges from .eh_frame. Every function the compiler gave unwind info has one, stripped or not."""
    sec = b.section(".eh_frame")
    if sec is None or not sec.size or sec.kind == "nobits":
        return
    buf = b.data[sec.offset: sec.offset + sec.size]
    cies: Dict[int, Tuple[int, bool]] = {}      # offset -> (fde pointer encoding, has augmentation data)
    pos = 0
    n = len(buf)
    found = 0
    while pos + 4 <= n:
        length = struct.unpack_from("<I", buf, pos)[0]
        if length == 0:
            break
        hdr = 4
        if length == 0xFFFFFFFF:
            if pos + 12 > n:
                break
            length = struct.unpack_from("<Q", buf, pos + 4)[0]
            hdr = 12
        body = pos + hdr
        end = body + length
        if end > n:
            b.warnings.append(".eh_frame is truncated")
            break
        cie_id = struct.unpack_from("<I", buf, body)[0]
        try:
            if cie_id == 0:                                    # CIE
                p = body + 4
                version = buf[p]
                p += 1
                aug_end = buf.index(b"\x00", p)
                aug = buf[p:aug_end].decode("latin-1")
                p = aug_end + 1
                if version == 4:
                    p += 2
                _, p = _uleb(buf, p)
                _, p = _sleb(buf, p)
                _, p = _uleb(buf, p) if version != 1 else (buf[p], p + 1)
                enc = 0
                if aug.startswith("z"):
                    alen, p = _uleb(buf, p)
                    q = p
                    for ch in aug[1:]:
                        if ch == "R":
                            enc = buf[q]
                            q += 1
                        elif ch == "P":
                            penc = buf[q]
                            q += 1
                            q += _enc_size(penc)
                        elif ch == "L":
                            q += 1
                        elif ch == "S" or ch == "B":
                            pass
                    p += alen
                cies[pos] = (enc, aug.startswith("z"))
            else:                                              # FDE: cie_id is the distance back to its CIE
                cie_pos = body - cie_id
                enc, has_z = cies.get(cie_pos, (0x1B, True))
                p = body + 4
                start, p = _read_encoded(buf, p, enc, sec.addr)
                rng, p = _read_encoded(buf, p, enc & 0x0F, 0)
                if start and rng and b.is_mapped(start):
                    b.function_hints.append((start, rng, "eh_frame"))
                    found += 1
        except (IndexError, ValueError, struct.error):
            b.warnings.append(f".eh_frame: unreadable record at 0x{sec.addr + pos:x}")
        pos = end
    b.function_hints.sort()
    b.info["eh_frame_functions"] = found


def _enc_size(enc: int) -> int:
    return {0x00: 8, 0x02: 2, 0x03: 4, 0x04: 8, 0x0A: 2, 0x0B: 4, 0x0C: 8}.get(enc & 0x0F, 4)


def _read_encoded(buf: bytes, p: int, enc: int, section_addr: int) -> Tuple[int, int]:
    fmt = enc & 0x0F
    at = section_addr + p
    if fmt == 0x00:
        v, p2 = struct.unpack_from("<Q", buf, p)[0], p + 8
    elif fmt == 0x01:
        v, p2 = _uleb(buf, p)
    elif fmt == 0x02:
        v, p2 = struct.unpack_from("<H", buf, p)[0], p + 2
    elif fmt == 0x03:
        v, p2 = struct.unpack_from("<I", buf, p)[0], p + 4
    elif fmt == 0x04:
        v, p2 = struct.unpack_from("<Q", buf, p)[0], p + 8
    elif fmt == 0x09:
        v, p2 = _sleb(buf, p)
    elif fmt == 0x0A:
        v, p2 = struct.unpack_from("<h", buf, p)[0], p + 2
    elif fmt == 0x0B:
        v, p2 = struct.unpack_from("<i", buf, p)[0], p + 4
    elif fmt == 0x0C:
        v, p2 = struct.unpack_from("<q", buf, p)[0], p + 8
    else:
        raise ValueError("unsupported DW_EH_PE format")
    if enc & 0x70 == PE_PCREL:
        v += at
    return v & 0xFFFFFFFFFFFFFFFF, p2


def _read_notes(b: Binary) -> None:
    for sec in b.sections:
        if sec.kind != "note" or not sec.size:
            continue
        buf = b.data[sec.offset: sec.offset + sec.size]
        p = 0
        while p + 12 <= len(buf):
            namesz, descsz, ntype = struct.unpack_from("<III", buf, p)
            p += 12
            name = buf[p: p + namesz].rstrip(b"\x00").decode("latin-1")
            p += (namesz + 3) & ~3
            desc = buf[p: p + descsz]
            p += (descsz + 3) & ~3
            if name == "GNU" and ntype == 3:
                b.info["build_id"] = desc.hex()
            elif name == "GNU" and ntype == 1 and len(desc) >= 16:
                os_id, major, minor, patch = struct.unpack_from("<IIII", desc)
                b.info["abi_tag"] = f"{['Linux', 'Hurd', 'Solaris', 'FreeBSD'][os_id] if os_id < 4 else os_id} >= {major}.{minor}.{patch}"
            elif name == "GNU" and ntype == 5:             # GNU_PROPERTY_TYPE_0: x86 feature bits (CET)
                q = 0
                while q + 8 <= len(desc):
                    pr_type, pr_size = struct.unpack_from("<II", desc, q)
                    q += 8
                    if pr_type == 0xC0000002 and pr_size >= 4:
                        bits = struct.unpack_from("<I", desc, q)[0]
                        b.info["cet_ibt"] = bool(bits & 1)
                        b.info["cet_shstk"] = bool(bits & 2)
                    q += (pr_size + 7) & ~7
            elif name == "Go" or "go.buildid" in sec.name:
                b.info["go_buildid"] = desc.decode("latin-1")[:80]


def _security(b: Binary) -> None:
    stack = next((s for s in b.segments if s.kind == "GNU_STACK"), None)
    relro = any(s.kind == "GNU_RELRO" for s in b.segments)
    imported = {i.name for i in b.imports} | {s.name for s in b.symbols if s.imported}
    all_names = {s.name for s in b.symbols}
    pie = b.kind == "shared object" and (b.info.get("pie_flag") or b.info.get("interpreter") is not None)
    sec = b.security
    sec["pie"] = bool(pie)
    sec["nx"] = bool(stack is not None and not stack.executable)
    if stack is None:
        sec["nx"] = None            # no GNU_STACK: the kernel default is executable stack on x86
    sec["relro"] = "full" if relro and b.info.get("bind_now") else "partial" if relro else "none"
    sec["canary"] = bool("__stack_chk_fail" in imported or "__stack_chk_fail" in all_names or "__stack_chk_guard" in imported)
    sec["fortify"] = sorted(n for n in imported if n.endswith("_chk") and n.startswith("__"))
    sec["cet_ibt"] = b.info.get("cet_ibt")
    sec["cet_shstk"] = b.info.get("cet_shstk")
    sec["rwx_segments"] = [f"0x{s.vaddr:x}" for s in b.segments if s.kind == "LOAD" and s.readable and s.writable and s.executable]
    sec["stripped"] = not any(s.source == "symtab" for s in b.symbols)
    sec["runpath"] = b.info.get("runpath") or b.info.get("rpath")
    sec["static"] = not b.libraries and not b.info.get("interpreter") and b.kind == "executable"


def _comment(b: Binary) -> None:
    sec = b.section(".comment")
    if sec is not None and sec.size:
        parts = [p.decode("latin-1") for p in b.data[sec.offset: sec.offset + sec.size].split(b"\x00") if p]
        seen = []
        for p in parts:
            if p not in seen:
                seen.append(p)
        b.info["compiler"] = seen
    names = " ".join(s.name for s in b.symbols[:4000])
    if "runtime.main" in names or b.section(".gopclntab") is not None or ".go.buildinfo" in {s.name for s in b.sections}:
        b.info["language"] = "Go"
    elif "rust_begin_unwind" in names or "_ZN4core" in names or "rust_eh_personality" in names:
        b.info["language"] = "Rust"
    elif "_ZNSt" in names or "__gxx_personality_v0" in names or "_Unwind_Resume" in names:
        b.info["language"] = "C++"
    else:
        b.info["language"] = "C"
