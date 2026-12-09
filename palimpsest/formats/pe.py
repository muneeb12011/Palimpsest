"""PE32 / PE32+ parser written from the Microsoft PE/COFF specification (no pefile).

Recovers: sections, imports (normal and delay-load, by name and ordinal), exports with forwarders, function starts from the
x64 exception directory (.pdata) and the Control Flow Guard table, TLS callbacks, CodeView/PDB identity, the Rich header
(which names the toolchain that built the binary), the load-config security features, the import hash, an overlay/signature
check and the PE checksum.
"""

from __future__ import annotations

import hashlib
import struct
from typing import Dict, List, Optional, Tuple

from .binary import Binary, Export, FormatError, Import, Section, Segment, Symbol

MACHINES = {0x14C: "x86", 0x8664: "x86-64", 0x1C0: "ARM", 0x1C4: "ARMv7", 0xAA64: "AArch64", 0x200: "IA-64", 0x5064: "RISC-V"}
SUBSYSTEMS = {1: "native", 2: "Windows GUI", 3: "Windows console", 5: "OS/2 console", 7: "POSIX console", 9: "Windows CE",
              10: "EFI application", 11: "EFI boot driver", 12: "EFI runtime driver", 14: "Xbox", 16: "Windows boot application"}
SCN_CODE, SCN_INIT, SCN_UNINIT, SCN_EXEC, SCN_READ, SCN_WRITE, SCN_DISCARD = 0x20, 0x40, 0x80, 0x20000000, 0x40000000, 0x80000000, 0x2000000
DLLCHAR = {0x20: "high-entropy ASLR", 0x40: "dynamic base (ASLR)", 0x80: "force integrity", 0x100: "NX compatible", 0x200: "no isolation",
           0x400: "no SEH", 0x800: "no bind", 0x1000: "AppContainer", 0x2000: "WDM driver", 0x4000: "Control Flow Guard", 0x8000: "terminal server aware"}
DIRS = ["export", "import", "resource", "exception", "security", "basereloc", "debug", "architecture", "globalptr", "tls",
        "load_config", "bound_import", "iat", "delay_import", "clr", "reserved"]
RICH_PRODUCTS = {  # product id -> toolchain family (subset; build number follows)
    1: "Import", 4: "Linker (VS6)", 6: "Resource", 0x5D: "Linker", 0x5E: "Linker", 0x5F: "C++ compiler", 0x60: "C compiler",
    0x6D: "C compiler (VS2013+)", 0x6E: "C++ compiler", 0x83: "Assembler (MASM)", 0x91: "Linker (VS2015+)", 0x93: "C++ compiler (VS2015+)",
    0x94: "C compiler (VS2015+)", 0x95: "Assembler (VS2015+)", 0x9A: "Resource compiler", 0x9B: "Export", 0x9C: "Linker (VS2015+)",
    0xAB: "Linker (VS2017+)", 0xAC: "C compiler (VS2017+)", 0xAD: "C++ compiler (VS2017+)", 0xFF: "C++ compiler (VS2019+)",
}


class _Rd:
    def __init__(self, data: bytes) -> None:
        self.d = data

    def u8(self, o): return self.d[o]
    def u16(self, o): return struct.unpack_from("<H", self.d, o)[0]
    def u32(self, o): return struct.unpack_from("<I", self.d, o)[0]
    def u64(self, o): return struct.unpack_from("<Q", self.d, o)[0]

    def cstr(self, o: int) -> str:
        if o < 0 or o >= len(self.d):
            return ""
        e = self.d.find(b"\x00", o)
        return self.d[o: e if e >= 0 else len(self.d)].decode("latin-1")


def parse_pe(path: str, data: bytes) -> Binary:
    r = _Rd(data)
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise FormatError("missing MZ header")
    pe_off = r.u32(0x3C)
    if pe_off + 24 > len(data) or data[pe_off: pe_off + 4] != b"PE\0\0":
        raise FormatError("missing PE signature")
    machine, nsec, tstamp, symptr, nsyms, optsz, chars = struct.unpack_from("<HHIIIHH", data, pe_off + 4)
    opt = pe_off + 24
    magic = r.u16(opt)
    if magic == 0x20B:
        bits, ptr = 64, 8
    elif magic == 0x10B:
        bits, ptr = 32, 4
    else:
        raise FormatError(f"unknown optional header magic 0x{magic:x}")
    entry_rva = r.u32(opt + 16)
    image_base = r.u64(opt + 24) if bits == 64 else r.u32(opt + 28)
    dd = opt + (112 if bits == 64 else 96)
    sec_align, file_align = r.u32(opt + 32), r.u32(opt + 36)
    major_os, minor_os = r.u16(opt + 40), r.u16(opt + 42)
    size_image, size_headers, checksum = r.u32(opt + 56), r.u32(opt + 60), r.u32(opt + 64)
    subsystem, dllchars = r.u16(opt + 68), r.u16(opt + 70)
    ndirs = min(r.u32(opt + (108 if bits == 64 else 92)), 16)
    dirs: Dict[str, Tuple[int, int]] = {}
    for i in range(ndirs):
        rva, size = r.u32(dd + i * 8), r.u32(dd + i * 8 + 4)
        if rva or size:
            dirs[DIRS[i]] = (rva, size)

    b = Binary(path=path, data=data, format="PE", bits=bits, machine=MACHINES.get(machine, f"0x{machine:x}"),
               kind="shared object" if chars & 0x2000 else "executable", entry=image_base + entry_rva if entry_rva else 0,
               image_base=image_base)
    b.info.update({"timestamp": tstamp, "subsystem": SUBSYSTEMS.get(subsystem, str(subsystem)), "os_version": f"{major_os}.{minor_os}",
                   "linker": f"{r.u8(opt + 2)}.{r.u8(opt + 3)}", "section_alignment": sec_align, "file_alignment": file_align,
                   "image_size": size_image, "dll_characteristics": [v for k, v in DLLCHAR.items() if dllchars & k],
                   "file_characteristics": chars, "is_dll": bool(chars & 0x2000)})

    # ---- sections -------------------------------------------------------------------------------------------------------
    sh = opt + optsz
    if sh + nsec * 40 > len(data):
        raise FormatError("section table runs past end of file")
    raw_end = size_headers
    b.segments.append(Segment("LOAD", image_base, 0, min(size_headers, len(data)), size_headers, True, False, False))
    rva_map: List[Tuple[int, int, int, int]] = []     # (rva, vsize, rawptr, rawsize)
    for i in range(nsec):
        o = sh + i * 40
        name = data[o: o + 8].split(b"\x00")[0].decode("latin-1")
        vsize, rva, rawsz, rawptr = struct.unpack_from("<IIII", data, o + 8)
        flags = r.u32(o + 36)
        if name.startswith("/") and symptr:                          # COFF long name via string table
            try:
                name = r.cstr(symptr + nsyms * 18 + int(name[1:]))
            except ValueError:
                pass
        extent = vsize or rawsz
        has_raw = rawsz > 0 and rawptr > 0 and not flags & SCN_UNINIT
        size = min(extent, rawsz) if has_raw and extent > rawsz else extent
        sec = Section(name, image_base + rva, rawptr, size, flags, "progbits" if has_raw else "nobits",
                      bool(flags & SCN_READ), bool(flags & SCN_WRITE), bool(flags & (SCN_EXEC | SCN_CODE)) and bool(flags & SCN_EXEC))
        b.sections.append(sec)
        b.segments.append(Segment("LOAD", image_base + rva, rawptr, min(rawsz, extent) if has_raw else 0, extent,
                                  sec.readable, sec.writable, sec.executable))
        rva_map.append((rva, extent, rawptr, rawsz))
        if has_raw:
            raw_end = max(raw_end, rawptr + rawsz)
        if rawptr + rawsz > len(data) and has_raw:
            b.warnings.append(f"section {name} raw data runs {rawptr + rawsz - len(data)} bytes past end of file")

    def rva2off(rva: int) -> Optional[int]:
        if rva < size_headers:
            return rva if rva < len(data) else None
        for s_rva, vs, rp, rs in rva_map:
            if s_rva <= rva < s_rva + max(vs, rs):
                off = rp + rva - s_rva
                return off if rva - s_rva < rs and off < len(data) else None
        return None

    def cstr_rva(rva: int) -> str:
        o = rva2off(rva)
        return r.cstr(o) if o is not None else ""

    # ---- imports -------------------------------------------------------------------------------------------------------
    seen_imports = 0

    def read_thunks(int_rva: int, iat_rva: int, dll: str) -> None:
        nonlocal seen_imports
        o = rva2off(int_rva or iat_rva)
        if o is None:
            b.warnings.append(f"import lookup table of {dll} is not mapped")
            return
        i = 0
        while o + (i + 1) * ptr <= len(data) and i < 20000:
            v = int.from_bytes(data[o + i * ptr: o + (i + 1) * ptr], "little")
            if v == 0:
                break
            slot = image_base + iat_rva + i * ptr
            if v >> (ptr * 8 - 1):
                b.imports.append(Import(f"ord{v & 0xFFFF}", dll, slot, 0, v & 0xFFFF))
            else:
                no = rva2off(v & 0x7FFFFFFF)
                if no is not None:
                    b.imports.append(Import(r.cstr(no + 2), dll, slot, 0))
            i += 1
        seen_imports += i

    if "import" in dirs:
        o = rva2off(dirs["import"][0])
        n = 0
        while o is not None and o + 20 <= len(data) and n < 4096:
            oft, _, _, name_rva, ft = struct.unpack_from("<IIIII", data, o + n * 20)
            if not name_rva and not ft:
                break
            dll = cstr_rva(name_rva)
            if dll and dll not in b.libraries:
                b.libraries.append(dll)
            read_thunks(oft, ft, dll)
            n += 1
    if "delay_import" in dirs:
        o = rva2off(dirs["delay_import"][0])
        n = 0
        while o is not None and o + 32 <= len(data) and n < 1024:
            attrs, name_rva, _, iat, int_, *_ = struct.unpack_from("<IIIIIIII", data, o + n * 32)
            if not name_rva:
                break
            conv = (lambda v: v) if attrs & 1 else (lambda v: v - image_base if v else 0)
            dll = cstr_rva(conv(name_rva))
            if dll:
                b.info.setdefault("delay_libraries", []).append(dll)
                read_thunks(conv(int_), conv(iat), dll)
            n += 1

    # ---- exports ------------------------------------------------------------------------------------------------------
    if "export" in dirs:
        e_rva, e_size = dirs["export"]
        o = rva2off(e_rva)
        if o is not None and o + 40 <= len(data):
            name_rva, base, nfuncs, nnames, af, an, ao = struct.unpack_from("<IIIIIII", data, o + 12)
            b.info["dll_name"] = cstr_rva(name_rva)
            funcs = rva2off(af)
            names = rva2off(an)
            ords = rva2off(ao)
            by_ord: Dict[int, str] = {}
            if names is not None and ords is not None:
                for i in range(min(nnames, 65536)):
                    if names + i * 4 + 4 > len(data) or ords + i * 2 + 2 > len(data):
                        break
                    by_ord[r.u16(ords + i * 2)] = cstr_rva(r.u32(names + i * 4))
            for i in range(min(nfuncs, 65536)):
                if funcs is None or funcs + i * 4 + 4 > len(data):
                    break
                frva = r.u32(funcs + i * 4)
                if not frva:
                    continue
                nm = by_ord.get(i, f"ord{base + i}")
                if e_rva <= frva < e_rva + e_size:
                    b.exports.append(Export(nm, 0, base + i, cstr_rva(frva)))
                else:
                    b.exports.append(Export(nm, image_base + frva, base + i))
                    b.symbols.append(Symbol(nm, image_base + frva, 0, "func", "global", source="export"))

    # ---- function starts from unwind data and CFG -------------------------------------------------------------------
    if "exception" in dirs and machine == 0x8664:
        rva, size = dirs["exception"]
        o = rva2off(rva)
        if o is not None:
            count = min(size // 12, (len(data) - o) // 12)
            hints = 0
            for i in range(count):
                begin, end, unwind = struct.unpack_from("<III", data, o + i * 12)
                if not begin:
                    continue
                uo = rva2off(unwind & ~1)
                if uo is not None and (data[uo] >> 3) & 4:            # chained unwind info: a fragment of another function
                    continue
                b.function_hints.append((image_base + begin, max(end - begin, 0), "pdata"))
                hints += 1
            b.info["pdata_entries"] = count
    if "load_config" in dirs and bits == 64:
        o = rva2off(dirs["load_config"][0])
        lcsize = r.u32(o) if o is not None and o + 4 <= len(data) else 0
        if o is not None and lcsize >= 0x94 and o + 0x94 <= len(data):
            cookie = r.u64(o + 88)
            b.info["security_cookie"] = cookie
            gflags = r.u32(o + 144) if lcsize >= 148 else 0
            b.info["guard_flags"] = gflags
            tbl, cnt = r.u64(o + 128), r.u64(o + 136)
            stride = (gflags >> 28) & 0xF
            if tbl and cnt and cnt < 200000:
                to = rva2off(tbl - image_base)
                if to is not None:
                    n = 0
                    for i in range(cnt):
                        p = to + i * (4 + stride)
                        if p + 4 > len(data):
                            break
                        b.function_hints.append((image_base + r.u32(p), 0, "cfg"))
                        n += 1
                    b.info["cfg_targets"] = n

    # ---- TLS callbacks ------------------------------------------------------------------------------------------------
    if "tls" in dirs:
        o = rva2off(dirs["tls"][0])
        if o is not None and o + 6 * ptr <= len(data):
            cb = int.from_bytes(data[o + 3 * ptr: o + 4 * ptr], "little")
            cbs = []
            co = rva2off(cb - image_base) if cb else None
            while co is not None and co + ptr <= len(data) and len(cbs) < 64:
                v = int.from_bytes(data[co: co + ptr], "little")
                if not v:
                    break
                cbs.append(v)
                co += ptr
            if cbs:
                b.info["tls_callbacks"] = cbs
                b.info["init_functions"] = cbs

    # ---- debug / PDB ---------------------------------------------------------------------------------------------------
    if "debug" in dirs:
        o = rva2off(dirs["debug"][0])
        for i in range(min(dirs["debug"][1] // 28, 32) if o is not None else 0):
            _, ts, _, _, typ, sz, _, ptrraw = struct.unpack_from("<IIHHIIII", data, o + i * 28)
            if typ == 2 and ptrraw and data[ptrraw: ptrraw + 4] == b"RSDS":
                g = data[ptrraw + 4: ptrraw + 20]
                guid = "%08X-%04X-%04X-%s-%s" % (struct.unpack("<IHH", g[:8]) + (g[8:10].hex().upper(), g[10:16].hex().upper()))
                b.info["pdb"] = {"path": r.cstr(ptrraw + 24), "guid": guid, "age": r.u32(ptrraw + 20)}
            elif typ == 16 or typ == 20:
                b.info["reproducible_build"] = True

    # ---- COFF symbols (mingw / unstripped) ----------------------------------------------------------------------------------
    if symptr and nsyms and symptr + nsyms * 18 <= len(data):
        strtab = symptr + nsyms * 18
        i = 0
        while i < nsyms:
            o = symptr + i * 18
            raw = data[o: o + 8]
            name = r.cstr(strtab + struct.unpack_from("<I", raw, 4)[0]) if raw[:4] == b"\0\0\0\0" else raw.split(b"\x00")[0].decode("latin-1")
            value, secnum, typ, cls, naux = struct.unpack_from("<IhHBB", data, o + 8)
            if 0 < secnum <= len(b.sections) and cls in (2, 3) and (typ >> 4) == 2:
                b.symbols.append(Symbol(name, b.sections[secnum - 1].addr + value, 0, "func", "global" if cls == 2 else "local",
                                        b.sections[secnum - 1].name, source="symtab"))
            i += 1 + naux

    _rich(b, r, pe_off)
    _security(b, dllchars, dirs)
    _integrity(b, r, opt, pe_off, checksum, raw_end, dirs)
    b.info["imphash"] = imphash(b)
    b.info["language"] = _language(b)
    return b


def imphash(b: Binary) -> str:
    parts = []
    for imp in b.imports:
        dll = imp.library.lower()
        for ext in (".dll", ".ocx", ".sys"):
            if dll.endswith(ext):
                dll = dll[: -len(ext)]
        name = imp.name.lower() if imp.ordinal is None else f"ord{imp.ordinal}"
        parts.append(f"{dll}.{name}")
    return hashlib.md5(",".join(parts).encode()).hexdigest() if parts else ""


def _rich(b: Binary, r: _Rd, pe_off: int) -> None:
    d = r.d
    end = d.find(b"Rich", 0x40, pe_off)
    if end < 0 or end + 8 > len(d):
        return
    key = r.u32(end + 4)
    start = -1
    for p in range(end - 4, 0x3F, -4):
        if r.u32(p) ^ key == 0x536E6144:             # "DanS"
            start = p
            break
    if start < 0:
        b.warnings.append("Rich header end marker found but no 'DanS' start")
        return
    entries = []
    for p in range(start + 16, end, 8):
        comp = r.u32(p) ^ key
        count = r.u32(p + 4) ^ key
        pid, build = comp >> 16, comp & 0xFFFF
        entries.append({"product_id": pid, "build": build, "count": count, "tool": RICH_PRODUCTS.get(pid, f"id 0x{pid:x}")})
    b.info["rich"] = entries
    b.info["rich_xor_key"] = f"0x{key:08x}"
    rot = lambda v, n: ((v << (n % 32)) | (v >> (32 - (n % 32)))) & 0xFFFFFFFF
    chk = start
    for i in range(start):
        if 0x3C <= i < 0x40:
            continue
        chk = (chk + rot(d[i], i)) & 0xFFFFFFFF
    for e in entries:
        chk = (chk + rot((e["product_id"] << 16) | e["build"], e["count"])) & 0xFFFFFFFF
    b.info["rich_valid"] = chk == key


def _security(b: Binary, dllchars: int, dirs) -> None:
    s = b.security
    s["aslr"] = bool(dllchars & 0x40)
    s["high_entropy_va"] = bool(dllchars & 0x20)
    s["dep"] = bool(dllchars & 0x100)
    s["cfg"] = bool(dllchars & 0x4000)
    s["seh"] = not dllchars & 0x400
    s["force_integrity"] = bool(dllchars & 0x80)
    s["appcontainer"] = bool(dllchars & 0x1000)
    s["gs_cookie"] = bool(b.info.get("security_cookie"))
    s["signed"] = "security" in dirs
    s["relocs_stripped"] = bool(b.info["file_characteristics"] & 1)
    s["stripped"] = not any(x.source == "symtab" for x in b.symbols)
    s["rwx_sections"] = [x.name for x in b.sections if x.writable and x.executable]
    s["managed"] = "clr" in dirs


def _integrity(b: Binary, r: _Rd, opt: int, pe_off: int, stored: int, raw_end: int, dirs) -> None:
    d = r.d
    cert_off = dirs["security"][0] if "security" in dirs else 0           # file offset, not RVA
    cert_size = dirs["security"][1] if "security" in dirs else 0
    overlay_start = raw_end
    overlay_len = max(0, len(d) - overlay_start - (cert_size if cert_off else 0))
    b.info["overlay"] = {"offset": overlay_start, "size": overlay_len} if overlay_len else None
    # official checksum algorithm: 16-bit folding sum over the file with the checksum field zeroed
    end = cert_off if cert_off else len(d)
    chk_field = opt + 64
    total = 0
    buf = bytearray(d[:end])
    if len(buf) % 4:
        buf += b"\x00" * (4 - len(buf) % 4)
    buf[chk_field: chk_field + 4] = b"\0\0\0\0"
    words = struct.unpack("<%dI" % (len(buf) // 4), bytes(buf))
    for w in words:
        total += w
        total = (total & 0xFFFFFFFF) + (total >> 32)
    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    computed = (total + end) & 0xFFFFFFFF
    b.info["checksum"] = {"stored": stored, "computed": computed, "valid": stored == 0 or stored == computed}


def _language(b: Binary) -> str:
    libs = {l.lower() for l in b.libraries}
    names = " ".join(s.name for s in b.symbols[:2000])
    if "clr" in {k for k in b.info if k == "clr"} or b.security.get("managed"):
        return ".NET"
    if any(l.startswith("vcruntime") or l.startswith("msvcp") for l in libs):
        return "C/C++ (MSVC runtime)"
    if "msvcrt.dll" in libs:
        return "C (msvcrt)"
    if b.section(".gopclntab") or "runtime.main" in names:
        return "Go"
    return ""
