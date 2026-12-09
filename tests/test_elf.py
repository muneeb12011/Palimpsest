import re
import subprocess

import pytest
from conftest import need_gcc, need_readelf
from palimpsest.loader import load


@need_gcc
@need_readelf
def test_sections_match_readelf(build):
    path = build("elf1", "t1.c", "-O2")
    b = load(path)
    out = subprocess.run(["readelf", "-S", "-W", path], capture_output=True, text=True).stdout
    ref = {}
    for line in out.splitlines():
        m = re.match(r"\s*\[\s*\d+\]\s+(\S+)\s+\S+\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)", line)
        if m:
            if m.group(1) != "NULL":
                ref[m.group(1)] = (int(m.group(2), 16), int(m.group(3), 16), int(m.group(4), 16))
    mine = {s.name: (s.addr, s.offset, s.size) for s in b.sections if s.name}
    for name, vals in ref.items():
        assert mine[name] == vals, name


@need_gcc
@need_readelf
def test_symbols_match_readelf(build):
    path = build("elf2", "t1.c", "-O2")
    b = load(path)
    out = subprocess.run(["readelf", "-s", "-W", path], capture_output=True, text=True).stdout
    ref = {}
    for line in out.splitlines():
        p = line.split()
        if len(p) >= 8 and p[3] == "FUNC" and p[6] != "UND" and re.fullmatch(r"[0-9a-f]+", p[1]) and int(p[1], 16):
            ref[p[7].split("@")[0]] = int(p[1], 16)
    mine = {s.name: s.addr for s in b.symbols if s.kind == "func" and not s.imported and s.source in ("symtab", "dynsym")}
    for name, addr in ref.items():
        assert mine.get(name) == addr, name


@need_gcc
def test_pie_and_hardening_flags(build):
    pie = load(build("pie", "t1.c", "-O2", "-fPIE", "-pie", "-fstack-protector-all", "-Wl,-z,relro,-z,now"))
    nopie = load(build("nopie", "t1.c", "-O2", "-fno-pie", "-no-pie", "-fno-stack-protector", "-Wl,-z,norelro", "-z", "execstack"))
    assert pie.security["pie"] and not nopie.security["pie"]
    assert pie.security["canary"] and not nopie.security["canary"]
    assert pie.security["relro"] == "full" and nopie.security["relro"] == "none"
    assert pie.security["nx"] is True and nopie.security["nx"] is False


@need_gcc
def test_imports_have_plt_stubs_that_decode_to_their_got_slot(build):
    b = load(build("imp", "t1.c", "-O2"))
    names = {i.name: i for i in b.imports}
    assert {"qsort", "strlen"} <= set(names)
    assert names["qsort"].stub and names["qsort"].slot
    from palimpsest.x86 import decode
    ins = decode(b.read(names["qsort"].stub, 16), 0, names["qsort"].stub)
    stub = names["qsort"].stub
    ins = decode(b.read(stub, 16), 0, stub)
    if ins.mnemonic == "endbr64":
        ins = decode(b.read(stub, 32), ins.size, stub + ins.size)
    assert ins.mem_target == names["qsort"].slot


@need_gcc
def test_stripped_binary_still_yields_function_starts(build):
    b = load(build("strip", "t1.c", "-O2", strip=True))
    assert not b.security["stripped"] is False
    assert len(b.function_hints) >= 5


def test_garbage_is_rejected(tmp_path):
    from palimpsest.formats.binary import FormatError
    p = tmp_path / "x"
    p.write_bytes(b"not a binary at all")
    with pytest.raises(FormatError):
        load(str(p))


def test_truncated_elf_does_not_crash(tmp_path):
    from palimpsest.formats.binary import FormatError
    import sys
    data = open(sys.executable, "rb").read()[:200]
    p = tmp_path / "t"
    p.write_bytes(data)
    try:
        load(str(p))
    except FormatError:
        pass
