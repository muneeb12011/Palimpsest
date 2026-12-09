import os
import re
import subprocess

import pytest
from conftest import need_pe_toolchain, have
from palimpsest.analysis.functions import Analysis
from palimpsest.loader import load


@pytest.fixture(scope="module")
def p1(pe_build):
    return pe_build()


@need_pe_toolchain
def test_headers_and_imports(p1):
    b = load(p1)
    assert (b.format, b.machine, b.bits) == ("PE", "x86-64", 64)
    assert b.libraries == ["kernel32.dll"]
    assert {i.name for i in b.imports} == {"GetStdHandle", "WriteFile", "ExitProcess", "LoadLibraryA", "GetProcAddress"}
    assert b.info["subsystem"] == "Windows console"
    assert b.entry == b.image_base + 0x10D0 or b.is_code(b.entry)


@need_pe_toolchain
@pytest.mark.skipif(not have("llvm-readobj"), reason="llvm-readobj missing")
def test_matches_llvm_readobj(p1):
    b = load(p1)
    out = subprocess.run(["llvm-readobj", "--file-headers", "--coff-imports", "--sections", p1], capture_output=True, text=True).stdout
    entry = int(re.search(r"AddressOfEntryPoint:\s+0x([0-9A-Fa-f]+)", out).group(1), 16)
    base = int(re.search(r"ImageBase:\s+0x([0-9A-Fa-f]+)", out).group(1), 16)
    assert b.entry == base + entry
    assert b.image_base == base
    ref_imports = re.findall(r"Symbol:\s+(\w+)", out)
    assert sorted(ref_imports) == sorted(i.name for i in b.imports)
    for m in re.finditer(r"Name:\s+(\.\w+)[^\n]*\n\s+VirtualSize:\s+0x([0-9A-F]+)\n\s+VirtualAddress:\s+0x([0-9A-F]+)", out):
        s = b.section(m.group(1))
        assert s is not None and s.addr == base + int(m.group(3), 16)


@need_pe_toolchain
def test_import_slots_are_called_through(p1):
    b = load(p1)
    a = Analysis(b).run()
    called = {c[2].split(":", 1)[1] for f in a.functions.values() for c in f.calls if c[2].startswith("indirect:")}
    assert {"GetStdHandle", "WriteFile", "ExitProcess", "LoadLibraryA", "GetProcAddress"} <= called


@need_pe_toolchain
def test_pe_jump_table(p1):
    b = load(p1)
    a = Analysis(b).run()
    sw = [f for f in a.functions.values() if f.switches]
    assert len(sw) == 1
    assert len(next(iter(sw[0].switches.values()))) >= 6


@need_pe_toolchain
def test_checksum_and_overlay_fields(p1):
    b = load(p1)
    assert b.info["checksum"]["valid"]            # linker leaves the checksum 0 = "not set"
    assert b.info["overlay"] is None


REAL = [p for p in ("w64.exe", "t64.exe") for p in [os.path.join("/root/.local/share/uv/tools/poetry/lib/python3.13/site-packages/distlib", p)] if os.path.exists(p)]


@pytest.mark.skipif(not REAL, reason="no real MSVC-built PE on this machine")
@pytest.mark.parametrize("path", REAL)
def test_real_msvc_binary(path):
    b = load(path)
    assert b.info["checksum"]["stored"] == b.info["checksum"]["computed"]
    assert b.info["rich_valid"] is True
    assert any("Linker" in e["tool"] for e in b.info["rich"])
    assert b.info["pdb"]["path"].endswith(".pdb")
    assert len(b.function_hints) > 100                          # .pdata
    assert "KERNEL32.dll" in b.libraries
    a = Analysis(b).run()
    pdata = {s for s, _, _ in b.function_hints}
    assert pdata <= set(a.functions)
    assert not any(f.anomalies for f in a.functions.values())


def test_rejects_truncated_pe(tmp_path):
    from palimpsest.formats.binary import FormatError
    p = tmp_path / "x.exe"
    p.write_bytes(b"MZ" + b"\x00" * 100)
    with pytest.raises(FormatError):
        load(str(p))
