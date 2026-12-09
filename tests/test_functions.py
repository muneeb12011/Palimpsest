import pytest
from conftest import need_gcc
from palimpsest.analysis.functions import Analysis
from palimpsest.loader import load


def truth(path):
    b = load(path)
    return {s.addr for s in b.symbols if s.kind == "func" and s.source == "symtab" and not s.imported and s.addr and s.size}


@need_gcc
@pytest.mark.parametrize("flags", [["-O0"], ["-O2"], ["-O3"], ["-Os"], ["-O2", "-fno-pie", "-no-pie"]], ids=lambda f: "".join(f))
def test_recall_on_stripped_binaries(build, flags):
    full = build("f_full" + "".join(flags), "t1.c", *flags)
    stripped = build("f_str" + "".join(flags), "t1.c", *flags, strip=True)
    T = truth(full)
    b = load(stripped)
    a = Analysis(b).run()
    text = b.section(".text")
    found = {x for x, f in a.functions.items() if not f.imported and text.addr <= x < text.end}
    assert T <= found, f"missed {[hex(x) for x in sorted(T - found)]}"
    assert len(found - T) <= 4          # CRT helpers that have symbols of size 0 are legitimate extras


@need_gcc
@pytest.mark.parametrize("name,flags,cc", [("O0", ["-O0"], "gcc"), ("O2", ["-O2"], "gcc"), ("np", ["-O2", "-fno-pie", "-no-pie"], "gcc"),
                                           ("npO0", ["-O0", "-fno-pie", "-no-pie"], "gcc"), ("clang", ["-O2"], "clang")])
def test_jump_table_fully_recovered(build, name, flags, cc):
    import shutil
    if not shutil.which(cc):
        pytest.skip(cc)
    path = build("jt_" + name, "t2.c", *flags, cc=cc)
    b = load(path)
    a = Analysis(b).run()
    fn = next(f for f in a.functions.values() if f.name == "dispatch")
    assert len(fn.switches) == 1
    targets = next(iter(fn.switches.values()))
    # cases 0-7, 9 and the default all have distinct bodies; table has 10 entries over 9..10 distinct targets
    assert 9 <= len(targets) <= 10
    assert not fn.anomalies
    # every target is the start of a recovered block
    assert all(t in fn.blocks for t in targets)
    # the switch makes the function genuinely branchy
    assert fn.complexity >= 9


@need_gcc
def test_noreturn_propagation_cuts_flow(build):
    path = build("nr", "t2.c", "-O2")
    a = Analysis(load(path)).run()
    # exit()/abort() calls end their block: no block's fallthrough runs into the next function
    fn = next(f for f in a.functions.values() if f.name == "dispatch")
    for blk in fn.blocks.values():
        last = blk.insns[-1]
        if last.flow == "call" and a._is_noreturn_call(last):
            assert blk.succs == []


@need_gcc
def test_loops_and_dominators(build):
    path = build("lp", "t1.c", "-O1")
    a = Analysis(load(path)).run()
    crc = next(f for f in a.functions.values() if f.name == "crc")
    loops = crc.loops()
    assert len(loops) == 2                     # outer per-byte loop and inner 8-bit loop
    sizes = sorted(len(body) for _, body in loops)
    assert sizes[0] < sizes[1]                 # inner loop nested in outer
    idom = crc.dominators()
    assert idom[crc.start] == crc.start
    # every block is dominated by the entry
    for addr in crc.blocks:
        x = addr
        while idom.get(x, x) != x:
            x = idom[x]
        assert x == crc.start


@need_gcc
def test_calls_and_import_names(build):
    a = Analysis(load(build("calls", "t1.c", "-O2"))).run()
    main = next(f for f in a.functions.values() if f.name == "main")
    names = {c[2] for c in main.calls}
    assert any(n.endswith("qsort") for n in names) or any(c[1] and a.name_of(c[1]) == "qsort@plt" or a.name_of(c[1]) == "qsort" for c in main.calls)


@need_gcc
def test_blocks_partition_instructions_exactly(build):
    a = Analysis(load(build("part", "t1.c", "-O2"))).run()
    for fn in a.functions.values():
        seen = set()
        for blk in fn.blocks.values():
            for i in blk.insns:
                assert i.addr not in seen
                seen.add(i.addr)
            # blocks are contiguous
            for x, y in zip(blk.insns, blk.insns[1:]):
                assert x.end == y.addr
