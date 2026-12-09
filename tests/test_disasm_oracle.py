"""The decoder must agree with GNU objdump on real compiler output."""
import os
import subprocess
import sys

import pytest
from conftest import ROOT, need_gcc, need_objdump, need_readelf

sys.path.insert(0, os.path.join(ROOT, "tools"))
import oracle  # noqa: E402

FLAGS = [["-O0"], ["-O2"], ["-O3", "-march=haswell"], ["-O3", "-funroll-loops", "-ffast-math"], ["-Os", "-fno-pie", "-no-pie"]]


@need_gcc
@need_objdump
@need_readelf
@pytest.mark.parametrize("flags", FLAGS, ids=lambda f: "".join(f))
@pytest.mark.parametrize("src", ["t1.c", "t2.c"])
def test_matches_objdump(build, flags, src):
    path = build("o_" + src[:2] + "".join(flags).replace("-", "_").replace("=", "_"), src, *flags)
    st, _, _ = oracle.run(path)
    assert st["ref"] > 100
    assert st["lost_sync"] == 0, "instruction boundaries diverged from objdump"
    assert st["exact"] / st["ref"] > 0.999


@need_objdump
@need_readelf
def test_matches_objdump_on_system_binaries():
    binaries = [p for p in ("/usr/bin/ls", "/usr/bin/grep", "/usr/bin/sed", "/bin/bash") if os.path.exists(p)]
    if not binaries:
        pytest.skip("no system binaries")
    for p in binaries:
        st, _, _ = oracle.run(p)
        assert st["lost_sync"] == 0, p
        assert st["exact"] / st["ref"] > 0.9995, p
