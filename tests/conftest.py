import os
import shutil
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
DATA = os.path.join(ROOT, "tests", "data")


def have(tool):
    return shutil.which(tool) is not None


need_gcc = pytest.mark.skipif(not have("gcc"), reason="gcc not installed")
need_objdump = pytest.mark.skipif(not have("objdump"), reason="objdump not installed")
need_readelf = pytest.mark.skipif(not have("readelf"), reason="readelf not installed")
need_pe_toolchain = pytest.mark.skipif(not (have("clang") and have("lld-link") and have("llvm-dlltool")), reason="clang/lld-link/llvm-dlltool not installed")


def _cc(out, src, *flags, cc="gcc"):
    subprocess.run([cc, *flags, "-o", out, os.path.join(DATA, src), "-lm"], check=True, capture_output=True)
    return out


@pytest.fixture(scope="session")
def build(tmp_path_factory):
    d = tmp_path_factory.mktemp("bins")

    def make(name, src, *flags, cc="gcc", strip=False):
        out = str(d / name)
        _cc(out, src, *flags, cc=cc)
        if strip:
            subprocess.run(["strip", out], check=True)
        return out
    return make


@pytest.fixture(scope="session")
def pe_build(tmp_path_factory):
    d = tmp_path_factory.mktemp("pe")

    def make():
        subprocess.run(["llvm-dlltool", "-m", "i386:x86-64", "-d", os.path.join(DATA, "k32.def"), "-l", str(d / "kernel32.lib")], check=True, capture_output=True)
        subprocess.run(["clang", "--target=x86_64-pc-windows-msvc", "-O2", "-c", os.path.join(DATA, "p1.c"), "-o", str(d / "p1.obj"),
                        "-fno-stack-protector", "-fno-asynchronous-unwind-tables"], check=True, capture_output=True)
        out = str(d / "p1.exe")
        subprocess.run(["lld-link", "/subsystem:console", "/entry:mainCRTStartup", "/nodefaultlib", str(d / "p1.obj"), str(d / "kernel32.lib"), f"/out:{out}"],
                       check=True, capture_output=True)
        return out
    return make
