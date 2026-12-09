import json
import subprocess
import sys

import pytest
from conftest import ROOT, need_gcc


def run(*args):
    return subprocess.run([sys.executable, "-m", "palimpsest", *args], capture_output=True, text=True, cwd=ROOT)


@need_gcc
@pytest.mark.parametrize("cmd", [["info"], ["functions"], ["strings"], ["crypto"], ["entropy"], ["caps"], ["report"]])
def test_commands_succeed(build, cmd):
    path = build("cli", "t2.c", "-O2")
    r = run(*cmd, path)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip()


@need_gcc
def test_disasm_and_cfg_and_xrefs(build):
    path = build("cli2", "t2.c", "-O2")
    d = run("disasm", path, "dispatch")
    assert "notrack jmp rax" in d.stdout and "# " in d.stdout
    c = run("cfg", path, "dispatch")
    assert "complexity" in c.stdout and "(switch)" in c.stdout
    dot = run("cfg", path, "dispatch", "--format", "dot")
    assert dot.stdout.startswith("digraph")
    x = run("xrefs", path, "puts")
    assert "call" in x.stdout


@need_gcc
def test_json_report_roundtrip(build, tmp_path):
    path = build("cli3", "t1.c", "-O2")
    out = tmp_path / "r.json"
    assert run("report", path, "--format", "json", "-o", str(out)).returncode == 0
    data = json.loads(out.read_text())
    assert data["format"] == "ELF" and data["stats"]["functions"] > 5


def test_bad_file_exit_code(tmp_path):
    p = tmp_path / "junk"
    p.write_bytes(b"hello world")
    r = run("info", str(p))
    assert r.returncode == 2 and "not an ELF or PE" in r.stderr
