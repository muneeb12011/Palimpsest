import json

import pytest
from conftest import need_gcc
from palimpsest import report
from palimpsest.analysis import caps, crypto, entropy, strings
from palimpsest.analysis.diff import diff
from palimpsest.analysis.functions import Analysis
from palimpsest.loader import load
from palimpsest.xrefs import build_xrefs


def test_generated_tables_match_published_values():
    assert crypto.AES_SBOX[:4].hex() == "637c777b" and crypto.AES_SBOX[255] == 0x16
    assert crypto.SHA256_K[0] == 0x428A2F98 and crypto.SHA256_K[63] == 0xC67178F2
    assert crypto.CRC32_TABLE[4:8].hex() == "96300777"


def test_entropy_bounds():
    assert entropy.shannon(b"\x00" * 1000) == 0
    assert abs(entropy.shannon(bytes(range(256)) * 4) - 8.0) < 1e-9


@need_gcc
def test_stack_strings_recovered(build):
    a = Analysis(load(build("stk", "t3.c", "-O1"))).run()
    found = {s.text for s in strings.find_stack_strings(a)}
    assert "cmd.exe" in found


@need_gcc
def test_ascii_strings_and_xrefs(build):
    b = load(build("str", "t2.c", "-O2"))
    a = Analysis(b).run()
    ss = strings.find_strings(b, 4)
    five = next(s for s in ss if s.text == "five")
    from palimpsest.xrefs import string_xrefs
    users = string_xrefs(a, ss)
    assert any(fn == "dispatch" for fn, _ in users[five.addr])


@need_gcc
def test_crypto_constants_in_real_library():
    import os
    p = "/usr/lib/x86_64-linux-gnu/libcrypto.so.3"
    if not os.path.exists(p):
        pytest.skip("libcrypto absent")
    algs = {h.algorithm for h in crypto.find_crypto(load(p))}
    assert {"AES", "SHA-256"} <= algs


@need_gcc
def test_crypto_immediates_in_code(build, tmp_path):
    src = tmp_path / "h.c"
    src.write_text('#include <stdint.h>\nuint64_t h(const unsigned char*p,int n){uint64_t x=0xcbf29ce484222325ULL;while(n--){x^=*p++;x*=0x100000001b3ULL;}return x;}\n'
                   'int main(int c,char**v){return (int)h((unsigned char*)v[0],c);}\n')
    import subprocess
    out = str(tmp_path / "h")
    subprocess.run(["gcc", "-O1", "-o", out, str(src)], check=True)
    b = load(out)
    hits = crypto.find_crypto(b, Analysis(b).run())
    assert any(h.algorithm == "FNV" and h.kind == "immediate" for h in hits)


@need_gcc
def test_capabilities_from_imports(build, tmp_path):
    src = tmp_path / "c.c"
    src.write_text('#include <stdlib.h>\n#include <sys/socket.h>\n#include <netinet/in.h>\n#include <unistd.h>\n'
                   'int main(){int s=socket(2,1,0);struct sockaddr_in a={0};connect(s,(void*)&a,sizeof a);dup2(s,0);dup2(s,1);system("/bin/sh");return 0;}\n')
    import subprocess
    out = str(tmp_path / "c")
    subprocess.run(["gcc", "-o", out, str(src)], check=True)
    names = {c.name: c for c in caps.infer(load(out))}
    assert "reverse shell pattern" in names and names["reverse shell pattern"].severity == "high"
    assert "network client" in names
    benign = {c.name for c in caps.infer(load(build("ben", "t1.c", "-O2")))}
    assert "reverse shell pattern" not in benign and "process injection" not in benign


def test_packer_detection_on_synthetic_upx_like_sections():
    from palimpsest.formats.binary import Binary, Section
    import os
    data = os.urandom(8192)
    b = Binary("x", data, "PE", sections=[Section("UPX0", 0x1000, 0, 4096, 0, "nobits", True, True, True), Section("UPX1", 0x2000, 0, 8192, 0, "progbits", True, False, True)])
    finds, rows = entropy.detect_packers(b)
    names = {f.packer for f in finds}
    assert "UPX" in names
    assert any(f.confidence == "medium" for f in finds)      # random bytes in an executable section


@need_gcc
def test_diff_identifies_changed_function(build, tmp_path):
    base = open(__import__("os").path.join(__import__("conftest").DATA, "t1.c")).read()
    changed = base.replace("s+=a[i]*b[i]", "s+=a[i]*b[i]*2.0+1.0")
    p2 = tmp_path / "t1b.c"
    p2.write_text(changed)
    import subprocess
    out2 = str(tmp_path / "t1b")
    subprocess.run(["gcc", "-O2", "-o", out2, str(p2), "-lm"], check=True)
    r = diff(Analysis(load(build("d1", "t1.c", "-O2"))).run(), Analysis(load(out2)).run())
    assert "dd" in {m.a.name for m in r.changed}
    assert {"crc", "sw", "cmp"} <= {m.a.name for m in r.identical}


@need_gcc
def test_report_json_and_html_are_wellformed(build):
    b = load(build("rep", "t2.c", "-O2"))
    rep = report.analyze(b)
    parsed = json.loads(report.to_json(rep))
    assert parsed["stats"]["jump_tables"] == 1
    assert parsed["security"]["canary"] in (True, False)
    html = report.to_html(rep)
    assert html.startswith("<!doctype html>") and "<svg" in html and "dispatch" in html
    from xml.dom import minidom
    import re
    for svg in re.findall(r"<svg.*?</svg>", html, re.S):
        minidom.parseString(svg)                       # SVG must be valid XML


@need_gcc
def test_xrefs_include_calls_and_data(build):
    b = load(build("xr", "t2.c", "-O2"))
    a = Analysis(b).run()
    refs = build_xrefs(a)
    puts = next(s for s in b.imports if s.name == "puts")
    kinds = {k for _, k, _ in refs.get(puts.stub, [])}
    assert "call" in kinds
