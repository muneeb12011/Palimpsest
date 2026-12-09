import json
import threading
import urllib.error
import urllib.request

import pytest
from conftest import need_gcc
from palimpsest import server


@pytest.fixture()
def live(build):
    path = build("srv", "t2.c", "-O2")
    state = server.State()
    s = state.add(path, "t2")
    httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), server.make_handler(state))
    httpd.allow_remote = False
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    yield base, s, path
    httpd.shutdown()


def get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read())


@need_gcc
def test_report_and_function_endpoints(live):
    base, s, _ = live
    rep = get(f"{base}/api/s/{s.id}/report")
    assert rep["stats"]["jump_tables"] == 1 and rep["name"] == "t2"
    addr = next(f["addr"] for f in rep["functions"] if f["name"] == "dispatch")
    fn = get(f"{base}/api/s/{s.id}/fn/{addr[2:]}")
    assert fn["name"] == "dispatch" and len(fn["blocks"]) == 13
    assert all(b["insns"] for b in fn["blocks"])
    entry = fn["blocks"][0]
    assert entry["idom"] == entry["start"]
    cg = get(f"{base}/api/s/{s.id}/callgraph/{addr[2:]}?depth=1")
    assert any(n["name"] == "puts" for n in cg["nodes"])
    ent = get(f"{base}/api/s/{s.id}/entropy?section=.text")
    assert ent["values"] and all(0 <= v <= 8 for v in ent["values"])
    st = get(f"{base}/api/s/{s.id}/strings?q=five")
    assert st["total"] >= 1


@need_gcc
def test_upload_and_diff(live):
    base, s, path = live
    data = open(path, "rb").read()
    req = urllib.request.Request(f"{base}/api/upload?name=copy", data=data, method="POST")
    with urllib.request.urlopen(req) as r:
        rep = json.loads(r.read())
    assert rep["name"] == "copy" and "/tmp" not in rep["file"]
    d = get(f"{base}/api/diff?a={s.id}&b={rep['id']}")
    assert not d["changed"] and not d["only_a"] and len(d["identical"]) >= 5
    assert len(get(f"{base}/api/sessions")) == 2


@need_gcc
def test_upload_rejects_garbage_and_cross_origin(live):
    base, s, _ = live
    req = urllib.request.Request(f"{base}/api/upload?name=x", data=b"definitely not an executable", method="POST")
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(req)
    assert e.value.code == 415
    with pytest.raises(urllib.error.HTTPError) as e:
        get(f"{base}/api/sessions", {"Origin": "http://evil.example"})
    assert e.value.code == 403
    with pytest.raises(urllib.error.HTTPError) as e:
        get(f"{base}/api/sessions", {"Host": "attacker.example"})
    assert e.value.code == 403


@need_gcc
def test_static_front_end_is_served_and_path_traversal_blocked(live):
    base, _, _ = live
    with urllib.request.urlopen(base + "/") as r:
        assert b"app.js" in r.read()
    with urllib.request.urlopen(base + "/app.js") as r:
        assert r.headers["Content-Type"].startswith("text/javascript") or "javascript" in r.headers["Content-Type"]
    with urllib.request.urlopen(base + "/..%2f..%2fetc%2fpasswd") as r:        # falls back to the SPA shell, never the file
        assert b"root:" not in r.read()
