"""Local web server behind the React UI: a JSON API over the analysis engine plus the prebuilt front end.

Binds to 127.0.0.1 by default. Uploaded files are written to a private temp directory, parsed and disassembled, never executed.
"""
from __future__ import annotations

import json
import mimetypes
import os
import re
import shutil
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Optional
from urllib.parse import parse_qs, urlparse

from . import report as rep
from .analysis import entropy as entmod, strings as strmod
from .analysis.diff import diff as diff_functions
from .analysis.functions import Analysis, Function
from .formats.binary import FormatError
from .loader import load
from .xrefs import build_xrefs, string_xrefs

WEB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
MAX_UPLOAD = 256 * 1024 * 1024
MAX_SESSIONS = 8


class Session:
    def __init__(self, sid: str, path: str, display: str) -> None:
        self.id = sid
        self.display = display
        self.binary = load(path)
        self.report = rep.analyze(self.binary)
        self.analysis: Optional[Analysis] = self.report.get("_analysis")
        self.strings = strmod.find_strings(self.binary, 4)
        self.stack_strings = strmod.find_stack_strings(self.analysis) if self.analysis else []
        self.xrefs = build_xrefs(self.analysis) if self.analysis else {}
        self.string_users = string_xrefs(self.analysis, self.strings, self.xrefs) if self.analysis else {}
        self.created = time.time()

    # ---- JSON views ------------------------------------------------------------------------------------------------
    def summary(self) -> dict:
        r = {k: v for k, v in self.report.items() if not k.startswith("_")}
        r["id"] = self.id
        r["file"] = self.display
        r["name"] = self.display
        r["analyzable"] = self.analysis is not None
        r.pop("stack_strings", None)
        return r

    def insn(self, i) -> dict:
        a, b = self.analysis, self.binary
        note = ""
        tgt = i.mem_target if i.flow not in ("call", "jmp", "cjmp") or (i.operands and i.operands[0].kind == "mem") else None
        if tgt is not None:
            lab = a.import_slots.get(tgt) or (b.label(tgt) if b.is_code(tgt) else _data_label(b, tgt))
            note = f"{tgt:x}" + (f" <{lab}>" if lab else "")
        text = i.text(lambda t: a.name_of(t) if a.code_range(t) else b.label(t))
        return {"addr": i.addr, "bytes": i.raw.hex(), "text": text, "flow": i.flow, "note": note,
                "mn": i.mnemonic, "target": i.target}

    def function(self, addr: int) -> Optional[dict]:
        a = self.analysis
        fn = a.functions.get(addr) if a else None
        if fn is None:
            return None
        idom = fn.dominators()
        loops = [{"header": h, "body": sorted(body)} for h, body in fn.loops()]
        blocks = [{"start": blk.start, "end": blk.end, "insns": [self.insn(i) for i in blk.insns],
                   "succs": [[s, k] for s, k in blk.succs], "preds": blk.preds,
                   "idom": idom.get(blk.start)} for blk in sorted(fn.blocks.values(), key=lambda x: x.start)]
        callers = sorted({(x, k, n) for x, k, n in self.xrefs.get(addr, []) if k in ("call", "tail", "jump")})
        callees = []
        for site, t, kind in fn.calls:
            callees.append({"site": site, "target": t or None, "kind": kind.split(":")[0],
                            "name": kind.split(":", 1)[1] if ":" in kind else (a.name_of(t) if t else None)})
        return {"addr": fn.start, "name": fn.name, "source": fn.source, "size": fn.size, "complexity": fn.complexity,
                "noreturn": fn.noreturn, "anomalies": fn.anomalies, "blocks": blocks, "loops": loops,
                "switches": {str(k): v for k, v in fn.switches.items()}, "callees": callees,
                "callers": [{"site": x, "kind": k, "function": n} for x, k, n in callers]}

    def callgraph(self, focus: int, depth: int = 2, limit: int = 160) -> dict:
        a = self.analysis
        g = a.call_graph()
        rev: Dict[int, set] = {}
        for s, ts in g.items():
            for t in ts:
                rev.setdefault(t, set()).add(s)
        seen = {focus: 0}
        frontier = [focus]
        for d in range(1, depth + 1):
            nxt = []
            for n in frontier:
                for m in list(g.get(n, ())) + list(rev.get(n, ())):
                    if m not in seen and len(seen) < limit:
                        seen[m] = d
                        nxt.append(m)
            frontier = nxt
        nodes = []
        for n, d in seen.items():
            f = a.functions[n]
            nodes.append({"id": n, "name": f.name, "depth": d, "complexity": f.complexity, "size": f.size, "thunk": f.imported})
        edges = [{"from": s, "to": t} for s in seen for t in g.get(s, ()) if t in seen]
        return {"nodes": nodes, "edges": edges, "truncated": len(seen) >= limit}

    def entropy(self, section: str, points: int = 420) -> dict:
        s = self.binary.section(section)
        if s is None or s.kind == "nobits":
            return {"values": [], "window": 0}
        data = self.binary.section_bytes(s)
        window = max(64, len(data) // points)
        window = (window + 63) // 64 * 64
        prof = entmod.profile(data, window)
        return {"values": [round(v, 3) for _, v in prof], "window": window, "size": len(data)}

    def strings_page(self, q: str, enc: str, limit: int, offset: int) -> dict:
        ss = [s for s in self.strings] + [s for s in self.stack_strings]
        if enc and enc != "all":
            ss = [s for s in ss if s.encoding == enc]
        if q:
            ql = q.lower()
            ss = [s for s in ss if ql in s.text.lower()]
        out = []
        for s in ss[offset: offset + limit]:
            users = sorted({fn for fn, _ in self.string_users.get(s.addr, [])}) if s.encoding != "stack" else [s.section]
            out.append({"addr": s.addr, "text": s.text[:400], "enc": s.encoding, "section": s.section, "users": users})
        return {"total": len(ss), "items": out}

    def disasm(self, addr: int, n: int) -> List[dict]:
        return [self.insn(i) for i in self.analysis.disassemble(addr, n)]

    def xref_list(self, addr: int) -> List[dict]:
        return [{"from": x, "kind": k, "function": f} for x, k, f in sorted(self.xrefs.get(addr, []))]


def _data_label(b, addr: int):
    sym = b.symbol_at(addr)
    if sym:
        return sym.name
    sec = b.section_at(addr)
    return f"{sec.name}+0x{addr - sec.addr:x}" if sec else None


class State:
    def __init__(self) -> None:
        self.sessions: Dict[str, Session] = {}
        self.order: List[str] = []
        self.lock = threading.Lock()
        self.tmp = tempfile.mkdtemp(prefix="palimpsest-")

    def add(self, path: str, display: str) -> Session:
        sid = uuid.uuid4().hex[:8]
        s = Session(sid, path, display)
        with self.lock:
            self.sessions[sid] = s
            self.order.append(sid)
            while len(self.order) > MAX_SESSIONS:
                self.sessions.pop(self.order.pop(0), None)
        return s

    def get(self, sid: str) -> Optional[Session]:
        return self.sessions.get(sid)


def make_handler(state: State):
    class H(BaseHTTPRequestHandler):
        server_version = "palimpsest"

        def log_message(self, *a):          # quiet
            pass

        # ---- helpers -----------------------------------------------------------------------------------------------
        def _json(self, obj, code: int = 200) -> None:
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _err(self, code: int, msg: str) -> None:
            self._json({"error": msg}, code)

        def _static(self, path: str) -> None:
            rel = path.lstrip("/") or "index.html"
            full = os.path.realpath(os.path.join(WEB, rel))
            if not full.startswith(os.path.realpath(WEB) + os.sep) or not os.path.isfile(full):
                full = os.path.join(WEB, "index.html")                   # SPA fallback
            if not os.path.isfile(full):
                return self._err(404, "front end not built; run `npm run build` in ui/")
            ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
            with open(full, "rb") as fh:
                data = fh.read()
            self.send_response(200)
            self.send_header("Content-Type", ctype + ("; charset=utf-8" if ctype.startswith("text/") or ctype.endswith("javascript") else ""))
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _origin_ok(self) -> bool:
            """Refuse cross-site requests (DNS rebinding / drive-by uploads to a localhost service)."""
            host = (self.headers.get("Host") or "").split(":")[0]
            if host not in ("127.0.0.1", "localhost", "[::1]") and not getattr(self.server, "allow_remote", False):
                return False
            origin = self.headers.get("Origin")
            if origin:
                oh = urlparse(origin).hostname or ""
                if oh != host:
                    return False
            return True

        # ---- routes ------------------------------------------------------------------------------------------------
        def do_GET(self) -> None:
            if not self._origin_ok():
                return self._err(403, "forbidden")
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            p = u.path
            if not p.startswith("/api/"):
                return self._static(p)
            try:
                if p == "/api/sessions":
                    return self._json([{"id": i, "name": state.sessions[i].display, "format": state.sessions[i].binary.format,
                                        "functions": len(state.sessions[i].report.get("functions", []))} for i in state.order if i in state.sessions])
                if p == "/api/diff":
                    A, B = state.get(q.get("a", "")), state.get(q.get("b", ""))
                    if not (A and B and A.analysis and B.analysis):
                        return self._err(400, "both sessions must be analyzable x86-64 binaries")
                    r = diff_functions(A.analysis, B.analysis)
                    row = lambda m: {"a": m.a.name, "b": m.b.name, "a_addr": m.a.start, "b_addr": m.b.start, "how": m.how,
                                     "similarity": round(m.similarity, 3), "blocks": [len(m.a.blocks), len(m.b.blocks)],
                                     "size": [m.a.size, m.b.size]}
                    one = lambda f: {"name": f.name, "addr": f.start, "size": f.size, "blocks": len(f.blocks)}
                    return self._json({"identical": [row(m) for m in r.identical], "changed": sorted([row(m) for m in r.changed], key=lambda x: x["similarity"]),
                                       "only_a": [one(f) for f in r.only_a], "only_b": [one(f) for f in r.only_b]})
                m = re.fullmatch(r"/api/s/([0-9a-f]+)/(\w+)(?:/(\w+))?", p)
                if not m:
                    return self._err(404, "no such route")
                s = state.get(m.group(1))
                if s is None:
                    return self._err(404, "no such session")
                what, arg = m.group(2), m.group(3)
                if what == "report":
                    return self._json(s.summary())
                if not s.analysis and what in ("fn", "callgraph", "disasm", "xrefs"):
                    return self._err(400, rep.analyzable(s.binary) or "not analyzable")
                if what == "fn":
                    r = s.function(int(arg, 16))
                    return self._json(r) if r else self._err(404, "not a recovered function")
                if what == "callgraph":
                    return self._json(s.callgraph(int(arg, 16), int(q.get("depth", 2)), min(int(q.get("limit", 160)), 400)))
                if what == "entropy":
                    return self._json(s.entropy(q.get("section", ".text")))
                if what == "strings":
                    return self._json(s.strings_page(q.get("q", ""), q.get("enc", "all"), min(int(q.get("limit", 200)), 1000), int(q.get("offset", 0))))
                if what == "disasm":
                    return self._json(s.disasm(int(arg, 16), min(int(q.get("n", 80)), 500)))
                if what == "xrefs":
                    return self._json(s.xref_list(int(arg, 16)))
                return self._err(404, "no such route")
            except (ValueError, KeyError) as e:
                return self._err(400, f"bad request: {e}")

        def do_POST(self) -> None:
            if not self._origin_ok():
                return self._err(403, "forbidden")
            u = urlparse(self.path)
            if u.path != "/api/upload":
                return self._err(404, "no such route")
            n = int(self.headers.get("Content-Length") or 0)
            if n <= 0 or n > MAX_UPLOAD:
                return self._err(413, f"upload must be between 1 byte and {MAX_UPLOAD >> 20} MB")
            name = os.path.basename(parse_qs(u.query).get("name", ["upload.bin"])[0]) or "upload.bin"
            dest = os.path.join(state.tmp, uuid.uuid4().hex)
            with open(dest, "wb") as fh:
                left = n
                while left:
                    chunk = self.rfile.read(min(left, 1 << 20))
                    if not chunk:
                        break
                    fh.write(chunk)
                    left -= len(chunk)
            try:
                s = state.add(dest, name)
            except FormatError as e:
                return self._err(415, str(e))
            except Exception as e:                      # a malformed binary must never take the server down
                return self._err(422, f"could not analyze: {type(e).__name__}: {e}")
            self._json(s.summary())

    return H


def serve(files: List[str], host: str = "127.0.0.1", port: int = 8765, open_browser: bool = True) -> None:
    state = State()
    first = None
    for f in files:
        s = state.add(f, os.path.basename(f))
        first = first or s
    httpd = ThreadingHTTPServer((host, port), make_handler(state))
    httpd.allow_remote = host not in ("127.0.0.1", "localhost", "::1")
    url = f"http://{host}:{port}/"
    print(f"palimpsest UI on {url}  (Ctrl+C to stop)")
    if open_browser:
        import webbrowser
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        shutil.rmtree(state.tmp, ignore_errors=True)
