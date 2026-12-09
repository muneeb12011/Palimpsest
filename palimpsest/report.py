"""Assemble a full analysis and render it as JSON, text or a self-contained HTML page (with SVG control-flow graphs)."""
from __future__ import annotations

import html
import json
import time
from typing import Dict, List, Optional

from .analysis import caps as capsmod
from .analysis import crypto as cryptomod
from .analysis import entropy as entmod
from .analysis import strings as strmod
from .analysis.functions import Analysis, Function
from .formats.binary import Binary
from .xrefs import build_xrefs, string_xrefs


def analyzable(b: Binary) -> Optional[str]:
    """None when the disassembler can handle this binary, else the reason it cannot."""
    if b.machine != "x86-64" or b.bits != 64:
        return f"disassembly supports x86-64 only (this file is {b.machine}, {b.bits}-bit); headers, imports and entropy are still reported"
    return None


def hexs(v) -> str:
    return f"0x{v:x}"


def analyze(b: Binary, deep: bool = True) -> dict:
    t0 = time.time()
    why = analyzable(b)
    a = Analysis(b).run() if why is None else None
    strs = strmod.find_strings(b)
    stack = strmod.find_stack_strings(a) if a else []
    packers, ent = entmod.detect_packers(b)
    hits = cryptomod.find_crypto(b, a)
    cap = capsmod.infer(b)
    rep: dict = {
        "file": b.path, "format": b.format, "machine": b.machine, "bits": b.bits, "type": b.kind,
        "entry": hexs(b.entry), "size": len(b.data),
        "hashes": _hashes(b.data),
        "libraries": b.libraries, "security": b.security, "info": _jsonable(b.info), "warnings": b.warnings + ([why] if why else []),
        "sections": ent,
        "packers": [vars(p) for p in packers],
        "imports": [{"name": i.name, "library": i.library, "slot": hexs(i.slot)} for i in b.imports],
        "exports": [{"name": e.name, "addr": hexs(e.addr), "forwarder": e.forwarder} for e in b.exports],
        "capabilities": [vars(c) for c in cap],
        "crypto": [{"algorithm": h.algorithm, "what": h.what, "addr": hexs(h.addr), "where": h.where, "kind": h.kind} for h in hits],
        "strings": {"ascii": sum(1 for s in strs if s.encoding == "ascii"), "utf16": sum(1 for s in strs if s.encoding == "utf16"), "stack": len(stack)},
        "stack_strings": [{"text": s.text, "function": s.section, "block": hexs(s.addr)} for s in stack],
    }
    if a:
        refs = build_xrefs(a)
        sx = string_xrefs(a, strs, refs)
        funcs = sorted(a.functions.values(), key=lambda f: f.start)
        rep["functions"] = [_fn_row(f, refs) for f in funcs if not f.imported]
        rep["thunks"] = [{"addr": hexs(f.start), "name": f.name} for f in funcs if f.imported]
        rep["call_graph"] = {hexs(k): [hexs(x) for x in sorted(v)] for k, v in a.call_graph().items() if v}
        rep["string_refs"] = [{"addr": hexs(s.addr), "text": s.text[:120], "encoding": s.encoding, "used_by": sorted({fn for fn, _ in sx.get(s.addr, [])})}
                              for s in strs if s.addr in sx][:500]
        rep["stats"] = {"functions": len(rep["functions"]), "blocks": sum(r["blocks"] for r in rep["functions"]),
                        "instructions": sum(r["instructions"] for r in rep["functions"]),
                        "jump_tables": sum(r["switches"] for r in rep["functions"]),
                        "noreturn": sum(1 for f in funcs if f.noreturn),
                        "anomalies": sum(len(r["anomalies"]) for r in rep["functions"])}
        rep["_analysis"] = a
    rep["elapsed_s"] = round(time.time() - t0, 2)
    return rep


def _hashes(data: bytes) -> dict:
    import hashlib
    return {n: hashlib.new(n, data).hexdigest() for n in ("md5", "sha1", "sha256")}


def _fn_row(f: Function, refs) -> dict:
    return {"addr": hexs(f.start), "name": f.name, "source": f.source, "size": f.size, "blocks": len(f.blocks),
            "instructions": f.insn_count, "complexity": f.complexity, "loops": len(f.loops()), "switches": len(f.switches),
            "calls": sorted({c[2].split(":", 1)[1] if ":" in c[2] else (f"sub_{c[1]:x}" if c[1] else c[2]) for c in f.calls}),
            "callers": len({a for a, k, _ in refs.get(f.start, []) if k in ("call", "tail", "jump")}),
            "noreturn": f.noreturn, "anomalies": f.anomalies}


def _jsonable(o):
    if isinstance(o, dict):
        return {str(k): _jsonable(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [_jsonable(x) for x in o]
    if isinstance(o, bytes):
        return o.hex()
    return o


def to_json(rep: dict) -> str:
    return json.dumps({k: v for k, v in rep.items() if not k.startswith("_")}, indent=2)


def to_text(rep: dict) -> str:
    L: List[str] = []
    add = L.append
    add(f"{rep['file']}")
    add(f"  {rep['format']} {rep['type']}, {rep['machine']} {rep['bits']}-bit, entry {rep['entry']}, {rep['size']} bytes")
    add(f"  sha256 {rep['hashes']['sha256']}")
    for k in ("language", "compiler", "pdb", "imphash", "build_id", "interpreter"):
        v = rep["info"].get(k)
        if v:
            add(f"  {k}: {v}")
    add("")
    add("Security")
    for k, v in rep["security"].items():
        add(f"  {k:<18} {v}")
    add("")
    add("Sections")
    for s in rep["sections"]:
        add(f"  {s['name']:<22} {s['size']:>9}  {s['perms']}  entropy {s['entropy']}")
    if rep["packers"]:
        add("")
        add("Packer / protection indicators")
        for p in rep["packers"]:
            add(f"  [{p['confidence']}] {p['packer']}: {'; '.join(p['evidence'])}")
    if rep["capabilities"]:
        add("")
        add("Capabilities (inferred from imports)")
        for c in rep["capabilities"]:
            add(f"  [{c['severity']:<6}] {c['name']}: {', '.join(c['evidence'][:6])}")
    if rep["crypto"]:
        add("")
        add("Crypto constants")
        seen = set()
        for h in rep["crypto"]:
            key = (h["algorithm"], h["what"], h["where"])
            if key in seen:
                continue
            seen.add(key)
            add(f"  {h['algorithm']:<18} {h['what']} @ {h['addr']} ({h['where']})")
    if rep.get("stats"):
        st = rep["stats"]
        add("")
        add(f"Functions: {st['functions']}  blocks: {st['blocks']}  instructions: {st['instructions']}  jump tables: {st['jump_tables']}  anomalies: {st['anomalies']}")
        for r in sorted(rep["functions"], key=lambda r: -r["complexity"])[:15]:
            add(f"  {r['addr']:>12} {r['name'][:40]:<40} size {r['size']:>6} blocks {r['blocks']:>4} cc {r['complexity']:>3} loops {r['loops']}")
    if rep["stack_strings"]:
        add("")
        add("Stack strings")
        for s in rep["stack_strings"][:20]:
            add(f"  {s['function']}: {s['text']!r}")
    for w in rep["warnings"]:
        add(f"warning: {w}")
    return "\n".join(L)


# ---- HTML ----------------------------------------------------------------------------------------------------------------
def cfg_svg(f: Function, label) -> str:
    """Layered layout: rank = longest path from entry over forward edges (back edges ignored), columns by order of discovery."""
    if not f.blocks:
        return ""
    order = f.reverse_postorder()
    idx = {a: i for i, a in enumerate(order)}
    rank: Dict[int, int] = {a: 0 for a in order}
    for a in order:
        for s, _ in f.blocks[a].succs:
            if s in idx and idx[s] > idx[a]:
                rank[s] = max(rank[s], rank[a] + 1)
    layers: Dict[int, List[int]] = {}
    for a in order:
        layers.setdefault(rank[a], []).append(a)
    W, H, PX, PY = 190, 0, 30, 46
    pos, heights = {}, {}
    for a in order:
        n = min(len(f.blocks[a].insns), 12)
        heights[a] = 22 + 14 * n
    ymax = 0
    y = 20
    for r in sorted(layers):
        row = layers[r]
        h = max(heights[a] for a in row)
        for i, a in enumerate(row):
            pos[a] = (20 + i * (W + PX), y)
        y += h + PY
    width = max(x for x, _ in pos.values()) + W + 20
    height = y
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" font-family="ui-monospace,monospace" font-size="10">',
           '<defs><marker id="ar" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="currentColor"/></marker></defs>']
    colors = {"taken": "#2f9e44", "fall": "#c92a2a", "jump": "#1971c2", "switch": "#9c36b5"}
    for a in order:
        x, y0 = pos[a]
        for s, kind in f.blocks[a].succs:
            if s not in pos:
                continue
            sx, sy = pos[s]
            x1, y1 = x + W / 2, y0 + heights[a]
            x2, y2 = sx + W / 2, sy
            if sy > y0:
                path = f"M{x1},{y1} C{x1},{y1 + 24} {x2},{y2 - 24} {x2},{y2}"
            else:                                         # back edge: loop around the right side
                xr = max(x, sx) + W + 12
                path = f"M{x + W},{y0 + heights[a] / 2} C{xr},{y0 + heights[a] / 2} {xr},{sy + 12} {sx + W},{sy + 12}"
            out.append(f'<path d="{path}" fill="none" stroke="{colors.get(kind, "#888")}" stroke-width="1.3" stroke-opacity=".7" marker-end="url(#ar)" style="color:{colors.get(kind, "#888")}"/>')
    for a in order:
        x, y0 = pos[a]
        blk = f.blocks[a]
        out.append(f'<g><rect x="{x}" y="{y0}" width="{W}" height="{heights[a]}" rx="4" fill="var(--bb)" stroke="var(--line)"/>')
        out.append(f'<text x="{x + 6}" y="{y0 + 13}" font-weight="bold" fill="var(--head)">{html.escape(label(a) or hex(a))}</text>')
        for i, ins in enumerate(blk.insns[:11]):
            out.append(f'<text x="{x + 6}" y="{y0 + 27 + i * 14}" fill="var(--fg)">{html.escape(ins.text()[:30])}</text>')
        if len(blk.insns) > 11:
            out.append(f'<text x="{x + 6}" y="{y0 + 27 + 11 * 14}" fill="var(--dim)">… +{len(blk.insns) - 11} more</text>')
        out.append("</g>")
    out.append("</svg>")
    return "".join(out)


def to_html(rep: dict, max_cfgs: int = 12) -> str:
    a: Optional[Analysis] = rep.get("_analysis")
    e = html.escape
    rows = rep.get("functions", [])
    top = sorted(rows, key=lambda r: -r["complexity"])[:max_cfgs]
    cfgs = ""
    if a:
        for r in top:
            f = a.functions[int(r["addr"], 16)]
            cfgs += f'<details><summary><b>{e(r["name"])}</b> <span class="dim">{r["addr"]} · {r["blocks"]} blocks · complexity {r["complexity"]} · {r["loops"]} loops</span></summary><div class="svgbox">{cfg_svg(f, a.bin.label)}</div></details>'
    sec = "".join(f'<tr><td>{e(s["name"])}</td><td>{s["size"]}</td><td>{s["perms"]}</td><td><div class="bar"><i style="width:{s["entropy"] / 8 * 100:.0f}%" class="{"hot" if s["entropy"] > 7 else ""}"></i></div> {s["entropy"]}</td></tr>' for s in rep["sections"])
    caps = "".join(f'<tr><td><span class="pill {c["severity"]}">{c["severity"]}</span></td><td>{e(c["name"])}</td><td>{e(", ".join(c["evidence"][:8]))}</td></tr>' for c in rep["capabilities"])
    cry = "".join(f'<tr><td>{e(h["algorithm"])}</td><td>{e(h["what"])}</td><td>{h["addr"]}</td><td>{e(h["where"])}</td></tr>' for h in rep["crypto"][:60])
    fn = "".join(f'<tr><td>{r["addr"]}</td><td>{e(r["name"])}</td><td>{r["size"]}</td><td>{r["blocks"]}</td><td>{r["complexity"]}</td><td>{r["loops"]}</td><td>{r["callers"]}</td><td>{e(", ".join(r["calls"][:6]))}</td></tr>' for r in rows[:600])
    sec_items = "".join(f"<li><b>{e(k)}</b> {e(str(v))}</li>" for k, v in rep["security"].items())
    pk = "".join(f'<li><span class="pill {"high" if p["confidence"] == "high" else "medium"}">{p["confidence"]}</span> {e(p["packer"])} — {e("; ".join(p["evidence"]))}</li>' for p in rep["packers"]) or "<li>No packer indicators</li>"
    st = rep.get("stats", {})
    stats = "".join(f'<div class="kpi"><b>{v}</b><span>{k.replace("_", " ")}</span></div>' for k, v in st.items())
    stack = "".join(f"<li><code>{e(s['text'])}</code> in {e(s['function'])}</li>" for s in rep["stack_strings"][:30])
    warns = "".join(f"<li>{e(w)}</li>" for w in rep["warnings"])
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Palimpsest report — {e(rep['file'].split('/')[-1])}</title><style>
:root{{--bg:#fbfaf7;--fg:#1d1d1b;--dim:#6b6a63;--line:#d9d6cc;--bb:#fff;--head:#7a3e00;--acc:#7a3e00;--card:#fff}}
@media(prefers-color-scheme:dark){{:root{{--bg:#16150f;--fg:#ebe8dc;--dim:#9b988b;--line:#3a382e;--bb:#1f1d15;--head:#f0b36a;--acc:#f0b36a;--card:#1c1a13}}}}
body{{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif}}main{{max-width:1100px;margin:0 auto;padding:28px 16px 80px}}
h1{{font-size:26px;margin:0}}h2{{margin-top:36px;border-bottom:1px solid var(--line);padding-bottom:6px;font-size:18px}}.dim{{color:var(--dim)}}
table{{border-collapse:collapse;width:100%;font-size:13px}}td,th{{padding:5px 8px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}}th{{color:var(--dim);font-weight:600}}
.kpis{{display:flex;flex-wrap:wrap;gap:10px;margin:16px 0}}.kpi{{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:8px 14px}}.kpi b{{display:block;font-size:20px}}.kpi span{{font-size:11px;color:var(--dim);text-transform:uppercase}}
.pill{{display:inline-block;border-radius:10px;padding:0 8px;font-size:11px;color:#fff;background:#6b6a63}}.pill.high{{background:#c92a2a}}.pill.medium{{background:#e8590c}}.pill.low{{background:#2f9e44}}
.bar{{display:inline-block;width:90px;height:8px;background:var(--line);border-radius:4px;vertical-align:middle}}.bar i{{display:block;height:8px;background:var(--acc);border-radius:4px}}.bar i.hot{{background:#c92a2a}}
code,.mono{{font-family:ui-monospace,monospace}}details{{border:1px solid var(--line);border-radius:8px;margin:8px 0;padding:6px 10px;background:var(--card)}}.svgbox{{overflow:auto;padding:8px 0}}
.scroll{{overflow-x:auto}}ul.sec{{columns:2;list-style:none;padding:0}}@media(max-width:600px){{ul.sec{{columns:1}}}}
</style></head><body><main>
<h1>{e(rep['file'].split('/')[-1])}</h1>
<p class="dim">{e(rep['format'])} {e(rep['type'])} · {e(rep['machine'])} · entry {rep['entry']} · {rep['size']:,} bytes · sha256 <code>{rep['hashes']['sha256'][:32]}…</code></p>
<div class="kpis">{stats}</div>{('<ul>' + warns + '</ul>') if warns else ''}
<h2>Security posture</h2><ul class="sec">{sec_items}</ul>
<h2>Packing and entropy</h2><ul>{pk}</ul><div class="scroll"><table><tr><th>Section</th><th>Size</th><th>Perms</th><th>Entropy</th></tr>{sec}</table></div>
<h2>Capabilities</h2><div class="scroll"><table><tr><th></th><th>Behaviour</th><th>Evidence</th></tr>{caps}</table></div>
<h2>Crypto constants</h2><div class="scroll"><table><tr><th>Algorithm</th><th>Constant</th><th>Address</th><th>Where</th></tr>{cry}</table></div>
{('<h2>Stack strings</h2><ul>' + stack + '</ul>') if stack else ''}
<h2>Control-flow graphs <span class="dim">(most complex functions)</span></h2>{cfgs or '<p class="dim">Not available.</p>'}
<h2>Functions</h2><div class="scroll"><table><tr><th>Address</th><th>Name</th><th>Size</th><th>Blocks</th><th>CC</th><th>Loops</th><th>Callers</th><th>Calls</th></tr>{fn}</table></div>
<p class="dim">Generated by Palimpsest in {rep['elapsed_s']}s. Static analysis only; nothing was executed.</p>
</main></body></html>"""
