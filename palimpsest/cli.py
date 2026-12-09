"""palimpsest command line."""
from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from . import report
from .analysis.functions import Analysis
from .analysis import crypto as cryptomod, entropy as entmod, strings as strmod, caps as capsmod
from .formats.binary import FormatError
from .loader import load
from .xrefs import build_xrefs


def _need_x86(b) -> None:
    why = report.analyzable(b)
    if why:
        raise SystemExit(f"palimpsest: {why}")


def _resolve(a: Analysis, spec: str) -> int:
    """A function given as hex address, decimal address, or name."""
    try:
        return int(spec, 16) if spec.lower().startswith("0x") else int(spec, 0)
    except ValueError:
        pass
    for f in a.functions.values():
        if f.name == spec:
            return f.start
    for s in a.bin.symbols:
        if s.name == spec and s.addr:
            return s.addr
    raise SystemExit(f"palimpsest: no function or symbol named {spec!r}")


def cmd_info(args) -> None:
    b = load(args.file)
    print(report.to_text(report.analyze(b)) if args.full else _info(b))


def _info(b) -> str:
    rep = report.analyze(b)
    rep.pop("_analysis", None)
    rep.pop("functions", None)
    rep["stats"] = None
    t = report.to_text({**rep, "stats": None})
    return t.split("Functions:")[0] if "Functions:" in t else t


def _data_label(b, addr: int):
    sym = b.symbol_at(addr)
    if sym:
        return sym.name
    sec = b.section_at(addr)
    return f"{sec.name}+0x{addr - sec.addr:x}" if sec else None


def cmd_disasm(args) -> None:
    b = load(args.file)
    _need_x86(b)
    a = Analysis(b).run()
    if args.target:
        start = _resolve(a, args.target)
        fn = a.functions.get(start) or a.function_containing(start)
        insns = [i for blk in sorted(fn.blocks.values(), key=lambda x: x.start) for i in blk.insns] if fn else a.disassemble(start, args.count)
        title = f"<{fn.name}>:" if fn else ""
    else:
        sec = next((s for s in b.code_sections() if s.name == ".text"), None) or b.code_sections()[0]
        insns = a.disassemble(sec.addr, args.count)
        title = f"<{sec.name}>:"
    print(title)
    leaders = {blk.start for f in a.functions.values() for blk in f.blocks.values()}
    for i in insns:
        lab = b.label(i.addr)
        if i.addr in a.functions:
            print(f"\n{i.addr:016x} <{a.functions[i.addr].name}>:")
        elif i.addr in leaders and args.labels:
            print(f".L{i.addr:x}:")
        raw = i.raw.hex(" ") if args.bytes else ""
        note = ""
        tgt = i.mem_target if i.flow not in ("call", "jmp", "cjmp") or i.operands and i.operands[0].kind == "mem" else None
        if tgt is not None:
            lab = a.import_slots.get(tgt) or (b.label(tgt) if b.is_code(tgt) else _data_label(b, tgt))
            note = f"        # {tgt:x}" + (f" <{lab}>" if lab else "")
        print(f"  {i.addr:x}:\t{raw + chr(9) if raw else ''}{i.text(lambda t: a.name_of(t) if a.code_range(t) else b.label(t))}{note}")


def cmd_functions(args) -> None:
    b = load(args.file)
    _need_x86(b)
    a = Analysis(b).run()
    refs = build_xrefs(a)
    print(f"{'address':>14}  {'size':>6} {'blk':>4} {'cc':>3} {'loop':>4} {'from':>4}  source    name")
    for f in sorted(a.functions.values(), key=lambda f: f.start):
        if f.imported and not args.all:
            continue
        callers = len({x for x, k, _ in refs.get(f.start, []) if k in ("call", "tail", "jump")})
        print(f"{f.start:>14x}  {f.size:>6} {len(f.blocks):>4} {f.complexity:>3} {len(f.loops()):>4} {callers:>4}  {f.source:<9} {f.name}{'  [noreturn]' if f.noreturn else ''}")


def cmd_cfg(args) -> None:
    b = load(args.file)
    _need_x86(b)
    a = Analysis(b).run()
    fn = a.functions.get(_resolve(a, args.function))
    if fn is None:
        raise SystemExit("palimpsest: not a recovered function entry")
    if args.format == "svg":
        print(report.cfg_svg(fn, b.label))
    elif args.format == "dot":
        print(f'digraph "{fn.name}" {{ node [shape=box fontname=monospace];')
        for blk in fn.blocks.values():
            body = "\\l".join(i.text().replace('"', '\\"') for i in blk.insns[:14]) + "\\l"
            print(f'  b{blk.start:x} [label="{blk.start:x}\\n{body}"];')
            for s, k in blk.succs:
                print(f'  b{blk.start:x} -> b{s:x} [label="{k}"];')
        print("}")
    else:
        idom = fn.dominators()
        print(f"{fn.name}  blocks={len(fn.blocks)} edges={fn.edge_count} complexity={fn.complexity}")
        loops = dict(fn.loops())
        for blk in sorted(fn.blocks.values(), key=lambda x: x.start):
            tags = []
            if blk.start in loops:
                tags.append(f"loop header ({len(loops[blk.start])} blocks)")
            if blk.start in idom and idom[blk.start] != blk.start:
                tags.append(f"idom {idom[blk.start]:x}")
            print(f"\n{blk.start:x}-{blk.end:x}  {' | '.join(tags)}")
            for i in blk.insns:
                print(f"    {i.addr:x}: {i.text(lambda t: a.name_of(t))}")
            print("    -> " + ", ".join(f"{s:x} ({k})" for s, k in blk.succs) if blk.succs else "    (exit)")


def cmd_strings(args) -> None:
    b = load(args.file)
    ss = strmod.find_strings(b, args.min)
    if report.analyzable(b) is None and not args.no_stack:
        a = Analysis(b).run()
        ss += strmod.find_stack_strings(a, args.min)
        refs = build_xrefs(a)
        from .xrefs import string_xrefs
        users = string_xrefs(a, ss, refs)
    else:
        users = {}
    for s in ss:
        extra = ""
        if s.addr in users and args.xrefs:
            extra = "   <- " + ", ".join(sorted({fn for fn, _ in users[s.addr]}))
        print(f"{s.addr:>12x}  {s.encoding:<5} {s.section:<10} {s.text}{extra}")


def cmd_xrefs(args) -> None:
    b = load(args.file)
    _need_x86(b)
    a = Analysis(b).run()
    refs = build_xrefs(a)
    t = _resolve(a, args.target)
    rows = refs.get(t, [])
    print(f"{len(rows)} reference(s) to {a.name_of(t)} (0x{t:x})")
    for addr, kind, fn in sorted(rows):
        print(f"  {addr:x}  {kind:<7} in {fn}")


def cmd_crypto(args) -> None:
    b = load(args.file)
    a = Analysis(b).run() if report.analyzable(b) is None else None
    hits = cryptomod.find_crypto(b, a)
    for h in hits:
        print(f"{h.addr:>12x}  {h.kind:<9} {h.algorithm:<18} {h.what}  ({h.where})")
    if not hits:
        print("no known cryptographic constants found")


def cmd_entropy(args) -> None:
    b = load(args.file)
    finds, rows = entmod.detect_packers(b)
    for r in rows:
        bar = "#" * int(r["entropy"] / 8 * 40)
        print(f"{r['name']:<22} {r['size']:>9} {r['perms']}  {r['entropy']:5.2f} {bar}")
    print()
    for f in finds:
        print(f"[{f.confidence}] {f.packer}: {'; '.join(f.evidence)}")
    if not finds:
        print("no packer indicators")


def cmd_caps(args) -> None:
    b = load(args.file)
    found = capsmod.infer(b)
    for c in found:
        print(f"[{c.severity:<6}] {c.name}: {c.description}\n          evidence: {', '.join(c.evidence)}")
    if not found:
        print("no capability rules matched the imported APIs")


def cmd_diff(args) -> None:
    from .analysis.diff import diff
    A, B = load(args.a), load(args.b)
    _need_x86(A); _need_x86(B)
    r = diff(Analysis(A).run(), Analysis(B).run())
    print(f"identical {len(r.identical)}  changed {len(r.changed)}  only in A {len(r.only_a)}  only in B {len(r.only_b)}")
    for m in sorted(r.changed, key=lambda m: m.similarity):
        print(f"  ~ {m.a.name:<30} -> {m.b.name:<30} similarity {m.similarity:.2f} ({m.how})  blocks {len(m.a.blocks)}->{len(m.b.blocks)}")
    for f in r.only_a:
        print(f"  - {f.name} ({f.start:x})")
    for f in r.only_b:
        print(f"  + {f.name} ({f.start:x})")


def cmd_report(args) -> None:
    b = load(args.file)
    rep = report.analyze(b)
    out = {"json": report.to_json, "text": report.to_text, "html": report.to_html}[args.format](rep)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(out)
        print(f"wrote {args.output}")
    else:
        print(out)


def cmd_serve(args) -> None:
    from .server import serve
    serve(args.files, args.host, args.port, not args.no_open)


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="palimpsest", description="Static binary analysis for ELF and PE: disassembly, CFGs, functions, strings, crypto, packers.")
    sub = p.add_subparsers(dest="cmd", required=True)
    def add(name, fn, help_, *arg_specs):
        sp = sub.add_parser(name, help=help_)
        for a, kw in arg_specs:
            sp.add_argument(*a if isinstance(a, tuple) else (a,), **kw)
        sp.set_defaults(fn=fn)
    F = ("file", {})
    add("info", cmd_info, "headers, security posture, sections, packers, capabilities", (F), (("--full",), {"action": "store_true", "help": "include function statistics"}))
    add("disasm", cmd_disasm, "disassemble a function or the start of .text", F, (("target",), {"nargs": "?"}), (("-n", "--count"), {"type": int, "default": 60}),
        (("--bytes",), {"action": "store_true"}), (("--labels",), {"action": "store_true"}))
    add("functions", cmd_functions, "list recovered functions", F, (("--all",), {"action": "store_true", "help": "include PLT/import thunks"}))
    add("cfg", cmd_cfg, "control-flow graph of one function", F, (("function",), {}), (("--format",), {"choices": ["text", "dot", "svg"], "default": "text"}))
    add("strings", cmd_strings, "ASCII, UTF-16 and stack-built strings", F, (("--min",), {"type": int, "default": 5}), (("--xrefs",), {"action": "store_true"}), (("--no-stack",), {"action": "store_true"}))
    add("xrefs", cmd_xrefs, "who references an address or function", F, (("target",), {}))
    add("crypto", cmd_crypto, "cryptographic constants and tables", F)
    add("entropy", cmd_entropy, "per-section entropy and packer indicators", F)
    add("caps", cmd_caps, "capabilities inferred from imports", F)
    sp = sub.add_parser("diff", help="compare the functions of two binaries")
    sp.add_argument("a"); sp.add_argument("b"); sp.set_defaults(fn=cmd_diff)
    add("report", cmd_report, "full report as text, JSON or HTML", F, (("--format",), {"choices": ["text", "json", "html"], "default": "text"}), (("-o", "--output"), {}))
    sp = sub.add_parser("serve", help="open the interactive web UI (drag and drop binaries onto it)")
    sp.add_argument("files", nargs="*")
    sp.add_argument("--host", default="127.0.0.1")
    sp.add_argument("--port", type=int, default=8765)
    sp.add_argument("--no-open", action="store_true")
    sp.set_defaults(fn=cmd_serve)
    args = p.parse_args(argv)
    try:
        args.fn(args)
    except FormatError as e:
        print(f"palimpsest: {e}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
