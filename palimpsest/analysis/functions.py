"""Function discovery and control-flow-graph recovery.

Method (recursive descent, then gap filling):
  1. Seeds: symbols, exports, entry point, unwind-table ranges (.eh_frame / .pdata), thunks to imports.
  2. Each seed is explored by following fall-through, jumps and calls; direct calls add new seeds.
  3. Indirect jumps are resolved when they match a compiler jump-table idiom (bounded by the guarding compare).
  4. Calls to functions that never return (exit, abort, __stack_chk_fail, and any function proven to end only in
     such calls or `hlt`/`ud2`) terminate their block, so code after them is not mistaken for part of the function.
  5. Code not reached by any of that is scanned for function prologues, repeatedly, until nothing new appears.

Everything that looked wrong (undecodable bytes, jumps into the middle of an instruction, jump tables that ran off
the section) is recorded as an anomaly on the function rather than silently skipped.
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple

from ..formats.binary import Binary, Section
from ..x86 import Insn, decode

NORETURN_NAMES = {
    "exit", "_exit", "_Exit", "abort", "__stack_chk_fail", "__assert_fail", "__assert", "__assert_perror_fail",
    "longjmp", "_longjmp", "siglongjmp", "__longjmp_chk", "pthread_exit", "__cxa_throw", "__cxa_rethrow",
    "__cxa_bad_cast", "__cxa_bad_typeid", "__cxa_throw_bad_array_new_length", "_Unwind_Resume", "__fortify_fail",
    "__chk_fail", "__libc_fatal", "quick_exit", "err", "errx", "verr", "verrx", "__gmon_start__abort",
    "ExitProcess", "ExitThread", "TerminateProcess_", "RaiseException_", "_CxxThrowException", "abort_message",
    "std::terminate", "_ZSt9terminatev", "_ZSt17__throw_bad_allocv", "_ZSt20__throw_length_errorPKc",
    "_ZSt19__throw_logic_errorPKc", "_ZSt24__throw_out_of_range_fmtPKcz", "_ZSt16__throw_bad_castv",
    "_ZSt20__throw_out_of_rangePKc", "_ZSt25__throw_bad_function_callv", "_ZSt28__throw_bad_array_new_lengthv",
    "_ZSt17__throw_bad_allocv", "__stack_chk_fail_local", "rust_panic", "__rust_start_panic",
    "_ZN4core9panicking5panic", "_ZN4core9panicking9panic_fmt", "_ZN4core9panicking18panic_bounds_check",
}


@dataclass
class Block:
    start: int
    end: int
    insns: List[Insn]
    succs: List[Tuple[int, str]] = field(default_factory=list)     # (address, kind)
    preds: List[int] = field(default_factory=list)

    @property
    def last(self) -> Insn:
        return self.insns[-1]


@dataclass
class Function:
    start: int
    name: str
    source: str                                   # symbol | eh_frame | pdata | entry | call | prologue | export | thunk
    end: int = 0
    blocks: Dict[int, Block] = field(default_factory=dict)
    calls: List[Tuple[int, int, str]] = field(default_factory=list)    # (call site, target, "call"|"tail"|"indirect")
    switches: Dict[int, List[int]] = field(default_factory=dict)       # jump-table site -> targets
    anomalies: List[str] = field(default_factory=list)
    noreturn: bool = False
    size_hint: int = 0                            # from unwind tables / symbol size
    thunk_to: Optional[str] = None                # import name when the function is only `jmp [slot]`
    imported: bool = False

    @property
    def size(self) -> int:
        return self.end - self.start

    @property
    def insn_count(self) -> int:
        return sum(len(b.insns) for b in self.blocks.values())

    @property
    def edge_count(self) -> int:
        return sum(len(b.succs) for b in self.blocks.values())

    @property
    def complexity(self) -> int:
        """McCabe cyclomatic complexity with a virtual exit node: E - N + 1 + (number of exit blocks)."""
        if not self.blocks:
            return 1
        exits = sum(1 for b in self.blocks.values() if not b.succs) or 1
        return max(1, self.edge_count - len(self.blocks) + 1 + exits)

    def dominators(self) -> Dict[int, int]:
        """Immediate dominators (Cooper-Harvey-Kennedy). The entry maps to itself."""
        order = self.reverse_postorder()
        index = {a: i for i, a in enumerate(order)}
        idom: Dict[int, int] = {self.start: self.start}
        changed = True
        while changed:
            changed = False
            for a in order[1:]:
                preds = [p for p in self.blocks[a].preds if p in idom]
                if not preds:
                    continue
                new = preds[0]
                for p in preds[1:]:
                    x, y = p, new
                    while x != y:
                        while index[x] > index[y]:
                            x = idom[x]
                        while index[y] > index[x]:
                            y = idom[y]
                    new = x
                if idom.get(a) != new:
                    idom[a] = new
                    changed = True
        return idom

    def reverse_postorder(self) -> List[int]:
        seen: Set[int] = set()
        post: List[int] = []
        stack = [(self.start, iter(self.blocks[self.start].succs if self.start in self.blocks else []))]
        seen.add(self.start)
        while stack:
            node, it = stack[-1]
            for succ, _ in it:
                if succ in self.blocks and succ not in seen:
                    seen.add(succ)
                    stack.append((succ, iter(self.blocks[succ].succs)))
                    break
            else:
                post.append(node)
                stack.pop()
        return post[::-1]

    def loops(self) -> List[Tuple[int, Set[int]]]:
        """Natural loops as (header, body blocks), found from back edges (an edge whose target dominates its source)."""
        if self.start not in self.blocks:
            return []
        idom = self.dominators()

        def dominates(a: int, b: int) -> bool:
            while True:
                if a == b:
                    return True
                nxt = idom.get(b)
                if nxt is None or nxt == b:
                    return a == b
                b = nxt

        found: Dict[int, Set[int]] = {}
        for src, blk in self.blocks.items():
            if src not in idom:
                continue
            for dst, _ in blk.succs:
                if dst in self.blocks and dst in idom and dominates(dst, src):
                    body = found.setdefault(dst, {dst})
                    stack = [src]
                    while stack:
                        n = stack.pop()
                        if n not in body:
                            body.add(n)
                            stack.extend(p for p in self.blocks[n].preds if p in idom)
        return sorted(found.items())


class Analysis:
    def __init__(self, binary: Binary, max_functions: int = 200000) -> None:
        self.bin = binary
        self.functions: Dict[int, Function] = {}
        self.max_functions = max_functions
        self._code: List[Tuple[int, int, bytes]] = []
        for s in binary.code_sections():
            self._code.append((s.addr, s.end, binary.section_bytes(s)))
        if not self._code:                              # stripped of section headers: use executable segments
            for g in binary.segments:
                if g.kind == "LOAD" and g.executable:
                    self._code.append((g.vaddr, g.vaddr + g.filesz, binary.read(g.vaddr, g.filesz)))
        self._code.sort()
        self._starts = [c[0] for c in self._code]
        self._cache: Dict[int, Insn] = {}
        self.import_slots: Dict[int, str] = {i.slot: i.name for i in binary.imports if i.slot}
        self.stub_names: Dict[int, str] = {i.stub: i.name for i in binary.imports if i.stub}
        for s in binary.symbols:
            if s.imported and s.addr and s.kind == "func":          # PE-style resolved thunks
                self.stub_names.setdefault(s.addr, s.name)
        self.noreturn: Set[int] = set()
        self._noreturn_imports = {n for n in (i.name for i in binary.imports) if n in NORETURN_NAMES}
        self.strong: Dict[int, str] = {}                # seed address -> source
        self._size_hints: Dict[int, int] = {a: sz for a, sz, _ in binary.function_hints if sz}
        self.xrefs_code: Dict[int, List[Tuple[int, str]]] = {}
        self._noreturn_stub_addrs = {a for a, n in self.stub_names.items() if n in NORETURN_NAMES}
        self._noreturn_slot_addrs = {a for a, n in self.import_slots.items() if n in NORETURN_NAMES}

    # ---- decoding ------------------------------------------------------------------------------------------
    def code_range(self, addr: int) -> Optional[Tuple[int, int, bytes]]:
        i = bisect.bisect_right(self._starts, addr) - 1
        if i >= 0:
            lo, hi, buf = self._code[i]
            if lo <= addr < hi and addr - lo < len(buf):
                return self._code[i]
        return None

    def insn_at(self, addr: int) -> Optional[Insn]:
        got = self._cache.get(addr)
        if got is not None:
            return got
        rng = self.code_range(addr)
        if rng is None:
            return None
        lo, hi, buf = rng
        ins = decode(buf, addr - lo, addr)
        if addr + ins.size > hi:
            ins = Insn(addr, 1, bytes(buf[addr - lo: addr - lo + 1]), "(bad)", bad=True)
        self._cache[addr] = ins
        return ins

    def disassemble(self, start: int, count: int = 40) -> List[Insn]:
        out = []
        a = start
        for _ in range(count):
            ins = self.insn_at(a)
            if ins is None:
                break
            out.append(ins)
            a = ins.end
        return out

    # ---- naming ----------------------------------------------------------------------------------------------
    def name_of(self, addr: int) -> str:
        if addr in self.stub_names:
            return self.stub_names[addr]
        sym = self.bin.symbol_at(addr)
        if sym and sym.kind in ("func", "notype"):
            return sym.name
        return f"sub_{addr:x}"

    def call_target_name(self, ins: Insn) -> Optional[str]:
        """Name of what a call/jmp instruction reaches: a function, an import, or None."""
        if ins.target is not None:
            return self.name_of(ins.target)
        slot = ins.mem_target
        if slot is not None and slot in self.import_slots:
            return self.import_slots[slot]
        for op in ins.operands:                               # call [abs] on non-PIE 32-bit style
            if op.kind == "mem" and op.base is None and op.index is None and op.disp in self.import_slots:
                return self.import_slots[op.disp]
        return None

    def _is_noreturn_call(self, ins: Insn) -> bool:
        if ins.flow == "call" and ins.target is not None:
            return ins.target in self.noreturn or ins.target in self._noreturn_stub_addrs
        if ins.flow == "icall":
            slot = ins.mem_target
            return slot is not None and slot in self._noreturn_slot_addrs
        return False

    # ---- seeds -----------------------------------------------------------------------------------------------
    def _collect_seeds(self) -> None:
        b = self.bin
        def add(addr: int, source: str) -> None:
            if addr and self.code_range(addr) is not None and addr not in self.strong:
                self.strong[addr] = source
        for s in b.symbols:
            if s.kind == "func" and not s.imported and s.addr and s.source != "plt":
                add(s.addr, "symbol")
        for e in b.exports:
            add(e.addr, "export")
        for a, size, src in b.function_hints:
            add(a, src)
        if b.entry:
            add(b.entry, "entry")
        for a in b.info.get("init_functions", []):
            add(a, "init")

    # ---- exploration ------------------------------------------------------------------------------------------
    def explore(self, start: int, source: str = "call") -> Function:
        fn = Function(start, self.name_of(start), source)
        insns: Dict[int, Insn] = {}
        leaders: Set[int] = {start}
        edges: Dict[int, List[Tuple[int, str]]] = {}
        work = [start]
        steps = 0
        sec_limit = 400000
        while work and steps < sec_limit:
            a = work.pop()
            while True:
                if a in insns:
                    break
                ins = self.insn_at(a)
                if ins is None:
                    fn.anomalies.append(f"control flow leaves the code section at 0x{a:x}")
                    break
                if ins.bad:
                    fn.anomalies.append(f"undecodable bytes at 0x{a:x}: {ins.raw.hex()}")
                    insns[a] = ins
                    break
                steps += 1
                insns[a] = ins
                flow = ins.flow
                nxt = ins.end
                if flow == "seq" or flow == "trap":
                    a = nxt
                    continue
                if flow == "call":
                    t = ins.target
                    if t is not None and self.code_range(t) is not None:
                        fn.calls.append((a, t, "call"))
                        self.xrefs_code.setdefault(t, []).append((a, "call"))
                    if self._is_noreturn_call(ins):
                        break
                    a = nxt
                    continue
                if flow == "icall":
                    name = self.call_target_name(ins)
                    fn.calls.append((a, 0, "indirect:" + name if name else "indirect"))
                    if self._is_noreturn_call(ins):
                        break
                    a = nxt
                    continue
                if flow == "cjmp":
                    t = ins.target
                    edges.setdefault(a, []).append((nxt, "fall"))
                    if t is not None and self.code_range(t) is not None:
                        if t in self.strong and t != start:
                            fn.calls.append((a, t, "tail"))
                            self.xrefs_code.setdefault(t, []).append((a, "tail"))
                        else:
                            edges[a].append((t, "taken"))
                            leaders.add(t)
                            work.append(t)
                            self.xrefs_code.setdefault(t, []).append((a, "cjump"))
                    leaders.add(nxt)
                    a = nxt
                    continue
                if flow == "jmp":
                    t = ins.target
                    if t is not None and self.code_range(t) is not None:
                        if t in self.strong and t != start:
                            fn.calls.append((a, t, "tail"))
                            self.xrefs_code.setdefault(t, []).append((a, "tail"))
                        else:
                            edges.setdefault(a, []).append((t, "jump"))
                            leaders.add(t)
                            work.append(t)
                            self.xrefs_code.setdefault(t, []).append((a, "jump"))
                    elif t is not None:
                        fn.anomalies.append(f"jump to unmapped address 0x{t:x} at 0x{a:x}")
                    break
                if flow == "ijmp":
                    targets = self._resolve_jump_table(a, ins, fn)
                    if targets:
                        fn.switches[a] = targets
                        for t in targets:
                            edges.setdefault(a, []).append((t, "switch"))
                            leaders.add(t)
                            work.append(t)
                            self.xrefs_code.setdefault(t, []).append((a, "switch"))
                    else:
                        name = self.call_target_name(ins)
                        if name:                                     # jmp [GOT slot]: a tail call into an import
                            fn.calls.append((a, 0, "tail:" + name))
                            if fn.thunk_to is None and len(insns) <= 3:
                                fn.thunk_to = name
                        else:
                            fn.calls.append((a, 0, "indirect-jump"))
                    break
                # ret / halt
                break
        self._finish(fn, insns, leaders, edges)
        return fn

    def _finish(self, fn: Function, insns: Dict[int, Insn], leaders: Set[int], edges: Dict[int, List[Tuple[int, str]]]) -> None:
        addrs = sorted(insns)
        # a branch target in the middle of another instruction is overlapping code: note it, split anyway
        starts = set(addrs)
        for l in sorted(leaders):
            if l not in starts and l in leaders and any(a < l < insns[a].end for a in self._nearby(addrs, l)):
                fn.anomalies.append(f"jump target 0x{l:x} lands inside an instruction (overlapping or obfuscated code)")
        blocks: Dict[int, Block] = {}
        cur: List[Insn] = []
        for a in addrs:
            ins = insns[a]
            if cur and (a in leaders or cur[-1].end != a):
                self._close(blocks, cur, edges, leaders)
                cur = []
            cur.append(ins)
            if ins.flow in ("jmp", "ijmp", "ret", "halt") or ins.bad or (ins.flow == "cjmp"):
                self._close(blocks, cur, edges, leaders)
                cur = []
            elif ins.flow in ("call", "icall") and self._is_noreturn_call(ins):
                self._close(blocks, cur, edges, leaders, noreturn=True)
                cur = []
        if cur:
            self._close(blocks, cur, edges, leaders)
        for b in blocks.values():
            for succ, _ in b.succs:
                if succ in blocks:
                    blocks[succ].preds.append(b.start)
        fn.blocks = blocks
        fn.end = max((b.end for b in blocks.values()), default=fn.start)
        # a function whose every exit is a noreturn call / halt never returns
        terminals = [b for b in blocks.values() if not b.succs]
        fn.noreturn = bool(terminals) and all(
            t.last.flow == "halt" or (t.last.flow in ("call", "icall") and self._is_noreturn_call(t.last)) or t.last.flow == "ijmp" and False
            for t in terminals) and not any(t.last.flow == "ret" for t in terminals) and not any(
            t.last.flow in ("ijmp", "jmp") and not t.succs for t in terminals)

    @staticmethod
    def _nearby(addrs: List[int], l: int) -> List[int]:
        i = bisect.bisect_left(addrs, l)
        return addrs[max(0, i - 3): i]

    def _close(self, blocks: Dict[int, Block], cur: List[Insn], edges, leaders, noreturn: bool = False) -> None:
        last = cur[-1]
        blk = Block(cur[0].addr, last.end, list(cur))
        if noreturn:
            pass
        elif last.addr in edges:
            blk.succs = list(edges[last.addr])
        elif last.flow in ("seq", "trap", "call", "icall"):
            blk.succs = [(last.end, "fall")]
        blocks[blk.start] = blk

    # ---- jump tables -----------------------------------------------------------------------------------------
    def _resolve_jump_table(self, site: int, ins: Insn, fn: Function) -> List[int]:
        """Resolve `jmp reg` / `jmp [table + idx*8]` from the compiler idioms:

          PIC:      lea B,[rip+T]; movsxd R,DWORD PTR [B+I*4]; add R,B; jmp R      (entries are int32 offsets from T)
          non-PIC:  jmp QWORD PTR [I*8+T]                                          (entries are absolute pointers)
          absolute: mov R,QWORD PTR [I*8+T]; jmp R
        The entry count comes from the guarding `cmp I,N; ja default` when present, otherwise from the table's valid prefix.
        """
        if not ins.operands:
            return []
        op = ins.operands[0]
        table = None
        entry_size = 8
        relative_base = None
        if op.kind == "mem" and op.base is None and op.index and op.disp:
            table, entry_size = op.disp & 0xFFFFFFFFFFFFFFFF, op.scale
            index_reg = op.index
        elif op.kind == "reg":
            reg = op.reg
            window = self._backward(site, 24)
            found = self._match_pic_table(window, reg)
            if found is None:
                return []
            table, relative_base, entry_size, index_reg = found
        else:
            return []
        if not self.bin.is_mapped(table):
            return []
        limit = self._table_bound(site, index_reg)
        out: List[int] = []
        sec = self.code_range(site)
        lo, hi = (sec[0], sec[1]) if sec else (0, 0)
        func_floor = fn.start
        for i in range(limit if limit else 256):
            raw = self.bin.read(table + i * entry_size, entry_size)
            if len(raw) < entry_size:
                break
            if relative_base is not None:
                t = (relative_base + int.from_bytes(raw, "little", signed=True)) & 0xFFFFFFFFFFFFFFFF
            else:
                t = int.from_bytes(raw, "little")
            if not (lo <= t < hi):
                if limit:
                    fn.anomalies.append(f"jump table at 0x{table:x}: entry {i} points outside the code section")
                break
            if not limit:
                ceil = func_floor + (self._size_hints.get(func_floor) or 0x40000)
                if not (func_floor - 0x4000 <= t < ceil) or not self._plausible_code(t):
                    break
            out.append(t)
        return sorted(set(out)) if out else []

    def _plausible_code(self, addr: int, count: int = 4) -> bool:
        """`count` consecutive instructions decode cleanly from addr (used to tell a real table entry from adjacent data)."""
        a = addr
        for _ in range(count):
            ins = self.insn_at(a)
            if ins is None or ins.bad:
                return False
            if ins.flow in ("jmp", "ret", "ijmp", "halt"):
                return True
            a = ins.end
        return True

    def _backward(self, site: int, n: int) -> List[Insn]:
        """The n instructions before `site` in address order (compilers emit the table dispatch contiguously)."""
        rng = self.code_range(site)
        if rng is None:
            return []
        lo = rng[0]
        # re-sync by decoding forward from a safe earlier point
        start = max(lo, site - n * 15)
        found: List[Insn] = []
        for base in range(start, site + 1):
            a = base
            cand: List[Insn] = []
            ok = False
            while a < site:
                i = self.insn_at(a)
                if i is None or i.bad:
                    break
                cand.append(i)
                a = i.end
                if a == site:
                    ok = True
            if ok and len(cand) >= min(n, 4):
                found = cand
                break
        return found[-n:]

    def _match_pic_table(self, window: List[Insn], reg: str):
        """Backward slice from `jmp reg`. Returns (table, relative_base_or_None, entry_size, index_reg_name_or_None).

        Handles: add R,B / movsxd R,[B+I*4] / lea B,[rip+T]            (gcc/clang -O2 PIC)
                 add R,X / cdqe / mov eax,[D+T*1] / lea D,[I*4] ...      (gcc -O0 PIC)
                 mov R,[I*8+T]                                           (absolute, -O0 non-PIE)
        """
        reg32 = _alias32(reg)
        names = (reg, reg32)
        def rip_lea(r: str, before: List[Insn]):
            for i in reversed(before):
                if i.mnemonic == "lea" and i.operands[0].kind == "reg" and _alias64(i.operands[0].reg) == _alias64(r) \
                        and len(i.operands) == 2 and i.operands[1].rip_target is not None:
                    return i.operands[1].rip_target
            return None
        # absolute: mov R, QWORD PTR [I*8 + T]
        for i in reversed(window):
            if i.mnemonic == "mov" and len(i.operands) == 2 and i.operands[0].kind == "reg" and _alias64(i.operands[0].reg) == _alias64(reg):
                m = i.operands[1]
                if m.kind == "mem" and m.base is None and m.index and m.scale == 8 and m.disp:
                    return m.disp & 0xFFFFFFFFFFFFFFFF, None, 8, m.index
                break
        add_i = next((i for i in reversed(window) if i.mnemonic == "add" and len(i.operands) == 2
                      and i.operands[0].kind == "reg" and _alias64(i.operands[0].reg) == _alias64(reg)
                      and i.operands[1].kind == "reg"), None)
        if add_i is None:
            return None
        pos = window.index(add_i)
        before = window[:pos]
        rel_base = rip_lea(add_i.operands[1].reg, before)
        load = next((i for i in reversed(before) if i.mnemonic in ("movsxd", "mov", "movsx") and len(i.operands) == 2
                     and i.operands[0].kind == "reg" and _alias64(i.operands[0].reg) == _alias64(reg)
                     and i.operands[1].kind == "mem" and i.operands[1].size in (4, 32)), None)
        if load is None:
            return None
        m = load.operands[1]
        before_load = before[:before.index(load)]
        table = None
        idx = m.index
        for r in (m.base, m.index):
            if r:
                t = rip_lea(r, before_load)
                if t is not None:
                    table = t
                    idx = m.index if r == m.base else m.base
                    break
        if table is None and m.rip_target is not None:
            table = m.rip_target
        if table is None:
            return None
        if rel_base is None:
            rel_base = table
        return table, rel_base, 4, idx

    def _table_bound(self, site: int, index_reg: Optional[str]) -> int:
        """N+1 from the nearest `cmp X, N; ja default` guarding the dispatch, else 0 (unknown)."""
        win = self._backward(site, 40)
        for k in range(len(win) - 2, -1, -1):
            ins = win[k]
            if ins.mnemonic == "cmp" and len(ins.operands) == 2 and ins.operands[1].kind == "imm" \
                    and win[k + 1].mnemonic in ("ja", "jae", "jg", "jb", "jbe", "jnbe", "jnb") and 0 <= ins.operands[1].value < 4096:
                v = ins.operands[1].value
                return v + 1 if win[k + 1].mnemonic in ("ja", "jnbe", "jg") else v
        return 0

    # ---- driver ----------------------------------------------------------------------------------------------
    def run(self, scan_gaps: bool = True) -> "Analysis":
        self._collect_seeds()
        # the entry thunk and PLT stubs are functions too
        for stub, nm in self.stub_names.items():
            if self.code_range(stub) is not None:
                self.strong.setdefault(stub, "plt")
        pending = sorted(self.strong)
        done: Set[int] = set()
        for _round in range(4):
            changed_noreturn = False
            while pending:
                a = pending.pop()
                if a in done or len(self.functions) >= self.max_functions:
                    continue
                done.add(a)
                fn = self.explore(a, self.strong.get(a, "call"))
                fn.imported = a in self.stub_names
                if fn.imported:
                    fn.name = self.stub_names[a]
                self.functions[a] = fn
                for site, t, kind in fn.calls:
                    if kind == "call" and t not in self.strong and self.code_range(t) is not None:
                        self.strong[t] = "call"
                        pending.append(t)
            # infer noreturn functions and re-explore their callers
            new_nr = {a for a, f in self.functions.items() if f.noreturn and a not in self.noreturn and not f.imported}
            if new_nr:
                self.noreturn |= new_nr
                changed_noreturn = True
                callers = {fa for fa, f in self.functions.items() if any(t in new_nr for _, t, k in f.calls if k == "call")}
                for fa in callers:
                    done.discard(fa)
                    pending.append(fa)
            if not changed_noreturn:
                break
        if scan_gaps:
            self._fill_gaps()
        self._split_inner_entries()
        for fn in self.functions.values():
            if fn.name.startswith("sub_") and fn.start in self.strong:
                fn.source = self.strong[fn.start]
        # unwind tables give authoritative sizes
        hints = {a: s for a, s, _ in self.bin.function_hints}
        for a, fn in self.functions.items():
            if a in hints:
                fn.size_hint = hints[a]
        return self

    def _split_inner_entries(self) -> None:
        """A function that contains another function's entry point inside its own blocks was merged by over-eager flow
        (typically a fall-through into the next function after a missed noreturn call). Re-explore it with the inner entry as a
        boundary."""
        for _ in range(3):
            starts = sorted(self.functions)
            redo = []
            for a in starts:
                fn = self.functions[a]
                if fn.imported:
                    continue
                inner = [s for s in starts if a < s < fn.end and s in self.strong and any(s in blk.preds or s == blk.start for blk in fn.blocks.values())
                         and self.strong[s] in ("symbol", "eh_frame", "pdata", "export", "plt")]
                if inner:
                    redo.append(a)
            if not redo:
                return
            for a in redo:
                self.functions[a] = self.explore(a, self.functions[a].source)

    def _fill_gaps(self) -> None:
        for _ in range(6):
            covered = self._covered_ranges()
            added = 0
            for lo, hi, buf in self._code:
                sec = self.bin.section_at(lo)
                if sec is not None and sec.name in (".plt", ".plt.got", ".plt.sec", ".init", ".fini", ".iplt"):
                    continue
                for gs, ge in _gaps(lo, hi, covered):
                    for cand in self._prologue_candidates(gs, ge):
                        if cand in self.functions:
                            continue
                        fn = self.explore(cand, "prologue")
                        if fn.insn_count < 2 or any("undecodable" in x for x in fn.anomalies[:1]):
                            continue
                        self.strong[cand] = "prologue"
                        self.functions[cand] = fn
                        for site, t, kind in fn.calls:
                            if kind == "call" and t not in self.functions and self.code_range(t) is not None:
                                self.strong[t] = "call"
                                self.functions[t] = self.explore(t, "call")
                        added += 1
                        covered = self._covered_ranges()
            if not added:
                break

    def _covered_ranges(self) -> List[Tuple[int, int]]:
        spans = []
        for fn in self.functions.values():
            for blk in fn.blocks.values():
                spans.append((blk.start, blk.end))
        spans.sort()
        merged: List[Tuple[int, int]] = []
        for s, e in spans:
            if merged and s <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], e))
            else:
                merged.append((s, e))
        return merged

    def _prologue_candidates(self, start: int, end: int) -> Iterable[int]:
        rng = self.code_range(start)
        if rng is None:
            return
        lo, hi, buf = rng
        a = (start + 15) & ~15 if start & 15 else start
        # skip alignment padding (nop / int3 / zero bytes) before the candidate
        while a < end:
            off = a - lo
            chunk = buf[off: off + 16]
            if len(chunk) < 4:
                break
            if _looks_like_prologue(chunk):
                yield a
            a += 16

    # ---- queries ---------------------------------------------------------------------------------------------
    def function_containing(self, addr: int) -> Optional[Function]:
        best = None
        for a in sorted(self.functions):
            if a > addr:
                break
            fn = self.functions[a]
            if fn.blocks and any(b.start <= addr < b.end for b in fn.blocks.values()):
                best = fn
        return best

    def call_graph(self) -> Dict[int, Set[int]]:
        g: Dict[int, Set[int]] = {}
        for a, fn in self.functions.items():
            g[a] = {t for _, t, k in fn.calls if t and t in self.functions and k in ("call", "tail")}
        return g


def _gaps(lo: int, hi: int, covered: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    out = []
    cur = lo
    i = bisect.bisect_left(covered, (lo, 0))
    if i > 0 and covered[i - 1][1] > lo:
        cur = covered[i - 1][1]
    while i < len(covered) and covered[i][0] < hi:
        s, e = covered[i]
        if s > cur:
            out.append((cur, s))
        cur = max(cur, e)
        i += 1
    if cur < hi:
        out.append((cur, hi))
    return out


_PROLOGUES = (
    bytes.fromhex("f30f1efa"),                 # endbr64
    bytes.fromhex("554889e5"),                 # push rbp; mov rbp,rsp
    bytes.fromhex("4883ec"),                   # sub rsp,imm8
    bytes.fromhex("4881ec"),                   # sub rsp,imm32
    bytes.fromhex("4157"), bytes.fromhex("4156"), bytes.fromhex("4155"), bytes.fromhex("4154"),
    bytes.fromhex("55"), bytes.fromhex("53"),  # push rbp / push rbx at a 16-byte boundary
)


def _looks_like_prologue(chunk: bytes) -> bool:
    if chunk[:4] == b"\xf3\x0f\x1e\xfa":
        return True
    if chunk[:4] == b"\x55\x48\x89\xe5":
        return True
    if chunk[:3] in (b"\x48\x83\xec", b"\x48\x81\xec"):
        return True
    if chunk[0] == 0x41 and 0x54 <= chunk[1] <= 0x57:
        return True
    if chunk[0] in (0x55, 0x53) and chunk[1:3] in (b"\x48\x89", b"\x48\x83", b"\x48\x81", b"\x41\x54", b"\x41\x55", b"\x41\x56", b"\x41\x57"):
        return True
    return False


_ALIAS64 = {"eax": "rax", "ecx": "rcx", "edx": "rdx", "ebx": "rbx", "esp": "rsp", "ebp": "rbp", "esi": "rsi", "edi": "rdi"}
for _i in range(8, 16):
    _ALIAS64[f"r{_i}d"] = f"r{_i}"
_ALIAS32 = {v: k for k, v in _ALIAS64.items()}


def _alias64(r: str) -> str:
    return _ALIAS64.get(r, r)


def _alias32(r: str) -> str:
    return _ALIAS32.get(r, r)
