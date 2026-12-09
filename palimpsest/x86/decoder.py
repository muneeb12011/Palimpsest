"""x86-64 instruction decoder written from the Intel opcode maps (no third-party disassembler).

`decode(buf, offset, address)` returns one Insn. It never raises: bytes that do not decode become a one-byte
`(bad)` instruction, as objdump does, so a linear sweep can always continue.

Coverage: the integer ISA, x87, MMX, SSE through SSE4.2, AES-NI, SHA, the common BMI/AVX2/FMA forms, and
VEX/EVEX encodings (lengths are exact; the names of rarer VEX/EVEX instructions are generic). Validated against
objdump on real binaries by tests/test_disasm_oracle.py.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from . import tables as T

R64 = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
R32 = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"] + [f"r{i}d" for i in range(8, 16)]
R16 = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"] + [f"r{i}w" for i in range(8, 16)]
R8_REX = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"] + [f"r{i}b" for i in range(8, 16)]
R8_LEG = ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"]
SEGS = ["es", "cs", "ss", "ds", "fs", "gs", "?", "?"]
SIZE_WORD = {8: "BYTE", 16: "WORD", 32: "DWORD", 64: "QWORD", 80: "TBYTE", 128: "XMMWORD", 256: "YMMWORD",
             512: "ZMMWORD", 48: "FWORD"}

PREFIXES = {0x66, 0x67, 0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65}
SEG_OF = {0x26: "es", 0x2E: "cs", 0x36: "ss", 0x3E: "ds", 0x64: "fs", 0x65: "gs"}
STRING_OPS = {"movs", "stos", "lods", "ins", "outs"}
CMP_STRING_OPS = {"cmps", "scas"}
BRANCHES = {"call", "jmp", "ret", "retf", "jrcxz", "loop", "loope", "loopne"} | {f"j{c}" for c in T.CC}
MASK64 = (1 << 64) - 1


@dataclass
class Operand:
    kind: str                      # reg | imm | mem | rel
    text: str
    size: int = 0                  # bits (0 when not meaningful)
    value: Optional[int] = None    # immediate value, or absolute target of a relative branch
    reg: Optional[str] = None      # register name for kind == "reg"
    base: Optional[str] = None
    index: Optional[str] = None
    scale: int = 1
    disp: int = 0
    seg: Optional[str] = None
    rip_target: Optional[int] = None


@dataclass
class Insn:
    addr: int
    size: int
    raw: bytes
    mnemonic: str
    operands: List[Operand] = field(default_factory=list)
    prefixes: List[str] = field(default_factory=list)
    flow: str = "seq"              # seq | jmp | cjmp | call | ijmp | icall | ret | halt | trap
    target: Optional[int] = None   # direct branch destination
    bad: bool = False

    @property
    def end(self) -> int:
        return self.addr + self.size

    @property
    def mem_target(self) -> Optional[int]:
        """Absolute address named by a RIP-relative operand (a data reference), if any."""
        for op in self.operands:
            if op.rip_target is not None:
                return op.rip_target
        return None

    def text(self, symbolize=None) -> str:
        """objdump -M intel style, e.g. 'mov    DWORD PTR [rbp-0x4],edi'."""
        ops = []
        for op in self.operands:
            if op.kind == "rel":
                label = symbolize(op.value) if symbolize else None
                ops.append(f"{op.value:x}" + (f" <{label}>" if label else ""))
            else:
                ops.append(op.text)
        head = " ".join(self.prefixes + [self.mnemonic])
        if not ops:
            return head
        mn = self.mnemonic.ljust(6)
        return (head + " " + ",".join(ops)) if self.prefixes else mn + " " + ",".join(ops)

    def __str__(self) -> str:
        return f"{self.addr:x}: {self.text()}"


class _Bad(Exception):
    pass


_SPEC_CACHE: Dict[str, Tuple[str, List[str]]] = {}


def _spec(entry: str) -> Tuple[str, List[str]]:
    got = _SPEC_CACHE.get(entry)
    if got is None:
        name, _, rest = entry.partition(" ")
        got = (_STRING_SUFFIX.get(name, name), rest.split(",") if rest else [])
        _SPEC_CACHE[entry] = got
    return got


_STRING_SUFFIX = {"movsb": "movs", "cmpsb": "cmps", "stosb": "stos", "lodsb": "lods", "scasb": "scas", "insb": "ins", "outsb": "outs"}
_NO_MODRM = {"CL", "DX", "AL", "XMM0", "rAX", "eAX"}
_MODRM_FIRST = set("EGMVWUPQNSCDR")


def _needs_modrm(ops: List[str]) -> bool:
    return any(o[0] in _MODRM_FIRST and o not in _NO_MODRM for o in ops)


class _Ctx:
    """Mutable decoding state for one instruction."""

    def __init__(self, buf: bytes, start: int, addr: int) -> None:
        self.buf, self.start, self.pos, self.addr = buf, start, start, addr
        self.rex = self.rexw = self.rexr = self.rexx = self.rexb = 0
        self.adsz = 64
        self.opsz = 32
        self.seg: Optional[str] = None
        self.rep = self.repne = self.lock = self.p66 = self.p67 = False
        self.n66 = 0
        self.used66 = self.used67 = False
        self.have_modrm = False
        self.mod = self.reg = self.rm = 0
        self.mem: Optional[dict] = None
        self.consumed = set()
        self.vex_l = 0
        self.vex_v = 0
        self.order: List[int] = []
        self.w_xmm = False        # r/m vector register is always xmm (broadcast sources)
        self.seg_hidden = False   # segment printed as an instruction prefix instead (nop, notrack)

    def u8(self) -> int:
        if self.pos - self.start >= 15 or self.pos >= len(self.buf):
            raise _Bad()
        v = self.buf[self.pos]
        self.pos += 1
        return v

    def peek(self) -> int:
        if self.pos >= len(self.buf):
            raise _Bad()
        return self.buf[self.pos]

    def imm(self, n: int, signed: bool = False) -> int:
        if self.pos + n > len(self.buf) or self.pos + n - self.start > 15:
            raise _Bad()
        v = int.from_bytes(self.buf[self.pos:self.pos + n], "little", signed=signed)
        self.pos += n
        return v

    def modrm(self) -> None:
        if self.have_modrm:
            return
        self.have_modrm = True
        b = self.u8()
        self.mod, self.reg, self.rm = b >> 6, (b >> 3) & 7, b & 7
        if self.mod == 3:
            return
        self.used67 = True
        mod, rm = self.mod, self.rm
        base = index = None
        scale = 1
        disp = 0
        rip = False
        regs = R64 if self.adsz == 64 else R32
        sib_form = rm == 4
        if sib_form:
            sib = self.u8()
            idx, bs = ((sib >> 3) & 7) | (self.rexx << 3), (sib & 7) | (self.rexb << 3)
            scale = 1 << (sib >> 6)
            if idx != 4:
                index = regs[idx]
            if (bs & 7) == 5 and mod == 0:
                disp = self.imm(4, True)
            else:
                base = regs[bs]
        elif rm == 5 and mod == 0:
            rip = True
            disp = self.imm(4, True)
        else:
            base = regs[rm | (self.rexb << 3)]
        if mod == 1:
            disp = self.imm(1, True)
        elif mod == 2:
            disp = self.imm(4, True)
        self.mem = {"base": base, "index": index, "scale": scale, "disp": disp, "rip": rip, "sib": sib_form,
                    "explicit": mod in (1, 2) or rip or (sib_form and base is None)}


def _hx(v: int) -> str:
    return f"0x{v:x}"


def _reg_name(n: int, size: int, ctx: _Ctx) -> str:
    if size == 64:
        return R64[n]
    if size == 32:
        return R32[n]
    if size == 16:
        return R16[n]
    return R8_REX[n] if (ctx.rex or n >= 8) else R8_LEG[n]


def _mem_operand(ctx: _Ctx, size: int) -> Operand:
    m = ctx.mem
    seg = ctx.seg
    base, index, scale, disp = m["base"], m["index"], m["scale"], m["disp"]
    segtxt = ""
    if seg and not ctx.seg_hidden:
        segtxt = seg + ":"
    if m["rip"]:
        inner = f"[{'rip' if ctx.adsz == 64 else 'eip'}+{_hx(disp & MASK64)}]"
    elif base is None and index is None:
        inner = _hx(disp & MASK64)
        if not segtxt:
            segtxt = "ds:"
    else:
        parts = base or ""
        if index:
            parts += ("+" if parts else "") + f"{index}*{scale}"
        if m["explicit"]:
            parts += f"-{_hx(-disp)}" if disp < 0 else f"+{_hx(disp)}"
        inner = f"[{parts}]"
    word = f"{SIZE_WORD[size]} PTR " if size else ""
    return Operand("mem", f"{word}{segtxt}{inner}", size, base=base, index=index, scale=scale, disp=disp, seg=seg)


def _vec(n: int, ctx: _Ctx) -> str:
    return f"{'ymm' if ctx.vex_l == 1 else 'zmm' if ctx.vex_l == 2 else 'xmm'}{n}"


_SZ = {"b": 8, "w": 16, "d": 32, "q": 64}
_MEMSZ = {"": 0, "b": 8, "w": 16, "d": 32, "q": 64, "t": 80, "x": 128, "f": 48}


def _operand(code: str, ctx: _Ctx, opcode: int) -> Operand:
    c0 = code[0]
    if code in ("Eb", "Ew", "Ed", "Eq", "Ev", "Ey", "Gb", "Gw", "Gd", "Gq", "Gv", "Gy"):
        k = code[1]
        if k == "v":
            ctx.used66 = True
            sz = ctx.opsz
        elif k == "y":
            sz = 64 if ctx.rexw else 32
        else:
            sz = _SZ[k]
        ctx.modrm()
        if c0 == "E" and ctx.mod != 3:
            return _mem_operand(ctx, sz)
        n = (ctx.reg | (ctx.rexr << 3)) if c0 == "G" else (ctx.rm | (ctx.rexb << 3))
        nm = _reg_name(n, sz, ctx)
        return Operand("reg", nm, sz, reg=nm)
    if code in ("Ek", "El"):                 # 32-bit register, but a 16-bit (Ek) or 8-bit (El) memory operand
        ctx.modrm()
        if ctx.mod != 3:
            return _mem_operand(ctx, 16 if code == "Ek" else 8)
        nm = _reg_name(ctx.rm | (ctx.rexb << 3), 32, ctx)
        return Operand("reg", nm, 32, reg=nm)
    if code in ("Rq", "Ry"):
        ctx.modrm()
        if ctx.mod != 3:
            raise _Bad()
        sz = 64 if code == "Rq" else (64 if ctx.rexw else 32)
        nm = _reg_name(ctx.rm | (ctx.rexb << 3), sz, ctx)
        return Operand("reg", nm, sz, reg=nm)
    if c0 == "M":
        ctx.modrm()
        if ctx.mod == 3:
            raise _Bad()
        if code[1:] == "v":
            ctx.used66 = True
            return _mem_operand(ctx, ctx.opsz)
        if code == "Mx" and ctx.vex_l:
            return _mem_operand(ctx, 256 if ctx.vex_l == 1 else 512)
        return _mem_operand(ctx, _MEMSZ[code[1:]])
    if c0 == "Z":
        n = (opcode & 7) | (ctx.rexb << 3)
        ctx.used66 = True
        sz = 8 if code[1] == "b" else ctx.opsz if code[1] == "v" else (16 if ctx.p66 else 64)
        nm = _reg_name(n, sz, ctx)
        return Operand("reg", nm, sz, reg=nm)
    if code in ("AL", "CL", "DX"):
        return Operand("reg", code.lower(), 8 if code != "DX" else 16, reg=code.lower())
    if code == "rAX":
        ctx.used66 = True
        nm = _reg_name(0, ctx.opsz, ctx)
        return Operand("reg", nm, ctx.opsz, reg=nm)
    if code == "eAX":
        ctx.used66 = True
        sz = 16 if ctx.opsz == 16 else 32
        return Operand("reg", _reg_name(0, sz, ctx), sz, reg=_reg_name(0, sz, ctx))
    if code == "1":
        return Operand("imm", "1", 8, value=1)
    if code == "XMM0":
        return Operand("reg", "xmm0", 128, reg="xmm0")
    if code == "Sw":
        ctx.modrm()
        return Operand("reg", SEGS[ctx.reg], 16, reg=SEGS[ctx.reg])
    if code in ("Cd", "Dd"):
        ctx.modrm()
        n = ctx.reg | (ctx.rexr << 3)
        nm = f"{'cr' if code == 'Cd' else 'db'}{n}"
        return Operand("reg", nm, 64, reg=nm)
    if code == "Ib":
        v = ctx.imm(1)
        return Operand("imm", _hx(v), 8, value=v)
    if code == "Iw":
        v = ctx.imm(2)
        return Operand("imm", _hx(v), 16, value=v)
    if code == "Iz":
        ctx.used66 = True
        v = ctx.imm(2 if ctx.opsz == 16 else 4, True) & ((1 << ctx.opsz) - 1)
        return Operand("imm", _hx(v), ctx.opsz, value=v)
    if code == "Iv":
        ctx.used66 = True
        v = ctx.imm(ctx.opsz // 8)
        return Operand("imm", _hx(v), ctx.opsz, value=v)
    if code == "Is":
        ctx.used66 = True
        v = ctx.imm(1, True) & ((1 << ctx.opsz) - 1)
        return Operand("imm", _hx(v), ctx.opsz, value=v)
    if code == "Is8":
        ctx.used66 = True
        v = ctx.imm(1, True) & ((1 << (16 if ctx.p66 else 64)) - 1)
        return Operand("imm", _hx(v), 64, value=v)
    if code == "Iq":
        ctx.used66 = True
        v = ctx.imm(2 if ctx.p66 else 4, True) & ((1 << (16 if ctx.p66 else 64)) - 1)
        return Operand("imm", _hx(v), 64, value=v)
    if code in ("Jb", "Jz"):
        d = ctx.imm(1 if code == "Jb" else 4, True)
        return Operand("rel", "", 64, value=d)
    if code in ("Xb", "Xv", "Yb", "Yv"):
        ctx.used66 = ctx.used67 = True
        sz = 8 if code[1] == "b" else ctx.opsz
        base = ("r" if ctx.adsz == 64 else "e") + ("si" if c0 == "X" else "di")
        seg = (ctx.seg or "ds") if c0 == "X" else "es"
        return Operand("mem", f"{SIZE_WORD[sz]} PTR {seg}:[{base}]", sz, base=base, seg=seg)
    if code in ("Ob", "Ov"):
        ctx.used66 = ctx.used67 = True
        v = ctx.imm(8 if ctx.adsz == 64 else 4)
        return Operand("mem", f"ds:{_hx(v)}", 8 if code == "Ob" else ctx.opsz, disp=v, seg=ctx.seg or "ds")
    if code == "By":          # VEX.vvvv general register
        sz = 64 if ctx.rexw else 32
        nm = _reg_name(ctx.vex_v, sz, ctx)
        return Operand("reg", nm, sz, reg=nm)
    if code == "H":
        nm = _vec(ctx.vex_v, ctx)
        return Operand("reg", nm, 128, reg=nm)
    if code == "V":
        ctx.modrm()
        nm = _vec(ctx.reg | (ctx.rexr << 3), ctx)
        return Operand("reg", nm, 128, reg=nm)
    if code == "U":
        ctx.modrm()
        if ctx.mod != 3:
            raise _Bad()
        nm = _vec(ctx.rm | (ctx.rexb << 3), ctx)
        return Operand("reg", nm, 128, reg=nm)
    if c0 == "W":
        ctx.modrm()
        if ctx.mod == 3:
            nm = _vec(ctx.rm | (ctx.rexb << 3), ctx) if not (ctx.w_xmm or code == "Wh") else f"xmm{ctx.rm | (ctx.rexb << 3)}"
            return Operand("reg", nm, 128, reg=nm)
        if code == "Wh":
            return _mem_operand(ctx, 128)
        sz = {"x": {0: 128, 1: 256, 2: 512}[ctx.vex_l], "d": 32, "q": 64, "w": 16, "b": 8}[code[1]]
        return _mem_operand(ctx, sz)
    if code == "P":
        ctx.modrm()
        return Operand("reg", f"mm{ctx.reg}", 64, reg=f"mm{ctx.reg}")
    if code == "N":
        ctx.modrm()
        if ctx.mod != 3:
            raise _Bad()
        return Operand("reg", f"mm{ctx.rm}", 64, reg=f"mm{ctx.rm}")
    if code == "Qq":
        ctx.modrm()
        if ctx.mod == 3:
            return Operand("reg", f"mm{ctx.rm}", 64, reg=f"mm{ctx.rm}")
        return _mem_operand(ctx, 64)
    raise _Bad()


def _flow_of(name: str, ops: List[Operand]) -> str:
    if name == "call":
        return "call" if ops and ops[0].kind == "rel" else "icall"
    if name == "jmp":
        return "jmp" if ops and ops[0].kind == "rel" else "ijmp"
    if name in ("ret", "retf", "iret", "iretq", "sysret", "sysexit"):
        return "ret"
    if name in ("hlt", "ud2", "ud0", "ud1"):
        return "halt"
    if name in ("int3", "int1"):
        return "trap"
    if name in ("loop", "loope", "loopne", "jrcxz") or (name[0] == "j" and name != "jmp"):
        return "cjmp"
    return "seq"


def _build(ctx: _Ctx, name: str, operands: List[Operand], mandatory: Optional[int] = None) -> Insn:
    size = ctx.pos - ctx.start
    insn = Insn(ctx.addr, size, bytes(ctx.buf[ctx.start:ctx.pos]), name, operands)
    insn.flow = _flow_of(name, operands)
    for op in operands:
        if op.kind == "rel":
            op.value = (insn.end + op.value) & MASK64
            insn.target = op.value
        elif op.kind == "mem" and ctx.mem is not None and ctx.mem["rip"] and op.rip_target is None and op.base is None:
            op.rip_target = (insn.end + ctx.mem["disp"]) & MASK64
    pre: List[str] = []
    if ctx.lock:
        pre.append("lock")
    if ctx.rep and 0xF3 not in ctx.consumed:
        pre.append("rep" if name in STRING_OPS else "repz")
    if ctx.repne and 0xF2 not in ctx.consumed:
        pre.append("repnz" if name in CMP_STRING_OPS else "bnd" if name in BRANCHES else "repnz")
    if ctx.seg == "ds" and name in ("call", "jmp") and insn.flow in ("icall", "ijmp"):
        pre.append("notrack")
    elif ctx.seg in ("cs", "ds", "es", "ss") and name == "nop":
        pre.append(ctx.seg)
    # redundant operand-size prefixes show as data16
    extra = ctx.n66 - (1 if (ctx.used66 or 0x66 in ctx.consumed) else 0)
    if extra > 0:
        pre = ["data16"] * extra + pre
    if ctx.p67 and not ctx.used67:
        pre.append("addr32")
    insn.prefixes = pre
    return insn


def decode(buf: bytes, off: int, addr: int) -> Insn:
    try:
        return _decode(buf, off, addr)
    except (_Bad, IndexError, KeyError):
        return Insn(addr, 1, bytes(buf[off:off + 1]), "(bad)", bad=True)


def _decode(buf: bytes, off: int, addr: int) -> Insn:
    ctx = _Ctx(buf, off, addr)
    while True:
        b = ctx.peek()
        if b not in PREFIXES:
            break
        ctx.pos += 1
        if ctx.pos - ctx.start > 14:
            raise _Bad()
        ctx.order.append(b)
        if b == 0x66:
            ctx.p66 = True
            ctx.n66 += 1
        elif b == 0x67:
            ctx.p67 = True
            ctx.adsz = 32
        elif b == 0xF3:
            ctx.rep, ctx.repne = True, False
        elif b == 0xF2:
            ctx.repne, ctx.rep = True, False
        elif b == 0xF0:
            ctx.lock = True
        else:
            ctx.seg = SEG_OF[b]
    b = ctx.peek()
    if 0x40 <= b <= 0x4F:
        ctx.pos += 1
        ctx.rex = b
        ctx.rexw, ctx.rexr, ctx.rexx, ctx.rexb = (b >> 3) & 1, (b >> 2) & 1, (b >> 1) & 1, b & 1
    ctx.opsz = 64 if ctx.rexw else 16 if ctx.p66 else 32
    op = ctx.u8()
    if op in (0xC4, 0xC5):
        return _decode_vex(ctx, op)
    if op == 0x62:
        return _decode_evex(ctx)
    if op == 0x0F:
        return _decode_0f(ctx)
    if 0xD8 <= op <= 0xDF:
        return _decode_x87(ctx, op)
    if op in (0xC6, 0xC7) and ctx.peek() == 0xF8:        # TSX: xabort imm8 / xbegin rel32
        ctx.u8()
        if op == 0xC6:
            return _build(ctx, "xabort", [_operand("Ib", ctx, op)])
        return _build(ctx, "xbegin", [_operand("Jz", ctx, op)])
    if op in T.GROUPS:
        ctx.modrm()
        entry = T.GROUPS[op][ctx.reg]
    else:
        entry = T.ONE.get(op)
    if entry is None:
        raise _Bad()
    name, specs = _spec(entry)
    if op == 0x90:
        if ctx.rexb:
            name, specs = "xchg", ["Zv", "rAX"]
        elif ctx.rep:
            ctx.consumed.add(0xF3)
            name = "pause"
        elif ctx.p66:
            name, specs = "xchg", ["rAX", "rAX"]
    elif op == 0x98:
        name = {16: "cbw", 32: "cwde", 64: "cdqe"}[ctx.opsz]
        ctx.used66 = True
    elif op == 0x99:
        name = {16: "cwd", 32: "cdq", 64: "cqo"}[ctx.opsz]
        ctx.used66 = True
    elif op == 0xCF:
        ctx.used66 = True
        name = {16: "iret", 32: "iret", 64: "iretq"}[ctx.opsz]
    elif op in (0x9C, 0x9D):
        ctx.used66 = True
    elif 0xB8 <= op <= 0xBF and ctx.rexw:
        name = "movabs"
    elif op in (0xE8, 0xE9, 0xC3, 0xC2):
        ctx.used66 = ctx.used66  # 66 on near branches is ignored by 64-bit hardware; objdump flags it as data16
    if _needs_modrm(specs):
        ctx.modrm()
    if ctx.seg == "ds" and op == 0xFF and ctx.reg in (2, 4):
        ctx.seg_hidden = True           # 3E on an indirect call/jmp is the CET "notrack" prefix
    operands = [_operand(code, ctx, op) for code in specs]
    return _build(ctx, name, operands)


# ------------------------------------------------------------------------------------------------------------------
# x87
# ------------------------------------------------------------------------------------------------------------------
def _decode_x87(ctx: _Ctx, op: int) -> Insn:
    ctx.modrm()
    if ctx.mod != 3:
        entry = T.X87_MEM[op][ctx.reg]
        if entry is None:
            raise _Bad()
        name, specs = _spec(entry)
        return _build(ctx, name, [_operand(c, ctx, op) for c in specs])
    full = 0xC0 | (ctx.reg << 3) | ctx.rm
    fixed = T.X87_FIXED.get((op, full))
    if fixed:
        name, _, rest = fixed.partition(" ")
        return _build(ctx, name, [Operand("reg", rest, 16, reg=rest)] if rest else [])
    entry = T.X87_REG.get((op, ctx.reg))
    if entry is None:
        raise _Bad()
    name, specs = _spec(entry)
    ops = []
    for c in specs:
        text = "st" if c == "ST0" else f"st({ctx.rm})"
        ops.append(Operand("reg", text, 80, reg=text))
    return _build(ctx, name, ops)


# ------------------------------------------------------------------------------------------------------------------
# 0F xx
# ------------------------------------------------------------------------------------------------------------------
def _decode_0f(ctx: _Ctx) -> Insn:
    op = ctx.u8()
    if op == 0x38:
        return _decode_0f38(ctx)
    if op == 0x3A:
        return _decode_0f3a(ctx)
    if op == 0x0F:                                    # 3DNow!: ModRM, then the real opcode as a suffix byte
        ctx.modrm()
        ctx.u8()
        return _build(ctx, "3dnow", [])
    if op == 0x1E and ctx.rep and ctx.pos < len(ctx.buf) and ctx.buf[ctx.pos] in (0xFA, 0xFB):
        sub = ctx.u8()
        ctx.consumed.add(0xF3)
        return _build(ctx, "endbr64" if sub == 0xFA else "endbr32", [])
    if op in T.SHIFT_GROUPS:
        ctx.modrm()
        name = T.SHIFT_GROUPS[op].get(ctx.reg)
        if name is None or ctx.mod != 3:
            raise _Bad()
        if ctx.p66:
            ctx.consumed.add(0x66)
            reg = Operand("reg", f"xmm{ctx.rm | (ctx.rexb << 3)}", 128)
        else:
            reg = Operand("reg", f"mm{ctx.rm}", 64)
        return _build(ctx, name, [reg, _operand("Ib", ctx, op)])
    if op == 0x1E and ctx.rep and ctx.pos < len(ctx.buf) and (ctx.buf[ctx.pos] >> 6) == 3 and ((ctx.buf[ctx.pos] >> 3) & 7) == 1:
        ctx.modrm()
        ctx.consumed.add(0xF3)
        return _build(ctx, "rdsspq" if ctx.rexw else "rdsspd", [_operand("Ry", ctx, op)])
    if op == 0x00:
        return _grp6(ctx)
    if op == 0x01:
        if ctx.rep:
            ctx.modrm()
            ctx.consumed.add(0xF3)
            if ctx.mod != 3 and ctx.reg == 5:
                return _build(ctx, "rstorssp", [_operand("Mq", ctx, op)])
            if ctx.mod == 3 and ctx.reg == 5 and ctx.rm == 2:
                return _build(ctx, "saveprevssp", [])
            raise _Bad()
        return _grp7(ctx)
    if op == 0xAE:
        return _grp15(ctx)
    if op == 0xC7:
        return _grp9(ctx)
    if op in T.SSE:
        ctx.modrm() if op in (0x12, 0x16) else None
        entries = T.SSE[op]
        idx = 0
        if ctx.rep and entries[2]:
            idx = 2
            ctx.consumed.add(0xF3)
        elif ctx.repne and entries[3]:
            idx = 3
            ctx.consumed.add(0xF2)
        elif ctx.p66 and entries[1]:
            idx = 1
            ctx.consumed.add(0x66)
        entry = entries[idx]
        if entry is None:
            raise _Bad()
        name, specs = _spec(entry)
        if op in (0x12, 0x16) and idx == 0 and ctx.mod == 3:
            name, specs = ("movhlps" if op == 0x12 else "movlhps"), ["V", "U"]
        if idx == 0 and ctx.p66 and not entries[1]:
            ctx.used66 = True
        if ctx.rexw and name in ("movd",):
            name = "movq"
        if ctx.rexw and name in ("pextrd", "pinsrd"):
            name = name[:-1] + "q"
        if _needs_modrm(specs):
            ctx.modrm()
        ops = [_operand(c, ctx, op) for c in specs]
        if op == 0xC2 and ops[-1].value < 8:                     # cmpps/pd/ss/sd with a predicate: cmpltsd, cmpnlesd...
            name = "cmp" + _PRED[ops[-1].value] + name[3:]
            ops.pop()
        return _build(ctx, name, ops)
    if op in T.TWO_GROUPS:
        ctx.modrm()
        entry = T.TWO_GROUPS[op][ctx.reg]
        if entry is None:
            raise _Bad()
        name, specs = _spec(entry)
        return _build(ctx, name, [_operand(c, ctx, op) for c in specs])
    entry = T.TWO.get(op)
    if entry is None:
        raise _Bad()
    name, specs = _spec(entry)
    if op in (0x20, 0x21, 0x22, 0x23):
        ctx.modrm()
    if _needs_modrm(specs):
        ctx.modrm()
    if op in (0x1E, 0x1F, 0x19, 0x1A, 0x1B, 0x1C, 0x1D):
        ctx.used66 = True
        ctx.seg_hidden = ctx.seg in ("cs", "ds", "es", "ss")
    return _build(ctx, name, [_operand(c, ctx, op) for c in specs])


def _grp6(ctx: _Ctx) -> Insn:
    ctx.modrm()
    names = ["sldt", "str", "lldt", "ltr", "verr", "verw", None, None]
    name = names[ctx.reg]
    if name is None:
        raise _Bad()
    code = "Ew" if ctx.reg >= 2 else "Ev"
    return _build(ctx, name, [_operand(code, ctx, 0)])


_GRP7_REG = {0xC1: "vmcall", 0xC2: "vmlaunch", 0xC3: "vmresume", 0xC4: "vmxoff", 0xC8: "monitor", 0xC9: "mwait",
             0xCA: "clac", 0xCB: "stac", 0xD0: "xgetbv", 0xD1: "xsetbv", 0xD5: "xend", 0xD6: "xtest", 0xF8: "swapgs",
             0xF9: "rdtscp", 0xEE: "rdpkru", 0xEF: "wrpkru", 0xFA: "monitorx", 0xFB: "mwaitx"}


def _grp7(ctx: _Ctx) -> Insn:
    ctx.modrm()
    if ctx.mod == 3:
        full = 0xC0 | (ctx.reg << 3) | ctx.rm
        if full in _GRP7_REG:
            return _build(ctx, _GRP7_REG[full], [])
        if ctx.reg == 4:
            return _build(ctx, "smsw", [_operand("Ev", ctx, 0)])
        if ctx.reg == 6:
            return _build(ctx, "lmsw", [_operand("Ew", ctx, 0)])
        raise _Bad()
    names = ["sgdt", "sidt", "lgdt", "lidt", "smsw", None, "lmsw", "invlpg"]
    name = names[ctx.reg]
    if name is None:
        raise _Bad()
    code = {4: "Mw", 6: "Mw", 7: "Mb"}.get(ctx.reg, "M")
    return _build(ctx, name, [_operand(code, ctx, 0)])


def _grp15(ctx: _Ctx) -> Insn:
    ctx.modrm()
    if ctx.mod == 3:
        if ctx.rep and ctx.reg == 5:
            ctx.consumed.add(0xF3)
            return _build(ctx, "incsspq" if ctx.rexw else "incsspd", [_operand("Ry", ctx, 0)])
        if ctx.rep and ctx.reg < 4:
            ctx.consumed.add(0xF3)
            return _build(ctx, ["rdfsbase", "rdgsbase", "wrfsbase", "wrgsbase"][ctx.reg], [_operand("Ry", ctx, 0)])
        names = {5: "lfence", 6: "mfence", 7: "sfence"}
        if ctx.reg not in names:
            raise _Bad()
        return _build(ctx, names[ctx.reg], [])
    names = ["fxsave", "fxrstor", "ldmxcsr", "stmxcsr", "xsave", "xrstor", "xsaveopt", "clflush"]
    name = names[ctx.reg]
    code = {2: "Md", 3: "Md", 7: "Mb"}.get(ctx.reg, "M")
    if ctx.p66 and ctx.reg == 6:
        name = "clwb"
        ctx.consumed.add(0x66)
        code = "Mb"
    elif ctx.p66 and ctx.reg == 7:
        name = "clflushopt"
        ctx.consumed.add(0x66)
    if ctx.rexw and ctx.reg in (0, 1, 4, 5, 6):
        name += "64"
    return _build(ctx, name, [_operand(code, ctx, 0)])


def _grp9(ctx: _Ctx) -> Insn:
    ctx.modrm()
    if ctx.mod == 3:
        if ctx.reg == 6:
            return _build(ctx, "rdrand", [_operand("Ev", ctx, 0)])
        if ctx.reg == 7:
            if ctx.rep:
                ctx.consumed.add(0xF3)
                return _build(ctx, "rdpid", [_operand("Rq", ctx, 0)])
            return _build(ctx, "rdseed", [_operand("Ev", ctx, 0)])
        raise _Bad()
    if ctx.reg == 1:
        return _build(ctx, "cmpxchg16b" if ctx.rexw else "cmpxchg8b", [_operand("Mx" if ctx.rexw else "Mq", ctx, 0)])
    raise _Bad()


def _decode_0f38(ctx: _Ctx) -> Insn:
    op = ctx.u8()
    if op in T.T38_66 and ctx.p66:
        ctx.consumed.add(0x66)
        name, specs = _spec(T.T38_66[op])
    elif op in T.T38:
        name = T.T38[op]
        if ctx.p66:
            ctx.consumed.add(0x66)
            specs = ["V", "Wx"]
        else:
            specs = ["P", "Qq"]
    elif op in T.T38_NONE and not ctx.p66:
        name, specs = _spec(T.T38_NONE[op])
    elif op in (0xF0, 0xF1) and ctx.repne:              # crc32
        ctx.consumed.add(0xF2)
        ctx.modrm()
        src = "Eb" if op == 0xF0 else "Ev"
        return _build(ctx, "crc32", [_operand("Gy" if not ctx.rexw else "Gq", ctx, 0), _operand(src, ctx, 0)])
    elif op in (0xF6,) and ctx.p66:
        ctx.consumed.add(0x66)
        name, specs = "adcx", ["Gy", "Ey"]
    elif op in (0xF6,) and ctx.rep:
        ctx.consumed.add(0xF3)
        name, specs = "adox", ["Gy", "Ey"]
    else:
        raise _Bad()
    if _needs_modrm(specs):
        ctx.modrm()
    return _build(ctx, name, [_operand(c, ctx, op) for c in specs])


def _decode_0f3a(ctx: _Ctx) -> Insn:
    op = ctx.u8()
    if op in T.T3A_66 and ctx.p66:
        ctx.consumed.add(0x66)
        entry = T.T3A_66[op]
    elif op in T.T3A_NONE and not ctx.p66:
        entry = T.T3A_NONE[op]
    else:
        raise _Bad()
    name, specs = _spec(entry)
    if ctx.rexw and name in ("pextrd", "pinsrd"):
        name = name[:-1] + "q"
    ctx.modrm()
    return _build(ctx, name, [_operand(c, ctx, op) for c in specs])


# ------------------------------------------------------------------------------------------------------------------
# VEX / EVEX
# ------------------------------------------------------------------------------------------------------------------
_PRED = ['eq', 'lt', 'le', 'unord', 'neq', 'nlt', 'nle', 'ord']
_PP = {0: None, 1: 0x66, 2: 0xF3, 3: 0xF2}
_VEX_MAP2 = {
    0x18: ("vbroadcastss", ["V", "Wd"]), 0x19: ("vbroadcastsd", ["V", "Wq"]), 0x58: ("vpbroadcastd", ["V", "Wd"]),
    0x59: ("vpbroadcastq", ["V", "Wq"]), 0x78: ("vpbroadcastb", ["V", "Wb"]), 0x79: ("vpbroadcastw", ["V", "Ww"]),
    0x36: ("vpermd", ["V", "H", "Wx"]), 0x16: ("vpermps", ["V", "H", "Wx"]), 0x45: ("vpsrlvd", ["V", "H", "Wx"]),
    0x46: ("vpsravd", ["V", "H", "Wx"]), 0x47: ("vpsllvd", ["V", "H", "Wx"]), 0x0C: ("vpermilps", ["V", "H", "Wx"]),
    0x0D: ("vpermilpd", ["V", "H", "Wx"]), 0x1A: ("vbroadcastf128", ["V", "Mx"]), 0x5A: ("vbroadcasti128", ["V", "Mx"]),
    0x8C: ("vpmaskmovd", ["V", "H", "Mx"]), 0x2C: ("vmaskmovps", ["V", "H", "Mx"]),
}


def _vex_bmi(ctx: _Ctx, m: int, pp: int, op: int) -> Optional[Tuple[str, List[str]]]:
    if m == 2:
        if op == 0xF2 and pp == 0:
            return "andn", ["Gy", "By", "Ey"]
        if op == 0xF3 and pp == 0:
            ctx.modrm()
            n = {1: "blsr", 2: "blsmsk", 3: "blsi"}.get(ctx.reg)
            return (n, ["By", "Ey"]) if n else None
        if op == 0xF5:
            return {0: ("bzhi", ["Gy", "Ey", "By"]), 2: ("pext", ["Gy", "By", "Ey"]), 3: ("pdep", ["Gy", "By", "Ey"])}.get(pp)
        if op == 0xF6 and pp == 3:
            return "mulx", ["Gy", "By", "Ey"]
        if op == 0xF7:
            return {0: ("bextr", ["Gy", "Ey", "By"]), 1: ("shlx", ["Gy", "Ey", "By"]), 2: ("sarx", ["Gy", "Ey", "By"]),
                    3: ("shrx", ["Gy", "Ey", "By"])}.get(pp)
    if m == 3 and op == 0xF0 and pp == 3:
        return "rorx", ["Gy", "Ey", "Ib"]
    return None


_FMA = {6: "fmaddsub", 7: "fmsubadd", 8: "fmadd", 9: "fmadd", 0xA: "fmsub", 0xB: "fmsub", 0xC: "fnmadd", 0xD: "fnmadd",
        0xE: "fnmsub", 0xF: "fnmsub"}


def _vex_name(ctx: _Ctx, m: int, pp: int, op: int, w: int) -> Tuple[str, List[str], bool]:
    """(mnemonic, operand codes, has_imm8) for a VEX-encoded opcode; generic when the name is not tabled."""
    bmi = _vex_bmi(ctx, m, pp, op)
    if bmi:
        return bmi[0], bmi[1], bmi[1][-1] == "Ib"
    if m == 1:
        if op == 0x77:
            return ("vzeroall" if ctx.vex_l else "vzeroupper"), [], False
        entries = T.SSE.get(op)
        entry = entries[pp] if entries else None
        if entry:
            name, specs = _spec(entry)
            if not any(s[0] in "PQN" for s in specs):
                specs = list(specs)
                scalar_arith = pp >= 2 and op in (0x51, 0x52, 0x53, 0x5A)
                three = (op not in T.VEX_NO_VVVV or scalar_arith or (op in (0x10, 0x11) and pp >= 2 and ctx.peek() >> 6 == 3)
                         or (op in (0x12, 0x16) and pp < 2))
                if three and len(specs) >= 2 and specs[0] == "V":
                    specs.insert(1, "H")
                elif three and len(specs) == 2 and specs[1] == "V" and op == 0x11:
                    specs.insert(1, "H")
                if name == "movd" and w:
                    name = "movq"
                return "v" + name, specs, specs[-1] == "Ib"
    elif m == 2:
        entry = T.T38_66.get(op) if pp == 1 else None
        if entry:
            name, specs = _spec(entry)
            specs = [s for s in specs if s != "XMM0"]
            if len(specs) == 2 and specs[0] == "V" and op not in (0x17, 0x2A, 0x41) and not name.startswith("pmov") and name != "aesimc":
                specs.insert(1, "H")
            return "v" + name, specs, False
        if op in _VEX_MAP2 and pp == 1:
            return _VEX_MAP2[op][0], _VEX_MAP2[op][1], False
        if pp == 1 and 0x96 <= op <= 0xBF and (op & 0xF) >= 6:
            order = {0x90: "132", 0xA0: "213", 0xB0: "231"}[op & 0xF0 if (op & 0xF0) != 0x90 else 0x90]
            kind = _FMA[op & 0xF]
            scalar = (op & 0xF) in (9, 0xB, 0xD, 0xF)
            return f"v{kind}{order}{'s' if scalar else 'p'}{'d' if w else 's'}", ["V", "H", "Wd" if scalar and not w else "Wq" if scalar else "Wx"], False
    elif m == 3:
        entry = T.T3A_66.get(op) if pp == 1 else None
        if entry:
            name, specs = _spec(entry)
            specs = list(specs)
            if len(specs) == 3 and specs[0] == "V":
                specs.insert(1, "H")
            return "v" + name, specs, True
        simple = {0x00: ("vpermq", ["V", "Wx", "Ib"]), 0x01: ("vpermpd", ["V", "Wx", "Ib"]),
                  0x02: ("vpblendd", ["V", "H", "Wx", "Ib"]), 0x06: ("vperm2f128", ["V", "H", "Wx", "Ib"]),
                  0x46: ("vperm2i128", ["V", "H", "Wx", "Ib"]), 0x18: ("vinsertf128", ["V", "H", "Wh", "Ib"]),
                  0x38: ("vinserti128", ["V", "H", "Wh", "Ib"]), 0x19: ("vextractf128", ["Wh", "V", "Ib"]),
                  0x39: ("vextracti128", ["Wh", "V", "Ib"]), 0x04: ("vpermilps", ["V", "Wx", "Ib"]),
                  0x05: ("vpermilpd", ["V", "Wx", "Ib"]), 0x4A: ("vblendvps", ["V", "H", "Wx", "Ib"]),
                  0x4B: ("vblendvpd", ["V", "H", "Wx", "Ib"]), 0x4C: ("vpblendvb", ["V", "H", "Wx", "Ib"])}
        if op in simple and pp == 1:
            return simple[op][0], simple[op][1], True
    return f"(vex{m}.{op:02x})", ["V", "H", "Wx"], m == 3 or (m == 1 and op in T.VEX_IMM8_MAP1)


def _decode_vex(ctx: _Ctx, first: int) -> Insn:
    if ctx.p66 or ctx.rep or ctx.repne or ctx.lock or ctx.rex:
        raise _Bad()
    b1 = ctx.u8()
    if first == 0xC5:
        r, x, b, m, w = (~b1 >> 7) & 1, 0, 0, 1, 0
        vvvv, l, pp = (~b1 >> 3) & 15, (b1 >> 2) & 1, b1 & 3
    else:
        b2 = ctx.u8()
        r, x, b, m = (~b1 >> 7) & 1, (~b1 >> 6) & 1, (~b1 >> 5) & 1, b1 & 31
        w, vvvv, l, pp = b2 >> 7, (~b2 >> 3) & 15, (b2 >> 2) & 1, b2 & 3
    if m not in (1, 2, 3):
        raise _Bad()
    ctx.rexw, ctx.rexr, ctx.rexx, ctx.rexb = w, r, x, b
    ctx.rex = 0x40 if (w or r or x or b) else 0
    ctx.vex_l, ctx.vex_v = l, vvvv
    ctx.opsz = 64 if w else 32
    op = ctx.u8()
    name, specs, has_imm = _vex_name(ctx, m, pp, op, w)
    if name == "(vex1.77)" or name in ("vzeroupper", "vzeroall"):
        return _build(ctx, name, [])
    if any(s in ("Wd", "Wq", "Ey") for s in specs) and not any(s == "Wx" for s in specs) and not name.startswith(("vpbroadcast", "vbroadcast")):
        ctx.vex_l = 0
    ctx.w_xmm = name.startswith(("vpbroadcast", "vbroadcast"))
    ctx.modrm()
    ops = [_operand(c, ctx, op) for c in specs if c != "Ib"]
    if has_imm or "Ib" in specs:
        ops.append(_operand("Ib", ctx, op))
    return _build(ctx, name, ops)


def _decode_evex(ctx: _Ctx) -> Insn:
    if ctx.p66 or ctx.rep or ctx.repne or ctx.lock or ctx.rex:
        raise _Bad()
    p0, p1, p2 = ctx.u8(), ctx.u8(), ctx.u8()
    m = p0 & 7
    if m not in (1, 2, 3, 5, 6) or not (p1 & 4):
        raise _Bad()
    ctx.rexr, ctx.rexx, ctx.rexb = (~p0 >> 7) & 1, (~p0 >> 6) & 1, (~p0 >> 5) & 1
    ctx.rexw = p1 >> 7
    ctx.vex_v = (~p1 >> 3) & 15
    ctx.vex_l = min((p2 >> 5) & 3, 2)
    ctx.opsz = 64 if ctx.rexw else 32
    op = ctx.u8()
    ctx.modrm()
    ops = [_operand("V", ctx, op), _operand("H", ctx, op), _operand("Wx", ctx, op)]
    if m == 3 or (m == 1 and op in T.VEX_IMM8_MAP1):
        ops.append(_operand("Ib", ctx, op))
    return _build(ctx, f"(evex{m}.{op:02x})", ops)
