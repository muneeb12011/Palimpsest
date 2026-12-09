"""Opcode tables for the x86-64 decoder.

Each entry is a string "mnemonic op1,op2,..." written in Intel operand order. Operand codes:

  Eb Ew Ed Eq Ev Ey   ModRM r/m, general register or memory (v = operand size, y = 32 or 64 by REX.W)
  Gb Gw Gd Gq Gv Gy   ModRM reg field, general register
  Ib Iw Iz Iv Is       immediate: byte, word, 16/32 by opsize, 16/32/64 (mov r,imm), byte sign-extended to opsize
  Jb Jz                relative branch target
  M Mb Mw Md Mq Mt Mx  memory only (size for display), Mt = 80-bit, Mx = 128-bit
  Zb Zv Zq             register encoded in the low 3 bits of the opcode
  AL CL DX rAX 1       fixed operands
  Sw Cd Dd             segment, control and debug registers
  V Wx Wd Wq Ww Wb U   SSE: reg field xmm, r/m xmm-or-memory (size), r/m xmm only
  P Qq N               MMX: reg field mm, r/m mm-or-memory, r/m mm only
  Ob Ov                moffs (absolute address)
  Xb Xv Yb Yv          string operands ds:[rsi] and es:[rdi]
"""

CC = ["o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le", "g"]

ONE = {}  # opcode -> entry
ARITH = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"]
for i, n in enumerate(ARITH):
    b = i * 8
    ONE[b + 0] = f"{n} Eb,Gb"
    ONE[b + 1] = f"{n} Ev,Gv"
    ONE[b + 2] = f"{n} Gb,Eb"
    ONE[b + 3] = f"{n} Gv,Ev"
    ONE[b + 4] = f"{n} AL,Ib"
    ONE[b + 5] = f"{n} rAX,Iz"
for i in range(8):
    ONE[0x50 + i] = "push Zq"
    ONE[0x58 + i] = "pop Zq"
for i in range(1, 8):
    ONE[0x90 + i] = "xchg Zv,rAX"
for i, c in enumerate(CC):
    ONE[0x70 + i] = f"j{c} Jb"
for i in range(8):
    ONE[0xB0 + i] = "mov Zb,Ib"
    ONE[0xB8 + i] = "mov Zv,Iv"
ONE.update({
    0x63: "movsxd Gv,Ed", 0x68: "push Iq", 0x69: "imul Gv,Ev,Iz", 0x6A: "push Is8", 0x6B: "imul Gv,Ev,Is",
    0x6C: "insb Yb,DX", 0x6D: "ins Yv,DX", 0x6E: "outsb DX,Xb", 0x6F: "outs DX,Xv",
    0x84: "test Eb,Gb", 0x85: "test Ev,Gv", 0x86: "xchg Eb,Gb", 0x87: "xchg Ev,Gv",
    0x88: "mov Eb,Gb", 0x89: "mov Ev,Gv", 0x8A: "mov Gb,Eb", 0x8B: "mov Gv,Ev", 0x8C: "mov Ev,Sw",
    0x8D: "lea Gv,M", 0x8E: "mov Sw,Ew",
    0x90: "nop", 0x98: "cwde", 0x99: "cdq", 0x9B: "fwait", 0x9C: "pushf", 0x9D: "popf", 0x9E: "sahf", 0x9F: "lahf",
    0xA0: "movabs AL,Ob", 0xA1: "movabs rAX,Ov", 0xA2: "movabs Ob,AL", 0xA3: "movabs Ov,rAX",
    0xA4: "movsb Yb,Xb", 0xA5: "movs Yv,Xv", 0xA6: "cmpsb Xb,Yb", 0xA7: "cmps Xv,Yv",
    0xA8: "test AL,Ib", 0xA9: "test rAX,Iz",
    0xAA: "stosb Yb,AL", 0xAB: "stos Yv,rAX", 0xAC: "lodsb AL,Xb", 0xAD: "lods rAX,Xv",
    0xAE: "scasb AL,Yb", 0xAF: "scas rAX,Yv",
    0xC2: "ret Iw", 0xC3: "ret", 0xC8: "enter Iw,Ib", 0xC9: "leave", 0xCA: "retf Iw", 0xCB: "retf",
    0xCC: "int3", 0xCD: "int Ib", 0xCF: "iret", 0xD7: "xlat",
    0xE0: "loopne Jb", 0xE1: "loope Jb", 0xE2: "loop Jb", 0xE3: "jrcxz Jb",
    0xE4: "in AL,Ib", 0xE5: "in eAX,Ib", 0xE6: "out Ib,AL", 0xE7: "out Ib,eAX",
    0xE8: "call Jz", 0xE9: "jmp Jz", 0xEB: "jmp Jb",
    0xEC: "in AL,DX", 0xED: "in eAX,DX", 0xEE: "out DX,AL", 0xEF: "out DX,eAX",
    0xF1: "int1", 0xF4: "hlt", 0xF5: "cmc", 0xF8: "clc", 0xF9: "stc", 0xFA: "cli", 0xFB: "sti", 0xFC: "cld", 0xFD: "std",
})

# groups: opcode -> list of 8 entries indexed by ModRM.reg (None = invalid)
GROUPS = {
    0x80: [f"{n} Eb,Ib" for n in ARITH],
    0x81: [f"{n} Ev,Iz" for n in ARITH],
    0x83: [f"{n} Ev,Is" for n in ARITH],
    0x8F: ["pop Eq", None, None, None, None, None, None, None],
    0xC0: [f"{n} Eb,Ib" for n in ["rol", "ror", "rcl", "rcr", "shl", "shr", "shl", "sar"]],
    0xC1: [f"{n} Ev,Ib" for n in ["rol", "ror", "rcl", "rcr", "shl", "shr", "shl", "sar"]],
    0xD0: [f"{n} Eb,1" for n in ["rol", "ror", "rcl", "rcr", "shl", "shr", "shl", "sar"]],
    0xD1: [f"{n} Ev,1" for n in ["rol", "ror", "rcl", "rcr", "shl", "shr", "shl", "sar"]],
    0xD2: [f"{n} Eb,CL" for n in ["rol", "ror", "rcl", "rcr", "shl", "shr", "shl", "sar"]],
    0xD3: [f"{n} Ev,CL" for n in ["rol", "ror", "rcl", "rcr", "shl", "shr", "shl", "sar"]],
    0xC6: ["mov Eb,Ib", None, None, None, None, None, None, None],
    0xC7: ["mov Ev,Iz", None, None, None, None, None, None, None],
    0xF6: ["test Eb,Ib", "test Eb,Ib", "not Eb", "neg Eb", "mul Eb", "imul Eb", "div Eb", "idiv Eb"],
    0xF7: ["test Ev,Iz", "test Ev,Iz", "not Ev", "neg Ev", "mul Ev", "imul Ev", "div Ev", "idiv Ev"],
    0xFE: ["inc Eb", "dec Eb", None, None, None, None, None, None],
    0xFF: ["inc Ev", "dec Ev", "call Eq", "call Mf", "jmp Eq", "jmp Mf", "push Eq", None],
}

# ---- x87: (opcode, reg) for memory forms ------------------------------------------------------------------------
X87_MEM = {
    0xD8: ["fadd Md", "fmul Md", "fcom Md", "fcomp Md", "fsub Md", "fsubr Md", "fdiv Md", "fdivr Md"],
    0xD9: ["fld Md", None, "fst Md", "fstp Md", "fldenv M", "fldcw Mw", "fnstenv M", "fnstcw Mw"],
    0xDA: ["fiadd Md", "fimul Md", "ficom Md", "ficomp Md", "fisub Md", "fisubr Md", "fidiv Md", "fidivr Md"],
    0xDB: ["fild Md", "fisttp Md", "fist Md", "fistp Md", None, "fld Mt", None, "fstp Mt"],
    0xDC: ["fadd Mq", "fmul Mq", "fcom Mq", "fcomp Mq", "fsub Mq", "fsubr Mq", "fdiv Mq", "fdivr Mq"],
    0xDD: ["fld Mq", "fisttp Mq", "fst Mq", "fstp Mq", "frstor M", None, "fnsave M", "fnstsw Mw"],
    0xDE: ["fiadd Mw", "fimul Mw", "ficom Mw", "ficomp Mw", "fisub Mw", "fisubr Mw", "fidiv Mw", "fidivr Mw"],
    0xDF: ["fild Mw", "fisttp Mw", "fist Mw", "fistp Mw", "fbld Mt", "fild Mq", "fbstp Mt", "fistp Mq"],
}
# register forms: (opcode, reg) -> template using ST (st(rm)); "ST0,STi" forms are written explicitly
X87_REG = {
    (0xD8, 0): "fadd ST0,STi", (0xD8, 1): "fmul ST0,STi", (0xD8, 2): "fcom STi", (0xD8, 3): "fcomp STi",
    (0xD8, 4): "fsub ST0,STi", (0xD8, 5): "fsubr ST0,STi", (0xD8, 6): "fdiv ST0,STi", (0xD8, 7): "fdivr ST0,STi",
    (0xD9, 0): "fld STi", (0xD9, 1): "fxch STi",
    (0xDA, 0): "fcmovb ST0,STi", (0xDA, 1): "fcmove ST0,STi", (0xDA, 2): "fcmovbe ST0,STi", (0xDA, 3): "fcmovu ST0,STi",
    (0xDB, 0): "fcmovnb ST0,STi", (0xDB, 1): "fcmovne ST0,STi", (0xDB, 2): "fcmovnbe ST0,STi", (0xDB, 3): "fcmovnu ST0,STi",
    (0xDB, 5): "fucomi ST0,STi", (0xDB, 6): "fcomi ST0,STi",
    (0xDC, 0): "fadd STi,ST0", (0xDC, 1): "fmul STi,ST0", (0xDC, 4): "fsubr STi,ST0", (0xDC, 5): "fsub STi,ST0",
    (0xDC, 6): "fdivr STi,ST0", (0xDC, 7): "fdiv STi,ST0",
    (0xDD, 0): "ffree STi", (0xDD, 2): "fst STi", (0xDD, 3): "fstp STi", (0xDD, 4): "fucom STi", (0xDD, 5): "fucomp STi",
    (0xDE, 0): "faddp STi,ST0", (0xDE, 1): "fmulp STi,ST0", (0xDE, 4): "fsubrp STi,ST0", (0xDE, 5): "fsubp STi,ST0",
    (0xDE, 6): "fdivrp STi,ST0", (0xDE, 7): "fdivp STi,ST0",
    (0xDF, 0): "ffreep STi", (0xDF, 5): "fucomip ST0,STi", (0xDF, 6): "fcomip ST0,STi",
}
# fixed-encoding register forms: (opcode, modrm byte) -> mnemonic
X87_FIXED = {
    (0xD9, 0xD0): "fnop", (0xD9, 0xE0): "fchs", (0xD9, 0xE1): "fabs", (0xD9, 0xE4): "ftst", (0xD9, 0xE5): "fxam",
    (0xD9, 0xE8): "fld1", (0xD9, 0xE9): "fldl2t", (0xD9, 0xEA): "fldl2e", (0xD9, 0xEB): "fldpi", (0xD9, 0xEC): "fldlg2",
    (0xD9, 0xED): "fldln2", (0xD9, 0xEE): "fldz",
    (0xD9, 0xF0): "f2xm1", (0xD9, 0xF1): "fyl2x", (0xD9, 0xF2): "fptan", (0xD9, 0xF3): "fpatan", (0xD9, 0xF4): "fxtract",
    (0xD9, 0xF5): "fprem1", (0xD9, 0xF6): "fdecstp", (0xD9, 0xF7): "fincstp", (0xD9, 0xF8): "fprem", (0xD9, 0xF9): "fyl2xp1",
    (0xD9, 0xFA): "fsqrt", (0xD9, 0xFB): "fsincos", (0xD9, 0xFC): "frndint", (0xD9, 0xFD): "fscale", (0xD9, 0xFE): "fsin",
    (0xD9, 0xFF): "fcos", (0xDA, 0xE9): "fucompp", (0xDB, 0xE2): "fnclex", (0xDB, 0xE3): "fninit",
    (0xDE, 0xD9): "fcompp", (0xDF, 0xE0): "fnstsw ax",
}

# ---- two-byte opcodes (0F xx) -------------------------------------------------------------------------------------
# SSE entries are given per mandatory prefix: (none, 66, F3, F2); None = not valid with that prefix
TWO = {}
SSE = {}


def _s(op, none=None, p66=None, f3=None, f2=None):
    SSE[op] = (none, p66, f3, f2)


TWO.update({
    0x05: "syscall", 0x06: "clts", 0x07: "sysret", 0x08: "invd", 0x09: "wbinvd", 0x0B: "ud2", 0x0D: "prefetchw Mb",
    0x30: "wrmsr", 0x31: "rdtsc", 0x32: "rdmsr", 0x33: "rdpmc", 0x34: "sysenter", 0x35: "sysexit",
    0x77: "emms", 0xA0: "push fs", 0xA1: "pop fs", 0xA2: "cpuid", 0xA3: "bt Ev,Gv", 0xA4: "shld Ev,Gv,Ib",
    0xA5: "shld Ev,Gv,CL", 0xA8: "push gs", 0xA9: "pop gs", 0xAA: "rsm", 0xAB: "bts Ev,Gv", 0xAC: "shrd Ev,Gv,Ib",
    0xAD: "shrd Ev,Gv,CL", 0xAF: "imul Gv,Ev", 0xB0: "cmpxchg Eb,Gb", 0xB1: "cmpxchg Ev,Gv", 0xB3: "btr Ev,Gv",
    0xB6: "movzx Gv,Eb", 0xB7: "movzx Gv,Ew", 0xBB: "btc Ev,Gv", 0xBE: "movsx Gv,Eb", 0xBF: "movsx Gv,Ew",
    0xC0: "xadd Eb,Gb", 0xC1: "xadd Ev,Gv", 0xC3: "movnti Mv,Gy", 0xFF: "ud0 Gd,Ed", 0xB9: "ud1 Gd,Ed",
    0x02: "lar Gv,Ew", 0x03: "lsl Gv,Ew", 0x20: "mov Rq,Cd", 0x21: "mov Rq,Dd", 0x22: "mov Cd,Rq", 0x23: "mov Dd,Rq",
    0x0E: "femms", 0x1F: "nop Ev", 0x1E: "nop Ev", 0x19: "nop Ev", 0x1A: "nop Ev", 0x1B: "nop Ev", 0x1C: "nop Ev",
    0x1D: "nop Ev",
})
for i, c in enumerate(CC):
    TWO[0x40 + i] = f"cmov{c} Gv,Ev"
    TWO[0x80 + i] = f"j{c} Jz"
    TWO[0x90 + i] = f"set{c} Eb"
for i in range(8):
    TWO[0xC8 + i] = "bswap Zv"

TWO_GROUPS = {
    0xBA: [None, None, None, None, "bt Ev,Ib", "bts Ev,Ib", "btr Ev,Ib", "btc Ev,Ib"],
    0x18: ["prefetchnta Mb", "prefetcht0 Mb", "prefetcht1 Mb", "prefetcht2 Mb", "nop Ev", "nop Ev", "nop Ev", "nop Ev"],
    0x0D: ["prefetch Mb", "prefetchw Mb", "prefetchwt1 Mb", "prefetch Mb", "prefetch Mb", "prefetch Mb", "prefetch Mb",
           "prefetch Mb"],
}

# SSE / MMX tables --------------------------------------------------------------------------------------------------
_s(0x10, "movups V,Wx", "movupd V,Wx", "movss V,Wd", "movsd V,Wq")
_s(0x11, "movups Wx,V", "movupd Wx,V", "movss Wd,V", "movsd Wq,V")
_s(0x12, "movlps V,Wq", "movlpd V,Mq", "movsldup V,Wx", "movddup V,Wq")
_s(0x13, "movlps Mq,V", "movlpd Mq,V")
_s(0x14, "unpcklps V,Wx", "unpcklpd V,Wx")
_s(0x15, "unpckhps V,Wx", "unpckhpd V,Wx")
_s(0x16, "movhps V,Wq", "movhpd V,Mq", "movshdup V,Wx")
_s(0x17, "movhps Mq,V", "movhpd Mq,V")
_s(0x28, "movaps V,Wx", "movapd V,Wx")
_s(0x29, "movaps Wx,V", "movapd Wx,V")
_s(0x2A, "cvtpi2ps V,Qq", "cvtpi2pd V,Qq", "cvtsi2ss V,Ey", "cvtsi2sd V,Ey")
_s(0x2B, "movntps Mx,V", "movntpd Mx,V")
_s(0x2C, "cvttps2pi P,Wq", "cvttpd2pi P,Wx", "cvttss2si Gy,Wd", "cvttsd2si Gy,Wq")
_s(0x2D, "cvtps2pi P,Wq", "cvtpd2pi P,Wx", "cvtss2si Gy,Wd", "cvtsd2si Gy,Wq")
_s(0x2E, "ucomiss V,Wd", "ucomisd V,Wq")
_s(0x2F, "comiss V,Wd", "comisd V,Wq")
_s(0x50, "movmskps Gd,U", "movmskpd Gd,U")
_s(0x51, "sqrtps V,Wx", "sqrtpd V,Wx", "sqrtss V,Wd", "sqrtsd V,Wq")
_s(0x52, "rsqrtps V,Wx", None, "rsqrtss V,Wd")
_s(0x53, "rcpps V,Wx", None, "rcpss V,Wd")
for _op, _n in ((0x54, "and"), (0x55, "andn"), (0x56, "or"), (0x57, "xor")):
    _s(_op, f"{_n}ps V,Wx", f"{_n}pd V,Wx")
for _op, _n in ((0x58, "add"), (0x59, "mul"), (0x5C, "sub"), (0x5D, "min"), (0x5E, "div"), (0x5F, "max")):
    _s(_op, f"{_n}ps V,Wx", f"{_n}pd V,Wx", f"{_n}ss V,Wd", f"{_n}sd V,Wq")
_s(0x5A, "cvtps2pd V,Wq", "cvtpd2ps V,Wx", "cvtss2sd V,Wd", "cvtsd2ss V,Wq")
_s(0x5B, "cvtdq2ps V,Wx", "cvtps2dq V,Wx", "cvttps2dq V,Wx")
_MMX = {0x60: "punpcklbw", 0x61: "punpcklwd", 0x62: "punpckldq", 0x63: "packsswb", 0x64: "pcmpgtb", 0x65: "pcmpgtw",
        0x66: "pcmpgtd", 0x67: "packuswb", 0x68: "punpckhbw", 0x69: "punpckhwd", 0x6A: "punpckhdq", 0x6B: "packssdw",
        0x74: "pcmpeqb", 0x75: "pcmpeqw", 0x76: "pcmpeqd",
        0xD1: "psrlw", 0xD2: "psrld", 0xD3: "psrlq", 0xD4: "paddq", 0xD5: "pmullw", 0xD8: "psubusb", 0xD9: "psubusw",
        0xDA: "pminub", 0xDB: "pand", 0xDC: "paddusb", 0xDD: "paddusw", 0xDE: "pmaxub", 0xDF: "pandn", 0xE0: "pavgb",
        0xE1: "psraw", 0xE2: "psrad", 0xE3: "pavgw", 0xE4: "pmulhuw", 0xE5: "pmulhw", 0xE8: "psubsb", 0xE9: "psubsw",
        0xEA: "pminsw", 0xEB: "por", 0xEC: "paddsb", 0xED: "paddsw", 0xEE: "pmaxsw", 0xEF: "pxor", 0xF1: "psllw",
        0xF2: "pslld", 0xF3: "psllq", 0xF4: "pmuludq", 0xF5: "pmaddwd", 0xF6: "psadbw", 0xF8: "psubb", 0xF9: "psubw",
        0xFA: "psubd", 0xFB: "psubq", 0xFC: "paddb", 0xFD: "paddw", 0xFE: "paddd"}
for _op, _n in _MMX.items():
    _s(_op, f"{_n} P,Qq", f"{_n} V,Wx")
_s(0x6C, None, "punpcklqdq V,Wx")
_s(0x6D, None, "punpckhqdq V,Wx")
_s(0x6E, "movd P,Ey", "movd V,Ey")
_s(0x6F, "movq P,Qq", "movdqa V,Wx", "movdqu V,Wx")
_s(0x70, "pshufw P,Qq,Ib", "pshufd V,Wx,Ib", "pshufhw V,Wx,Ib", "pshuflw V,Wx,Ib")
_s(0x7C, None, "haddpd V,Wx", None, "haddps V,Wx")
_s(0x7D, None, "hsubpd V,Wx", None, "hsubps V,Wx")
_s(0x7E, "movd Ey,P", "movd Ey,V", "movq V,Wq")
_s(0x7F, "movq Qq,P", "movdqa Wx,V", "movdqu Wx,V")
_s(0xC2, "cmpps V,Wx,Ib", "cmppd V,Wx,Ib", "cmpss V,Wd,Ib", "cmpsd V,Wq,Ib")
_s(0xC4, "pinsrw P,Ek,Ib", "pinsrw V,Ek,Ib")
_s(0xC5, "pextrw Gd,N,Ib", "pextrw Gd,U,Ib")
_s(0xC6, "shufps V,Wx,Ib", "shufpd V,Wx,Ib")
_s(0xD0, None, "addsubpd V,Wx", None, "addsubps V,Wx")
_s(0xD6, None, "movq Wq,V", "movq2dq V,N", "movdq2q P,U")
_s(0xD7, "pmovmskb Gd,N", "pmovmskb Gd,U")
_s(0xE6, None, "cvttpd2dq V,Wx", "cvtdq2pd V,Wq", "cvtpd2dq V,Wx")
_s(0xE7, "movntq Mq,P", "movntdq Mx,V")
_s(0xF0, None, None, None, "lddqu V,Mx")
_s(0xF7, "maskmovq P,N", "maskmovdqu V,U")
_s(0xB8, None, None, "popcnt Gv,Ev")
_s(0xBC, "bsf Gv,Ev", "bsf Gv,Ev", "tzcnt Gv,Ev")
_s(0xBD, "bsr Gv,Ev", "bsr Gv,Ev", "lzcnt Gv,Ev")

# shift-by-immediate groups 0F 71/72/73: reg field selects the operation; operand is mm/xmm (register only)
SHIFT_GROUPS = {
    0x71: {2: "psrlw", 4: "psraw", 6: "psllw"},
    0x72: {2: "psrld", 4: "psrad", 6: "pslld"},
    0x73: {2: "psrlq", 3: "psrldq", 6: "psllq", 7: "pslldq"},
}

# 0F 38 and 0F 3A (66-prefixed SSSE3/SSE4/AES/SHA; a few unprefixed)
T38 = {
    0x00: "pshufb", 0x01: "phaddw", 0x02: "phaddd", 0x03: "phaddsw", 0x04: "pmaddubsw", 0x05: "phsubw", 0x06: "phsubd",
    0x07: "phsubsw", 0x08: "psignb", 0x09: "psignw", 0x0A: "psignd", 0x0B: "pmulhrsw", 0x1C: "pabsb", 0x1D: "pabsw",
    0x1E: "pabsd",
}
T38_66 = {
    0x10: "pblendvb V,Wx,XMM0", 0x14: "blendvps V,Wx,XMM0", 0x15: "blendvpd V,Wx,XMM0", 0x17: "ptest V,Wx",
    0x20: "pmovsxbw V,Wq", 0x21: "pmovsxbd V,Wd", 0x22: "pmovsxbq V,Ww", 0x23: "pmovsxwd V,Wq", 0x24: "pmovsxwq V,Wd",
    0x25: "pmovsxdq V,Wq", 0x28: "pmuldq V,Wx", 0x29: "pcmpeqq V,Wx", 0x2A: "movntdqa V,Mx", 0x2B: "packusdw V,Wx",
    0x30: "pmovzxbw V,Wq", 0x31: "pmovzxbd V,Wd", 0x32: "pmovzxbq V,Ww", 0x33: "pmovzxwd V,Wq", 0x34: "pmovzxwq V,Wd",
    0x35: "pmovzxdq V,Wq", 0x37: "pcmpgtq V,Wx", 0x38: "pminsb V,Wx", 0x39: "pminsd V,Wx", 0x3A: "pminuw V,Wx",
    0x3B: "pminud V,Wx", 0x3C: "pmaxsb V,Wx", 0x3D: "pmaxsd V,Wx", 0x3E: "pmaxuw V,Wx", 0x3F: "pmaxud V,Wx",
    0x40: "pmulld V,Wx", 0x41: "phminposuw V,Wx", 0xDB: "aesimc V,Wx", 0xDC: "aesenc V,Wx", 0xDD: "aesenclast V,Wx",
    0xDE: "aesdec V,Wx", 0xDF: "aesdeclast V,Wx",
}
T38_NONE = {
    0xC8: "sha1nexte V,Wx", 0xC9: "sha1msg1 V,Wx", 0xCA: "sha1msg2 V,Wx", 0xCB: "sha256rnds2 V,Wx,XMM0",
    0xCC: "sha256msg1 V,Wx", 0xCD: "sha256msg2 V,Wx", 0xF0: "movbe Gv,Mv", 0xF1: "movbe Mv,Gv",
}
T3A_66 = {
    0x08: "roundps V,Wx,Ib", 0x09: "roundpd V,Wx,Ib", 0x0A: "roundss V,Wd,Ib", 0x0B: "roundsd V,Wq,Ib",
    0x0C: "blendps V,Wx,Ib", 0x0D: "blendpd V,Wx,Ib", 0x0E: "pblendw V,Wx,Ib", 0x0F: "palignr V,Wx,Ib",
    0x14: "pextrb Ek,V,Ib", 0x15: "pextrw Ek,V,Ib", 0x16: "pextrd Ey,V,Ib", 0x17: "extractps Ed,V,Ib",
    0x20: "pinsrb V,El,Ib", 0x21: "insertps V,Wd,Ib", 0x22: "pinsrd V,Ey,Ib", 0x40: "dpps V,Wx,Ib", 0x41: "dppd V,Wx,Ib",
    0x42: "mpsadbw V,Wx,Ib", 0x44: "pclmulqdq V,Wx,Ib", 0x60: "pcmpestrm V,Wx,Ib", 0x61: "pcmpestri V,Wx,Ib",
    0x62: "pcmpistrm V,Wx,Ib", 0x63: "pcmpistri V,Wx,Ib", 0xDF: "aeskeygenassist V,Wx,Ib",
}
T3A_NONE = {0x0F: "palignr P,Qq,Ib", 0xCC: "sha1rnds4 V,Wx,Ib"}

# VEX: opcodes that are followed by an imm8 in map 1 (0F)
VEX_IMM8_MAP1 = {0x70, 0x71, 0x72, 0x73, 0xC2, 0xC4, 0xC5, 0xC6}
# VEX map-1 opcodes with no vvvv source (moves, compares, conversions)
VEX_NO_VVVV = {0x10, 0x11, 0x28, 0x29, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x50, 0x51, 0x52, 0x53, 0x5A, 0x5B, 0x6E, 0x6F,
               0x70, 0x7E, 0x7F, 0xD6, 0xD7, 0xE6, 0xE7, 0xF0, 0x13, 0x17}
