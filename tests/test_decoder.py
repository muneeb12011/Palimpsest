"""Byte-exact decoding of hand-assembled instructions (expected text is objdump -M intel output)."""
import pytest
from palimpsest.x86 import decode

CASES = [
    ("55", "push   rbp"),
    ("4889e5", "mov    rbp,rsp"),
    ("4883ec10", "sub    rsp,0x10"),
    ("c3", "ret"),
    ("e800000000", "call   5"),
    ("f30f1efa", "endbr64"),
    ("488b0425", None),                                   # truncated: must not crash
    ("8b45fc", "mov    eax,DWORD PTR [rbp-0x4]"),
    ("488d0500100000", "lea    rax,[rip+0x1000]"),
    ("660f1f440000", "nop    WORD PTR [rax+rax*1+0x0]"),
    ("0fb6c0", "movzx  eax,al"),
    ("4863d0", "movsxd rdx,eax"),
    ("f20f1045f8", "movsd  xmm0,QWORD PTR [rbp-0x8]"),
    ("c5f958c1", "vaddpd xmm0,xmm0,xmm1"),
    ("0f05", "syscall"),
    ("cc", "int3"),
    ("f4", "hlt"),
    ("48b8efcdab8967452301", "movabs rax,0x123456789abcdef"),
    ("ff2425" + "00104000", "jmp    QWORD PTR ds:0x401000"),
    ("f3a4", "rep movs BYTE PTR es:[rdi],BYTE PTR ds:[rsi]"),
    ("0f0b", "ud2"),
    ("d9ee", "fldz"),
    ("660fefc0", "pxor   xmm0,xmm0"),
]


@pytest.mark.parametrize("hexbytes,expected", CASES)
def test_text(hexbytes, expected):
    raw = bytes.fromhex(hexbytes)
    ins = decode(raw, 0, 0)
    if expected is None:
        assert ins.size >= 1
        return
    assert ins.text() == expected
    assert ins.size == len(raw)


def test_flow_classes():
    assert decode(bytes.fromhex("e800000000"), 0, 0x1000).flow == "call"
    assert decode(bytes.fromhex("e800000000"), 0, 0x1000).target == 0x1005
    assert decode(bytes.fromhex("7405"), 0, 0x1000).flow == "cjmp"
    assert decode(bytes.fromhex("7405"), 0, 0x1000).target == 0x1007
    assert decode(bytes.fromhex("ffe0"), 0, 0).flow == "ijmp"
    assert decode(bytes.fromhex("ffd0"), 0, 0).flow == "icall"
    assert decode(bytes.fromhex("c3"), 0, 0).flow == "ret"
    assert decode(bytes.fromhex("f4"), 0, 0).flow == "halt"


def test_rip_relative_target():
    ins = decode(bytes.fromhex("488d0500100000"), 0, 0x2000)
    assert ins.mem_target == 0x2000 + 7 + 0x1000


def test_invalid_is_one_byte_and_flagged():
    ins = decode(bytes.fromhex("06"), 0, 0)          # push es: invalid in 64-bit mode
    assert ins.bad and ins.size == 1


def test_never_crashes_on_noise():
    import random
    rnd = random.Random(7)
    for _ in range(20000):
        buf = bytes(rnd.getrandbits(8) for _ in range(16))
        ins = decode(buf, 0, 0x400000)
        assert 1 <= ins.size <= 15
