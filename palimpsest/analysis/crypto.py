"""Crypto-constant detection: well-known tables and initial values located by byte search, plus
immediate operands inside decoded code (hash IVs are usually materialised as immediates, not stored as tables)."""
from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass
from typing import Dict, List, Tuple

from ..formats.binary import Binary


def _aes_sbox() -> bytes:
    # generated, not pasted: multiplicative inverse in GF(2^8) followed by the affine transform
    def mul(a, b):
        r = 0
        while b:
            if b & 1:
                r ^= a
            a = ((a << 1) ^ 0x11B) if a & 0x80 else a << 1
            b >>= 1
        return r & 0xFF
    inv = [0] * 256
    for x in range(1, 256):
        for y in range(1, 256):
            if mul(x, y) == 1:
                inv[x] = y
                break
    out = bytearray()
    for x in range(256):
        b = inv[x]
        s = b ^ ((b << 1 | b >> 7) & 0xFF) ^ ((b << 2 | b >> 6) & 0xFF) ^ ((b << 3 | b >> 5) & 0xFF) ^ ((b << 4 | b >> 4) & 0xFF) ^ 0x63
        out.append(s & 0xFF)
    return bytes(out)


def _crc32_table() -> bytes:
    t = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ (0xEDB88320 if c & 1 else 0)
        t.append(c)
    return struct.pack("<256I", *t)


def _sha256_k() -> List[int]:
    primes = []
    n = 2
    while len(primes) < 64:
        if all(n % p for p in primes):
            primes.append(n)
        n += 1
    def frac_cbrt(p):
        # integer cube root of p * 2^96 gives 32 fractional bits after the integer part
        x = p << 96
        lo, hi = 0, 1 << 40
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if mid ** 3 <= x:
                lo = mid
            else:
                hi = mid - 1
        return lo & 0xFFFFFFFF
    return [frac_cbrt(p) for p in primes]


AES_SBOX = _aes_sbox()
AES_INV_SBOX = bytes(AES_SBOX.index(i) for i in range(256))
CRC32_TABLE = _crc32_table()
SHA256_K = _sha256_k()

TABLES: List[Tuple[str, bytes, str]] = [
    ("AES S-box", AES_SBOX, "AES"),
    ("AES inverse S-box", AES_INV_SBOX, "AES"),
    ("CRC-32 table (0xEDB88320)", CRC32_TABLE, "CRC-32"),
    ("SHA-256 round constants K", struct.pack("<64I", *SHA256_K), "SHA-256"),
    ("SHA-256 round constants K (big-endian)", struct.pack(">64I", *SHA256_K), "SHA-256"),
    ("ChaCha/Salsa sigma 'expand 32-byte k'", b"expand 32-byte k", "ChaCha20/Salsa20"),
    ("ChaCha/Salsa tau 'expand 16-byte k'", b"expand 16-byte k", "ChaCha20/Salsa20"),
    ("Base64 alphabet", b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", "Base64"),
    ("Base64 URL alphabet", b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", "Base64"),
    ("Hex alphabet (lower)", b"0123456789abcdef", "hex"),
]

# 32/64-bit immediates that are distinctive enough to name an algorithm on their own
IMMEDIATES: Dict[int, Tuple[str, str]] = {
    0x67452301: ("MD5/SHA-1 init A", "MD5/SHA-1"), 0xEFCDAB89: ("MD5/SHA-1 init B", "MD5/SHA-1"),
    0x98BADCFE: ("MD5/SHA-1 init C", "MD5/SHA-1"), 0x10325476: ("MD5/SHA-1 init D", "MD5/SHA-1"),
    0xC3D2E1F0: ("SHA-1 init E", "SHA-1"), 0x5A827999: ("SHA-1 round constant", "SHA-1"),
    0x6ED9EBA1: ("SHA-1 round constant", "SHA-1"), 0x8F1BBCDC: ("SHA-1 round constant", "SHA-1"),
    0xCA62C1D6: ("SHA-1 round constant", "SHA-1"),
    0x6A09E667: ("SHA-256 init H0", "SHA-256"), 0xBB67AE85: ("SHA-256 init H1", "SHA-256"),
    0x3C6EF372: ("SHA-256 init H2", "SHA-256"), 0xA54FF53A: ("SHA-256 init H3", "SHA-256"),
    0x510E527F: ("SHA-256 init H4", "SHA-256"), 0x9B05688C: ("SHA-256 init H5", "SHA-256"),
    0x1F83D9AB: ("SHA-256 init H6", "SHA-256"), 0x5BE0CD19: ("SHA-256 init H7", "SHA-256"),
    0x6A09E667F3BCC908: ("SHA-512 init H0", "SHA-512"), 0xBB67AE8584CAA73B: ("SHA-512 init H1", "SHA-512"),
    0xD76AA478: ("MD5 T[0]", "MD5"), 0xE8C7B756: ("MD5 T[1]", "MD5"),
    0x9E3779B9: ("TEA/XTEA delta / golden ratio", "TEA family"), 0x9E3779B97F4A7C15: ("golden ratio 64-bit (splitmix/xxhash/Fibonacci hash)", "hashing"),
    0xB7E15163: ("RC5/RC6 P32", "RC5/RC6"), 0x61C88647: ("TEA delta (negated)", "TEA family"),
    0xEDB88320: ("CRC-32 polynomial (reflected)", "CRC-32"), 0x04C11DB7: ("CRC-32 polynomial", "CRC-32"),
    0x82F63B78: ("CRC-32C polynomial (reflected)", "CRC-32C"), 0x811C9DC5: ("FNV-1 32-bit offset basis", "FNV"),
    0x01000193: ("FNV 32-bit prime", "FNV"), 0xCBF29CE484222325: ("FNV-1 64-bit offset basis", "FNV"),
    0x100000001B3: ("FNV 64-bit prime", "FNV"), 0x85EBCA6B: ("MurmurHash3 fmix c1", "MurmurHash3"),
    0xC2B2AE35: ("MurmurHash3 fmix c2", "MurmurHash3"), 0xCC9E2D51: ("MurmurHash3 c1", "MurmurHash3"),
    0x1B873593: ("MurmurHash3 c2", "MurmurHash3"), 0x9E3779B1: ("xxHash32 prime1", "xxHash"),
    0x85EBCA77: ("xxHash32 prime2", "xxHash"), 0xC2B2AE3D: ("xxHash32 prime3", "xxHash"),
    0x61707865: ("ChaCha/Salsa 'expa'", "ChaCha20/Salsa20"), 0x3320646E: ("ChaCha/Salsa 'nd 3'", "ChaCha20/Salsa20"),
    0x79622D32: ("ChaCha/Salsa '2-by'", "ChaCha20/Salsa20"), 0x6B206574: ("ChaCha/Salsa 'te k'", "ChaCha20/Salsa20"),
    0x243F6A88: ("Blowfish P[0] (pi)", "Blowfish"), 0x85A308D3: ("Blowfish P[1] (pi)", "Blowfish"),
    0x5851F42D4C957F2D: ("PCG multiplier", "PCG RNG"), 0x6C078965: ("Mersenne Twister init multiplier", "Mersenne Twister"),
    0x9908B0DF: ("Mersenne Twister matrix", "Mersenne Twister"), 0x9D2C5680: ("Mersenne Twister tempering", "Mersenne Twister"),
    0xEFC60000: ("Mersenne Twister tempering", "Mersenne Twister"),
}


@dataclass
class CryptoHit:
    algorithm: str
    what: str
    addr: int
    where: str           # section name or function
    kind: str            # table | immediate


def find_crypto(b: Binary, analysis=None) -> List[CryptoHit]:
    hits: List[CryptoHit] = []
    for s in b.sections:
        if not s.addr or s.kind == "nobits" or not s.size:
            continue
        data = b.section_bytes(s)
        for name, pat, alg in TABLES:
            if len(pat) < 16 and s.executable:
                continue
            start = 0
            while True:
                i = data.find(pat, start)
                if i < 0:
                    break
                hits.append(CryptoHit(alg, name, s.addr + i, s.name, "table"))
                start = i + len(pat)
    if analysis is not None:
        seen = set()
        per_fn: Dict[Tuple[int, str], List[int]] = {}
        for fn in analysis.functions.values():
            for blk in fn.blocks.values():
                for ins in blk.insns:
                    for op in ins.operands:
                        if op.kind == "imm":
                            v = op.value & 0xFFFFFFFFFFFFFFFF
                            for key in (v, v & 0xFFFFFFFF):
                                info = IMMEDIATES.get(key)
                                if info and (ins.addr, info[0]) not in seen:
                                    seen.add((ins.addr, info[0]))
                                    hits.append(CryptoHit(info[1], info[0], ins.addr, fn.name, "immediate"))
                                    break
    hits.sort(key=lambda h: h.addr)
    return hits


def summarize(hits: List[CryptoHit]) -> Dict[str, dict]:
    out: Dict[str, dict] = {}
    for h in hits:
        e = out.setdefault(h.algorithm, {"tables": 0, "immediates": 0, "sites": []})
        e["tables" if h.kind == "table" else "immediates"] += 1
        e["sites"].append(h.addr)
    return out
