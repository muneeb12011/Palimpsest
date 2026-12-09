#!/usr/bin/env python3
"""Compare the decoder with objdump on real binaries: instruction boundaries, mnemonics and full text."""
import re
import subprocess
import sys
import collections

sys.path.insert(0, __file__.rsplit("/tools/", 1)[0])
from palimpsest.x86 import decode  # noqa: E402


def sections(path):
    out = subprocess.run(["readelf", "-S", "-W", path], capture_output=True, text=True).stdout
    res = []
    for line in out.splitlines():
        m = re.match(r"\s*\[\s*\d+\]\s+(\S+)\s+PROGBITS\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+\d+\s+(\S*)", line)
        if m and "X" in m.group(5):
            res.append((m.group(1), int(m.group(2), 16), int(m.group(3), 16), int(m.group(4), 16)))
    return res


def objdump(path, name):
    out = subprocess.run(["objdump", "-d", "-M", "intel", "--no-show-raw-insn", "-j", name, path], capture_output=True, text=True).stdout
    rows = []
    for line in out.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\t(.*)$", line)
        if m:
            rows.append((int(m.group(1), 16), m.group(2).rstrip()))
    return rows


def norm(t):
    t = re.sub(r"\s*#.*$", "", t)
    t = re.sub(r"\s*<[^>]*>", "", t)
    return re.sub(r"\s+", " ", t).strip()


def run(path, verbose=0, examples=None):
    data = open(path, "rb").read()
    st = collections.Counter()
    bad = collections.Counter()
    miss = collections.Counter()
    for name, addr, off, size in sections(path):
        ref = objdump(path, name)
        mine = {}
        pos = 0
        buf = data[off:off + size]
        while pos < len(buf):
            i = decode(buf, pos, addr + pos)
            mine[i.addr] = i
            pos += i.size
        for a, text in ref:
            if text.startswith("(bad)") or text == "":
                continue
            st["ref"] += 1
            i = mine.get(a)
            if i is None:
                st["lost_sync"] += 1
                if verbose and len(miss) < 40:
                    miss[(hex(a), text)] += 1
                continue
            if i.bad:
                st["bad"] += 1
                bad[text.split()[0]] += 1
                if examples is not None:
                    examples.append(("BAD", hex(a), text, data[off + a - addr: off + a - addr + 8].hex()))
                continue
            mt = norm(i.text())
            ot = norm(text)
            if mt == ot:
                st["exact"] += 1
            elif mt.split(" ")[-1 if False else 0] == ot.split(" ")[0] or mt.split()[0] == ot.split()[0]:
                st["mnemonic_only"] += 1
                if examples is not None:
                    examples.append(("OPS", hex(a), ot, mt))
            else:
                st["different"] += 1
                if examples is not None:
                    examples.append(("DIFF", hex(a), ot, mt))
    return st, bad, miss


if __name__ == "__main__":
    tot = collections.Counter()
    ex = []
    for p in sys.argv[1:]:
        st, bad, miss = run(p, verbose=1, examples=ex)
        tot.update(st)
        print(p, dict(st))
    print("TOTAL", dict(tot))
    if tot["ref"]:
        print(f"sync {100*(1-tot['lost_sync']/tot['ref']):.3f}%  exact {100*tot['exact']/tot['ref']:.2f}%  bad {tot['bad']}")
    import random
    random.seed(1)
    groups = collections.defaultdict(list)
    for e in ex:
        groups[e[0]].append(e)
    for k, v in groups.items():
        print(f"--- {k}: {len(v)}")
        for e in random.sample(v, min(25, len(v))):
            print("  ", e[1:])
