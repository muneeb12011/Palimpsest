<div align="center">

# P A L I M P S E S T

**Read a binary the way you'd read a manuscript that's been scraped and written over.**

A static analysis toolkit for ELF and PE, built from scratch in pure Python.
Its own x86-64 disassembler. Its own parsers. No runtime dependencies. Nothing is ever executed.

`Python 3.9+` · `0 dependencies` · `3.18M instructions verified against objdump` · `x86-64`

</div>

<br>

![Overview](docs/ui-overview.png)

---

## The idea

Most reverse-engineering tools are built on top of other people's disassemblers and parsers. Palimpsest goes the other way: every layer, from raw bytes to instruction text to control-flow graph, is written here and checked against the real tools (`objdump`, `readelf`, `llvm-readobj`) on real compiler output.

Hand it a binary and it will tell you what it is, how it is protected, where its functions are, what its code can reach, and whether something is hiding in it.

## Quick start

```bash
git clone <this-repo> && cd palimpsest
python -m palimpsest info /bin/ls
python -m palimpsest serve /bin/ls          # opens the web UI on 127.0.0.1:8765
```

Optional install, which gives you a `palimpsest` command:

```bash
pip install -e .            # add ".[test]" to get pytest
```

## Command line

| Ask | Command |
|---|---|
| What is this file? | `info BIN`: headers, security posture, sections, packers, capabilities |
| What does the code say? | `disasm BIN [FUNC]`: objdump-style listing with symbols and rip-relative annotations |
| Where are the functions? | `functions BIN`: size, blocks, cyclomatic complexity, loops, callers |
| How does one function flow? | `cfg BIN FUNC --format text\|dot\|svg`: blocks, dominators, loops |
| What text is inside? | `strings BIN [--xrefs]`: ASCII, UTF-16 and stack-built strings, plus which function uses each |
| Who touches this? | `xrefs BIN TARGET`: calls, jumps, switch edges and data references to an address or name |
| Any crypto in here? | `crypto BIN`: AES, SHA, CRC, ChaCha, FNV, Murmur, MT tables and immediates |
| Is it packed? | `entropy BIN`: per-section entropy, UPX/ASPack/Themida/VMProtect indicators |
| What can it do? | `caps BIN`: behaviours inferred from imports, with the evidence |
| What changed between builds? | `diff A B`: function-level diff |
| Give me a document | `report BIN --format html\|json\|text -o out` |

Every command is run as `python -m palimpsest <command>`.

## Web UI

```bash
python -m palimpsest serve [BIN ...] [--port 8765] [--no-open]
```

A React single-page app (`ui/`, bundled into `palimpsest/web/`) on top of a small JSON API served by the standard library alone. Drop more binaries onto the page at any time.

![Control-flow graph](docs/ui-cfg.png)

**What you get**

- **Overview**: security posture and an entropy ribbon across the file
- **Functions**: a virtualised table that stays fast on tens of thousands of rows
- **Control-flow graph**: layered layout with routed edges, pan and zoom, dominator and loop highlighting, and a structural view for very large functions
- **Listing and call graph**: linear disassembly and the neighbourhood around any function
- **Strings**: search with function xrefs
- **Imports and exports**, and a **function-level diff** between two loaded binaries
- Two themes: **Obsidian** (dark) and **Vellum** (light)

**Safety.** The server binds to `127.0.0.1` only and rejects cross-origin requests. Uploaded files are parsed, never executed.

**Changing the UI.** The built bundle is committed, so Node is only needed if you edit `ui/`:

```bash
cd ui && npm install && npm run build      # or: npm run watch
```

## Under the hood

```
 raw bytes
    │
    ├─ formats/        elf.py · pe.py · binary.py        containers, symbols, imports, security flags
    ├─ x86/            tables.py · decoder.py            bytes → instructions
    ├─ analysis/       functions · strings · crypto      instructions → structure → meaning
    │                  entropy · caps · diff
    └─ report.py · cli.py · server.py                    text, JSON, HTML, terminal, web
```

| Layer | What it does |
|---|---|
| **`x86/`** | Table-driven x86-64 decoder: legacy prefixes, REX, ModRM/SIB, RIP-relative, one-byte/0F/0F38/0F3A maps, x87, MMX, SSE through SSE4.2, AES-NI, SHA, CET, TSX, VEX (AVX/AVX2/FMA/BMI). Output matches `objdump -M intel`. |
| **`formats/elf.py`** | Program and section headers, symtab and dynsym, dynamic tags, RELA relocations, PLT/GOT mapping (stubs are *decoded*, not guessed), `.eh_frame` parsing for function starts that survive stripping, notes, and security flags (PIE, NX, RELRO, canary, FORTIFY, CET). |
| **`formats/pe.py`** | PE32/PE32+: sections, imports (normal, delay-load, ordinal), exports and forwarders, x64 `.pdata` and CFG tables as function hints, TLS callbacks, CodeView/PDB identity, Rich header with checksum verification, load-config features, PE checksum, overlay, imphash. |
| **`analysis/functions.py`** | Recursive descent seeded from symbols, exports, unwind tables and the entry point, then prologue scanning in the gaps. Jump-table resolution for four compiler idioms, with the bound taken from the guarding `cmp/ja`. Noreturn propagation: a function that only ends in `exit`, `abort` or `ud2` is itself noreturn, and its callers are re-explored. Dominators, natural loops, cyclomatic complexity. |
| **`analysis/strings.py`** | Strings from data sections, plus **stack strings** assembled from immediate stores. |
| **`analysis/crypto.py`** | Reference tables are *generated* (AES S-box from GF(2⁸) arithmetic, SHA-256 K from cube roots of primes, the CRC table) and then searched for. Hash IVs and constants are also matched as immediates inside decoded code. |
| **`analysis/entropy.py`** | Shannon entropy per section, packer section names and markers, W+X sections, import-stub heuristics. |
| **`analysis/diff.py`** | Matches functions by name, then by mnemonic-sequence fingerprint, then by shingle similarity. |
| **`report.py`** | JSON, text, and a self-contained HTML page with an SVG control-flow graph per complex function. |

## Evidence

Every claim below is reproducible from this repo.

| Check | Result |
|---|---|
| Disassembler vs `objdump`, 150 system ELF binaries | **3,185,652 instructions · 100% boundary sync · 100% identical text** |
| Disassembler vs `objdump`, libc + libm | 503,021 instructions · 100% boundary sync · 99.12% identical text |
| ELF parser vs `readelf` | Section table and function symbols compared in the test suite |
| PE parser vs `llvm-readobj` | A PE built in the tests with clang + lld-link, plus real MSVC executables where present (checksum recomputed and equal, Rich header valid, PDB path read) |
| Function discovery on stripped binaries | Ground truth from the unstripped build: every symbol-table function found at -O0/-O2/-O3/-Os, PIE and non-PIE |
| Jump tables | A 10-way switch compiled five ways (gcc -O0/-O2, PIE and non-PIE, clang -O2) recovers all targets |
| Robustness | 150 binaries analysed with no crash: 39,773 functions, 1,544 jump tables, about 3.2M instructions |

The libc/libm gap is AVX-512 (EVEX): lengths decode exactly, but mnemonics are generic (`(evex2.xx)`). Remaining inconsistencies are surfaced per function as **anomalies** and never hidden (about 30 across the whole corpus).

**Run it yourself**

```bash
python tools/oracle.py /path/to/any/elf     # decoder vs objdump on your own binary
python -m pytest                            # 92 tests, including the HTTP API
```

Tests that need `gcc`, `objdump` or `clang` skip themselves when the tool is missing.

## Honest limits

- **x86-64 only** for disassembly. 32-bit x86, ARM and others are parsed (headers, imports, entropy) but not disassembled.
- **AVX-512/EVEX** mnemonics are generic. Instruction lengths are correct.
- **Jump tables** from idioms outside the four supported ones, or whose bound is computed far from the dispatch, stay as indirect jumps or can run long into adjacent data. They show up as anomalies.
- **Capabilities** are read from imports, so they say what a binary *can* call, not what it does. A language runtime such as Python imports nearly everything and will trip many rules.
- **Obfuscation** (virtualisation, opaque predicates, overlapping instructions) is flagged where detected, not defeated. Packed binaries are identified, not unpacked.
- **Not included:** decompiler, type recovery, C++ demangling, .NET and Java bytecode.

## Repository map

```
palimpsest/     the package: x86/, formats/, analysis/, loader, xrefs, report, cli, server
ui/             React source for the web UI (esbuild)
tools/          oracle.py, the objdump comparison harness
tests/          pytest suite and tiny C fixtures
docs/           screenshots
```

---

<div align="center">

*A palimpsest is a manuscript scraped clean and written over, with the older text still showing through.
That is what a compiled binary is, and this tool reads both layers.*

</div>