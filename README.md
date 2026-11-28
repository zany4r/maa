<div align="center">

# MAA: Malware Analysis Anything (v2.0)

### Interactive reverse-engineering MCP & CLI for AI agents — **not** a regex/heuristic AV.

**MAA gives your AI agent direct, interactive control over real reverse-engineering backends — IDA Pro (Live JSON-RPC & Headless), Ghidra (Cached Headless), Rizin (`rz-ghidra`), JADX, and REA — so the AI actually decompiles functions, follows XREFs, decodes encrypted bytes, and reads the code before calling anything malware.**

[![GitHub stars](https://img.shields.io/github/stars/zany4r/maa?style=flat-square&logo=github)](https://github.com/zany4r/maa/stargazers)
[![MIT license](https://img.shields.io/badge/license-MIT-f4c430?style=flat-square)](LICENSE)
[![Node.js](https://img.shields.io/badge/node-%3E%3D20.0.0-339933?style=flat-square&logo=node.js&logoColor=white)](https://nodejs.org/)
[![MCP Server](https://img.shields.io/badge/MCP-14%20Tools-7c3aed?style=flat-square)](mcp.json)
[![Supported platforms: macOS, Windows, and Linux](https://img.shields.io/badge/macOS%20%7C%20Windows%20%7C%20Linux-4493F8?style=flat-square)](#2-command-zero-friction-onboarding)

[Why v2.0](#why-maa-v20) · [2-Command Onboarding](#2-command-zero-friction-onboarding) · [Interactive RE Workflow](#the-7-step-interactive-re-workflow) · [MCP Tools](#mcp-tools-14-total) · [CLI Reference](#cli-reference) · [Backends](#supported-re-backends)

</div>

---

## Why MAA v2.0?

Most "AI malware analysis" wrappers run regexes over `strings`, count suspicious API imports like `VirtualAllocEx`, and guess `"MALICIOUS"` without ever reading a single function. That produces false positives on legitimate installers, packers, and security tools — and misses real obfuscated payloads.

**MAA v2.0 retires blind heuristic verdicts.** Instead, it exposes a structured reverse-engineering session to your AI assistant:

1. **No blind verdicts:** `re_binary_overview` (`maa info`) returns strictly factual navigation metadata — hashes, format, entry points, TLS callbacks, sections, imports, exports, and indexed strings with addresses. It never emits a threat score or `"MALICIOUS"` label.
2. **Real decompilation & XREFs:** Your AI navigates from suspicious imports or strings (`re_get_xrefs`) into the exact caller functions (`re_decompile_function` / `re_disassemble`), reads raw config buffers (`re_read_bytes`), and decodes them (`helper_decode_bytes`).
3. **Evidence-cited conclusions & detections:** Only after reading the decompiled code does the AI form a conclusion citing real function names and addresses, and optionally emit YARA (`helper_build_yara`), Sigma (`helper_build_sigma`), or a Markdown report (`helper_format_report`).

> [!IMPORTANT]
> **MAA is strictly static & interactive.** It never executes target binaries, scripts, or macros.

---

## 2-Command Zero-Friction Onboarding

### 1. Register MAA in your MCP client & check RE engines

```bash
npx -y malware-analysis-anything setup
```

`maa setup` auto-detects installed MCP clients (**Claude Desktop, Claude Code, Cursor, Antigravity, Windsurf, VS Code**), previews the config diff, creates a timestamped backup, and registers `maa`. It also scans your machine for IDA Pro, Ghidra, Rizin, JADX, and REA.

### 2. Enable a decompiler backend (pick one)

**Option A — No decompiler installed? Install portable Rizin + `rz-ghidra` in one command:**

```bash
npx -y malware-analysis-anything setup --install-decompiler
```

Downloads and extracts portable Rizin + `rz-ghidra` into `~/.maa/engines/rizin/` and verifies `rizin -v` and `pdg` decompilation.

**Option B — Using IDA Pro? Install the live JSON-RPC plugin:**

```bash
npx -y malware-analysis-anything setup --ida-plugin
```

Installs [`bridge/ida/maa_ida_live.py`](bridge/ida/maa_ida_live.py) into your IDA Pro `plugins/` directory, exposing a loopback-only (`127.0.0.1:18473`) JSON-RPC bridge with live decompilation, XREFs, byte reads, and function renaming/commenting (`re_annotate`).

---

## Supported RE Backends

MAA auto-discovers available backends in priority order (or you can pin one with `--backend <id>` / `backend` parameter):

| Priority | Backend ID | Engine | Capabilities |
| :--- | :--- | :--- | :--- |
| 1 | `ida-live` | IDA Pro Live (`maa_ida_live.py` on `127.0.0.1:18473`) | `list_functions`, `decompile`, `disassemble`, `xrefs`, `read_bytes`, `annotate` |
| 2 | `ida-headless` | IDA Pro Headless (`idat64` / `idat`) | `list_functions`, `decompile`, `xrefs` |
| 3 | `ghidra` | Ghidra Headless (`analyzeHeadless` + cached `~/.maa/cache/<sha256>/ghidra`) | `list_functions`, `decompile`, `disassemble`, `xrefs`, `read_bytes` |
| 4 | `rizin` | Rizin + `rz-ghidra` (`pdg`) | `list_functions`, `decompile`, `disassemble`, `xrefs`, `read_bytes` |
| 5 | `rea` | [`morluto/rea`](https://github.com/morluto/rea) (`rea-agents`) passthrough | `list_functions`, `decompile`, `xrefs` |
| 6 | `jadx` | JADX (auto-selected for `.apk`, `.jar`, `.dex`, `.aar`, `.class`) | `list_functions`, `decompile`, `xrefs` |

---

## The 7-Step Interactive RE Workflow

Defined in [`skills/malware-analysis-anything/SKILL.md`](skills/malware-analysis-anything/SKILL.md), MAA guides your AI analyst through:

1. `re_engines_status` — Verify which RE backend is ready (or surface exact 1-command setup fix).
2. `re_binary_overview` — Inspect format, architecture, entry points, TLS callbacks, sections, imports, exports, and indexed strings.
3. `re_get_xrefs` — Pivot from interesting APIs or strings to caller functions.
4. `re_decompile_function` / `re_disassemble` — Read the actual C/Java pseudocode or assembly.
5. `re_read_bytes` + `helper_decode_bytes` — Extract encrypted config/payload bytes and decode XOR/RC4/Base64/hex/zlib.
6. **Code-Verified Conclusion** — Reason strictly from read code, citing exact function names and virtual addresses.
7. `helper_build_yara` / `helper_build_sigma` / `helper_format_report` — Emit detection rules and an analyst report grounded in verified findings.

---

## MCP Tools (14 Total)

### Interactive RE Tools (`re_*`)

| Tool | Purpose |
| :--- | :--- |
| `re_engines_status` | Discover available RE backends (`ida-live`, `ida-headless`, `ghidra`, `rizin`, `rea`, `jadx`) and setup hints. |
| `re_binary_overview` | Factual binary navigation metadata (hashes, format, entry points, TLS callbacks, sections, imports, exports, indexed strings). Zero verdict. |
| `re_list_functions` | List and filter functions (address, size, name, calling convention). |
| `re_decompile_function` | Decompile a function by name or address to C/Java pseudocode (with disassembly fallback). |
| `re_disassemble` | Disassemble instructions at a function or virtual address. |
| `re_get_xrefs` | Query incoming (`to`) and outgoing (`from`) cross-references for an API, string, or address. |
| `re_read_bytes` | Read raw bytes at a virtual address or file offset (returns hex, ASCII, base64, and byte array). |
| `re_annotate` | Rename a function or add an analyst comment in a live IDA Pro session (`ida-live`). |

### Analyst Helper Tools (`helper_*`)

| Tool | Purpose |
| :--- | :--- |
| `helper_decode_bytes` | Decode extracted buffers with chained `xor`, `xor-single`, `xor-bruteforce`, `rc4`, `base64`, `hex`, `zlib`, `gzip`, `deflate`. |
| `helper_deobfuscate_script` | Multi-layer static deobfuscation for PowerShell, Batch, JavaScript, and VBA scripts. |
| `helper_extract_iocs` | Extract and defang IPs, domains, URLs, registry keys, mutexes, and crypto addresses from decoded text. |
| `helper_build_yara` | Build and validate a YARA rule from code-verified strings, hex patterns, and MITRE metadata. |
| `helper_build_sigma` | Build and validate Sigma YAML detection rules from code-verified domains, IPs, commands, registry keys, and MITRE tags. |
| `helper_format_report` | Format code-verified findings (function/address citations, decoded artifacts, IOCs, MITRE, YARA/Sigma) into a Markdown report. |

---

## CLI Reference

Every command supports `--json` for machine-readable output:

```bash
# Factual binary overview (no blind verdict)
maa info <file> [--json]

# List & filter functions via active RE backend
maa functions <file> [--filter <q>] [--limit <n>] [--backend <id>] [--json]

# Decompile function to C/Java pseudocode (with disasm fallback)
maa decompile <file> <fn_or_addr> [--backend <id>] [--json]

# Cross-references (XREFs) to/from a symbol, string, or address
maa xrefs <file> <symbol_or_addr> [--backend <id>] [--json]

# Read raw bytes at virtual address or file offset
maa bytes <file> <addr> <len> [--backend <id>] [--json]

# Decode extracted buffers (XOR, RC4, Base64, hex, zlib)
maa decode <hex_or_b64> [--xor <key>] [--rc4 <key>] [--b64] [--zlib] [--json]

# Multi-layer script deobfuscation (PowerShell, Batch, JS, VBA)
maa deobf <file> [--lang <language>] [--json]

# Discover RE backends & readiness
maa engines [--json]

# Setup MCP clients, portable Rizin/rz-ghidra, or IDA Live plugin
maa setup [--ida-plugin] [--install-decompiler] [--client <name>] [-y|--yes] [--dry-run] [--local]

# Start stdio MCP server
maa mcp
```

---

## Development & Testing

```bash
npm install
npm run build
npm test
```

All tests run against safe, synthetic fixtures in [`tests/`](tests/) (`node --test dist/tests/*.test.js`).

## License

[MIT](LICENSE)
