<div align="center">

# MAA: Malware Analysis Anything

### RE-First Malware Analysis MCP & CLI — forked from [`morluto/rea`](https://github.com/morluto/rea)

[![MIT license](https://img.shields.io/badge/license-MIT-f4c430?style=flat-square)](LICENSE)
[![Node.js >= 20](https://img.shields.io/badge/node-%3E%3D20.0.0-339933?style=flat-square&logo=node.js&logoColor=white)](package.json)
[![Supported platforms: macOS, Windows, and Linux](https://img.shields.io/badge/macOS%20%7C%20Windows%20%7C%20Linux-4493F8?style=flat-square)](docs/getting-started/installation.md)

[Quick Start](#quick-start) · [RE-First Workflow](#re-first-malware-analysis-workflow) · [Malware Extensions](#malware-analysis-extensions) · [Supported Backends](#supported-reverse-engineering-backends) · [Attribution & License](#attribution--license)

<code>npx -y malware-analysis-anything setup</code>

<br /><br />

<img src="docs/assets/demo.gif" alt="MAA RE-first malware analysis demo" width="900" />

</div>

---

> [!IMPORTANT]
> **MAA (`malware-analysis-anything`) is cloned/forked directly from [`morluto/rea`](https://github.com/morluto/rea)** to inherit its full reverse engineering MCP engine — **IDA Pro**, **Ghidra**, **Hopper**, **Frida**, **Rizin**, **JADX**, **Electron/JavaScript**, **.NET**, and **Evidence v2** — rebranded and extended specifically for **malware analysis** (`maa_decode_bytes`, `maa_deobfuscate_script`, `maa_extract_iocs`, `maa_build_yara`, `maa_build_sigma`, `maa_format_report`).

MAA pairs deep, code-verified reverse engineering with deterministic malware-analysis utilities so your AI agent inspects actual decompiled functions, XREFs, call graphs, and IPC/module boundaries **before** classifying a sample or emitting detections.

## Quick Start

### 1. Connect your AI agent (MCP)

With Node.js `>= 20.0.0` installed, run setup from a trusted directory:

```bash
npx -y malware-analysis-anything setup
```

Select your agent client, review the plan, and restart your agent. Setup registers the `malware-analysis-anything` MCP server and installs the RE-first malware analysis skill (`skills/malware-analysis-anything/SKILL.md`).

### 2. Use MAA from the terminal (CLI)

Run `--help` to inspect all inherited REA reverse-engineering commands and MAA malware-analysis commands:

```bash
npx -y malware-analysis-anything --help
```

Or install globally for regular use as `maa` / `malware-analysis-anything`:

```bash
npm install --global malware-analysis-anything
maa --help
```

Check available reverse engineering backends and readiness:

```bash
npx -y malware-analysis-anything doctor
```

## RE-First Malware Analysis Workflow

MAA enforces **code-verified** malware analysis (never guessing from raw strings or import tables alone):

1. **Check RE Backends** — Run `doctor` / `binary_session` to verify available providers (IDA Pro, Ghidra, Hopper, Rizin, Frida, JADX, Electron/JS, .NET).
2. **Reverse Engineer First** — Use the full cloned REA MCP toolset (`open_binary`, `binary_overview`, `list_procedures`, `decompile`, `analyze_function`, `xrefs`, `trace_feature`, `analyze_javascript_application`, `inspect_android_package`, `inspect_managed_artifact`) to read real functions, XREFs, and control flow.
3. **Decode & Deobfuscate** — Decrypt embedded configs/payloads (`maa_decode_bytes`) and unwrap multi-layer scripts (`maa_deobfuscate_script`).
4. **Extract, Map & Detect** — From verified code behavior, extract and defang IOCs (`maa_extract_iocs`), build YARA rules (`maa_build_yara`), build Sigma YAML rules (`maa_build_sigma`), and emit a structured report (`maa_format_report`).

## Malware Analysis Extensions

In addition to all cloned [`morluto/rea`](https://github.com/morluto/rea) MCP tools and CLI commands, MAA registers 6 malware-analysis MCP tools and matching CLI commands:

| MCP Tool | CLI Command | Purpose |
| :--- | :--- | :--- |
| `maa_decode_bytes` | `decode-bytes` | XOR (single-byte, multi-byte, brute-force), RC4, Base64, hex, zlib/gzip/deflate payload & config decoding |
| `maa_deobfuscate_script` | `deobf` | Multi-layer static deobfuscation for PowerShell, JavaScript, Batch, and VBA |
| `maa_extract_iocs` | `extract-iocs` | Extract & optionally defang IPv4/IPv6, domains, URLs, webhooks, registry keys, mutexes, crypto wallets, and hashes |
| `maa_build_yara` | `build-yara` | Generate and validate YARA rules from code-verified strings, hex patterns, IOCs, and MITRE ATT&CK IDs |
| `maa_build_sigma` | `build-sigma` | Generate and validate Sigma YAML detection rules from verified network, command, and registry indicators |
| `maa_format_report` | `format-report` | Emit a structured Markdown Malware Analysis Report tying together Evidence v2 records, MITRE ATT&CK, IOCs, and YARA/Sigma rules |

### CLI Examples

```bash
# Single-byte XOR decode
npx -y malware-analysis-anything decode-bytes 29242d2d2e --operation xor-single --key 0x41 --json

# Deobfuscate a PowerShell or JavaScript payload
npx -y malware-analysis-anything deobf --file ./suspicious.ps1 --language powershell --json

# Extract and defang IOCs from a decoded config or dump
npx -y malware-analysis-anything extract-iocs --file ./decoded_strings.txt --defang --json

# Build and validate a YARA rule
npx -y malware-analysis-anything build-yara --rule-name Suspicious_Loader --strings "Global\\Mutex01,http://203.0.113.77/gate.php" --json

# Build and validate Sigma YAML rules
npx -y malware-analysis-anything build-sigma --title "Suspicious Dropper" --domains "evil.example.net" --commands "powershell.exe -EncodedCommand" --json
```

## Supported Reverse Engineering Backends

Inherited directly from [`morluto/rea`](https://github.com/morluto/rea):

- **Native Binaries (PE, ELF, Mach-O, Firmware):** IDA Pro, Ghidra, Hopper, Rizin / Cutter, Frida
- **Android (APK / DEX):** JADX, Apktool, ADB
- **JavaScript / Electron / Web Bundles:** Built-in AST & Electron IPC/preload analyzer (no external native engine required)
- **.NET / Managed Assemblies:** Built-in managed metadata & IL inspector
- **Evidence & Contracts:** Evidence v2 lineage (`docs/reference/mcp-contracts.md`, `docs/getting-started/cli.md`)

## Development & Testing

```bash
npm run compile
npx vitest run tests/boundary/cli/commandHelp.test.ts
```

## Attribution & License

MAA (`malware-analysis-anything`) is forked from [`morluto/rea`](https://github.com/morluto/rea) and licensed under the [MIT License](LICENSE):

- `Copyright (c) 2026 morluto` (original REA reverse-engineering engine)
- `Copyright (c) 2026 zany4r` (MAA malware-analysis extensions)

Third-party notices and external-tool terms remain in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Commercial reverse engineering tools (IDA Pro, Hopper, JEB, etc.) require your own valid licenses.

## Disclaimer

See [DISCLAIMER.md](DISCLAIMER.md). MAA is intended strictly for lawful malware research, defensive security analysis, incident response, and education on samples and systems you are authorized to examine.
