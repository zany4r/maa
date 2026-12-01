# MAA: Malware Analysis Anything

RE-first malware analysis MCP server and CLI (the reverse-engineering idea comes from [`morluto/rea`](https://github.com/morluto/rea)).

MAA connects AI agents and terminal workflows to reverse engineering backends (**IDA Pro**, **Ghidra**, **Hopper**, **Frida**, **Rizin**, **JADX**, **ILSpy**, **x64dbg**, **Electron/JavaScript**, **.NET**) and **Evidence v2** provenance, and adds 15 deterministic malware-analysis tools (`maa_decode_bytes`, `maa_deobfuscate_script`, `maa_extract_iocs`, `maa_build_yara`, `maa_build_sigma`, `maa_format_report` with **Code-Verified Risk Score**, `maa_toolkit_catalog`, `maa_triage_file`, `maa_inspect_document`, `maa_run_external_tool`, `maa_ilspy_decompile`, `maa_x64dbg_control`, `maa_memory_forensics`, `maa_network_pcap`, `maa_dfir_hunt`) plus cross-platform toolkit installers (`scripts/install_toolkit.sh` & `scripts/install_toolkit.ps1`).

## What MAA Does and Does Not Do

- **Does:** Connects AI agents and terminal workflows to real disassemblers/decompilers, tracks `observed` / `inferred` / `unknown` evidence, decodes XOR/RC4/Base64/zlib payloads, unwraps obfuscated scripts, extracts/defangs IOCs, and emits syntax-checked YARA and Sigma rules.
- **Does not:** Detonate binaries, run a dynamic sandbox, automatically unpack custom crypters (Themida, VMProtect, etc.), or guess "MALICIOUS" from import tables or entropy alone.

## Quick Start

Requires **Node.js >= 20.0.0**.

### Connect an MCP client

```bash
npx -y malware-analysis-anything setup
```

Registers `malware-analysis-anything` in your MCP client (Claude Desktop, Claude Code, Cursor, Windsurf, Antigravity, VS Code, etc.) and installs the RE-first skill (`skills/malware-analysis-anything/SKILL.md`).

### Terminal usage

```bash
# List all inherited REA commands and MAA malware commands
npx -y malware-analysis-anything --help

# Check local RE backends (IDA Pro, Ghidra, Hopper, Rizin, JADX, Frida)
npx -y malware-analysis-anything doctor

# Or install globally as `maa` / `malware-analysis-anything`
npm install --global malware-analysis-anything
```

## RE-First Malware Workflow

1. **Check backends:** Run `doctor` (or `binary_session` in MCP) to see which RE providers are configured.
2. **Inspect code first:** Use REA's tools (`open_binary`, `binary_overview`, `list_procedures`, `decompile`, `analyze_function`, `xrefs`, `trace_feature`, `analyze_javascript_application`, `inspect_android_package`, `inspect_managed_artifact`) to read actual functions, XREFs, and IPC/module boundaries.
3. **Decode payloads:** Pass extracted byte buffers to `maa_decode_bytes` (`decode-bytes`) or obfuscated scripts to `maa_deobfuscate_script` (`deobf`).
4. **Emit detections:** From code-verified behavior, extract IOCs (`maa_extract_iocs`), build YARA (`maa_build_yara`), build Sigma YAML (`maa_build_sigma`), and format a Markdown report (`maa_format_report`).

## Malware Analysis Extensions

| MCP Tool | CLI Command | Purpose |
| :--- | :--- | :--- |
| `maa_decode_bytes` | `decode-bytes` | Single/multi-byte XOR, XOR brute-force, RC4, Base64, hex, zlib/gzip/deflate decoding |
| `maa_deobfuscate_script` | `deobf` | Multi-layer static deobfuscation for PowerShell, JavaScript, Batch, and VBA |
| `maa_extract_iocs` | `extract-iocs` | Extract and optionally defang IPv4/IPv6, domains, URLs, webhooks, registry keys, mutexes, wallets, and hashes |
| `maa_build_yara` | `build-yara` | Generate and validate YARA rules from code-verified strings, hex patterns, and MITRE IDs |
| `maa_build_sigma` | `build-sigma` | Generate and validate Sigma YAML rules from verified network, command, and registry indicators |
| `maa_format_report` | `format-report` | Format a Markdown Malware Analysis Report from Evidence v2 records, IOCs, MITRE IDs, and YARA/Sigma rules |

### CLI Examples

```bash
# Single-byte XOR decode (0x41 -> "hello")
npx -y malware-analysis-anything decode-bytes 29242d2d2e --operation xor-single --key 0x41 --json

# Deobfuscate a script file
npx -y malware-analysis-anything deobf --file ./suspicious.ps1 --language powershell --json

# Extract and defang IOCs from decoded text
npx -y malware-analysis-anything extract-iocs --file ./decoded_strings.txt --defang --json

# Build a YARA rule from verified artifacts
npx -y malware-analysis-anything build-yara Suspicious_Loader --strings "Global\\Mutex01" --strings "http://203.0.113.77/gate.php" --json

# Build Sigma YAML rules from verified indicators
npx -y malware-analysis-anything build-sigma --title "Suspicious Dropper" --domains "evil.example.net" --commands "powershell.exe -EncodedCommand" --json
```

Example Evidence v2 output on `C:\Windows\System32\hostname.exe` (`maa inspect-binary-hardening C:\Windows\System32\hostname.exe --json`):

```json
{
  "evidence_id": "ev_01119892b6b9554be2f2c24dacdafc0274d8f7028221cc7a66a0fefe0adaae32",
  "evidence_format": 2,
  "subject": {
    "identity": { "kind": "file", "sha256": "a90c3fb350a11c6f6a6efa9607987d924d1de65e09ca9faf2e0e0e00531ee335", "format": "pe", "architecture": "x86_64" },
    "name": "hostname.exe"
  },
  "operation": "inspect_binary_hardening"
}
```

## Supported Reverse Engineering Backends

Reverse engineering architecture inspired by [`morluto/rea`](https://github.com/morluto/rea):

- **Native (PE, ELF, Mach-O, Firmware):** IDA Pro, Ghidra, Hopper, Rizin / Cutter, Frida
- **Android (APK / DEX):** JADX, Apktool, ADB
- **JavaScript / Electron / Web Bundles:** Built-in AST and Electron IPC/preload analyzer (no external engine required)
- **.NET / Managed Assemblies:** Built-in managed metadata and IL inspector
- **Contracts:** Evidence v2 lineage (`docs/reference/mcp-contracts.md`, `docs/getting-started/cli.md`)

## Development & Testing

```bash
npm run compile
npx vitest run tests/boundary/malwareHelpers.test.ts tests/boundary/cli/commandHelp.test.ts
```

## Attribution & License

MAA (`malware-analysis-anything`) is licensed under the [MIT License](LICENSE), with the reverse-engineering idea and architecture inspired by [`morluto/rea`](https://github.com/morluto/rea):

- `Copyright (c) 2026 morluto` (original REA reverse-engineering engine)
- `Copyright (c) 2026 zany4r` (MAA malware-analysis extensions)

Third-party notices and external-tool license terms are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Commercial tools (IDA Pro, Hopper, JEB, etc.) require your own valid licenses.

## Disclaimer

See [DISCLAIMER.md](DISCLAIMER.md). Intended strictly for lawful malware research, defensive security analysis, incident response, and authorized testing.
