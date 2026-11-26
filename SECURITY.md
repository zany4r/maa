# Security Policy

## Scope & Threat Model

**Malware Analysis Anything (MAA)** processes untrusted, potentially adversarial binaries, archives, scripts, and decompiled code. Security of the analyzer itself is a first-class requirement.

### Design Principles

- **Zero execution of analyzed samples**: Built-in engines parse bytes and text statically without `eval`, `vm`, or executing target binaries.
- **Bounded parsing**: Parsers validate section counts, offsets, sizes, and recursion/deobfuscation depths to resist malformed-header DoS and zip-bomb style inputs.
- **Explicit evidence lineage**: Every finding separates **Observed** facts (byte offsets, hashes, exact strings, matched rules) from **Inferred** assessments (behavioral classification, family attribution, MITRE ATT&CK mapping).
- **Safe external bridges**: Optional external tools (Ghidra Headless, IDA Pro, JADX, Rizin/radare2, YARA CLI, FLOSS, Detect-It-Easy) are invoked only with explicit paths and validated arguments.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `1.x`   | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability in MAA (for example: parser crash/DoS on malformed PE/ELF/archive inputs, command injection in an external bridge wrapper, path traversal in archive inspection, or unsafe evaluation in script deobfuscation):

1. **Do not** open a public GitHub issue with exploit details.
2. Open a **GitHub Security Advisory** (Private Vulnerability Reporting) on the repository, or contact the maintainers privately.
3. Include:
   - Affected component (`src/engines/static/...`, `src/analysis/...`, `src/bridges/...`, `src/mcp/...`, or `src/cli/...`)
   - Minimal reproduction steps or a harmless synthetic proof-of-concept
   - Expected vs. actual behavior

We aim to acknowledge reports within 48 hours and release a fix as quickly as possible.
