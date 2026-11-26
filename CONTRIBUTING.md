# Contributing to Malware Analysis Anything (MAA)

Thank you for helping make **Malware Analysis Anything** faster, sharper, and safer for defenders and reverse engineers!

## Development Setup

Requirements: **Node.js >= 20.0.0** and **npm**.

```bash
git clone https://github.com/zany4r/malware-analysis-anything.git
cd malware-analysis-anything
npm install
npm run build
npm test
```

## Project Architecture

```text
src/
├── types/          # Canonical interfaces (EvidenceRecord, PeInfo, IocBundle, MitreMapping, etc.)
├── evidence/       # EvidenceLedger (SHA-256/SHA-1/MD5, entropy, parent_evidence_id lineage)
├── engines/static/ # Zero-dep PE32/PE32+, ELF/Mach-O, strings/entropy, archives & shellcode
├── analysis/       # IOCs, anti-analysis, MITRE ATT&CK, deobfuscator, YARA, Sigma, code analyzer, report
├── bridges/        # Auto-detection & bridges for Ghidra, IDA Pro, JADX, Rizin, YARA CLI, FLOSS, diec
├── mcp/            # @modelcontextprotocol/sdk stdio server (17 zod-validated tools)
└── cli/            # ANSI-colored `maa` CLI
```

## Contribution Rules

1. **Static-First Safety**: Never execute, `eval()`, `vm.runInContext()`, or spawn untrusted sample code. All built-in analysis must remain 100% static.
2. **No Real Malware in Git**: Never commit live malware binaries, real C2 credentials, or weaponized payloads. All tests must use **synthetic** in-memory or temporary fixtures (e.g., synthetic PE headers, EICAR, synthetic obfuscated scripts).
3. **Evidence Discipline**: New analyzers should record findings via `EvidenceLedger` and clearly distinguish **Observed** vs. **Inferred** vs. **Unknown** data.
4. **Zero-Dependency Core**: Keep `src/engines/static/` and `src/analysis/` free of heavy native dependencies so MAA works out of the box on macOS, Linux, and Windows.
5. **TypeScript Strict Mode**: Ensure `npm run build` passes with 0 errors and `npm test` passes 100%.

## Adding a New Detector or Rule Pattern

- **Anti-analysis / MITRE**: Add patterns in `src/analysis/` with clear technique IDs (e.g., `T1055.001`) and confidence levels.
- **Static Format Parser**: Add bounded offset/length checks so malformed headers return structured warnings rather than throwing uncaught exceptions.
- **Tests**: Add corresponding synthetic test cases in `tests/maa.test.ts` covering both positive detection and clean/benign inputs.

## Pull Request Checklist

- [ ] `npm run build` succeeds with 0 TypeScript errors
- [ ] `npm test` passes with 0 failures
- [ ] Only synthetic, harmless fixtures are used in tests
- [ ] Documentation / README updated if CLI flags or MCP tools changed
