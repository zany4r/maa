# Reproducible Showcases

All three fixtures below are **safe, defanged, synthetic samples** using RFC-5737 TEST-NET IPs (`192.0.2.99`, `198.51.100.42`, `203.0.113.77`) and RFC-2606 `.invalid` domains. Every output file (`triage.txt`, `triage.json`, `deobf.txt`, `rule.yar`, `sigma.yml`) was generated directly by `node dist/cli/index.js` without manual edits.

## Case 1: Multi-Layer PowerShell Loader (`case1-powershell-loader/`)

- **Fixture**: [`payload.ps1`](case1-powershell-loader/payload.ps1) (reproducible via [`generate_ps.mjs`](case1-powershell-loader/generate_ps.mjs))
- **Layers**: UTF-16LE `-EncodedCommand` -> Gzip-compressed `FromBase64String` -> Stage-2 downloader (`http://198.51.100.42/stage2.ps1`, `http://c2.example.invalid/checkin`, `HKCU:\Software\Microsoft\Windows\CurrentVersion\Run`)
- **Saved Outputs**:
  - [`triage.txt`](case1-powershell-loader/triage.txt) / [`triage.json`](case1-powershell-loader/triage.json)
  - [`deobf.txt`](case1-powershell-loader/deobf.txt) (`Layers Decoded: 2`, extracted URLs)
  - [`rule.yar`](case1-powershell-loader/rule.yar)
  - [`sigma.yml`](case1-powershell-loader/sigma.yml)

## Case 2: Node/Electron-Style Stealer Script (`case2-electron-stealer/`)

- **Fixture**: [`stealer.js`](case2-electron-stealer/stealer.js)
- **Techniques**: Base64 `Buffer.from(...)` webhook URL (`https://webhook.example.invalid/...`), `String.fromCharCode(...)` fallback C2 (`http://203.0.113.77:8443/exfil`), browser/Discord/SSH/AWS credential paths, `HKCU\...\Run` persistence
- **Saved Outputs**:
  - [`triage.txt`](case2-electron-stealer/triage.txt) / [`triage.json`](case2-electron-stealer/triage.json)
  - [`deobf.txt`](case2-electron-stealer/deobf.txt) (`Layers Decoded: 2`, extracted URLs)
  - [`rule.yar`](case2-electron-stealer/rule.yar)
  - [`sigma.yml`](case2-electron-stealer/sigma.yml)

## Case 3: Synthetic PE32+ Loader Binary (`case3-synthetic-pe/`)

- **Fixture**: [`synthetic_loader.bin`](case3-synthetic-pe/synthetic_loader.bin) (reproducible via [`generate_pe.mjs`](case3-synthetic-pe/generate_pe.mjs))
- **Structure**: Valid DOS/PE32+ (AMD64) headers, `.text`/`.rdata`/`.idata` sections, import table (`KERNEL32.dll` `VirtualAlloc`/`WriteProcessMemory`/`CreateRemoteThread`/`IsDebuggerPresent`, `WININET.dll`, `ADVAPI32.dll`), defanged C2 (`http://192.0.2.99/gate.php`)
- **Saved Outputs**:
  - [`triage.txt`](case3-synthetic-pe/triage.txt) (`MALICIOUS 89/100 CRITICAL`, `RAT_Process_Injection_APIs`, `T1055`/`T1547`/`T1497`/`T1622`)
  - [`triage.json`](case3-synthetic-pe/triage.json) (includes `observedFacts`, `inferredAssessments`, `unknownGaps`)
  - [`rule.yar`](case3-synthetic-pe/rule.yar)
  - [`sigma.yml`](case3-synthetic-pe/sigma.yml)

## Reproduce Locally

```bash
npm run build
node dist/cli/index.js deobf showcases/case1-powershell-loader/payload.ps1
node dist/cli/index.js deobf showcases/case2-electron-stealer/stealer.js
node dist/cli/index.js triage showcases/case3-synthetic-pe/synthetic_loader.bin
node dist/cli/index.js yara showcases/case3-synthetic-pe/synthetic_loader.bin --generate
node dist/cli/index.js sigma showcases/case3-synthetic-pe/synthetic_loader.bin
```
