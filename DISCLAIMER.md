# Disclaimer & Safe Research Policy

**Malware Analysis Anything (MAA)** is a **static-first malware triage, reverse engineering, and threat hunting toolkit** built for authorized security research, incident response, malware analysis education, and defensive detection engineering (YARA / Sigma / MITRE ATT&CK).

## Core Safety Guarantees

1. **Strictly Static-First by Default**
   - MAA **never executes, detonates, or loads** analyzed binaries, scripts, archives, or shellcode into a live process or OS loader.
   - All built-in parsers (PE32/PE32+, ELF32/ELF64, Mach-O, ZIP/APK/JAR/ASAR, `.pyc`, strings/entropy, deobfuscators, YARA/Sigma generators) operate strictly on raw bytes and text buffers in memory.

2. **No Weaponization or Exploit Generation**
   - MAA does not generate exploits, payloads, packers, crypters, or offensive tooling.
   - Multi-layer script deobfuscation uses safe, bounded string/AST-level transformations (Base64, XOR, gzip, char-code/replace decoding) without `eval()`, `Function()`, `vm`, or child-process execution of untrusted input.

3. **Authorized Use Only**
   - Use MAA only on samples, systems, and artifacts you own or have explicit written authorization to analyze.
   - Do not commit live malware samples to this repository. All test fixtures in `tests/` are **harmless synthetic data** (synthetic PE headers, the industry-standard EICAR test string, synthetic obfuscated scripts, and synthetic decompiled C snippets).

4. **Handling Real Samples Safely**
   - Always analyze unknown or suspected malicious samples inside an isolated, air-gapped virtual machine or dedicated analysis sandbox.
   - Never rely solely on static triage for final attribution or incident containment decisions; corroborate **Observed** facts against **Inferred** heuristics before acting.
