# Charmbracelet VHS tape for Malware Analysis Anything (maa)
# Run from repository root: vhs scripts/demo.tape

Output docs/assets/demo.gif

Set Shell "bash"
Set FontSize 15
Set Width 1100
Set Height 680
Set Theme "Catppuccin Mocha"
Set Padding 20
Set TypingSpeed 35ms

# 1. Static PE triage (headers, imphash, YARA, MITRE, verdict)
Type "node dist/cli/index.js triage showcases/case3-synthetic-pe/synthetic_loader.bin"
Enter
Sleep 4s

# 2. Multi-layer PowerShell deobfuscation (UTF-16LE -EncodedCommand + Gzip)
Type "node dist/cli/index.js deobf showcases/case1-powershell-loader/payload.ps1"
Enter
Sleep 4s

# 3. Auto-generate YARA & Sigma rules from the PE sample
Type "node dist/cli/index.js yara showcases/case3-synthetic-pe/synthetic_loader.bin --generate"
Enter
Sleep 3.5s

Type "node dist/cli/index.js sigma showcases/case3-synthetic-pe/synthetic_loader.bin"
Enter
Sleep 4.5s
