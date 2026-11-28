rule MAA_stealer_js {
  meta:
    description = "Auto-generated YARA rule by Malware Analysis Anything"
    author = "Malware Analysis Anything (MAA)"
    severity = "low"
    sha256 = "735ebe4852d17de85d9760de58a61915581937403d74e7e9c4e7d95bbde0b698"
    md5 = "22d956dc335172e6e4fbeb4de8b284d1"
  strings:
    $s1 = "// Safe synthetic Node/Electron-style stealer fixture for MAA showcase (defanged)" ascii wide
    $s2 = "const os = require(\"os\");" ascii wide
    $s3 = "const path = require(\"path\");" ascii wide
    $s4 = "const { exec } = require(\"child_process\");" ascii wide
    $s5 = "// Obfuscated webhook exfil endpoint (RFC-2606 .invalid + RFC-5737 TEST-NET-3)" ascii wide
    $s6 = "const targetPaths = [" ascii wide
    $s7 = "  path.join(os.homedir(), \"AppData\", \"Local\", \"Google\", \"Chrome\", \"User Data\", \"Default\", \"Login Data\")," ascii wide
    $s8 = "  path.join(os.homedir(), \"AppData\", \"Roaming\", \"discord\", \"Local Storage\", \"leveldb\")," ascii wide
    $s9 = "  path.join(os.homedir(), \".ssh\", \"id_rsa\")," ascii wide
    $s10 = "  path.join(os.homedir(), \".aws\", \"credentials\")," ascii wide
    $s11 = "https://webhook.example.invalid/api/webhooks/000000000000000000/DEMO_PLACEHOLDER" ascii wide
    $s12 = "HKCU\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run" ascii wide
  condition:
    2 of ($s*)
}
