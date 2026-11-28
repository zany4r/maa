rule MAA_synthetic_loader_bin {
  meta:
    description = "Auto-generated YARA rule by Malware Analysis Anything"
    author = "Malware Analysis Anything (MAA)"
    severity = "critical"
    sha256 = "a99a1dae821127e6e0421c9817fb998475a995322e55f95c583e9d4316cc3bcf"
    md5 = "1d7a2d6c9ffa8955e5a54e5ccdb47438"
  strings:
    $s1 = "`.rdata" ascii wide
    $s2 = "@.idata" ascii wide
    $s3 = "http://192.0.2.99/gate.php" ascii wide
    $s4 = "http://telemetry.example.invalid/v1/report" ascii wide
    $s5 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide
    $s6 = "Global\\SyntheticLoaderShowcase_01" ascii wide
    $s7 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" ascii wide
    $s8 = "SeDebugPrivilege" ascii wide
    $s9 = "KERNEL32.dll" ascii wide
    $s10 = "VirtualAlloc" ascii wide
    $s11 = "WriteProcessMemory" ascii wide
  condition:
    2 of ($s*)
}
