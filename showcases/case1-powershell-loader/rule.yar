rule MAA_payload_ps1 {
  meta:
    description = "Auto-generated YARA rule by Malware Analysis Anything"
    author = "Malware Analysis Anything (MAA)"
    severity = "info"
    sha256 = "7088da7426d17fa623182e4fa4196dae4dc941c8589b808e709a3193472f6d4f"
    md5 = "e71c9675f9d442bb652e396c2047220c"
  strings:
    $s1 = "MALWARE_PLACEHOLDER_ARTIFACT" ascii wide
  condition:
    any of ($s*)
}
