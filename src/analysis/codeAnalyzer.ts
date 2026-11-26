import type {
  CodeAnalysisResult,
  CodeFinding,
  Severity,
} from "../types/index.js";

interface CodeRule {
  id: string;
  category: string;
  title: string;
  pattern: RegExp;
  severity: Severity;
  capability: string;
  description: string;
  mitreId: string;
}

const CODE_RULES: CodeRule[] = [
  {
    id: "CA-001",
    category: "Process Injection",
    title: "Remote Memory Allocation & Write",
    pattern: /\b(?:VirtualAllocEx|WriteProcessMemory|NtWriteVirtualMemory)\b/,
    severity: "critical",
    capability: "process_injection",
    description: "Allocates or writes memory in a remote process address space.",
    mitreId: "T1055",
  },
  {
    id: "CA-002",
    category: "Process Injection",
    title: "Remote Thread / APC Execution",
    pattern: /\b(?:CreateRemoteThread(?:Ex)?|NtCreateThreadEx|QueueUserAPC|RtlCreateUserThread)\b/,
    severity: "critical",
    capability: "process_injection",
    description: "Executes injected code in a remote process via thread or APC.",
    mitreId: "T1055",
  },
  {
    id: "CA-003",
    category: "C2 Communication",
    title: "WinINet / WinHTTP Network Client",
    pattern: /\b(?:InternetOpen[AW]?|InternetConnect[AW]?|HttpSendRequest[AW]?|WinHttpOpen|WinHttpSendRequest|URLDownloadToFile[AW]?)\b/,
    severity: "high",
    capability: "c2_communication",
    description: "Performs outbound HTTP/HTTPS communication or payload download.",
    mitreId: "T1071",
  },
  {
    id: "CA-004",
    category: "C2 Communication",
    title: "Raw Socket / Reverse Shell Networking",
    pattern: /\b(?:WSAStartup|connect|TcpStream::connect|net\.Dial|socket\.socket)\b/,
    severity: "medium",
    capability: "network_socket",
    description: "Establishes raw TCP/UDP socket connections.",
    mitreId: "T1095",
  },
  {
    id: "CA-005",
    category: "Credential Theft",
    title: "DPAPI / LSASS / Browser Credential Access",
    pattern: /\b(?:CryptUnprotectData|MiniDumpWriteDump|CredEnumerate[AW]?|LsaRetrievePrivateData|lsass\.exe)\b/i,
    severity: "critical",
    capability: "credential_theft",
    description: "Decrypts DPAPI secrets, dumps LSASS memory, or enumerates stored credentials.",
    mitreId: "T1003",
  },
  {
    id: "CA-006",
    category: "Ransomware / Encryption",
    title: "File Enumeration + Cryptographic API",
    pattern: /\b(?:CryptEncrypt|BCryptEncrypt|EVP_EncryptInit_ex|AES|ChaCha20)\b/,
    severity: "high",
    capability: "encryption_routine",
    description: "Uses symmetric encryption APIs (potential ransomware or payload encryption).",
    mitreId: "T1486",
  },
  {
    id: "CA-007",
    category: "Ransomware / Impact",
    title: "Shadow Copy / Backup Deletion",
    pattern: /\b(?:vssadmin|shadowcopy|wbadmin|bcdedit)\b/i,
    severity: "critical",
    capability: "inhibit_recovery",
    description: "Attempts to delete Volume Shadow Copies or disable OS recovery.",
    mitreId: "T1490",
  },
  {
    id: "CA-008",
    category: "Persistence",
    title: "Registry Run Key / Service Modification",
    pattern: /\b(?:RegSetValueEx[AW]?|CreateService[AW]?|CurrentVersion\\Run|Register-ScheduledTask|schtasks)\b/i,
    severity: "high",
    capability: "persistence",
    description: "Establishes persistence via Windows Registry, services, or scheduled tasks.",
    mitreId: "T1547",
  },
  {
    id: "CA-009",
    category: "Privilege Escalation",
    title: "Token Privilege Adjustment (SeDebugPrivilege)",
    pattern: /\b(?:AdjustTokenPrivileges|OpenProcessToken|LookupPrivilegeValue[AW]?|SeDebugPrivilege|ImpersonateLoggedOnUser)\b/,
    severity: "high",
    capability: "privilege_escalation",
    description: "Manipulates Windows access tokens or enables SeDebugPrivilege.",
    mitreId: "T1134",
  },
  {
    id: "CA-010",
    category: "Command Execution",
    title: "Process / Shell Execution",
    pattern: /\b(?:CreateProcess[AW]?|ShellExecute[AW]?|WinExec|child_process|subprocess\.Popen|exec\.Command|os\.system)\b/,
    severity: "medium",
    capability: "command_execution",
    description: "Spawns OS commands or child processes.",
    mitreId: "T1059",
  },
  {
    id: "CA-011",
    category: "Supply-Chain Exfiltration",
    title: "Environment / Secret Harvesting + Exfiltration",
    pattern: /\b(?:process\.env|os\.environ|\.aws\/credentials|\.ssh\/id_rsa|npm_token)\b/i,
    severity: "high",
    capability: "supply_chain_exfil",
    description: "Reads sensitive environment variables or developer credentials.",
    mitreId: "T1552",
  },
  {
    id: "CA-012",
    category: "Defense Evasion",
    title: "Dynamic API Resolution (GetProcAddress / LoadLibrary)",
    pattern: /\b(?:GetProcAddress|LoadLibrary[AW]?|LdrLoadDll|dlsym)\b/,
    severity: "low",
    capability: "dynamic_api_resolution",
    description: "Dynamically resolves APIs at runtime to hide static imports.",
    mitreId: "T1027.007",
  },
  {
    id: "CA-013",
    category: "Defense Evasion",
    title: "Memory Protection Change (RWX)",
    pattern: /\b(?:VirtualProtect|VirtualAlloc|mprotect|NtProtectVirtualMemory)\b/,
    severity: "medium",
    capability: "memory_manipulation",
    description: "Allocates or changes memory page protections (e.g. PAGE_EXECUTE_READWRITE).",
    mitreId: "T1055",
  },
  {
    id: "CA-014",
    category: "Collection",
    title: "Keylogging / Screen Capture",
    pattern: /\b(?:SetWindowsHookEx[AW]?|GetAsyncKeyState|BitBlt|CopyFromScreen)\b/,
    severity: "high",
    capability: "surveillance",
    description: "Captures keystrokes or desktop screenshots.",
    mitreId: "T1056",
  },
];

function detectCodeLanguage(code: string, hint?: string): string {
  if (hint && hint !== "unknown") return hint;
  if (/\b(?:mov\s+(?:eax|rax|rcx|rdx)|call\s+qword|jmp\s+0x|ret\b)/i.test(code)) {
    return "assembly";
  }
  if (/\b(?:namespace\s+\w+|using\s+System|DllImport|Marshal\.Copy)\b/.test(code)) {
    return "csharp";
  }
  if (/\b(?:package\s+main|func\s+\w+\(|import\s+"syscall"|exec\.Command)\b/.test(code)) {
    return "go";
  }
  if (/\b(?:fn\s+\w+\(|unsafe\s*\{|use\s+std::|let\s+mut\s+)\b/.test(code)) {
    return "rust";
  }
  if (/\b(?:def\s+\w+\(|import\s+(?:os|sys|subprocess|ctypes)|os\.environ)\b/.test(code)) {
    return "python";
  }
  if (/\b(?:require\(|const\s+\w+\s*=|async\s+function|process\.env)\b/.test(code)) {
    return "javascript";
  }
  if (/\b(?:HANDLE|DWORD|LPVOID|BOOL|__stdcall|int\s+main\s*\(|#include)\b/.test(code)) {
    return "c_cpp";
  }
  return "unknown";
}

const SEVERITY_POINTS: Record<Severity, number> = {
  info: 2,
  low: 5,
  medium: 12,
  high: 20,
  critical: 28,
};

/**
 * Analyze decompiled/reverse-engineered source code or disassembly for malicious routines.
 */
export function analyzeDecompiledCode(
  code: string,
  languageHint?: string
): CodeAnalysisResult {
  const language = detectCodeLanguage(code, languageHint);
  const lines = code.split(/\r?\n/);
  const findings: CodeFinding[] = [];
  const capabilities = new Set<string>();
  const suspiciousCalls = new Set<string>();

  for (const rule of CODE_RULES) {
    let matchedLine: number | undefined;
    let matchedSnippet = "";

    for (let i = 0; i < lines.length; i++) {
      const m = rule.pattern.exec(lines[i]);
      if (m) {
        matchedLine = i + 1;
        matchedSnippet = lines[i].trim().slice(0, 140);
        suspiciousCalls.add(m[0]);
        break;
      }
    }

    if (matchedLine !== undefined) {
      capabilities.add(rule.capability);
      findings.push({
        id: rule.id,
        category: rule.category,
        title: rule.title,
        severity: rule.severity,
        line: matchedLine,
        snippet: matchedSnippet,
        description: rule.description,
        mitreId: rule.mitreId,
      });
    }
  }

  let riskScore = 0;
  for (const f of findings) {
    riskScore += SEVERITY_POINTS[f.severity];
  }
  // Bonus for dangerous combinations (e.g. encryption + recovery inhibition)
  if (
    capabilities.has("encryption_routine") &&
    capabilities.has("inhibit_recovery")
  ) {
    riskScore += 20;
  }
  if (
    capabilities.has("process_injection") &&
    capabilities.has("c2_communication")
  ) {
    riskScore += 15;
  }

  return {
    language,
    findings,
    capabilities: Array.from(capabilities),
    suspiciousCalls: Array.from(suspiciousCalls),
    riskScore: Math.min(100, riskScore),
  };
}
