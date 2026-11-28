import type {
  CodeAnalysisResult,
  CodeChainFinding,
  CodeChainStep,
  CodeChainType,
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

export interface AnalyzeCodeOptions {
  languageHint?: string;
  provider?: string;
  functionName?: string;
  module?: string;
  address?: string;
}

export interface CodeUnitInput extends AnalyzeCodeOptions {
  code: string;
}

interface ChainStepSpec {
  role: string;
  pattern: RegExp;
}

interface ChainRuleSpec {
  id: string;
  chainType: CodeChainType;
  title: string;
  severity: Severity;
  mitreId: string;
  description: string;
  requiredGroups: ChainStepSpec[][];
}

const CODE_RULES: CodeRule[] = [
  {
    id: "CA-001",
    category: "Process Injection",
    title: "Remote Memory Allocation & Write",
    pattern: /\b(?:VirtualAllocEx|WriteProcessMemory|NtWriteVirtualMemory|NtAllocateVirtualMemory)\b/,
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
    pattern: /\b(?:InternetOpen[AW]?|InternetOpenUrl[AW]?|InternetConnect[AW]?|HttpSendRequest[AW]?|WinHttpOpen|WinHttpSendRequest|URLDownloadToFile[AW]?)\b/,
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
    pattern: /\b(?:CryptEncrypt|BCryptEncrypt|EVP_EncryptInit_ex|AES|ChaCha20|AesManaged|RijndaelManaged|createCipheriv)\b/,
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
    pattern: /\b(?:RegSetValueEx[AW]?|CreateService[AW]?|CurrentVersion\\Run|Register-ScheduledTask|schtasks|setLoginItemSettings)\b/i,
    severity: "high",
    capability: "persistence",
    description: "Establishes persistence via Windows Registry, services, scheduled tasks, or login items.",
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

const CHAIN_RULES: ChainRuleSpec[] = [
  {
    id: "CHAIN-001",
    chainType: "process_injection",
    title: "Multi-Step Process Injection Chain",
    severity: "critical",
    mitreId: "T1055",
    description:
      "Combines memory allocation, remote/process memory write, and remote thread/APC execution within the same function or module.",
    requiredGroups: [
      [
        {
          role: "allocate_memory",
          pattern: /\b(?:VirtualAllocEx|VirtualAlloc|NtAllocateVirtualMemory)\b/,
        },
      ],
      [
        {
          role: "write_memory",
          pattern: /\b(?:WriteProcessMemory|NtWriteVirtualMemory|RtlMoveMemory|memcpy)\b/,
        },
      ],
      [
        {
          role: "execute_remote",
          pattern: /\b(?:CreateRemoteThread(?:Ex)?|NtCreateThreadEx|QueueUserAPC|RtlCreateUserThread)\b/,
        },
      ],
    ],
  },
  {
    id: "CHAIN-002",
    chainType: "ransomware_encryption",
    title: "Ransomware Encryption & Impact Chain",
    severity: "critical",
    mitreId: "T1486",
    description:
      "Combines symmetric encryption routines with recursive file/directory enumeration or shadow-copy/recovery inhibition.",
    requiredGroups: [
      [
        {
          role: "symmetric_encryption",
          pattern: /\b(?:CryptEncrypt|BCryptEncrypt|EVP_EncryptInit_ex|AesManaged|RijndaelManaged|createCipheriv|AES|ChaCha20)\b/,
        },
      ],
      [
        {
          role: "file_enumeration",
          pattern: /\b(?:FindFirstFile[AW]?|FindNextFile[AW]?|GetLogicalDrives|Directory\.GetFiles|fs\.readdir(?:Sync)?|os\.walk)\b/,
        },
        {
          role: "inhibit_recovery",
          pattern: /\b(?:vssadmin|shadowcopy|wbadmin|bcdedit|Delete\s+Shadows)\b/i,
        },
      ],
    ],
  },
  {
    id: "CHAIN-003",
    chainType: "infostealer_exfil",
    title: "Infostealer Credential/Wallet Access & Exfiltration Chain",
    severity: "critical",
    mitreId: "T1555",
    description:
      "Combines sensitive browser/wallet/credential store access with outbound HTTP POST, webhook, or socket exfiltration.",
    requiredGroups: [
      [
        {
          role: "credential_or_wallet_access",
          pattern: /(?:CryptUnprotectData|Login Data|Local State|wallet\.dat|metamask|Exodus|leveldb|\.aws\/credentials|\.ssh\/id_rsa|process\.env|os\.environ|CredEnumerate[AW]?)/i,
        },
      ],
      [
        {
          role: "network_exfiltration",
          pattern: /(?:HttpSendRequest[AW]?|WinHttpSendRequest|InternetOpenUrl[AW]?|discord\.com\/api\/webhooks|api\.telegram\.org|axios\.post|fetch\s*\(|https\.request|WebClient\.Upload|XMLHttpRequest|\bsend(?:to)?\s*\()/i,
        },
      ],
    ],
  },
  {
    id: "CHAIN-004",
    chainType: "c2_beacon_dispatch",
    title: "C2 Beacon Loop & Command Dispatch Chain",
    severity: "high",
    mitreId: "T1071",
    description:
      "Combines a polling/beacon loop with network receive/request calls and command dispatch or execution.",
    requiredGroups: [
      [
        {
          role: "beacon_loop",
          pattern: /\b(?:while\s*\(|for\s*\(|setInterval\s*\(|do\s*\{)/,
        },
      ],
      [
        {
          role: "c2_receive",
          pattern: /\b(?:InternetReadFile|WinHttpReadData|HttpSendRequest[AW]?|recv|recvfrom|fetch|axios|WebSocket|net\.connect)\b/i,
        },
      ],
      [
        {
          role: "command_dispatch",
          pattern: /\b(?:switch\s*\(|CreateProcess[AW]?|ShellExecute[AW]?|WinExec|child_process|subprocess|exec|spawn|eval|Invoke-Expression)\b/,
        },
      ],
    ],
  },
  {
    id: "CHAIN-005",
    chainType: "persistence_evasion",
    title: "Persistence & Anti-Analysis Evasion Chain",
    severity: "high",
    mitreId: "T1547",
    description:
      "Combines persistence installation (Run key, service, scheduled task, login item) with debugger, VM, or AMSI/ETW evasion.",
    requiredGroups: [
      [
        {
          role: "persistence_mechanism",
          pattern: /(?:CurrentVersion\\Run|RegSetValueEx[AW]?|CreateService[AW]?|schtasks|Register-ScheduledTask|setLoginItemSettings|LaunchAgents|crontab)/i,
        },
      ],
      [
        {
          role: "evasion_check",
          pattern: /\b(?:IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|AmsiScanBuffer|EtwEventWrite|VMware|VirtualBox|VBox|SbieDll)\b/i,
        },
      ],
    ],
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
  if (/\b(?:require\(|const\s+\w+\s*=|async\s+function|ipcMain\.handle|process\.env)\b/.test(code)) {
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

function inferEnclosingFunction(lines: string[], targetIdx: number): string | undefined {
  const fnPatterns = [
    /(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(/,
    /ipcMain\.(?:handle|on)\s*\(\s*["'`]([^"'`]+)["'`]/,
    /(?:void|int|BOOL|DWORD|HANDLE|LPVOID|HRESULT|NTSTATUS|static\s+\w+|public\s+\w+|private\s+\w+)\s+(?:__stdcall\s+|__cdecl\s+|__fastcall\s+)?([A-Za-z_][\w:]*)\s*\(/,
    /\b(?:def|fn|func)\s+([A-Za-z_][\w]*)\s*\(/,
  ];
  for (let i = targetIdx; i >= 0 && i >= targetIdx - 40; i--) {
    const line = lines[i].trim();
    for (const pat of fnPatterns) {
      const m = pat.exec(line);
      if (m?.[1]) return m[1];
    }
  }
  return undefined;
}

function findFirstStepMatch(
  lines: string[],
  spec: ChainStepSpec,
  options: AnalyzeCodeOptions
): CodeChainStep | undefined {
  for (let i = 0; i < lines.length; i++) {
    const m = spec.pattern.exec(lines[i]);
    if (m) {
      return {
        role: spec.role,
        apiOrPattern: m[0],
        line: i + 1,
        address: options.address,
        snippet: lines[i].trim().slice(0, 140),
        functionName: options.functionName ?? inferEnclosingFunction(lines, i),
        module: options.module,
        provider: options.provider,
      };
    }
  }
  return undefined;
}

function detectChainsInUnit(
  lines: string[],
  options: AnalyzeCodeOptions
): CodeChainFinding[] {
  const chains: CodeChainFinding[] = [];

  for (const chainRule of CHAIN_RULES) {
    const matchedSteps: CodeChainStep[] = [];
    let allGroupsMatched = true;

    for (const group of chainRule.requiredGroups) {
      let groupStep: CodeChainStep | undefined;
      for (const spec of group) {
        groupStep = findFirstStepMatch(lines, spec, options);
        if (groupStep) break;
      }
      if (!groupStep) {
        allGroupsMatched = false;
        break;
      }
      matchedSteps.push(groupStep);
    }

    if (allGroupsMatched && matchedSteps.length > 0) {
      const anchorStep = matchedSteps[0];
      const fnName = options.functionName ?? anchorStep.functionName;
      chains.push({
        id: chainRule.id,
        chainType: chainRule.chainType,
        title: chainRule.title,
        severity: chainRule.severity,
        mitreId: chainRule.mitreId,
        description: chainRule.description,
        steps: matchedSteps,
        provider: options.provider,
        functionName: fnName,
        module: options.module,
        address: options.address,
        line: anchorStep.line,
        snippet: matchedSteps.map((s) => `[${s.role}] ${s.apiOrPattern}`).join(" -> "),
      });
    }
  }

  return chains;
}

/**
 * Analyze decompiled/reverse-engineered source code or disassembly for malicious routines
 * and multi-step malicious code chains.
 */
export function analyzeDecompiledCode(
  code: string,
  languageHintOrOptions?: string | AnalyzeCodeOptions
): CodeAnalysisResult {
  const options: AnalyzeCodeOptions =
    typeof languageHintOrOptions === "string"
      ? { languageHint: languageHintOrOptions }
      : (languageHintOrOptions ?? {});

  const language = detectCodeLanguage(code, options.languageHint);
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
        provider: options.provider,
        functionName: options.functionName ?? inferEnclosingFunction(lines, matchedLine - 1),
        module: options.module,
        address: options.address,
      });
    }
  }

  const chains = detectChainsInUnit(lines, options);
  for (const chain of chains) {
    capabilities.add(chain.chainType);
  }

  let riskScore = 0;
  for (const f of findings) {
    riskScore += SEVERITY_POINTS[f.severity];
  }
  for (const chain of chains) {
    riskScore += chain.severity === "critical" ? 30 : 20;
  }

  return {
    language,
    findings,
    capabilities: Array.from(capabilities),
    suspiciousCalls: Array.from(suspiciousCalls),
    riskScore: Math.min(100, riskScore),
    chains,
    sourceProvider: options.provider,
    inspectedUnits: code.trim().length > 0 ? 1 : 0,
  };
}

/**
 * Analyze multiple decompiled functions, JS modules, IPC routes, or .NET members
 * and aggregate findings and per-unit multi-step malicious code chains.
 */
export function analyzeCodeUnits(
  units: CodeUnitInput[],
  defaultProvider?: string
): CodeAnalysisResult {
  const allFindings: CodeFinding[] = [];
  const allChains: CodeChainFinding[] = [];
  const capabilities = new Set<string>();
  const suspiciousCalls = new Set<string>();
  const languages = new Set<string>();
  let inspectedUnits = 0;
  let maxUnitRisk = 0;

  for (const unit of units) {
    if (!unit.code || unit.code.trim().length === 0) continue;
    inspectedUnits++;
    const res = analyzeDecompiledCode(unit.code, {
      ...unit,
      provider: unit.provider ?? defaultProvider,
    });
    if (res.language !== "unknown") languages.add(res.language);
    allFindings.push(...res.findings);
    if (res.chains) allChains.push(...res.chains);
    for (const c of res.capabilities) capabilities.add(c);
    for (const s of res.suspiciousCalls) suspiciousCalls.add(s);
    if (res.riskScore > maxUnitRisk) maxUnitRisk = res.riskScore;
  }

  let aggregateRisk = maxUnitRisk;
  if (allChains.length > 1) {
    aggregateRisk = Math.min(100, aggregateRisk + (allChains.length - 1) * 15);
  }

  return {
    language: languages.size === 1 ? Array.from(languages)[0] : languages.size > 1 ? "mixed" : "unknown",
    findings: allFindings,
    capabilities: Array.from(capabilities),
    suspiciousCalls: Array.from(suspiciousCalls),
    riskScore: Math.min(100, aggregateRisk),
    chains: allChains,
    sourceProvider: defaultProvider,
    inspectedUnits,
  };
}

function asString(v: unknown): string | undefined {
  return typeof v === "string" && v.trim().length > 0 ? v : undefined;
}

function extractUnitsFromRecord(
  obj: Record<string, unknown>,
  provider?: string
): CodeUnitInput[] {
  const units: CodeUnitInput[] = [];
  const topCode =
    asString(obj.pseudocode) ??
    asString(obj.decompiled) ??
    asString(obj.code) ??
    asString(obj.source) ??
    asString(obj.disassembly);

  if (topCode) {
    units.push({
      code: topCode,
      languageHint: asString(obj.language),
      provider: asString(obj.provider) ?? provider,
      functionName: asString(obj.functionName) ?? asString(obj.name) ?? asString(obj.procedure),
      module: asString(obj.module) ?? asString(obj.file) ?? asString(obj.path),
      address: asString(obj.address) ?? asString(obj.ea),
    });
  }

  const listKeys = [
    "functions",
    "procedures",
    "modules",
    "files",
    "ipc_routes",
    "ipcRoutes",
    "members",
    "managed_members",
    "managedMembers",
  ];
  for (const key of listKeys) {
    const arr = obj[key];
    if (!Array.isArray(arr)) continue;
    for (const item of arr) {
      if (!item || typeof item !== "object") continue;
      const rec = item as Record<string, unknown>;
      const code =
        asString(rec.pseudocode) ??
        asString(rec.decompiled) ??
        asString(rec.code) ??
        asString(rec.source) ??
        asString(rec.body) ??
        asString(rec.handler);
      if (code) {
        units.push({
          code,
          languageHint: asString(rec.language),
          provider: asString(rec.provider) ?? provider,
          functionName:
            asString(rec.functionName) ??
            asString(rec.name) ??
            asString(rec.route) ??
            asString(rec.channel),
          module: asString(rec.module) ?? asString(rec.file) ?? asString(rec.path) ?? asString(rec.type),
          address: asString(rec.address) ?? asString(rec.ea),
        });
      }
    }
  }

  return units;
}

/**
 * Ingest REA normalized_result / Evidence v2 / JS app / .NET / decompiled artifacts
 * and run multi-step code-chain analysis across all extracted code units.
 */
export function analyzeReaCodeArtifacts(
  input: unknown,
  options?: { provider?: string }
): CodeAnalysisResult {
  const units: CodeUnitInput[] = [];
  const provider = options?.provider;

  if (typeof input === "string") {
    return analyzeDecompiledCode(input, { provider });
  }

  if (Array.isArray(input)) {
    for (const item of input) {
      if (item && typeof item === "object") {
        units.push(...extractUnitsFromRecord(item as Record<string, unknown>, provider));
      }
    }
    return analyzeCodeUnits(units, provider);
  }

  if (input && typeof input === "object") {
    const obj = input as Record<string, unknown>;
    if (obj.normalized_result && typeof obj.normalized_result === "object") {
      units.push(
        ...extractUnitsFromRecord(obj.normalized_result as Record<string, unknown>, provider)
      );
    }
    units.push(...extractUnitsFromRecord(obj, provider));
  }

  return analyzeCodeUnits(units, provider);
}
