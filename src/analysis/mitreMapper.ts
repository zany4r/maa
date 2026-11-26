import type {
  AntiAnalysisReport,
  IocBundle,
  MalwareFamily,
  MitreMapping,
  MitreTechniqueHit,
} from "../types/index.js";

interface MitreRule {
  id: string;
  name: string;
  tactic: string;
  patterns: RegExp[];
  baseConfidence: number;
}

const MITRE_RULES: MitreRule[] = [
  {
    id: "T1055",
    name: "Process Injection",
    tactic: "Defense Evasion",
    patterns: [
      /\bVirtualAllocEx\b/i,
      /\bWriteProcessMemory\b/i,
      /\bCreateRemoteThread(?:Ex)?\b/i,
      /\bQueueUserAPC\b/i,
      /\b(?:Nt|Zw)UnmapViewOfSection\b/i,
      /\bSetThreadContext\b/i,
      /\bRtlCreateUserThread\b/i,
    ],
    baseConfidence: 0.85,
  },
  {
    id: "T1486",
    name: "Data Encrypted for Impact",
    tactic: "Impact",
    patterns: [
      /\b(?:CryptEncrypt|BCryptEncrypt|EVP_EncryptInit)\b/i,
      /\b(?:\.locked|\.encrypted|\.crypted|\.lockbit|\.akira|\.blackcat)\b/i,
      /\b(?:Your files have been encrypted|ransom|bitcoin|decryptor|README_RESTORE)\b/i,
      /\b(?:ChaCha20|Salsa20|AES-256|RSA-2048)\b/i,
    ],
    baseConfidence: 0.85,
  },
  {
    id: "T1490",
    name: "Inhibit System Recovery",
    tactic: "Impact",
    patterns: [
      /\bvssadmin(?:\.exe)?\s+delete\s+shadows/i,
      /\bwmic\s+shadowcopy\s+delete/i,
      /\bbcdedit\s+\/set\s+\{default\}\s+recoveryenabled\s+no/i,
      /\bwbadmin\s+delete\s+catalog/i,
    ],
    baseConfidence: 0.95,
  },
  {
    id: "T1003",
    name: "OS Credential Dumping",
    tactic: "Credential Access",
    patterns: [
      /\blsass\.exe\b/i,
      /\bMiniDumpWriteDump\b/i,
      /\b(?:sekurlsa|mimikatz|CredEnumerate|LsaRetrievePrivateData)\b/i,
      /\bCryptUnprotectData\b/i,
      /\\(?:Login Data|Local State|Web Data|Cookies)\b/i,
      /\/etc\/shadow\b/,
    ],
    baseConfidence: 0.85,
  },
  {
    id: "T1059",
    name: "Command and Scripting Interpreter",
    tactic: "Execution",
    patterns: [
      /\bpowershell(?:\.exe)?\b/i,
      /\bcmd(?:\.exe)?\s+\/c\b/i,
      /\b(?:wscript|cscript|mshta)(?:\.exe)?\b/i,
      /\b(?:ShellExecute|WinExec|CreateProcess[AW]?|system|popen)\b/i,
      /\/bin\/(?:sh|bash)\b/,
    ],
    baseConfidence: 0.75,
  },
  {
    id: "T1547",
    name: "Boot or Logon Autostart Execution",
    tactic: "Persistence",
    patterns: [
      /CurrentVersion\\Run(?:Once)?\b/i,
      /\\Start Menu\\Programs\\Startup\b/i,
      /Winlogon\\(?:Shell|Userinit)\b/i,
      /\bRegSetValueEx[AW]?\b/i,
    ],
    baseConfidence: 0.8,
  },
  {
    id: "T1053",
    name: "Scheduled Task/Job",
    tactic: "Persistence",
    patterns: [
      /\bschtasks(?:\.exe)?\b/i,
      /\bRegister-ScheduledTask\b/i,
      /\/etc\/cron|\bcrontab\b/i,
    ],
    baseConfidence: 0.8,
  },
  {
    id: "T1543",
    name: "Create or Modify System Process",
    tactic: "Persistence",
    patterns: [
      /\bCreateService[AW]?\b/i,
      /\bsc(?:\.exe)?\s+(?:create|config)\b/i,
      /\/etc\/systemd\/system\//i,
    ],
    baseConfidence: 0.8,
  },
  {
    id: "T1071",
    name: "Application Layer Protocol",
    tactic: "Command and Control",
    patterns: [
      /\b(?:InternetOpen|InternetConnect|HttpOpenRequest|HttpSendRequest)\b/i,
      /\b(?:WinHttpOpen|WinHttpConnect|WinHttpSendRequest)\b/i,
      /\b(?:WSAStartup|connect|send|recv)\b/,
      /discord(?:app)?\.com\/api\/webhooks/i,
      /api\.telegram\.org\/bot/i,
    ],
    baseConfidence: 0.8,
  },
  {
    id: "T1027",
    name: "Obfuscated Files or Information",
    tactic: "Defense Evasion",
    patterns: [
      /\b(?:-EncodedCommand|-enc)\b/i,
      /\bFromBase64String\b/i,
      /\bString\.fromCharCode\b/i,
      /\b(?:eval|Function)\s*\(/i,
      /\bxor\b/i,
    ],
    baseConfidence: 0.75,
  },
  {
    id: "T1497",
    name: "Virtualization/Sandbox Evasion",
    tactic: "Defense Evasion",
    patterns: [
      /\b(?:IsDebuggerPresent|CheckRemoteDebuggerPresent|SbieDll\.dll)\b/i,
      /\b(?:VMware|VBoxService|VirtualBox|QEMU)\b/i,
      /\b(?:GetCursorPos|GetLastInputInfo|rdtsc)\b/i,
    ],
    baseConfidence: 0.85,
  },
  {
    id: "T1562",
    name: "Impair Defenses",
    tactic: "Defense Evasion",
    patterns: [
      /\b(?:AmsiScanBuffer|amsiInitFailed|EtwEventWrite)\b/i,
      /\b(?:DisableRealtimeMonitoring|Set-MpPreference)\b/i,
      /\bnetsh\s+advfirewall\s+set\b/i,
    ],
    baseConfidence: 0.9,
  },
  {
    id: "T1105",
    name: "Ingress Tool Transfer",
    tactic: "Command and Control",
    patterns: [
      /\bURLDownloadToFile[AW]?\b/i,
      /\b(?:Invoke-WebRequest|DownloadString|DownloadFile)\b/i,
      /\b(?:bitsadmin|certutil\s+-urlcache)\b/i,
    ],
    baseConfidence: 0.85,
  },
  {
    id: "T1056",
    name: "Input Capture",
    tactic: "Collection",
    patterns: [
      /\bSetWindowsHookEx[AW]?\b/i,
      /\bGetAsyncKeyState\b/i,
      /\bGetKeyState\b/i,
    ],
    baseConfidence: 0.8,
  },
  {
    id: "T1113",
    name: "Screen Capture",
    tactic: "Collection",
    patterns: [/\bBitBlt\b/, /\bCopyFromScreen\b/i, /\bGetDC\b/],
    baseConfidence: 0.7,
  },
  {
    id: "T1496",
    name: "Resource Hijacking",
    tactic: "Impact",
    patterns: [
      /\b(?:stratum\+tcp|xmrig|cryptonight|randomx|hashrate|minerd)\b/i,
    ],
    baseConfidence: 0.9,
  },
  {
    id: "T1195",
    name: "Supply Chain Compromise",
    tactic: "Initial Access",
    patterns: [
      /\b(?:postinstall|preinstall)\b/i,
      /\b(?:process\.env|os\.environ)\b[\s\S]{0,200}\b(?:fetch|http|https|requests\.post|webhook)\b/i,
    ],
    baseConfidence: 0.8,
  },
  {
    id: "T1505.003",
    name: "Web Shell",
    tactic: "Persistence",
    patterns: [
      /\b(?:shell_exec|passthru|proc_open|system)\s*\(\s*\$_(?:GET|POST|REQUEST)\b/i,
      /\beval\s*\(\s*\$_(?:GET|POST|REQUEST)\b/i,
      /\bRequest\.Form\b[\s\S]{0,100}\b(?:Process\.Start|cmd\.exe)\b/i,
    ],
    baseConfidence: 0.92,
  },
  {
    id: "T1485",
    name: "Data Destruction",
    tactic: "Impact",
    patterns: [
      /\\\\\.\\PhysicalDrive0/i,
      /\bdd\s+if=\/dev\/(?:zero|urandom)\s+of=\/dev\/[sh]d/i,
      /\b(?:cipher\s+\/w:|sdelete|shred)\b/i,
    ],
    baseConfidence: 0.9,
  },
  {
    id: "T1014",
    name: "Rootkit",
    tactic: "Defense Evasion",
    patterns: [
      /\b(?:KeServiceDescriptorTable|ZwQuerySystemInformation|IoCreateDevice|IRP_MJ_)\b/i,
      /\bLD_PRELOAD\b/,
    ],
    baseConfidence: 0.85,
  },
];

export interface MitreMapperInput {
  text?: string;
  strings?: string[];
  imports?: string[];
  code?: string;
  iocs?: IocBundle;
  antiAnalysis?: AntiAnalysisReport;
}

function buildCombinedText(input: string | MitreMapperInput): string {
  if (typeof input === "string") return input;
  const parts: string[] = [];
  if (input.text) parts.push(input.text);
  if (input.strings?.length) parts.push(input.strings.join("\n"));
  if (input.imports?.length) parts.push(input.imports.join("\n"));
  if (input.code) parts.push(input.code);
  if (input.iocs) {
    parts.push(
      ...input.iocs.network.urls,
      ...input.iocs.network.webhooks,
      ...input.iocs.host.registryKeys,
      ...input.iocs.host.scheduledTasks,
      ...input.iocs.host.services
    );
  }
  return parts.join("\n");
}

function scoreFamilies(
  techniques: MitreTechniqueHit[],
  combined: string,
  iocs?: IocBundle
): Record<MalwareFamily, number> {
  const scores: Record<MalwareFamily, number> = {
    Ransomware: 0,
    Infostealer: 0,
    RAT: 0,
    "Loader/Dropper": 0,
    Wiper: 0,
    Cryptominer: 0,
    Rootkit: 0,
    Backdoor: 0,
    Webshell: 0,
    "Supply-Chain": 0,
    "Benign/Unknown": 10,
  };

  const techIds = new Set(techniques.map((t) => t.id));

  if (techIds.has("T1486")) scores.Ransomware += 45;
  if (techIds.has("T1490")) scores.Ransomware += 40;
  if (iocs && (iocs.crypto.btc.length > 0 || iocs.crypto.xmr.length > 0)) {
    scores.Ransomware += 15;
    scores.Cryptominer += 20;
  }

  if (techIds.has("T1003")) scores.Infostealer += 40;
  if (iocs && iocs.network.webhooks.length > 0) scores.Infostealer += 35;
  if (/\b(?:discord|telegram|wallets|metamask|exodus|autofill|passwords)\b/i.test(combined)) {
    scores.Infostealer += 25;
  }

  if (techIds.has("T1056")) scores.RAT += 30;
  if (techIds.has("T1113")) scores.RAT += 25;
  if (techIds.has("T1071")) {
    scores.RAT += 20;
    scores.Backdoor += 20;
  }
  if (techIds.has("T1059")) {
    scores.RAT += 15;
    scores.Backdoor += 15;
    scores["Loader/Dropper"] += 15;
  }

  if (techIds.has("T1105")) scores["Loader/Dropper"] += 35;
  if (techIds.has("T1055")) scores["Loader/Dropper"] += 25;
  if (techIds.has("T1027")) scores["Loader/Dropper"] += 15;

  if (techIds.has("T1485")) scores.Wiper += 55;
  if (techIds.has("T1490") && !techIds.has("T1486")) scores.Wiper += 20;

  if (techIds.has("T1496")) scores.Cryptominer += 65;

  if (techIds.has("T1014")) scores.Rootkit += 60;

  if (techIds.has("T1543") || techIds.has("T1547")) scores.Backdoor += 20;

  if (techIds.has("T1505.003")) scores.Webshell += 70;

  if (techIds.has("T1195")) scores["Supply-Chain"] += 55;
  if (/\bpackage\.json\b|\bsetup\.py\b|\bnpm_config\b/i.test(combined)) {
    scores["Supply-Chain"] += 20;
  }

  return scores;
}

/**
 * Map observed APIs, behaviors, IOCs, and code patterns to MITRE ATT&CK
 * tactics/techniques and classify the likely malware family.
 */
export function mapMitreAttack(input: string | MitreMapperInput): MitreMapping {
  const combined = buildCombinedText(input);
  const techniques: MitreTechniqueHit[] = [];
  const tacticSet = new Set<string>();

  for (const rule of MITRE_RULES) {
    const evidence: string[] = [];
    for (const pat of rule.patterns) {
      const m = pat.exec(combined);
      if (m) {
        evidence.push(m[0].slice(0, 100));
      }
    }
    if (evidence.length > 0) {
      const confidence = Math.min(
        0.99,
        rule.baseConfidence + (evidence.length - 1) * 0.05
      );
      techniques.push({
        id: rule.id,
        name: rule.name,
        tactic: rule.tactic,
        confidence: Number(confidence.toFixed(2)),
        evidence,
      });
      tacticSet.add(rule.tactic);
    }
  }

  if (typeof input !== "string" && input.antiAnalysis) {
    for (const hit of input.antiAnalysis.hits) {
      if (hit.mitreId && !techniques.some((t) => t.id === hit.mitreId)) {
        techniques.push({
          id: hit.mitreId,
          name: hit.name,
          tactic: "Defense Evasion",
          confidence: 0.8,
          evidence: [hit.pattern],
        });
        tacticSet.add("Defense Evasion");
      }
    }
  }

  const iocs = typeof input !== "string" ? input.iocs : undefined;
  const familyScores = scoreFamilies(techniques, combined, iocs);

  let primaryFamily: MalwareFamily = "Benign/Unknown";
  let topScore = 0;
  for (const [fam, score] of Object.entries(familyScores) as Array<
    [MalwareFamily, number]
  >) {
    if (fam === "Benign/Unknown") continue;
    if (score > topScore) {
      topScore = score;
      primaryFamily = fam;
    }
  }

  const familyConfidence =
    topScore >= 20 ? Math.min(0.98, Number((topScore / 85).toFixed(2))) : 0.2;

  return {
    techniques,
    tactics: Array.from(tacticSet),
    primaryFamily,
    familyConfidence,
    familyScores,
  };
}
