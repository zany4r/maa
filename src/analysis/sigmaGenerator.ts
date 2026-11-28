import { randomUUID } from "node:crypto";
import type {
  AntiAnalysisReport,
  IocBundle,
  MitreMapping,
  SigmaRule,
} from "../types/index.js";

export interface SigmaGeneratorInput {
  title?: string;
  description?: string;
  iocs?: IocBundle;
  mitre?: MitreMapping;
  antiAnalysis?: AntiAnalysisReport;
  commandIndicators?: string[];
}

function formatYamlScalar(value: string): string {
  const normalized = value.replace(/[\r\n]+/g, " ").trim();
  if (
    normalized.length === 0 ||
    /[:#\[\]{}&*!|>'"%@`?,\\-]/.test(normalized) ||
    /^(?:true|false|null|yes|no|on|off)$/i.test(normalized)
  ) {
    return `'${normalized.replace(/'/g, "''")}'`;
  }
  return normalized;
}

function formatYamlList(items: string[], indent: number): string {
  const pad = " ".repeat(indent);
  return items
    .map((item) => {
      const normalized = item.replace(/[\r\n]+/g, " ");
      return `${pad}- '${normalized.replace(/'/g, "''")}'`;
    })
    .join("\n");
}

function buildMitreTags(mitre?: MitreMapping): string[] {
  if (!mitre) return ["attack.execution"];
  const tags = new Set<string>();
  for (const t of mitre.tactics) {
    tags.add(`attack.${t.toLowerCase().replace(/\s+/g, "_")}`);
  }
  for (const tech of mitre.techniques.slice(0, 6)) {
    tags.add(`attack.${tech.id.toLowerCase()}`);
  }
  return Array.from(tags);
}

/**
 * Auto-generate Sigma YAML behavioral detection rules from observed IOCs,
 * MITRE ATT&CK techniques, and anti-analysis / command indicators.
 */
export function generateSigmaRules(input: SigmaGeneratorInput): SigmaRule[] {
  const rules: SigmaRule[] = [];
  const tags = buildMitreTags(input.mitre);
  const baseTitle = input.title ?? "MAA Behavioral Detection";

  // 1. Network / DNS Sigma Rule
  const domains = input.iocs?.network.domains ?? [];
  const ips = input.iocs?.network.ipv4 ?? [];
  const webhooks = input.iocs?.network.webhooks ?? [];
  if (domains.length > 0 || ips.length > 0 || webhooks.length > 0) {
    const id = randomUUID();
    const title = `${baseTitle} - Suspicious Network Indicators`;
    const description =
      input.description ??
      "Detects outbound network connections or DNS queries to observed malware IOCs.";
    const level: SigmaRule["level"] = webhooks.length > 0 ? "critical" : "high";
    const queryDomains = [...domains.slice(0, 8)];
    if (webhooks.some((w) => w.includes("discord"))) {
      queryDomains.push("discord.com", "discordapp.com");
    }
    if (webhooks.some((w) => w.includes("telegram"))) {
      queryDomains.push("api.telegram.org");
    }

    const uniqueDomains = Array.from(new Set(queryDomains)).slice(0, 10);
    const uniqueIps = Array.from(new Set(ips)).slice(0, 8);

    const selectionLines: string[] = [];
    if (uniqueDomains.length > 0) {
      selectionLines.push("  selection_domain:");
      selectionLines.push("    DestinationHostname|contains:");
      selectionLines.push(formatYamlList(uniqueDomains, 6));
    }
    if (uniqueIps.length > 0) {
      selectionLines.push("  selection_ip:");
      selectionLines.push("    DestinationIp:");
      selectionLines.push(formatYamlList(uniqueIps, 6));
    }
    const condParts: string[] = [];
    if (uniqueDomains.length > 0) condParts.push("selection_domain");
    if (uniqueIps.length > 0) condParts.push("selection_ip");

    const yaml = `title: ${formatYamlScalar(title)}
id: ${id}
status: experimental
description: ${formatYamlScalar(description)}
author: Malware Analysis Anything (MAA)
logsource:
  category: network_connection
  product: windows
detection:
${selectionLines.join("\n")}
  condition: ${condParts.join(" or ")}
falsepositives:
  - Legitimate administrative or developer traffic to shared cloud endpoints
level: ${level}
tags:
${tags.map((t) => `  - ${formatYamlScalar(t)}`).join("\n")}
`;

    rules.push({
      title,
      id,
      status: "experimental",
      description,
      level,
      tags,
      logsource: { category: "network_connection", product: "windows" },
      detection: {
        ...(uniqueDomains.length > 0
          ? { selection_domain: { "DestinationHostname|contains": uniqueDomains } }
          : {}),
        ...(uniqueIps.length > 0
          ? { selection_ip: { DestinationIp: uniqueIps } }
          : {}),
        condition: condParts.join(" or "),
      },
      yaml,
    });
  }

  // 2. Registry Persistence Sigma Rule
  const regKeys = input.iocs?.host.registryKeys ?? [];
  if (regKeys.length > 0) {
    const id = randomUUID();
    const title = `${baseTitle} - Registry Persistence Activity`;
    const description =
      "Detects registry modifications matching observed persistence artifacts.";
    const targetObjects = regKeys.slice(0, 8);
    const yaml = `title: ${formatYamlScalar(title)}
id: ${id}
status: experimental
description: ${formatYamlScalar(description)}
author: Malware Analysis Anything (MAA)
logsource:
  category: registry_set
  product: windows
detection:
  selection:
    TargetObject|contains:
${formatYamlList(targetObjects, 6)}
  condition: selection
falsepositives:
  - Authorized software installers
level: high
tags:
${tags.map((t) => `  - ${formatYamlScalar(t)}`).join("\n")}
`;

    rules.push({
      title,
      id,
      status: "experimental",
      description,
      level: "high",
      tags,
      logsource: { category: "registry_set", product: "windows" },
      detection: {
        selection: { "TargetObject|contains": targetObjects },
        condition: "selection",
      },
      yaml,
    });
  }

  // 3. Process Creation / Command-line Sigma Rule
  const cmdIndicators = new Set<string>(input.commandIndicators ?? []);
  if (input.mitre?.techniques.some((t) => t.id === "T1490")) {
    cmdIndicators.add("vssadmin");
    cmdIndicators.add("shadowcopy");
  }
  if (input.mitre?.techniques.some((t) => t.id === "T1059")) {
    cmdIndicators.add("-EncodedCommand");
  }
  if (input.antiAnalysis?.categories.amsiEtwBypass.length) {
    cmdIndicators.add("amsiInitFailed");
  }

  if (cmdIndicators.size > 0 || rules.length === 0) {
    const cmds =
      cmdIndicators.size > 0
        ? Array.from(cmdIndicators).slice(0, 8)
        : ["powershell", "schtasks"];
    const id = randomUUID();
    const title = `${baseTitle} - Suspicious Process Execution`;
    const description =
      input.description ??
      "Detects suspicious command-line patterns associated with analyzed sample.";
    const level: SigmaRule["level"] =
      input.mitre?.primaryFamily === "Ransomware" ||
      input.mitre?.primaryFamily === "Wiper"
        ? "critical"
        : "medium";

    const yaml = `title: ${formatYamlScalar(title)}
id: ${id}
status: experimental
description: ${formatYamlScalar(description)}
author: Malware Analysis Anything (MAA)
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains:
${formatYamlList(cmds, 6)}
  condition: selection
falsepositives:
  - Administrative scripts or maintenance tasks
level: ${level}
tags:
${tags.map((t) => `  - ${formatYamlScalar(t)}`).join("\n")}
`;

    rules.push({
      title,
      id,
      status: "experimental",
      description,
      level,
      tags,
      logsource: { category: "process_creation", product: "windows" },
      detection: {
        selection: { "CommandLine|contains": cmds },
        condition: "selection",
      },
      yaml,
    });
  }

  return rules;
}

export interface BuildSigmaInput {
  title: string;
  description?: string;
  author?: string;
  level?: SigmaRule["level"];
  domains?: string[];
  ips?: string[];
  commands?: string[];
  registryKeys?: string[];
  mitreTags?: string[];
}

export interface SigmaBuildResult {
  rules: SigmaRule[];
  valid: boolean;
  warnings: string[];
}

/**
 * Validate a generated Sigma YAML rule has required structural fields.
 */
export function validateSigmaYaml(yaml: string): { valid: boolean; warnings: string[] } {
  const warnings: string[] = [];
  for (const field of ["title:", "id:", "logsource:", "detection:", "condition:"]) {
    if (!yaml.includes(field)) {
      warnings.push(`Missing required Sigma field: ${field}`);
    }
  }
  return { valid: warnings.length === 0, warnings };
}

/**
 * Build validated Sigma YAML rules from the AI's own code-verified findings.
 */
export function buildSigmaFromFindings(input: BuildSigmaInput): SigmaBuildResult {
  const mitreTechniques = (input.mitreTags ?? [])
    .map((t) => t.replace(/^attack\./i, "").toUpperCase())
    .filter((t) => /^T\d{4}/.test(t))
    .map((id) => ({
      id,
      name: id,
      tactic: "Execution",
      confidence: 1.0,
      evidence: ["Code-verified finding"],
    }));

  const iocs: IocBundle = {
    network: {
      urls: [],
      domains: input.domains ?? [],
      ipv4: input.ips ?? [],
      ipv6: [],
      onionUrls: [],
      webhooks: [],
      suspiciousUserAgents: [],
    },
    host: {
      registryKeys: input.registryKeys ?? [],
      mutexes: [],
      suspiciousPaths: [],
      scheduledTasks: [],
      services: [],
    },
    crypto: {
      btc: [],
      eth: [],
      xmr: [],
      sol: [],
      embeddedKeys: [],
      xorKeys: [],
    },
    totalCount:
      (input.domains?.length ?? 0) +
      (input.ips?.length ?? 0) +
      (input.registryKeys?.length ?? 0),
  };

  const mitre: MitreMapping | undefined =
    mitreTechniques.length > 0
      ? {
          techniques: mitreTechniques,
          tactics: ["Execution"],
          primaryFamily: "Benign/Unknown",
          familyConfidence: 0,
          familyScores: {},
        }
      : undefined;

  const rules = generateSigmaRules({
    title: input.title,
    description: input.description,
    iocs,
    mitre,
    commandIndicators: input.commands,
  });

  // Apply custom author/level overrides if provided
  const finalRules = rules.map((r) => {
    let yaml = r.yaml;
    if (input.author) {
      yaml = yaml.replace(/^author: .*$/m, `author: ${formatYamlScalar(input.author)}`);
    }
    if (input.level) {
      yaml = yaml.replace(/^level: .*$/m, `level: ${input.level}`);
    }
    return {
      ...r,
      level: input.level ?? r.level,
      yaml,
    };
  });

  const warnings: string[] = [];
  for (const r of finalRules) {
    const check = validateSigmaYaml(r.yaml);
    warnings.push(...check.warnings);
  }

  return {
    rules: finalRules,
    valid: warnings.length === 0 && finalRules.length > 0,
    warnings,
  };
}
