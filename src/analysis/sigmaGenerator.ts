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
