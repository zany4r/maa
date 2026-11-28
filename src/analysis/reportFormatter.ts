import type { Severity } from "../types/index.js";

export interface CodeFindingCitation {
  functionName: string;
  address?: string;
  behavior?: string;
  summary: string;
}

export interface DecodedArtifactCitation {
  label: string;
  method?: string;
  address?: string;
  value: string;
}

export interface MitreCitation {
  id: string;
  name?: string;
  tactic?: string;
  evidence?: string;
}

export interface ReportIocsInput {
  ipv4?: string[];
  domains?: string[];
  urls?: string[];
  registryKeys?: string[];
  mutexes?: string[];
  filePaths?: string[];
  hashes?: string[];
}

export interface FormatAnalystReportInput {
  sampleName: string;
  sha256?: string;
  format?: string;
  engine?: string;
  severity?: Severity;
  classification?: string;
  conclusion: string;
  codeFindings: CodeFindingCitation[];
  decodedArtifacts?: DecodedArtifactCitation[];
  iocs?: ReportIocsInput;
  mitreTechniques?: MitreCitation[];
  yaraRule?: string;
  sigmaYaml?: string;
  unknownGaps?: string[];
}

/**
 * Format the AI analyst's code-verified findings into a structured Markdown report.
 * Strictly reflects analyst-provided observations and citations without inventing verdicts.
 */
export function formatAnalystReport(input: FormatAnalystReportInput): string {
  const lines: string[] = [];
  const generatedAt = new Date().toISOString();

  lines.push(`# Malware Analysis Report: ${input.sampleName}`);
  lines.push("");
  lines.push(`- **Generated**: ${generatedAt}`);
  if (input.format) lines.push(`- **Format**: ${input.format}`);
  if (input.sha256) lines.push(`- **SHA-256**: \`${input.sha256}\``);
  if (input.engine) lines.push(`- **RE Backend**: ${input.engine}`);
  if (input.classification) lines.push(`- **Classification**: ${input.classification}`);
  if (input.severity) lines.push(`- **Severity**: ${input.severity.toUpperCase()}`);
  lines.push("");

  lines.push("## Executive Summary (Code-Verified)");
  lines.push("");
  lines.push(input.conclusion.trim());
  lines.push("");

  lines.push("## Code-Level Findings");
  lines.push("");
  if (input.codeFindings.length === 0) {
    lines.push("_No function-level citations provided._");
  } else {
    for (const f of input.codeFindings) {
      const loc = f.address ? `\`${f.functionName}\` @ \`${f.address}\`` : `\`${f.functionName}\``;
      const tag = f.behavior ? ` **[${f.behavior}]**` : "";
      lines.push(`- ${loc}${tag}: ${f.summary}`);
    }
  }
  lines.push("");

  if (input.decodedArtifacts && input.decodedArtifacts.length > 0) {
    lines.push("## Decoded Artifacts");
    lines.push("");
    for (const art of input.decodedArtifacts) {
      const meta: string[] = [];
      if (art.method) meta.push(art.method);
      if (art.address) meta.push(`@ ${art.address}`);
      const suffix = meta.length > 0 ? ` (${meta.join(", ")})` : "";
      lines.push(`- **${art.label}**${suffix}: \`${art.value}\``);
    }
    lines.push("");
  }

  if (input.iocs) {
    const iocSections: Array<[string, string[] | undefined]> = [
      ["IPv4", input.iocs.ipv4],
      ["Domains", input.iocs.domains],
      ["URLs", input.iocs.urls],
      ["Registry Keys", input.iocs.registryKeys],
      ["Mutexes", input.iocs.mutexes],
      ["File Paths", input.iocs.filePaths],
      ["Hashes", input.iocs.hashes],
    ];
    const nonEmpty = iocSections.filter(([, vals]) => vals && vals.length > 0);
    if (nonEmpty.length > 0) {
      lines.push("## Indicators of Compromise (IOCs)");
      lines.push("");
      for (const [label, vals] of nonEmpty) {
        lines.push(`### ${label}`);
        for (const v of vals!) {
          lines.push(`- \`${v}\``);
        }
        lines.push("");
      }
    }
  }

  if (input.mitreTechniques && input.mitreTechniques.length > 0) {
    lines.push("## MITRE ATT&CK Mapping");
    lines.push("");
    for (const t of input.mitreTechniques) {
      const title = t.name ? `${t.id} — ${t.name}` : t.id;
      const tactic = t.tactic ? ` (${t.tactic})` : "";
      const ev = t.evidence ? `: ${t.evidence}` : "";
      lines.push(`- **${title}**${tactic}${ev}`);
    }
    lines.push("");
  }

  if (input.yaraRule) {
    lines.push("## YARA Detection Rule");
    lines.push("");
    lines.push("```yara");
    lines.push(input.yaraRule.trim());
    lines.push("```");
    lines.push("");
  }

  if (input.sigmaYaml) {
    lines.push("## Sigma Detection Rule");
    lines.push("");
    lines.push("```yaml");
    lines.push(input.sigmaYaml.trim());
    lines.push("```");
    lines.push("");
  }

  if (input.unknownGaps && input.unknownGaps.length > 0) {
    lines.push("## Unresolved Gaps & Unknowns");
    lines.push("");
    for (const gap of input.unknownGaps) {
      lines.push(`- ${gap}`);
    }
    lines.push("");
  }

  return lines.join("\n");
}
