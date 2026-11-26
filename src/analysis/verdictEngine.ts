import type {
  AntiAnalysisReport,
  ArchiveInventory,
  CodeAnalysisResult,
  DeobfuscationResult,
  ElfMachoInfo,
  FileHashes,
  IocBundle,
  MalwareFamily,
  MalwareVerdict,
  MitreMapping,
  PeInfo,
  SampleFormat,
  Severity,
  StringExtractionResult,
  YaraMatch,
} from "../types/index.js";

export interface VerdictInput {
  sampleName?: string;
  format?: SampleFormat;
  hashes?: FileHashes;
  pe?: PeInfo;
  elfMacho?: ElfMachoInfo;
  strings?: StringExtractionResult;
  archive?: ArchiveInventory;
  iocs?: IocBundle;
  antiAnalysis?: AntiAnalysisReport;
  mitre?: MitreMapping;
  deobfuscation?: DeobfuscationResult;
  codeAnalysis?: CodeAnalysisResult;
  yaraMatches?: YaraMatch[];
}

function scoreToSeverity(score: number): Severity {
  if (score >= 80) return "critical";
  if (score >= 60) return "high";
  if (score >= 35) return "medium";
  if (score >= 15) return "low";
  return "info";
}

function scoreToVerdict(score: number): MalwareVerdict["verdict"] {
  if (score >= 70) return "malicious";
  if (score >= 45) return "likely_malicious";
  if (score >= 20) return "suspicious";
  return "benign";
}

/**
 * Aggregate all static, IOC, anti-analysis, MITRE, deobfuscation, code-analysis,
 * and YARA findings into a unified MalwareVerdict with Observed/Inferred/Unknown separation.
 */
export function generateVerdict(input: VerdictInput): MalwareVerdict {
  const observedFacts: string[] = [];
  const inferredAssessments: string[] = [];
  const unknownGaps: string[] = [];
  const topIndicators: string[] = [];
  const recommendedActions: string[] = [];

  let score = 0;

  if (input.hashes) {
    observedFacts.push(
      `File hashes computed: SHA256=${input.hashes.sha256}, Size=${input.hashes.sizeBytes} bytes, Shannon Entropy=${input.hashes.entropy.toFixed(2)}.`
    );
    if (input.hashes.entropy >= 7.2) {
      score += 12;
      inferredAssessments.push(
        `High overall entropy (${input.hashes.entropy.toFixed(2)}) suggests packing, encryption, or compressed payload.`
      );
    }
  } else {
    unknownGaps.push("File hashes and overall entropy were not provided.");
  }

  if (input.pe?.isPe) {
    observedFacts.push(
      `PE binary (${input.pe.architecture}, ${input.pe.sections.length} sections, imphash=${input.pe.imphash}).`
    );
    const rwxSections = input.pe.sections.filter((s) => s.isRwx);
    if (rwxSections.length > 0) {
      score += 15;
      observedFacts.push(
        `RWX sections detected: ${rwxSections.map((s) => s.name).join(", ")}.`
      );
    }
    if (input.pe.tlsCallbacks.length > 0) {
      score += 10;
      observedFacts.push(
        `TLS callbacks present (${input.pe.tlsCallbacks.length}), enabling pre-entrypoint execution.`
      );
    }
    if (input.pe.suspiciousApiClusters.length > 0) {
      score += Math.min(20, input.pe.suspiciousApiClusters.length * 6);
      observedFacts.push(
        `Suspicious PE API clusters: ${input.pe.suspiciousApiClusters.map((c) => c.category).join(", ")}.`
      );
    }
    if (!input.pe.securityDirectory.hasAuthenticode) {
      observedFacts.push("Binary has no Authenticode digital signature.");
    }
  }

  if (input.elfMacho && input.elfMacho.format !== "unknown") {
    observedFacts.push(
      `${input.elfMacho.format.toUpperCase()} binary (${input.elfMacho.architecture}, ${input.elfMacho.sections.length} sections).`
    );
    if (input.elfMacho.suspiciousSymbols.length > 0) {
      score += 12;
      observedFacts.push(
        `Suspicious ELF/Mach-O symbols: ${input.elfMacho.suspiciousSymbols.slice(0, 6).join(", ")}.`
      );
    }
  }

  if (input.strings) {
    observedFacts.push(
      `Extracted ${input.strings.totalCount} strings (${input.strings.asciiCount} ASCII, ${input.strings.utf16leCount} UTF-16LE).`
    );
    if (input.strings.packerSignatures.length > 0) {
      score += 10;
      observedFacts.push(
        `Packer signatures: ${input.strings.packerSignatures.map((p) => p.name).join(", ")}.`
      );
    }
    if (input.strings.base64Blobs.length > 0) {
      score += 8;
      observedFacts.push(
        `Detected ${input.strings.base64Blobs.length} Base64-encoded blob(s).`
      );
    }
  }

  if (input.archive && input.archive.format !== "unknown") {
    observedFacts.push(
      `Archive/container format ${input.archive.format} with ${input.archive.entryCount} entries.`
    );
    if (input.archive.shellcodeFindings.length > 0) {
      score += 18;
      observedFacts.push(
        `Shellcode heuristics triggered (${input.archive.shellcodeFindings.length} finding(s)).`
      );
    }
  }

  if (input.iocs && input.iocs.totalCount > 0) {
    const netCount =
      input.iocs.network.urls.length +
      input.iocs.network.ipv4.length +
      input.iocs.network.domains.length +
      input.iocs.network.webhooks.length;
    const hostCount =
      input.iocs.host.registryKeys.length +
      input.iocs.host.mutexes.length +
      input.iocs.host.scheduledTasks.length +
      input.iocs.host.services.length;
    score += Math.min(20, netCount * 3 + hostCount * 3);
    if (input.iocs.network.webhooks.length > 0) {
      score += 12;
    }
    observedFacts.push(
      `Extracted ${input.iocs.totalCount} IOC(s) across network, host, and crypto categories.`
    );
    topIndicators.push(
      ...input.iocs.network.webhooks.slice(0, 3),
      ...input.iocs.network.urls.slice(0, 3),
      ...input.iocs.network.ipv4.slice(0, 3),
      ...input.iocs.host.registryKeys.slice(0, 2)
    );
  }

  if (input.antiAnalysis && input.antiAnalysis.totalDetected > 0) {
    score += Math.round(input.antiAnalysis.evasionScore * 0.35);
    observedFacts.push(
      `Detected ${input.antiAnalysis.totalDetected} anti-analysis/evasion pattern(s) (evasionScore=${input.antiAnalysis.evasionScore}/100).`
    );
    inferredAssessments.push(
      "Sample actively employs anti-analysis or defense-evasion techniques to resist debugging/sandboxing."
    );
  }

  if (input.deobfuscation && input.deobfuscation.layersDecoded > 0) {
    score += Math.min(18, input.deobfuscation.layersDecoded * 6);
    observedFacts.push(
      `Deobfuscated ${input.deobfuscation.layersDecoded} obfuscation layer(s) (${input.deobfuscation.language}).`
    );
    if (input.deobfuscation.remainingObfuscation) {
      unknownGaps.push(
        "Residual obfuscation layers remain in the script after static multi-layer decoding."
      );
    }
  }

  if (input.codeAnalysis && input.codeAnalysis.findings.length > 0) {
    score += Math.round(input.codeAnalysis.riskScore * 0.4);
    observedFacts.push(
      `Code analysis identified ${input.codeAnalysis.findings.length} malicious routine(s): ${input.codeAnalysis.capabilities.join(", ")}.`
    );
  }

  const yaraMatches = input.yaraMatches ?? [];
  if (yaraMatches.length > 0) {
    const hasCritical = yaraMatches.some((y) => y.severity === "critical");
    const hasHigh = yaraMatches.some((y) => y.severity === "high");
    score += hasCritical ? 30 : hasHigh ? 20 : 10;
    observedFacts.push(
      `YARA matched ${yaraMatches.length} rule(s): ${yaraMatches.map((y) => y.ruleName).join(", ")}.`
    );
    topIndicators.push(...yaraMatches.map((y) => `YARA:${y.ruleName}`));
  }

  const mitreTechniques = input.mitre?.techniques.map((t) => `${t.id} (${t.name})`) ?? [];
  const classification: MalwareFamily =
    input.mitre?.primaryFamily ?? "Benign/Unknown";

  if (input.mitre && input.mitre.techniques.length > 0) {
    score += Math.min(20, input.mitre.techniques.length * 4);
    inferredAssessments.push(
      `Behavioral profile aligns with ${classification} (confidence=${input.mitre.familyConfidence}) across ${input.mitre.tactics.join(", ")}.`
    );
  }

  unknownGaps.push(
    "Static analysis cannot observe runtime C2 server responses, dynamic payloads fetched at execution time, or encrypted configuration decrypted only in memory."
  );

  const threatScore = Math.min(100, score);
  const severity = scoreToSeverity(threatScore);
  const verdict = scoreToVerdict(threatScore);

  if (verdict === "malicious" || verdict === "likely_malicious") {
    recommendedActions.push(
      "Isolate affected hosts and block extracted network IOCs at firewall/DNS/proxy.",
      "Deploy generated YARA and Sigma rules to EDR/SIEM for fleet-wide hunting.",
      "Detonate in an isolated sandbox or inspect unpacked memory dump in Ghidra/IDA if deeper C2 config extraction is required."
    );
  } else if (verdict === "suspicious") {
    recommendedActions.push(
      "Perform secondary review of flagged APIs/scripts and verify digital signature provenance.",
      "Monitor for associated host or network IOCs in EDR telemetry."
    );
  } else {
    recommendedActions.push(
      "No high-confidence malicious indicators observed statically; retain hashes for baseline."
    );
  }

  const sampleLabel = input.sampleName ?? "unknown_sample";
  const summary = `Sample "${sampleLabel}" (${input.format ?? "unknown"}) scored ${threatScore}/100 (${severity.toUpperCase()}, verdict: ${verdict}, classification: ${classification}).`;

  const markdownReport = [
    `# Malware Analysis Report: ${sampleLabel}`,
    "",
    `- **Verdict:** \`${verdict.toUpperCase()}\``,
    `- **Threat Score:** **${threatScore}/100** (${severity.toUpperCase()})`,
    `- **Classification:** **${classification}**`,
    ...(input.hashes
      ? [
          `- **SHA-256:** \`${input.hashes.sha256}\``,
          `- **MD5:** \`${input.hashes.md5}\``,
          `- **Size / Entropy:** ${input.hashes.sizeBytes} bytes / ${input.hashes.entropy.toFixed(2)}`,
        ]
      : []),
    "",
    "## Observed Facts",
    ...(observedFacts.length > 0
      ? observedFacts.map((f) => `- ${f}`)
      : ["- None recorded."]),
    "",
    "## Inferred Assessments",
    ...(inferredAssessments.length > 0
      ? inferredAssessments.map((a) => `- ${a}`)
      : ["- Insufficient behavioral evidence for family attribution."]),
    "",
    "## Unknowns & Analysis Gaps",
    ...unknownGaps.map((g) => `- ${g}`),
    "",
    "## MITRE ATT&CK Techniques",
    ...(mitreTechniques.length > 0
      ? mitreTechniques.map((t) => `- ${t}`)
      : ["- None mapped."]),
    "",
    "## YARA Matches",
    ...(yaraMatches.length > 0
      ? yaraMatches.map((y) => `- **${y.ruleName}** (${y.severity})`)
      : ["- No YARA rules matched."]),
    "",
    "## Recommended Actions",
    ...recommendedActions.map((r) => `- ${r}`),
    "",
  ].join("\n");

  return {
    threatScore,
    severity,
    verdict,
    classification,
    summary,
    observedFacts,
    inferredAssessments,
    unknownGaps,
    topIndicators: Array.from(new Set(topIndicators)).slice(0, 12),
    mitreTechniques,
    yaraMatches: yaraMatches.map((y) => y.ruleName),
    recommendedActions,
    markdownReport,
  };
}
