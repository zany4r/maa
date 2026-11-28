#!/usr/bin/env node
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import fs from "node:fs/promises";
import path from "node:path";
import { z } from "zod";
import { detectAntiAnalysis } from "../analysis/antiAnalysis.js";
import { analyzeDecompiledCode, analyzeReaCodeArtifacts } from "../analysis/codeAnalyzer.js";
import { deobfuscateScript } from "../analysis/deobfuscator.js";
import { extractIocs } from "../analysis/iocExtractor.js";
import { mapMitreAttack } from "../analysis/mitreMapper.js";
import { generateSigmaRules } from "../analysis/sigmaGenerator.js";
import { computeVerdict, generateVerdict } from "../analysis/verdictEngine.js";
import { generateYaraRule, scanWithYara } from "../analysis/yaraEngine.js";
import {
  discoverEngines,
  discoverEnginesWithRea,
  invokeYaraCli,
} from "../bridges/engineManager.js";
import {
  analyzeJavaScriptAppWithRea,
  analyzeWithRea,
  decompileWithRea,
  inspectArtifactWithRea,
  inspectManagedWithRea,
  inspectWithRea,
  listProceduresWithRea,
  xrefsWithRea,
} from "../bridges/reaBridge.js";
import { inspectArchiveAndScript } from "../engines/static/archiveAndScript.js";
import { parseElfMacho } from "../engines/static/elfMachoParser.js";
import { isPeBuffer, parsePe } from "../engines/static/peParser.js";
import { analyzeStringsAndEntropy } from "../engines/static/stringsAndEntropy.js";
import { EvidenceLedger, hashBuffer } from "../evidence/ledger.js";
import type {
  AntiAnalysisReport,
  ArchiveInventory,
  CodeAnalysisResult,
  ElfMachoInfo,
  FileHashes,
  IocBundle,
  MalwareVerdict,
  MitreMapping,
  PeInfo,
  ReaBridgeResult,
  SampleFormat,
  Severity,
  SigmaRule,
  StringExtractionResult,
  VerdictVerificationMode,
  YaraMatch,
} from "../types/index.js";

export function detectSampleFormat(buffer: Uint8Array, filePath?: string): SampleFormat {
  if (isPeBuffer(buffer)) {
    const pe = parsePe(buffer);
    return pe.is64Bit ? "pe32+" : "pe32";
  }

  if (buffer.length >= 4 && buffer[0] === 0x7f && buffer[1] === 0x45 && buffer[2] === 0x4c && buffer[3] === 0x46) {
    return buffer[4] === 2 ? "elf64" : "elf32";
  }

  if (buffer.length >= 4) {
    const magicBE =
      ((buffer[0] << 24) | (buffer[1] << 16) | (buffer[2] << 8) | buffer[3]) >>> 0;
    if (magicBE === 0xfeedface || magicBE === 0xcefaedfe) return "macho32";
    if (magicBE === 0xfeedfacf || magicBE === 0xcffaedfe) return "macho64";
    if (magicBE === 0xcafebabe || magicBE === 0xbebafeca) return "macho_fat";
  }

  const ext = filePath ? path.extname(filePath).toLowerCase() : "";
  if (buffer.length >= 4 && buffer[0] === 0x50 && buffer[1] === 0x4b && (buffer[2] === 0x03 || buffer[2] === 0x05)) {
    if (ext === ".apk") return "apk";
    if (ext === ".jar") return "jar";
    return "zip";
  }
  if (
    buffer.length >= 8 &&
    buffer[0] === 0xd0 &&
    buffer[1] === 0xcf &&
    buffer[2] === 0x11 &&
    buffer[3] === 0xe0
  ) {
    return "ole2";
  }
  if (ext === ".asar") return "asar";
  if (ext === ".pyc") return "pyc";
  if (ext === ".ps1" || ext === ".psm1") return "powershell";
  if (ext === ".bat" || ext === ".cmd") return "batch";
  if (ext === ".js" || ext === ".mjs" || ext === ".cjs") return "javascript";
  if (ext === ".vba" || ext === ".vbs") return "vba";
  if (ext === ".py") return "python";
  if (ext === ".c" || ext === ".cpp" || ext === ".cc" || ext === ".h") return "c_cpp";
  if (ext === ".cs") return "csharp";
  if (ext === ".go") return "go";
  if (ext === ".rs") return "rust";

  return "unknown";
}

export interface TriageBundle {
  sampleName: string;
  format: SampleFormat;
  hashes: FileHashes;
  pe?: PeInfo;
  elfMacho?: ElfMachoInfo;
  strings: StringExtractionResult;
  archive?: ArchiveInventory;
  iocs: IocBundle;
  antiAnalysis: AntiAnalysisReport;
  mitre: MitreMapping;
  yaraMatches: YaraMatch[];
  verdict: MalwareVerdict;
}

export function triageBuffer(buffer: Buffer, sampleName: string): TriageBundle {
  const format = detectSampleFormat(buffer, sampleName);
  const hashes = hashBuffer(buffer);

  let pe: PeInfo | undefined;
  let elfMacho: ElfMachoInfo | undefined;
  let archive: ArchiveInventory | undefined;

  if (format === "pe32" || format === "pe32+") {
    pe = parsePe(buffer);
  } else if (
    format === "elf32" ||
    format === "elf64" ||
    format === "macho32" ||
    format === "macho64" ||
    format === "macho_fat"
  ) {
    elfMacho = parseElfMacho(buffer);
  }

  if (
    format === "zip" ||
    format === "apk" ||
    format === "jar" ||
    format === "asar" ||
    format === "ole2" ||
    format === "pyc" ||
    format === "pyinstaller"
  ) {
    archive = inspectArchiveAndScript(buffer, sampleName);
  } else if (!pe && !elfMacho && format === "unknown") {
    const maybeArchive = inspectArchiveAndScript(buffer, sampleName);
    if (maybeArchive.format !== "unknown" || maybeArchive.shellcodeFindings.length > 0) {
      archive = maybeArchive;
    }
  }

  const strings = analyzeStringsAndEntropy(buffer, { maxStrings: 1500 });
  const stringValues = strings.strings.map((s) => s.value);
  const importNames = pe
    ? pe.imports.flatMap((dll) => dll.functions.map((f) => `${dll.dll}!${f.name}`))
    : elfMacho
      ? elfMacho.suspiciousSymbols
      : [];

  const combinedText = [
    ...stringValues,
    ...importNames,
    ...(strings.base64Blobs.map((b) => b.decodedPreview)),
  ].join("\n");

  const iocs = extractIocs(combinedText);
  const antiAnalysis = detectAntiAnalysis({
    strings: stringValues,
    imports: importNames,
    text: combinedText,
  });
  const mitre = mapMitreAttack({
    strings: stringValues,
    imports: importNames,
    iocs,
    antiAnalysis,
  });
  const yaraMatches = scanWithYara(buffer);

  const verdict = generateVerdict({
    sampleName,
    format,
    hashes,
    pe,
    elfMacho,
    strings,
    archive,
    iocs,
    antiAnalysis,
    mitre,
    yaraMatches,
  });

  return {
    sampleName,
    format,
    hashes,
    pe,
    elfMacho,
    strings,
    archive,
    iocs,
    antiAnalysis,
    mitre,
    yaraMatches,
    verdict,
  };
}

export interface AuditSampleOptions {
  provider?: string;
  maxDecompile?: number;
  includeYara?: boolean;
  includeSigma?: boolean;
  ledger?: EvidenceLedger;
  sessionId?: string;
  parentEvidenceId?: string;
}

export interface AuditBundle {
  sampleName: string;
  filePath: string;
  format: SampleFormat;
  hashes: FileHashes;
  pe?: PeInfo;
  elfMacho?: ElfMachoInfo;
  archive?: ArchiveInventory;
  iocs: IocBundle;
  antiAnalysis: AntiAnalysisReport;
  mitre: MitreMapping;
  yaraMatches: YaraMatch[];
  rea: {
    available: boolean;
    provider?: string;
    evidenceIds: string[];
    proceduresCount: number;
    decompiledCount: number;
    diagnostic?: string;
    hint?: string;
  };
  codeAnalysis?: CodeAnalysisResult;
  verdict: MalwareVerdict;
  yaraRule?: string;
  sigmaRules?: SigmaRule[];
}

const COMPILED_BINARY_FORMATS = new Set<SampleFormat>([
  "pe32",
  "pe32+",
  "elf32",
  "elf64",
  "macho32",
  "macho64",
  "macho_fat",
]);

const SUSPICIOUS_PROC_RE =
  /inject|hollow|crypt|decrypt|encrypt|ransom|beacon|c2|http|socket|connect|send|recv|steal|cred|lsass|token|persist|regset|shell|exec|alloc|protect|syscal|amsi|etw|hook|keylog|clip|dump|main|entry|start/i;

function extractProcedureNames(normalized: unknown): string[] {
  if (!normalized || typeof normalized !== "object") return [];
  const obj = normalized as Record<string, unknown>;
  const candidates =
    (Array.isArray(obj.procedures) ? obj.procedures : undefined) ??
    (Array.isArray(obj.functions) ? obj.functions : undefined) ??
    (Array.isArray(obj.items) ? obj.items : undefined) ??
    [];

  const names: string[] = [];
  for (const item of candidates) {
    if (typeof item === "string" && item.trim()) {
      names.push(item.trim());
    } else if (item && typeof item === "object") {
      const rec = item as Record<string, unknown>;
      const label =
        (typeof rec.name === "string" && rec.name.trim()) ||
        (typeof rec.address === "string" && rec.address.trim()) ||
        (typeof rec.id === "string" && rec.id.trim());
      if (label) names.push(label);
    }
  }
  return Array.from(new Set(names));
}

function selectProceduresToDecompile(names: string[], maxCount: number): string[] {
  if (names.length === 0 || maxCount <= 0) return [];
  const suspicious = names.filter((n) => SUSPICIOUS_PROC_RE.test(n));
  const rest = names.filter((n) => !SUSPICIOUS_PROC_RE.test(n) && !n.startsWith("__imp_"));
  return [...suspicious, ...rest].slice(0, maxCount);
}

function recordReaIfActive(
  opts: AuditSampleOptions | undefined,
  reaRes: ReaBridgeResult,
  summary: string
): void {
  if (!opts?.ledger || !opts.sessionId || !reaRes.evidence) return;
  opts.ledger.ingestReaEvidence({
    sample_id: opts.sessionId,
    parent_evidence_id: opts.parentEvidenceId ?? null,
    rea_evidence: reaRes.evidence,
    provider: reaRes.provider ?? opts.provider,
    summary,
  });
}

export async function auditSample(
  filePath: string,
  opts: AuditSampleOptions = {}
): Promise<AuditBundle> {
  const abs = path.resolve(filePath);
  const buffer = await fs.readFile(abs);
  const sampleName = path.basename(abs);
  const base = triageBuffer(buffer, sampleName);

  const maxDecompile = Math.max(0, Math.min(opts.maxDecompile ?? 5, 20));
  const ext = path.extname(abs).toLowerCase();
  const isJsApp =
    base.format === "javascript" ||
    base.format === "asar" ||
    ext === ".asar" ||
    base.archive?.format === "asar";

  const reaArtifacts: unknown[] = [];
  const evidenceIds: string[] = [];
  let reaAvailable = false;
  let reaProvider = opts.provider;
  let reaDiagnostic: string | undefined;
  let reaHint: string | undefined;
  let proceduresCount = 0;
  let decompiledCount = 0;

  const primaryRea = isJsApp
    ? await analyzeJavaScriptAppWithRea(abs, { provider: opts.provider })
    : await analyzeWithRea(abs, { provider: opts.provider });

  if (primaryRea.available && primaryRea.evidence) {
    reaAvailable = true;
    reaProvider = primaryRea.provider ?? reaProvider;
    evidenceIds.push(primaryRea.evidence.evidence_id);
    reaArtifacts.push(primaryRea.evidence);
    recordReaIfActive(opts, primaryRea, `REA primary analysis (${reaProvider ?? "auto"})`);
  } else {
    reaDiagnostic = primaryRea.error ?? "REA analysis did not return Evidence v2 output.";
    reaHint = primaryRea.hint;
  }

  if (COMPILED_BINARY_FORMATS.has(base.format) && reaAvailable && maxDecompile > 0) {
    const procRes = await listProceduresWithRea(abs, { provider: reaProvider });
    if (procRes.available && procRes.evidence) {
      evidenceIds.push(procRes.evidence.evidence_id);
      reaArtifacts.push(procRes.evidence);
      recordReaIfActive(opts, procRes, "REA procedure enumeration");

      const procNames = extractProcedureNames(procRes.evidence.normalized_result);
      proceduresCount = procNames.length;
      const targets = selectProceduresToDecompile(procNames, maxDecompile);

      for (const proc of targets) {
        const decRes = await decompileWithRea(abs, proc, { provider: reaProvider });
        if (decRes.available && decRes.evidence) {
          decompiledCount++;
          evidenceIds.push(decRes.evidence.evidence_id);
          reaArtifacts.push(decRes.evidence);
          recordReaIfActive(opts, decRes, `REA decompile ${proc}`);
        }
      }
    }
  }

  let codeAnalysis: CodeAnalysisResult | undefined;
  if (reaArtifacts.length > 0) {
    codeAnalysis = analyzeReaCodeArtifacts(reaArtifacts, { provider: reaProvider });
  } else if (
    base.format === "powershell" ||
    base.format === "batch" ||
    base.format === "javascript" ||
    base.format === "vba" ||
    base.format === "python" ||
    base.format === "c_cpp" ||
    base.format === "csharp" ||
    base.format === "go" ||
    base.format === "rust"
  ) {
    codeAnalysis = analyzeDecompiledCode(buffer.toString("utf8"), {
      languageHint: base.format,
      provider: "builtin-script",
      module: sampleName,
    });
  }

  const hasVerifiedCode =
    Boolean(codeAnalysis) &&
    ((codeAnalysis?.inspectedUnits ?? 0) > 0 ||
      (codeAnalysis?.findings.length ?? 0) > 0 ||
      (codeAnalysis?.chains?.length ?? 0) > 0);

  const verificationMode: VerdictVerificationMode = hasVerifiedCode
    ? "CODE_VERIFIED"
    : "SURFACE_TRIAGE_ONLY";

  if (!hasVerifiedCode && !reaDiagnostic) {
    reaDiagnostic = reaAvailable
      ? "REA ran but returned no decompiled code units for this target."
      : "REA is unavailable; verdict is restricted to SURFACE_TRIAGE_ONLY.";
  }

  const verdict = computeVerdict({
    sampleName: base.sampleName,
    format: base.format,
    hashes: base.hashes,
    pe: base.pe,
    elfMacho: base.elfMacho,
    strings: base.strings,
    archive: base.archive,
    iocs: base.iocs,
    antiAnalysis: base.antiAnalysis,
    mitre: base.mitre,
    yaraMatches: base.yaraMatches,
    codeAnalysis,
    verificationMode,
    reaDiagnostic: reaHint ? `${reaDiagnostic ?? ""} ${reaHint}`.trim() : reaDiagnostic,
    reaProvider,
    reaEvidenceId: evidenceIds[0],
  });

  if (opts.ledger && opts.sessionId && opts.parentEvidenceId !== undefined) {
    opts.ledger.recordEvidence({
      sample_id: opts.sessionId,
      parent_evidence_id: opts.parentEvidenceId,
      kind: "verdict",
      epistemic_tier: "inferred",
      source: "deep_malware_audit",
      summary: `[${verdict.verificationMode ?? verificationMode}] ${verdict.verdict.toUpperCase()} (${verdict.threatScore}/100, ${verdict.classification})`,
      confidence: verdict.threatScore / 100,
      observed: {
        verificationMode: verdict.verificationMode ?? verificationMode,
        reaAvailable,
        reaProvider,
        reaEvidenceIds: evidenceIds,
        decompiledCount,
        codeChainsCount: codeAnalysis?.chains?.length ?? 0,
      },
      inferred: {
        verdict: verdict.verdict,
        classification: verdict.classification,
        threatScore: verdict.threatScore,
      },
      unknown: verdict.unknownGaps,
    });
  }

  const includeYara = opts.includeYara ?? true;
  const includeSigma = opts.includeSigma ?? true;

  const yaraRule = includeYara
    ? generateYaraRule({
        ruleName: `MAA_${sampleName.replace(/[^A-Za-z0-9_]/g, "_")}`,
        severity: verdict.severity,
        strings: base.strings.strings.map((s) => s.value).slice(0, 12),
        iocs: base.iocs,
        hashes: base.hashes,
      })
    : undefined;

  const sigmaRules = includeSigma
    ? generateSigmaRules({
        title: `MAA - ${sampleName}`,
        iocs: base.iocs,
        mitre: base.mitre,
        antiAnalysis: base.antiAnalysis,
      })
    : undefined;

  return {
    sampleName: base.sampleName,
    filePath: abs,
    format: base.format,
    hashes: base.hashes,
    pe: base.pe,
    elfMacho: base.elfMacho,
    archive: base.archive,
    iocs: base.iocs,
    antiAnalysis: base.antiAnalysis,
    mitre: base.mitre,
    yaraMatches: base.yaraMatches,
    rea: {
      available: reaAvailable,
      provider: reaProvider,
      evidenceIds,
      proceduresCount,
      decompiledCount,
      diagnostic: reaDiagnostic,
      hint: reaHint,
    },
    codeAnalysis,
    verdict,
    yaraRule,
    sigmaRules,
  };
}

function jsonContent(data: unknown) {
  return {
    content: [
      {
        type: "text" as const,
        text: JSON.stringify(data, null, 2),
      },
    ],
  };
}

export function createMcpServer(): McpServer {
  const server = new McpServer({
    name: "malware-analysis-anything",
    version: "1.0.0",
  });

  const ledger = new EvidenceLedger();
  const sessionBuffers = new Map<string, Buffer>();

  async function resolveSampleBuffer(opts: {
    sessionId?: string;
    filePath?: string;
  }): Promise<{ buffer: Buffer; sampleName: string; sessionId?: string; parentEvidenceId?: string }> {
    if (opts.sessionId) {
      const session = ledger.getSession(opts.sessionId);
      if (!session) {
        throw new Error(`Sample session not found: ${opts.sessionId}`);
      }
      let buf = sessionBuffers.get(opts.sessionId);
      if (!buf) {
        buf = await fs.readFile(session.sample_path);
        sessionBuffers.set(opts.sessionId, buf);
      }
      return {
        buffer: buf,
        sampleName: session.sample_name,
        sessionId: session.session_id,
        parentEvidenceId: session.root_evidence_id,
      };
    }
    if (opts.filePath) {
      const abs = path.resolve(opts.filePath);
      const buf = await fs.readFile(abs);
      return { buffer: buf, sampleName: path.basename(abs) };
    }
    throw new Error("Either sessionId or filePath must be provided.");
  }

  async function resolveSamplePath(opts: {
    sessionId?: string;
    filePath?: string;
  }): Promise<{ filePath: string; sampleName: string; sessionId?: string; parentEvidenceId?: string }> {
    if (opts.sessionId) {
      const session = ledger.getSession(opts.sessionId);
      if (!session) {
        throw new Error(`Sample session not found: ${opts.sessionId}`);
      }
      return {
        filePath: session.sample_path,
        sampleName: session.sample_name,
        sessionId: session.session_id,
        parentEvidenceId: session.root_evidence_id,
      };
    }
    if (opts.filePath) {
      const abs = path.resolve(opts.filePath);
      return { filePath: abs, sampleName: path.basename(abs) };
    }
    throw new Error("Either sessionId or filePath must be provided.");
  }

  // 1. maa_engines_status
  server.tool(
    "maa_engines_status",
    "Discover REA (morluto/rea) primary RE engine status, active RE providers (IDA Pro, Ghidra, Hopper, Rizin, JavaScript/Electron, .NET, APK), Node/setup hints, and MAA's Built-in Universal Engine + external tools.",
    {},
    async () => {
      return jsonContent(await discoverEnginesWithRea());
    }
  );

  // 2. open_sample
  server.tool(
    "open_sample",
    "Open a malware sample into a tracked EvidenceLedger session, computing SHA-256/SHA-1/MD5, Shannon entropy, and format detection with root evidence lineage.",
    {
      filePath: z.string().describe("Path to the sample file on disk."),
    },
    async ({ filePath }) => {
      const abs = path.resolve(filePath);
      const buffer = await fs.readFile(abs);
      const format = detectSampleFormat(buffer, abs);
      const session = ledger.createSession(abs, format, buffer);
      sessionBuffers.set(session.session_id, buffer);
      const rootEvidence = ledger.getEvidence(session.root_evidence_id);
      return jsonContent({ session, rootEvidence });
    }
  );

  // 3. close_sample
  server.tool(
    "close_sample",
    "Close an active sample session, releasing its cached binary buffer while retaining EvidenceLedger records.",
    {
      sessionId: z.string().describe("Sample session ID returned by open_sample."),
    },
    async ({ sessionId }) => {
      const session = ledger.getSession(sessionId);
      if (!session) {
        throw new Error(`Sample session not found: ${sessionId}`);
      }
      sessionBuffers.delete(sessionId);
      return jsonContent({
        closed: true,
        session_id: sessionId,
        sample_name: session.sample_name,
        evidence_count: session.evidence_ids.length,
      });
    }
  );

  // 4. triage_sample
  server.tool(
    "triage_sample",
    "Run full static malware triage on a sample (format, hashes, entropy, PE/ELF/Mach-O, strings, packers, IOCs, anti-analysis, YARA, MITRE ATT&CK, and Observed/Inferred/Unknown verdict).",
    {
      sessionId: z.string().optional().describe("Existing sample session ID."),
      filePath: z.string().optional().describe("Path to sample file if no sessionId is provided."),
      maxStrings: z.number().int().min(10).max(5000).optional().describe("Max strings to return in output (default: 200)."),
    },
    async ({ sessionId, filePath, maxStrings }) => {
      const { buffer, sampleName, sessionId: activeSid, parentEvidenceId } =
        await resolveSampleBuffer({ sessionId, filePath });
      const bundle = triageBuffer(buffer, sampleName);

      if (activeSid && parentEvidenceId !== undefined) {
        ledger.recordEvidence({
          sample_id: activeSid,
          parent_evidence_id: parentEvidenceId,
          kind: "verdict",
          epistemic_tier: "inferred",
          source: "triage_sample",
          summary: `${bundle.verdict.verdict.toUpperCase()} (${bundle.verdict.threatScore}/100, ${bundle.verdict.classification})`,
          confidence: bundle.verdict.threatScore / 100,
          observed: {
            format: bundle.format,
            hashes: bundle.hashes,
            yaraMatchCount: bundle.yaraMatches.length,
            iocCount: bundle.iocs.totalCount,
          },
          inferred: {
            verdict: bundle.verdict.verdict,
            classification: bundle.verdict.classification,
            threatScore: bundle.verdict.threatScore,
          },
          unknown: bundle.verdict.unknownGaps,
        });
      }

      const limit = maxStrings ?? 200;
      return jsonContent({
        ...bundle,
        strings: {
          ...bundle.strings,
          strings: bundle.strings.strings.slice(0, limit),
        },
      });
    }
  );

  // 5. analyze_pe_elf
  server.tool(
    "analyze_pe_elf",
    "Deep-parse PE32/PE32+ (headers, sections, RWX/packed anomalies, imports, imphash, suspicious API clusters, exports, TLS callbacks, resources, overlay, Authenticode) or ELF32/ELF64/Mach-O (segments, hardening NX/PIE/canary/RELRO, suspicious symbols).",
    {
      sessionId: z.string().optional().describe("Existing sample session ID."),
      filePath: z.string().optional().describe("Path to PE/ELF/Mach-O binary."),
    },
    async ({ sessionId, filePath }) => {
      const { buffer, sampleName, sessionId: activeSid, parentEvidenceId } =
        await resolveSampleBuffer({ sessionId, filePath });
      const format = detectSampleFormat(buffer, sampleName);
      if (format === "pe32" || format === "pe32+") {
        const pe = parsePe(buffer);
        if (activeSid && parentEvidenceId !== undefined) {
          ledger.recordEvidence({
            sample_id: activeSid,
            parent_evidence_id: parentEvidenceId,
            kind: "pe_header",
            epistemic_tier: "observed",
            source: "engines/static/peParser",
            summary: `PE ${pe.architecture} (${pe.sections.length} sections, ${pe.imports.length} DLLs, imphash=${pe.imphash})`,
            observed: { architecture: pe.architecture, imphash: pe.imphash, anomalies: pe.anomalies },
            data: pe,
          });
        }
        return jsonContent({ format, pe });
      }
      const elfMacho = parseElfMacho(buffer);
      if (activeSid && parentEvidenceId !== undefined) {
        ledger.recordEvidence({
          sample_id: activeSid,
          parent_evidence_id: parentEvidenceId,
          kind: "elf_macho",
          epistemic_tier: "observed",
          source: "engines/static/elfMachoParser",
          summary: `${elfMacho.format} ${elfMacho.architecture} (${elfMacho.sections.length} sections)`,
          observed: { format: elfMacho.format, hardening: elfMacho.hardening, anomalies: elfMacho.anomalies },
          data: elfMacho,
        });
      }
      return jsonContent({ format, elfMacho });
    }
  );

  // 6. extract_iocs
  server.tool(
    "extract_iocs",
    "Extract Network (IPv4/IPv6, URLs, domains, .onion, Discord/Telegram/Slack webhooks, User-Agents), Host (Registry keys, Mutexes, suspicious paths, services, scheduled tasks), and Crypto (BTC/ETH/XMR/SOL, embedded keys, XOR keys) IOCs.",
    {
      sessionId: z.string().optional().describe("Existing sample session ID."),
      filePath: z.string().optional().describe("Path to binary or text file."),
      text: z.string().optional().describe("Raw text/strings/code to scan for IOCs."),
    },
    async ({ sessionId, filePath, text }) => {
      let inputText = text ?? "";
      let activeSid: string | undefined;
      let parentEvidenceId: string | undefined;
      if (!text) {
        const resolved = await resolveSampleBuffer({ sessionId, filePath });
        activeSid = resolved.sessionId;
        parentEvidenceId = resolved.parentEvidenceId;
        const strRes = analyzeStringsAndEntropy(resolved.buffer, { maxStrings: 2500 });
        inputText = strRes.strings.map((s) => s.value).join("\n");
      }
      const iocs = extractIocs(inputText);
      if (activeSid && parentEvidenceId !== undefined) {
        ledger.recordEvidence({
          sample_id: activeSid,
          parent_evidence_id: parentEvidenceId,
          kind: "ioc",
          epistemic_tier: "observed",
          source: "analysis/iocExtractor",
          summary: `Extracted ${iocs.totalCount} IOCs`,
          observed: { totalCount: iocs.totalCount },
          data: iocs,
        });
      }
      return jsonContent(iocs);
    }
  );

  // 7. detect_anti_analysis
  server.tool(
    "detect_anti_analysis",
    "Detect 70+ anti-debug, anti-VM, anti-sandbox, timing evasion, direct syscall/SSN, AMSI/ETW bypass, geofencing, and process-injection patterns.",
    {
      sessionId: z.string().optional().describe("Existing sample session ID."),
      filePath: z.string().optional().describe("Path to sample file."),
      text: z.string().optional().describe("Raw text, strings, or decompiled code."),
      imports: z.array(z.string()).optional().describe("List of imported API names."),
    },
    async ({ sessionId, filePath, text, imports }) => {
      let report: AntiAnalysisReport;
      if (text || imports) {
        report = detectAntiAnalysis({ text, imports });
      } else {
        const resolved = await resolveSampleBuffer({ sessionId, filePath });
        const strRes = analyzeStringsAndEntropy(resolved.buffer, { maxStrings: 2000 });
        const pe = isPeBuffer(resolved.buffer) ? parsePe(resolved.buffer) : undefined;
        const imp = pe ? pe.imports.flatMap((d) => d.functions.map((f) => f.name)) : [];
        report = detectAntiAnalysis({
          strings: strRes.strings.map((s) => s.value),
          imports: imp,
        });
        if (resolved.sessionId && resolved.parentEvidenceId !== undefined) {
          ledger.recordEvidence({
            sample_id: resolved.sessionId,
            parent_evidence_id: resolved.parentEvidenceId,
            kind: "anti_analysis",
            epistemic_tier: "observed",
            source: "analysis/antiAnalysis",
            summary: `Detected ${report.totalDetected} anti-analysis patterns (evasionScore=${report.evasionScore})`,
            observed: { totalDetected: report.totalDetected, evasionScore: report.evasionScore },
            data: report,
          });
        }
      }
      return jsonContent(report);
    }
  );

  // 8. scan_yara
  server.tool(
    "scan_yara",
    "Scan a sample or text with MAA's built-in YARA rulepack plus optional custom YARA rules (with optional external `yara` CLI execution).",
    {
      sessionId: z.string().optional().describe("Existing sample session ID."),
      filePath: z.string().optional().describe("Path to sample file."),
      text: z.string().optional().describe("Raw text/payload to scan."),
      customRules: z.string().optional().describe("Optional custom YARA rules string."),
      useExternalCli: z.boolean().optional().describe("Also invoke external yara CLI if installed and customRules + filePath provided."),
    },
    async ({ sessionId, filePath, text, customRules, useExternalCli }) => {
      let target: Buffer | string;
      let activeSid: string | undefined;
      let parentEvidenceId: string | undefined;
      if (text !== undefined) {
        target = text;
      } else {
        const resolved = await resolveSampleBuffer({ sessionId, filePath });
        target = resolved.buffer;
        activeSid = resolved.sessionId;
        parentEvidenceId = resolved.parentEvidenceId;
      }

      const matches = scanWithYara(target, customRules);
      let cliResult;
      if (useExternalCli && filePath && customRules) {
        const tmpRule = path.join(path.dirname(path.resolve(filePath)), `.maa_tmp_${Date.now()}.yar`);
        await fs.writeFile(tmpRule, customRules, "utf8");
        try {
          cliResult = await invokeYaraCli(tmpRule, path.resolve(filePath));
        } finally {
          await fs.unlink(tmpRule).catch(() => {});
        }
      }

      if (activeSid && parentEvidenceId !== undefined) {
        ledger.recordEvidence({
          sample_id: activeSid,
          parent_evidence_id: parentEvidenceId,
          kind: "yara",
          epistemic_tier: "observed",
          source: "analysis/yaraEngine",
          summary: `YARA scan matched ${matches.length} rule(s)`,
          observed: { matchCount: matches.length, rules: matches.map((m) => m.ruleName) },
          data: matches,
        });
      }

      return jsonContent({ matches, externalCli: cliResult });
    }
  );

  // 9. generate_yara
  server.tool(
    "generate_yara",
    "Auto-generate a valid YARA detection rule from a sample's unique strings, IOCs, and hashes.",
    {
      ruleName: z.string().describe("YARA rule identifier (alphanumeric/underscore)."),
      sessionId: z.string().optional().describe("Optional sample session ID to extract artifacts from."),
      filePath: z.string().optional().describe("Optional sample file path to extract artifacts from."),
      strings: z.array(z.string()).optional().describe("Additional candidate strings."),
      tags: z.array(z.string()).optional().describe("YARA rule tags."),
      severity: z.enum(["info", "low", "medium", "high", "critical"]).optional().describe("Rule severity metadata."),
      description: z.string().optional().describe("Rule description."),
      author: z.string().optional().describe("Rule author."),
    },
    async ({ ruleName, sessionId, filePath, strings, tags, severity, description, author }) => {
      let extractedStrings = strings ?? [];
      let iocs: IocBundle | undefined;
      let hashes: FileHashes | undefined;

      if (sessionId || filePath) {
        const resolved = await resolveSampleBuffer({ sessionId, filePath });
        hashes = hashBuffer(resolved.buffer);
        const strRes = analyzeStringsAndEntropy(resolved.buffer, { maxStrings: 500 });
        const top = strRes.strings
          .map((s) => s.value)
          .filter((v) => v.length >= 8 && v.length <= 100)
          .slice(0, 12);
        extractedStrings = [...extractedStrings, ...top];
        iocs = extractIocs(strRes.strings.map((s) => s.value).join("\n"));
      }

      const rule = generateYaraRule({
        ruleName,
        description,
        author,
        severity: severity as Severity | undefined,
        tags,
        strings: extractedStrings,
        iocs,
        hashes,
      });
      return jsonContent({ ruleName, rule });
    }
  );

  // 10. generate_sigma
  server.tool(
    "generate_sigma",
    "Auto-generate Sigma YAML behavioral detection rules from sample IOCs, MITRE ATT&CK techniques, anti-analysis patterns, or command indicators.",
    {
      title: z.string().optional().describe("Base title for generated Sigma rules."),
      description: z.string().optional().describe("Rule description."),
      sessionId: z.string().optional().describe("Optional sample session ID."),
      filePath: z.string().optional().describe("Optional sample file path."),
      commandIndicators: z.array(z.string()).optional().describe("Suspicious command-line indicators."),
    },
    async ({ title, description, sessionId, filePath, commandIndicators }) => {
      let iocs: IocBundle | undefined;
      let mitre: MitreMapping | undefined;
      let antiAnalysis: AntiAnalysisReport | undefined;

      if (sessionId || filePath) {
        const resolved = await resolveSampleBuffer({ sessionId, filePath });
        const bundle = triageBuffer(resolved.buffer, resolved.sampleName);
        iocs = bundle.iocs;
        mitre = bundle.mitre;
        antiAnalysis = bundle.antiAnalysis;
      }

      const rules = generateSigmaRules({
        title,
        description,
        iocs,
        mitre,
        antiAnalysis,
        commandIndicators,
      });
      return jsonContent({ count: rules.length, rules });
    }
  );

  // 11. deobfuscate_script
  server.tool(
    "deobfuscate_script",
    "Multi-layer deobfuscator for PowerShell (Base64/UTF-16LE/Gzip/backticks/char arrays/-f), Batch (caret/SET), JavaScript (atob/Buffer.from/fromCharCode/hex), and VBA (Chr/StrReverse).",
    {
      code: z.string().optional().describe("Obfuscated script content."),
      filePath: z.string().optional().describe("Path to obfuscated script file."),
      language: z.enum(["powershell", "batch", "javascript", "vba", "generic"]).optional().describe("Optional language hint."),
    },
    async ({ code, filePath, language }) => {
      let scriptText = code;
      if (!scriptText && filePath) {
        scriptText = await fs.readFile(path.resolve(filePath), "utf8");
      }
      if (!scriptText) {
        throw new Error("Provide either code or filePath.");
      }
      const result = deobfuscateScript(
        scriptText,
        language as Parameters<typeof deobfuscateScript>[1]
      );
      return jsonContent(result);
    }
  );

  // 12. analyze_decompiled_code
  server.tool(
    "analyze_decompiled_code",
    "Analyze decompiled C/C++, C#, JS/TS, Python, Go, Rust, or assembly pseudocode for C2, credential theft, ransomware encryption, persistence, privilege escalation, process injection, and supply-chain exfiltration.",
    {
      code: z.string().optional().describe("Decompiled or source code to analyze."),
      filePath: z.string().optional().describe("Path to source/pseudocode file."),
      language: z.string().optional().describe("Optional language hint (c, cpp, csharp, javascript, python, go, rust)."),
    },
    async ({ code, filePath, language }) => {
      let source = code;
      if (!source && filePath) {
        source = await fs.readFile(path.resolve(filePath), "utf8");
      }
      if (!source) {
        throw new Error("Provide either code or filePath.");
      }
      const result = analyzeDecompiledCode(source, language);
      return jsonContent(result);
    }
  );

  // 13. map_mitre_attack
  server.tool(
    "map_mitre_attack",
    "Map observed APIs, strings, IOCs, and anti-analysis behaviors to MITRE ATT&CK Tactics & Techniques and classify the likely malware family.",
    {
      sessionId: z.string().optional().describe("Existing sample session ID."),
      filePath: z.string().optional().describe("Path to sample file."),
      text: z.string().optional().describe("Raw text/behaviors/API list to map."),
    },
    async ({ sessionId, filePath, text }) => {
      if (text) {
        return jsonContent(mapMitreAttack(text));
      }
      const resolved = await resolveSampleBuffer({ sessionId, filePath });
      const bundle = triageBuffer(resolved.buffer, resolved.sampleName);
      return jsonContent(bundle.mitre);
    }
  );

  // 14. inspect_archive_malware
  server.tool(
    "inspect_archive_malware",
    "Inspect ZIP, APK, JAR, Electron ASAR, PyInstaller CArchive, OLE2, and CPython .pyc files for embedded executables, encrypted entries, anomalies, and shellcode.",
    {
      sessionId: z.string().optional().describe("Existing sample session ID."),
      filePath: z.string().optional().describe("Path to archive/container file."),
    },
    async ({ sessionId, filePath }) => {
      const resolved = await resolveSampleBuffer({ sessionId, filePath });
      const inventory = inspectArchiveAndScript(resolved.buffer, resolved.sampleName);
      if (resolved.sessionId && resolved.parentEvidenceId !== undefined) {
        ledger.recordEvidence({
          sample_id: resolved.sessionId,
          parent_evidence_id: resolved.parentEvidenceId,
          kind: "archive",
          epistemic_tier: "observed",
          source: "engines/static/archiveAndScript",
          summary: `Archive ${inventory.format}: ${inventory.entryCount} entries, ${inventory.shellcodeFindings.length} shellcode findings`,
          observed: { format: inventory.format, entryCount: inventory.entryCount, anomalies: inventory.anomalies },
          data: inventory,
        });
      }
      return jsonContent(inventory);
    }
  );

  // 15. hunt_shellcode
  server.tool(
    "hunt_shellcode",
    "Scan raw bytes or hex-encoded buffers for x86/x64 shellcode heuristics (NOP sleds, egg-hunters, PEB/TEB walking, syscall stubs, call-pop PIC).",
    {
      sessionId: z.string().optional().describe("Existing sample session ID."),
      filePath: z.string().optional().describe("Path to binary/shellcode file."),
      hex: z.string().optional().describe("Hex-encoded byte sequence (whitespace/0x/\\x tolerated)."),
    },
    async ({ sessionId, filePath, hex }) => {
      let buf: Buffer;
      if (hex) {
        const cleaned = hex.replace(/(0x|\\x|[\s,;])/gi, "");
        buf = Buffer.from(cleaned, "hex");
      } else {
        const resolved = await resolveSampleBuffer({ sessionId, filePath });
        buf = resolved.buffer;
      }
      const archive = inspectArchiveAndScript(buf);
      return jsonContent({
        bytesScanned: buf.length,
        findingsCount: archive.shellcodeFindings.length,
        findings: archive.shellcodeFindings,
      });
    }
  );

  // 16. generate_malware_report
  server.tool(
    "generate_malware_report",
    "Generate a complete analyst-grade Malware Analysis Report with Threat Score, Severity, Classification, Observed/Inferred/Unknown epistemic separation, MITRE ATT&CK, IOCs, and optional YARA/Sigma rules.",
    {
      sessionId: z.string().optional().describe("Existing sample session ID."),
      filePath: z.string().optional().describe("Path to sample file."),
      includeYara: z.boolean().optional().describe("Include an auto-generated YARA rule (default: true)."),
      includeSigma: z.boolean().optional().describe("Include auto-generated Sigma rules (default: true)."),
    },
    async ({ sessionId, filePath, includeYara = true, includeSigma = true }) => {
      const resolved = await resolveSampleBuffer({ sessionId, filePath });
      const bundle = triageBuffer(resolved.buffer, resolved.sampleName);

      const yaraRule = includeYara
        ? generateYaraRule({
            ruleName: `MAA_${resolved.sampleName.replace(/[^A-Za-z0-9_]/g, "_")}`,
            severity: bundle.verdict.severity,
            strings: bundle.strings.strings.map((s) => s.value).slice(0, 12),
            iocs: bundle.iocs,
            hashes: bundle.hashes,
          })
        : undefined;

      const sigmaRules = includeSigma
        ? generateSigmaRules({
            title: `MAA - ${resolved.sampleName}`,
            iocs: bundle.iocs,
            mitre: bundle.mitre,
            antiAnalysis: bundle.antiAnalysis,
          })
        : undefined;

      return jsonContent({
        verdict: bundle.verdict,
        hashes: bundle.hashes,
        mitre: bundle.mitre,
        iocs: bundle.iocs,
        yaraRule,
        sigmaRules,
      });
    }
  );

  // 17. get_evidence
  server.tool(
    "get_evidence",
    "Retrieve EvidenceLedger records, parent_evidence_id lineage, and Observed/Inferred/Unknown epistemic breakdown for a sample session or specific evidence ID.",
    {
      sessionId: z.string().optional().describe("Sample session ID."),
      evidenceId: z.string().optional().describe("Specific evidence record ID to inspect with lineage."),
    },
    async ({ sessionId, evidenceId }) => {
      if (evidenceId) {
        const record = ledger.getEvidence(evidenceId);
        if (!record) {
          throw new Error(`Evidence record not found: ${evidenceId}`);
        }
        return jsonContent({
          record,
          lineage: ledger.getLineage(evidenceId),
          children: ledger.getChildren(evidenceId),
        });
      }
      if (sessionId) {
        const session = ledger.getSession(sessionId);
        if (!session) {
          throw new Error(`Sample session not found: ${sessionId}`);
        }
        const records = ledger.listEvidenceForSample(sessionId);
        const breakdown = ledger.summarizeEpistemicBreakdown(sessionId);
        return jsonContent({ session, records, breakdown });
      }
      return jsonContent({ sessions: ledger.listSessions() });
    }
  );

  // 18. deep_malware_audit
  server.tool(
    "deep_malware_audit",
    "REA-first deep malware audit: runs REA reverse engineering (analyze / JS app / list-procedures + decompile suspicious procedures) -> feeds real code into analyzeReaCodeArtifacts -> computes CODE_VERIFIED (or SURFACE_TRIAGE_ONLY with explicit REA diagnostic) verdict -> outputs Verdict, Code Chains, IOCs, MITRE, YARA, and Sigma.",
    {
      sessionId: z.string().optional().describe("Existing sample session ID."),
      filePath: z.string().optional().describe("Path to sample file if no sessionId is provided."),
      provider: z.string().optional().describe("Optional REA provider (e.g. idapro, ghidra, hopper, rizin, js)."),
      maxDecompile: z.number().int().min(0).max(20).optional().describe("Max suspicious procedures to decompile via REA (default: 5)."),
      includeYara: z.boolean().optional().describe("Include auto-generated YARA rule (default: true)."),
      includeSigma: z.boolean().optional().describe("Include auto-generated Sigma rules (default: true)."),
    },
    async ({ sessionId, filePath, provider, maxDecompile, includeYara, includeSigma }) => {
      const resolved = await resolveSamplePath({ sessionId, filePath });
      const audit = await auditSample(resolved.filePath, {
        provider,
        maxDecompile,
        includeYara,
        includeSigma,
        ledger: resolved.sessionId ? ledger : undefined,
        sessionId: resolved.sessionId,
        parentEvidenceId: resolved.parentEvidenceId,
      });
      return jsonContent(audit);
    }
  );

  // 19. rea_list_procedures
  server.tool(
    "rea_list_procedures",
    "Delegate to REA (`rea list-procedures`) to enumerate functions/procedures in a binary before decompiling or judging it.",
    {
      sessionId: z.string().optional().describe("Existing sample session ID."),
      filePath: z.string().optional().describe("Path to binary file."),
      provider: z.string().optional().describe("Optional REA provider (e.g. idapro, ghidra, hopper, rizin)."),
    },
    async ({ sessionId, filePath, provider }) => {
      const resolved = await resolveSamplePath({ sessionId, filePath });
      const res = await listProceduresWithRea(resolved.filePath, { provider });
      if (resolved.sessionId && res.evidence) {
        ledger.ingestReaEvidence({
          sample_id: resolved.sessionId,
          parent_evidence_id: resolved.parentEvidenceId ?? null,
          rea_evidence: res.evidence,
          provider: res.provider ?? provider,
          summary: "REA list-procedures",
        });
      }
      return jsonContent(res);
    }
  );

  // 20. rea_decompile_function
  server.tool(
    "rea_decompile_function",
    "Delegate to REA (`rea decompile`) to decompile a specific function/procedure/address and optionally run MAA's multi-step code-chain analyzer on the recovered code.",
    {
      procedure: z.string().describe("Procedure name or address to decompile (e.g. main, 0x401000)."),
      sessionId: z.string().optional().describe("Existing sample session ID."),
      filePath: z.string().optional().describe("Path to binary file."),
      provider: z.string().optional().describe("Optional REA provider (e.g. idapro, ghidra, hopper, rizin)."),
      analyzeCode: z.boolean().optional().describe("Run analyzeReaCodeArtifacts on decompiled output (default: true)."),
    },
    async ({ procedure, sessionId, filePath, provider, analyzeCode = true }) => {
      const resolved = await resolveSamplePath({ sessionId, filePath });
      const res = await decompileWithRea(resolved.filePath, procedure, { provider });
      if (resolved.sessionId && res.evidence) {
        ledger.ingestReaEvidence({
          sample_id: resolved.sessionId,
          parent_evidence_id: resolved.parentEvidenceId ?? null,
          rea_evidence: res.evidence,
          provider: res.provider ?? provider,
          summary: `REA decompile ${procedure}`,
        });
      }
      const codeAnalysis =
        analyzeCode && res.available && res.evidence
          ? analyzeReaCodeArtifacts(res.evidence, { provider: res.provider ?? provider })
          : undefined;
      return jsonContent({ rea: res, codeAnalysis });
    }
  );

  // 21. rea_trace_xrefs
  server.tool(
    "rea_trace_xrefs",
    "Delegate to REA (`rea xrefs`) to trace cross-references to/from an address or symbol in a binary.",
    {
      address: z.string().describe("Target address or symbol name to trace cross-references for."),
      sessionId: z.string().optional().describe("Existing sample session ID."),
      filePath: z.string().optional().describe("Path to binary file."),
      provider: z.string().optional().describe("Optional REA provider (e.g. idapro, ghidra, hopper, rizin)."),
    },
    async ({ address, sessionId, filePath, provider }) => {
      const resolved = await resolveSamplePath({ sessionId, filePath });
      const res = await xrefsWithRea(resolved.filePath, address, { provider });
      if (resolved.sessionId && res.evidence) {
        ledger.ingestReaEvidence({
          sample_id: resolved.sessionId,
          parent_evidence_id: resolved.parentEvidenceId ?? null,
          rea_evidence: res.evidence,
          provider: res.provider ?? provider,
          summary: `REA xrefs ${address}`,
        });
      }
      return jsonContent(res);
    }
  );

  // 22. rea_inspect_app
  server.tool(
    "rea_inspect_app",
    "Delegate to REA to inspect JavaScript/Electron apps, packaged artifacts, or .NET managed assemblies (functions, IPC routes, modules) and run MAA code-chain analysis.",
    {
      sessionId: z.string().optional().describe("Existing sample session ID."),
      filePath: z.string().optional().describe("Path to app, ASAR, .NET assembly, or artifact."),
      kind: z.enum(["auto", "javascript", "artifact", "managed"]).optional().describe("Inspection mode (default: auto)."),
      provider: z.string().optional().describe("Optional REA provider."),
    },
    async ({ sessionId, filePath, kind = "auto", provider }) => {
      const resolved = await resolveSamplePath({ sessionId, filePath });
      const ext = path.extname(resolved.filePath).toLowerCase();
      let res: ReaBridgeResult;
      if (kind === "javascript" || (kind === "auto" && (ext === ".asar" || ext === ".js" || ext === ".mjs" || ext === ".cjs"))) {
        res = await analyzeJavaScriptAppWithRea(resolved.filePath, { provider });
      } else if (kind === "managed") {
        res = await inspectManagedWithRea(resolved.filePath, { provider, members: true });
      } else if (kind === "artifact") {
        res = await inspectArtifactWithRea(resolved.filePath, { provider });
      } else {
        res = await inspectWithRea(resolved.filePath, { provider });
      }

      if (resolved.sessionId && res.evidence) {
        ledger.ingestReaEvidence({
          sample_id: resolved.sessionId,
          parent_evidence_id: resolved.parentEvidenceId ?? null,
          rea_evidence: res.evidence,
          provider: res.provider ?? provider,
          summary: `REA inspect (${kind})`,
        });
      }

      const codeAnalysis =
        res.available && res.evidence
          ? analyzeReaCodeArtifacts(res.evidence, { provider: res.provider ?? provider })
          : undefined;

      return jsonContent({ rea: res, codeAnalysis });
    }
  );

  return server;
}

export async function startMcpServer(): Promise<void> {
  const server = createMcpServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

const isMain =
  process.argv[1] &&
  (process.argv[1].endsWith("server.js") || process.argv[1].endsWith("server.ts"));

if (isMain) {
  startMcpServer().catch((err) => {
    console.error("MCP server error:", err);
    process.exit(1);
  });
}
