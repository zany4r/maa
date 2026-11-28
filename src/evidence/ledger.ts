import { createHash, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { basename } from "node:path";
import type {
  EpistemicTier,
  EvidenceKind,
  EvidenceRecord,
  FileHashes,
  ReaEvidenceV2,
  SampleFormat,
  SampleSession,
} from "../types/index.js";

/**
 * Compute Shannon entropy (bits per byte, 0.0 to 8.0) for a byte buffer.
 */
export function computeShannonEntropy(buffer: Uint8Array): number {
  if (buffer.length === 0) {
    return 0;
  }
  const counts = new Uint32Array(256);
  for (let i = 0; i < buffer.length; i++) {
    counts[buffer[i]]++;
  }
  let entropy = 0;
  const len = buffer.length;
  for (let i = 0; i < 256; i++) {
    const count = counts[i];
    if (count === 0) continue;
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Math.round(entropy * 10000) / 10000;
}

/**
 * Compute SHA-256, SHA-1, MD5, byte size, and Shannon entropy for an in-memory buffer.
 */
export function hashBuffer(buffer: Uint8Array): FileHashes {
  const sha256 = createHash("sha256").update(buffer).digest("hex");
  const sha1 = createHash("sha1").update(buffer).digest("hex");
  const md5 = createHash("md5").update(buffer).digest("hex");
  return {
    sha256,
    sha1,
    md5,
    sizeBytes: buffer.length,
    entropy: computeShannonEntropy(buffer),
  };
}

/**
 * Read a file from disk and compute its cryptographic hashes and entropy.
 */
export function hashFile(filePath: string): FileHashes {
  const buf = readFileSync(filePath);
  return hashBuffer(buf);
}

export interface RecordEvidenceInput<T = unknown> {
  sample_id: string;
  parent_evidence_id: string | null;
  kind: EvidenceKind;
  epistemic_tier: EpistemicTier;
  source: string;
  summary: string;
  confidence?: number;
  observed?: Record<string, unknown>;
  inferred?: Record<string, unknown>;
  unknown?: string[];
  data?: T;
  hashes?: FileHashes;
}

export interface IngestReaEvidenceInput<T = Record<string, unknown>> {
  sample_id: string;
  parent_evidence_id: string | null;
  rea_evidence: ReaEvidenceV2<T>;
  provider?: string;
  kind?: EvidenceKind;
  epistemic_tier?: EpistemicTier;
  summary?: string;
  confidence?: number;
  inferred?: Record<string, unknown>;
  unknown?: string[];
}

/**
 * EvidenceLedger tracks sample sessions, retained evidence records by ID,
 * parent_evidence_id lineage, and Observed/Inferred/Unknown epistemic separation.
 */
export class EvidenceLedger {
  private readonly records = new Map<string, EvidenceRecord>();
  private readonly sessions = new Map<string, SampleSession>();

  /**
   * Create a new sample analysis session and record its root file evidence.
   */
  createSession(
    samplePath: string,
    format: SampleFormat = "unknown",
    buffer?: Uint8Array,
    metadata?: Record<string, unknown>,
  ): SampleSession {
    const now = new Date().toISOString();
    const sessionId = `smp_${randomUUID().slice(0, 12)}`;
    const hashes = buffer ? hashBuffer(buffer) : hashFile(samplePath);
    const sampleName = basename(samplePath);

    const rootEvidence = this.recordEvidenceInternal({
      sample_id: sessionId,
      parent_evidence_id: null,
      kind: "file",
      epistemic_tier: "observed",
      source: "evidence/ledger",
      summary: `Ingested sample ${sampleName} (${hashes.sizeBytes} bytes, sha256=${hashes.sha256.slice(0, 16)}...)`,
      confidence: 1.0,
      observed: {
        samplePath,
        sampleName,
        format,
        ...hashes,
      },
      inferred: {},
      unknown: [],
      hashes,
    });

    const session: SampleSession = {
      session_id: sessionId,
      sample_path: samplePath,
      sample_name: sampleName,
      format,
      hashes,
      created_at: now,
      updated_at: now,
      root_evidence_id: rootEvidence.evidence_id,
      evidence_ids: [rootEvidence.evidence_id],
      metadata,
    };

    this.sessions.set(sessionId, session);
    return session;
  }

  /**
   * Record a new evidence item linked to a sample session and optional parent evidence.
   */
  recordEvidence<T = unknown>(input: RecordEvidenceInput<T>): EvidenceRecord<T> {
    const record = this.recordEvidenceInternal(input);
    const session = this.sessions.get(input.sample_id);
    if (session) {
      session.evidence_ids.push(record.evidence_id);
      session.updated_at = record.timestamp;
    }
    return record;
  }

  /**
   * Merge REA Evidence v2 output (evidence_id + normalized_result) into the ledger
   * under Observed/Inferred/Unknown separation while preserving parent_evidence_id lineage.
   */
  ingestReaEvidence<T = Record<string, unknown>>(
    input: IngestReaEvidenceInput<T>,
  ): EvidenceRecord<ReaEvidenceV2<T>> {
    const providerLabel = input.provider ?? "rea";
    const unknownList = [
      ...(input.unknown ?? []),
      ...(input.rea_evidence.raw_result === null
        ? ["REA raw_result was null; only normalized_result was provided."]
        : []),
    ];

    return this.recordEvidence<ReaEvidenceV2<T>>({
      sample_id: input.sample_id,
      parent_evidence_id: input.parent_evidence_id,
      kind: input.kind ?? "external_tool",
      epistemic_tier: input.epistemic_tier ?? "observed",
      source: `rea:${providerLabel}`,
      summary:
        input.summary ??
        `Ingested REA evidence ${input.rea_evidence.evidence_id} via ${providerLabel}`,
      confidence: input.confidence ?? 0.95,
      observed: {
        rea_evidence_id: input.rea_evidence.evidence_id,
        provider: providerLabel,
        normalized_result: input.rea_evidence.normalized_result,
        analysis_profile: input.rea_evidence.analysis_profile,
      },
      inferred: input.inferred ?? {},
      unknown: unknownList,
      data: input.rea_evidence,
    });
  }

  private recordEvidenceInternal<T = unknown>(
    input: RecordEvidenceInput<T>,
  ): EvidenceRecord<T> {
    if (
      input.parent_evidence_id !== null &&
      !this.records.has(input.parent_evidence_id)
    ) {
      throw new Error(
        `Parent evidence record not found: ${input.parent_evidence_id}`,
      );
    }

    const record: EvidenceRecord<T> = {
      evidence_id: `ev_${randomUUID().slice(0, 12)}`,
      parent_evidence_id: input.parent_evidence_id,
      sample_id: input.sample_id,
      kind: input.kind,
      epistemic_tier: input.epistemic_tier,
      source: input.source,
      timestamp: new Date().toISOString(),
      summary: input.summary,
      confidence: Math.max(0, Math.min(1, input.confidence ?? 1.0)),
      observed: input.observed ?? {},
      inferred: input.inferred ?? {},
      unknown: input.unknown ?? [],
      data: input.data,
      hashes: input.hashes,
    };

    this.records.set(record.evidence_id, record);
    return record;
  }

  getEvidence(evidenceId: string): EvidenceRecord | undefined {
    return this.records.get(evidenceId);
  }

  getSession(sessionId: string): SampleSession | undefined {
    return this.sessions.get(sessionId);
  }

  listSessions(): SampleSession[] {
    return Array.from(this.sessions.values());
  }

  listEvidenceForSample(sampleId: string): EvidenceRecord[] {
    return Array.from(this.records.values()).filter(
      (rec) => rec.sample_id === sampleId,
    );
  }

  /**
   * Walk parent_evidence_id from the given record back to the root, returning
   * the lineage ordered from root to leaf.
   */
  getLineage(evidenceId: string): EvidenceRecord[] {
    const chain: EvidenceRecord[] = [];
    const seen = new Set<string>();
    let currentId: string | null = evidenceId;

    while (currentId !== null) {
      if (seen.has(currentId)) break;
      seen.add(currentId);
      const rec = this.records.get(currentId);
      if (!rec) break;
      chain.push(rec);
      currentId = rec.parent_evidence_id;
    }

    return chain.reverse();
  }

  getChildren(evidenceId: string): EvidenceRecord[] {
    return Array.from(this.records.values()).filter(
      (rec) => rec.parent_evidence_id === evidenceId,
    );
  }

  /**
   * Separate all evidence for a sample into Observed, Inferred, and Unknown buckets.
   */
  summarizeEpistemicBreakdown(sampleId: string): {
    observed: EvidenceRecord[];
    inferred: EvidenceRecord[];
    unknown: EvidenceRecord[];
    observedFacts: string[];
    inferredHypotheses: string[];
    unknownGaps: string[];
  } {
    const items = this.listEvidenceForSample(sampleId);
    const observed = items.filter((r) => r.epistemic_tier === "observed");
    const inferred = items.filter((r) => r.epistemic_tier === "inferred");
    const unknown = items.filter((r) => r.epistemic_tier === "unknown");

    const observedFacts = observed.map((r) => `[${r.kind}] ${r.summary}`);
    const inferredHypotheses = inferred.map(
      (r) => `[${r.kind} | conf=${r.confidence.toFixed(2)}] ${r.summary}`,
    );
    const unknownGaps = Array.from(
      new Set([
        ...unknown.map((r) => `[${r.kind}] ${r.summary}`),
        ...items.flatMap((r) => r.unknown),
      ]),
    );

    return {
      observed,
      inferred,
      unknown,
      observedFacts,
      inferredHypotheses,
      unknownGaps,
    };
  }

  exportJson(sampleId?: string): string {
    if (sampleId) {
      return JSON.stringify(
        {
          session: this.getSession(sampleId) ?? null,
          evidence: this.listEvidenceForSample(sampleId),
        },
        null,
        2,
      );
    }
    return JSON.stringify(
      {
        sessions: this.listSessions(),
        evidence: Array.from(this.records.values()),
      },
      null,
      2,
    );
  }
}
