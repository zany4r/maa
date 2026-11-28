import { execFile, execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { promisify } from "node:util";
import {
  ReaBridgeResult,
  ReaEvidenceV2,
  ReaInvokeOptions,
  ReaProviderStatus,
  ReaStatusResult,
} from "../types/index.js";

const execFileAsync = promisify(execFile);

const DEFAULT_TIMEOUT_MS = 120_000;
const STATUS_TIMEOUT_MS = 15_000;
const MAX_BUFFER_BYTES = 16 * 1024 * 1024;

export interface ResolvedReaCommand {
  command: string;
  prefixArgs: string[];
  viaNpx: boolean;
  displayPath: string;
}

/**
 * Checks whether a Node.js semver string satisfies rea-agents@6.10.1's
 * engine requirement: ^22.23.4 || ^24.22.1 || >=26.12.1.
 */
export function isSupportedReaNodeVersion(versionStr: string = process.version): boolean {
  const cleaned = versionStr.trim().replace(/^v/i, "");
  const match = /^(\d+)\.(\d+)\.(\d+)/.exec(cleaned);
  if (!match) return false;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);

  if (major === 22) {
    return minor > 23 || (minor === 23 && patch >= 4);
  }
  if (major === 24) {
    return minor > 22 || (minor === 22 && patch >= 1);
  }
  if (major === 26) {
    return minor > 12 || (minor === 12 && patch >= 1);
  }
  return major > 26;
}

function whichCmd(cmd: string): string | undefined {
  try {
    const checker = process.platform === "win32" ? "where.exe" : "which";
    const out = execFileSync(checker, [cmd], {
      encoding: "utf8",
      timeout: 3000,
      stdio: ["ignore", "pipe", "ignore"],
    });
    const candidates = out
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (candidates.length === 0) return undefined;

    if (process.platform === "win32") {
      const cmdMatch = candidates.find((c) => /\.(cmd|bat|exe)$/i.test(c));
      if (cmdMatch) return cmdMatch;
      const first = candidates[0];
      if (fs.existsSync(`${first}.cmd`)) return `${first}.cmd`;
      if (fs.existsSync(`${first}.exe`)) return `${first}.exe`;
      return first;
    }

    return candidates[0];
  } catch {
    return undefined;
  }
}

/**
 * Resolves the REA CLI executable in priority order:
 * 1. Explicit `binPath` option or `process.env.MAA_REA_BIN`
 * 2. `rea` on PATH
 * 3. `npx -y rea-agents@latest`
 */
export function resolveReaCommand(binPath?: string): ResolvedReaCommand {
  const envBin = (binPath ?? process.env.MAA_REA_BIN)?.trim();
  if (envBin) {
    return {
      command: envBin,
      prefixArgs: [],
      viaNpx: false,
      displayPath: envBin,
    };
  }

  const reaOnPath = whichCmd(process.platform === "win32" ? "rea.cmd" : "rea") ?? whichCmd("rea");
  if (reaOnPath) {
    return {
      command: reaOnPath,
      prefixArgs: [],
      viaNpx: false,
      displayPath: reaOnPath,
    };
  }

  const npxOnPath =
    whichCmd(process.platform === "win32" ? "npx.cmd" : "npx") ??
    (process.platform === "win32" ? "npx.cmd" : "npx");

  return {
    command: npxOnPath,
    prefixArgs: ["-y", "rea-agents@latest"],
    viaNpx: true,
    displayPath: `${npxOnPath} -y rea-agents@latest`,
  };
}

function buildExecSpec(
  resolved: ResolvedReaCommand,
  reaArgs: string[]
): { file: string; args: string[]; fullArgs: string[] } {
  const fullArgs = [...resolved.prefixArgs, ...reaArgs];
  const ext = path.extname(resolved.command).toLowerCase();

  if (ext === ".js" || ext === ".mjs" || ext === ".cjs") {
    return {
      file: process.execPath,
      args: [resolved.command, ...fullArgs],
      fullArgs,
    };
  }

  if (process.platform === "win32") {
    const needsCmdShim =
      ext === ".cmd" ||
      ext === ".bat" ||
      (ext === "" &&
        (resolved.command.toLowerCase() === "rea" ||
          resolved.command.toLowerCase() === "npx" ||
          fs.existsSync(`${resolved.command}.cmd`)));

    if (needsCmdShim) {
      const targetCmd =
        ext === "" && fs.existsSync(`${resolved.command}.cmd`)
          ? `${resolved.command}.cmd`
          : resolved.command;
      return {
        file: "cmd.exe",
        args: ["/c", targetCmd, ...fullArgs],
        fullArgs,
      };
    }
  }

  return {
    file: resolved.command,
    args: fullArgs,
    fullArgs,
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isEvidenceV2Object(value: unknown): value is ReaEvidenceV2 {
  return (
    isRecord(value) &&
    typeof value.evidence_id === "string" &&
    value.evidence_id.length > 0 &&
    isRecord(value.normalized_result)
  );
}

function toEvidenceV2(obj: ReaEvidenceV2): ReaEvidenceV2 {
  return {
    evidence_id: String(obj.evidence_id),
    normalized_result: obj.normalized_result,
    raw_result: "raw_result" in obj ? (obj.raw_result ?? null) : null,
    analysis_profile: "analysis_profile" in obj ? (obj.analysis_profile ?? null) : null,
  };
}

/**
 * Extracts balanced JSON object substrings from noisy CLI output.
 */
function extractJsonObjectCandidates(text: string): string[] {
  const candidates: string[] = [];
  let start = -1;
  let depth = 0;
  let inString = false;
  let escaped = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      continue;
    }

    if (ch === "{") {
      if (depth === 0) start = i;
      depth++;
    } else if (ch === "}") {
      if (depth > 0) {
        depth--;
        if (depth === 0 && start !== -1) {
          candidates.push(text.slice(start, i + 1));
          start = -1;
        }
      }
    }
  }

  return candidates;
}

/**
 * Safely parses REA Evidence v2 JSON (`{ evidence_id, normalized_result, raw_result, analysis_profile }`)
 * from stdout even when extra notices, warnings, or log lines surround the JSON payload.
 */
export function parseReaEvidenceOutput(stdout: string): ReaEvidenceV2 | null {
  const trimmed = stdout.trim();
  if (!trimmed) return null;

  try {
    const direct: unknown = JSON.parse(trimmed);
    if (isEvidenceV2Object(direct)) {
      return toEvidenceV2(direct);
    }
  } catch {
    // Fall through to line/brace extraction
  }

  const lines = trimmed.split(/\r?\n/);
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i].trim();
    if (!line.startsWith("{")) continue;
    try {
      const parsed: unknown = JSON.parse(line);
      if (isEvidenceV2Object(parsed)) {
        return toEvidenceV2(parsed);
      }
    } catch {
      // ignore non-JSON line
    }
  }

  const candidates = extractJsonObjectCandidates(trimmed);
  for (let i = candidates.length - 1; i >= 0; i--) {
    try {
      const parsed: unknown = JSON.parse(candidates[i]);
      if (isEvidenceV2Object(parsed)) {
        return toEvidenceV2(parsed);
      }
    } catch {
      // ignore invalid candidate
    }
  }

  return null;
}

function parseAnyJsonOutput(stdout: string): unknown | null {
  const trimmed = stdout.trim();
  if (!trimmed) return null;
  try {
    return JSON.parse(trimmed);
  } catch {
    const candidates = extractJsonObjectCandidates(trimmed);
    for (let i = candidates.length - 1; i >= 0; i--) {
      try {
        return JSON.parse(candidates[i]);
      } catch {
        // continue
      }
    }
    return null;
  }
}

function classifyReaFailure(
  stdout: string,
  stderr: string,
  err?: unknown
): { error: string; hint: string } {
  const combined = `${stderr}\n${stdout}\n${err instanceof Error ? err.message : ""}`.trim();

  if (/REA requires Node\.js|requires Node\.js\s+22\.x/i.test(combined)) {
    const firstLine =
      combined
        .split(/\r?\n/)
        .map((l) => l.trim())
        .find((l) => /requires Node\.js/i.test(l)) ??
      `REA requires Node.js ^22.23.4 || ^24.22.1 || >=26.12.1 (current: ${process.version}).`;
    return {
      error: firstLine,
      hint: `Upgrade Node.js to >=22.23.4 (22.x), >=24.22.1 (24.x), or >=26.12.1, or set MAA_REA_BIN to a compatible REA binary. Current Node: ${process.version}.`,
    };
  }

  if (/ENOENT|not recognized as an internal or external command|command not found/i.test(combined)) {
    return {
      error: "REA CLI executable not found.",
      hint: "Install rea-agents globally (`npm i -g rea-agents`), ensure `npx` is on PATH, or set MAA_REA_BIN.",
    };
  }

  if (/no provider|provider .* not (available|ready|found)|no supported reverse engineering/i.test(combined)) {
    const detail =
      combined
        .split(/\r?\n/)
        .map((l) => l.trim())
        .find((l) => /provider/i.test(l)) ?? "No compatible REA reverse-engineering provider is ready.";
    return {
      error: detail,
      hint: "Run `rea doctor --json` or configure a provider (IDA Pro, Ghidra, Hopper, Rizin, JADX, Frida, or JS/Electron).",
    };
  }

  if (/timed out|ETIMEDOUT|killed/i.test(combined)) {
    return {
      error: "REA command timed out.",
      hint: "Increase timeoutMs or run `rea analyze` on a smaller target/procedure.",
    };
  }

  const fallbackMsg =
    combined
      .split(/\r?\n/)
      .map((l) => l.trim())
      .find(Boolean) ?? "REA execution failed.";

  return {
    error: fallbackMsg.slice(0, 400),
    hint: "Run `rea doctor --json` to verify REA and provider installation.",
  };
}

async function execReaRaw(
  reaArgs: string[],
  opts: ReaInvokeOptions = {}
): Promise<{
  ok: boolean;
  command: string;
  args: string[];
  stdout: string;
  stderr: string;
  exitCode: number | null;
  error?: string;
  hint?: string;
}> {
  const resolved = resolveReaCommand(opts.binPath);
  const spec = buildExecSpec(resolved, reaArgs);
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;

  try {
    const { stdout, stderr } = await execFileAsync(spec.file, spec.args, {
      timeout: timeoutMs,
      maxBuffer: MAX_BUFFER_BYTES,
      windowsHide: true,
    });
    return {
      ok: true,
      command: resolved.displayPath,
      args: spec.fullArgs,
      stdout: stdout ?? "",
      stderr: stderr ?? "",
      exitCode: 0,
    };
  } catch (err: unknown) {
    const execErr = err as {
      stdout?: string | Buffer;
      stderr?: string | Buffer;
      code?: number | string | null;
    };
    const stdout =
      typeof execErr.stdout === "string"
        ? execErr.stdout
        : Buffer.isBuffer(execErr.stdout)
          ? execErr.stdout.toString("utf8")
          : "";
    const stderr =
      typeof execErr.stderr === "string"
        ? execErr.stderr
        : Buffer.isBuffer(execErr.stderr)
          ? execErr.stderr.toString("utf8")
          : "";
    const exitCode = typeof execErr.code === "number" ? execErr.code : 1;
    const classified = classifyReaFailure(stdout, stderr, err);
    return {
      ok: false,
      command: resolved.displayPath,
      args: spec.fullArgs,
      stdout,
      stderr,
      exitCode,
      error: classified.error,
      hint: classified.hint,
    };
  }
}

async function invokeReaEvidenceCommand(
  reaArgs: string[],
  opts: ReaInvokeOptions = {}
): Promise<ReaBridgeResult> {
  const raw = await execReaRaw(reaArgs, opts);
  const evidence = parseReaEvidenceOutput(raw.stdout);

  if (!raw.ok) {
    return {
      available: false,
      command: raw.command,
      args: raw.args,
      provider: opts.provider,
      evidence: evidence ?? undefined,
      rawStdout: raw.stdout || undefined,
      rawStderr: raw.stderr || undefined,
      exitCode: raw.exitCode,
      error: raw.error,
      hint: raw.hint,
    };
  }

  if (!evidence) {
    const parsedAny = parseAnyJsonOutput(raw.stdout);
    if (isRecord(parsedAny)) {
      return {
        available: true,
        command: raw.command,
        args: raw.args,
        provider: opts.provider,
        evidence: {
          evidence_id:
            typeof parsedAny.evidence_id === "string"
              ? parsedAny.evidence_id
              : "rea-unwrapped",
          normalized_result: parsedAny,
          raw_result: "raw_result" in parsedAny ? (parsedAny.raw_result ?? null) : null,
          analysis_profile:
            "analysis_profile" in parsedAny ? (parsedAny.analysis_profile ?? null) : null,
        },
        rawStdout: raw.stdout || undefined,
        rawStderr: raw.stderr || undefined,
        exitCode: raw.exitCode,
      };
    }

    return {
      available: false,
      command: raw.command,
      args: raw.args,
      provider: opts.provider,
      rawStdout: raw.stdout || undefined,
      rawStderr: raw.stderr || undefined,
      exitCode: raw.exitCode,
      error: "REA returned output without a valid Evidence v2 JSON payload.",
      hint: "Ensure the target exists and REA supports `--json` for this command.",
    };
  }

  return {
    available: true,
    command: raw.command,
    args: raw.args,
    provider: opts.provider,
    evidence,
    rawStdout: raw.stdout || undefined,
    rawStderr: raw.stderr || undefined,
    exitCode: raw.exitCode,
  };
}

function normalizeProvidersPayload(payload: unknown): ReaProviderStatus[] {
  const root = isEvidenceV2Object(payload) ? payload.normalized_result : payload;

  const rawList: unknown[] = Array.isArray(root)
    ? root
    : isRecord(root) && Array.isArray(root.providers)
      ? root.providers
      : isRecord(root)
        ? Object.entries(root)
            .filter(([, v]) => isRecord(v))
            .map(([id, v]) => ({ id, ...(v as Record<string, unknown>) }))
        : [];

  const providers: ReaProviderStatus[] = [];
  for (const item of rawList) {
    if (!isRecord(item)) continue;
    const id =
      typeof item.id === "string"
        ? item.id
        : typeof item.provider === "string"
          ? item.provider
          : typeof item.name === "string"
            ? item.name
            : undefined;
    if (!id) continue;

    const available = Boolean(
      item.available ?? item.ready ?? item.installed ?? item.enabled ?? false
    );
    providers.push({
      id,
      name: typeof item.name === "string" ? item.name : id,
      available,
      ready: typeof item.ready === "boolean" ? item.ready : available,
      version: typeof item.version === "string" ? item.version : undefined,
      capabilities: Array.isArray(item.capabilities)
        ? item.capabilities.filter((c): c is string => typeof c === "string")
        : undefined,
      notes:
        typeof item.notes === "string"
          ? item.notes
          : typeof item.reason === "string"
            ? item.reason
            : undefined,
    });
  }

  return providers;
}

function appendProviderFlag(args: string[], provider?: string): string[] {
  if (provider && provider.trim()) {
    return [...args, "--provider", provider.trim()];
  }
  return args;
}

/**
 * Probes REA availability, Node.js compatibility, and active RE providers via `rea providers --json`.
 * Never throws on missing binary or unsupported Node.js versions; returns structured status instead.
 */
export async function checkReaStatus(opts: ReaInvokeOptions = {}): Promise<ReaStatusResult> {
  const resolved = resolveReaCommand(opts.binPath);
  const timeoutMs = opts.timeoutMs ?? STATUS_TIMEOUT_MS;
  const nodeVersion = process.version;
  const nodeSupported = isSupportedReaNodeVersion(nodeVersion);

  const providersRun = await execReaRaw(["providers", "--json"], {
    ...opts,
    timeoutMs,
  });

  if (!providersRun.ok) {
    return {
      available: false,
      command: resolved.displayPath,
      viaNpx: resolved.viaNpx,
      nodeVersion,
      nodeSupported,
      providers: [],
      error: providersRun.error,
      hint: providersRun.hint,
    };
  }

  const parsedProviders =
    parseReaEvidenceOutput(providersRun.stdout) ?? parseAnyJsonOutput(providersRun.stdout);
  const providers = normalizeProvidersPayload(parsedProviders);

  const [capsRun, doctorRun] = await Promise.all([
    execReaRaw(["capabilities", "--json"], { ...opts, timeoutMs }),
    execReaRaw(["doctor", "--json"], { ...opts, timeoutMs }),
  ]);

  return {
    available: true,
    command: resolved.displayPath,
    viaNpx: resolved.viaNpx,
    nodeVersion,
    nodeSupported,
    providers,
    capabilities: capsRun.ok
      ? (parseReaEvidenceOutput(capsRun.stdout) ?? parseAnyJsonOutput(capsRun.stdout) ?? undefined)
      : undefined,
    doctor: doctorRun.ok
      ? (parseReaEvidenceOutput(doctorRun.stdout) ?? parseAnyJsonOutput(doctorRun.stdout) ?? undefined)
      : undefined,
  };
}

export async function analyzeWithRea(
  target: string,
  opts: ReaInvokeOptions = {}
): Promise<ReaBridgeResult> {
  const args = appendProviderFlag(["analyze", path.resolve(target), "--json"], opts.provider);
  return invokeReaEvidenceCommand(args, opts);
}

export async function inspectWithRea(
  target: string,
  opts: ReaInvokeOptions = {}
): Promise<ReaBridgeResult> {
  const args = appendProviderFlag(["inspect", path.resolve(target), "--json"], opts.provider);
  return invokeReaEvidenceCommand(args, opts);
}

export async function analyzeJavaScriptAppWithRea(
  target: string,
  opts: ReaInvokeOptions = {}
): Promise<ReaBridgeResult> {
  const args = ["analyze-javascript-application", path.resolve(target), "--json"];
  return invokeReaEvidenceCommand(args, opts);
}

export async function inspectArtifactWithRea(
  target: string,
  opts: ReaInvokeOptions = {}
): Promise<ReaBridgeResult> {
  const args = ["inspect-artifact", path.resolve(target), "--json"];
  return invokeReaEvidenceCommand(args, opts);
}

export async function inspectManagedWithRea(
  target: string,
  opts: ReaInvokeOptions & { members?: boolean } = {}
): Promise<ReaBridgeResult> {
  const subcommand = opts.members ? "inspect-managed-members" : "inspect-managed-artifact";
  const args = [subcommand, path.resolve(target), "--json"];
  return invokeReaEvidenceCommand(args, opts);
}

export async function listProceduresWithRea(
  target: string,
  opts: ReaInvokeOptions = {}
): Promise<ReaBridgeResult> {
  const args = appendProviderFlag(
    ["list-procedures", path.resolve(target), "--json"],
    opts.provider
  );
  return invokeReaEvidenceCommand(args, opts);
}

export async function decompileWithRea(
  target: string,
  procedure: string,
  opts: ReaInvokeOptions = {}
): Promise<ReaBridgeResult> {
  const args = appendProviderFlag(
    ["decompile", path.resolve(target), procedure, "--json"],
    opts.provider
  );
  return invokeReaEvidenceCommand(args, opts);
}

export async function analyzeFunctionWithRea(
  target: string,
  procedure: string,
  opts: ReaInvokeOptions = {}
): Promise<ReaBridgeResult> {
  const args = appendProviderFlag(
    ["function", path.resolve(target), procedure, "--json"],
    opts.provider
  );
  args.push("--detail", "complete");
  return invokeReaEvidenceCommand(args, opts);
}

export async function xrefsWithRea(
  target: string,
  address: string,
  opts: ReaInvokeOptions = {}
): Promise<ReaBridgeResult> {
  const args = appendProviderFlag(
    ["xrefs", path.resolve(target), address, "--json"],
    opts.provider
  );
  return invokeReaEvidenceCommand(args, opts);
}

export async function traceFeatureWithRea(
  target: string,
  query: string,
  opts: ReaInvokeOptions = {}
): Promise<ReaBridgeResult> {
  const args = appendProviderFlag(
    ["trace", path.resolve(target), query, "--json"],
    opts.provider
  );
  return invokeReaEvidenceCommand(args, opts);
}

export async function searchWithRea(
  target: string,
  pattern: string,
  opts: ReaInvokeOptions & { kind?: "strings" | "procedures" } = {}
): Promise<ReaBridgeResult> {
  const kind = opts.kind ?? "procedures";
  const args = appendProviderFlag(
    ["search", path.resolve(target), pattern, "--kind", kind, "--json"],
    opts.provider
  );
  return invokeReaEvidenceCommand(args, opts);
}
