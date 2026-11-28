import { execFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import {
  ReAnnotateOptions,
  ReAnnotateResult,
  ReBytesResult,
  ReDecompileResult,
  ReDisasmResult,
  ReFunctionInfo,
  ReListFunctionsOptions,
  ReListFunctionsResult,
  ReSessionOptions,
  ReXref,
  ReXrefsResult,
} from "../types/index.js";

const execFileAsync = promisify(execFile);

export const DEFAULT_IDA_HOST = "127.0.0.1";
export const DEFAULT_IDA_PORT = 18473;
const DEFAULT_RPC_TIMEOUT_MS = 10_000;
const DEFAULT_HEADLESS_TIMEOUT_MS = 180_000;

export interface IdaLiveInfo {
  status: string;
  engine: string;
  idaVersion?: string;
  programName?: string;
  inputFilePath?: string;
  imageBase?: string;
  bitness?: number;
  md5?: string | null;
  sha256?: string | null;
  hasHexRays?: boolean;
  functionCount?: number;
  port?: number;
}

export interface IdaLivePingResult {
  connected: boolean;
  endpoint: string;
  info?: IdaLiveInfo;
  error?: string;
}

export interface IdaHeadlessExtraction {
  engine: "ida_pro";
  programName: string;
  imageBase: string;
  bitness: number;
  md5: string | null;
  sha256: string | null;
  hasHexRays: boolean;
  functionCount: number;
  functions?: Array<{ name: string; address: string; size: number }>;
  imports: Array<{
    dll: string;
    name: string;
    ordinal: number;
    virtualAddress: string;
    suspicious: boolean;
  }>;
  suspiciousApiXrefs: Array<{
    api: string;
    callSite: string;
    callerFunction: string | null;
    callerEntry: string | null;
  }>;
  strings: Array<{
    id: string;
    text: string;
    virtualAddress: string;
    fileOffset: number;
    byteLength: number;
    strType: number;
    xrefFunctions: string[];
  }>;
  decompiledFunctions: Array<{
    name: string;
    entry: string;
    cCode: string;
    suspiciousApis: string[];
  }>;
}

function isLoopbackHost(host: string): boolean {
  const normalized = host.trim().toLowerCase();
  return normalized === "127.0.0.1" || normalized === "localhost" || normalized === "::1";
}

export function getIdaLiveEndpoint(host?: string, port?: number): string {
  const resolvedHost = (host ?? process.env.MAA_IDA_HOST ?? DEFAULT_IDA_HOST).trim();
  if (!isLoopbackHost(resolvedHost)) {
    throw new Error(
      `Refusing non-loopback IDA Live host "${resolvedHost}". Only 127.0.0.1/localhost is permitted.`
    );
  }
  const envPort = process.env.MAA_IDA_PORT ? Number(process.env.MAA_IDA_PORT) : undefined;
  const resolvedPort = port ?? (envPort && Number.isFinite(envPort) ? envPort : DEFAULT_IDA_PORT);
  return `http://${resolvedHost}:${resolvedPort}`;
}

export function buildIdaRpcPayload(
  method: string,
  params: Record<string, unknown> = {},
  id: number | string = 1
): { jsonrpc: "2.0"; id: number | string; method: string; params: Record<string, unknown> } {
  return {
    jsonrpc: "2.0",
    id,
    method,
    params,
  };
}

export async function callIdaLive<T = Record<string, unknown>>(
  method: string,
  params: Record<string, unknown> = {},
  opts: ReSessionOptions = {}
): Promise<T> {
  const endpoint = getIdaLiveEndpoint(opts.idaHost, opts.idaPort);
  const timeoutMs = opts.timeoutMs ?? DEFAULT_RPC_TIMEOUT_MS;
  const payload = buildIdaRpcPayload(method, params);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });
    const text = await res.text();
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(text) as Record<string, unknown>;
    } catch {
      throw new Error(`IDA Live returned invalid JSON (HTTP ${res.status}): ${text.slice(0, 200)}`);
    }
    if (parsed.error && typeof parsed.error === "object") {
      const errObj = parsed.error as { message?: string };
      throw new Error(errObj.message ?? "IDA Live RPC error");
    }
    if (!res.ok) {
      throw new Error(`IDA Live HTTP ${res.status}: ${text.slice(0, 200)}`);
    }
    return (parsed.result ?? parsed) as T;
  } finally {
    clearTimeout(timer);
  }
}

export async function pingIdaLive(opts: ReSessionOptions = {}): Promise<IdaLivePingResult> {
  let endpoint: string;
  try {
    endpoint = getIdaLiveEndpoint(opts.idaHost, opts.idaPort);
  } catch (err) {
    return {
      connected: false,
      endpoint: `${DEFAULT_IDA_HOST}:${DEFAULT_IDA_PORT}`,
      error: err instanceof Error ? err.message : String(err),
    };
  }

  try {
    const info = await callIdaLive<IdaLiveInfo>("info", {}, { ...opts, timeoutMs: 2500 });
    return { connected: true, endpoint, info };
  } catch (err) {
    return {
      connected: false,
      endpoint,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export function getIdaUserPluginsDirs(): string[] {
  const dirs: string[] = [];
  if (process.platform === "win32") {
    const appData = process.env.APPDATA ?? path.join(os.homedir(), "AppData", "Roaming");
    dirs.push(path.join(appData, "Hex-Rays", "IDA Pro", "plugins"));
  } else {
    dirs.push(path.join(os.homedir(), ".idapro", "plugins"));
  }
  return dirs;
}

export function isIdaLivePluginInstalled(): boolean {
  for (const dir of getIdaUserPluginsDirs()) {
    if (fs.existsSync(path.join(dir, "maa_ida_live.py"))) {
      return true;
    }
  }
  return false;
}

function findIdaDirs(): string[] {
  const dirs: string[] = [];
  if (process.env.IDA_DIR && fs.existsSync(process.env.IDA_DIR)) {
    dirs.push(process.env.IDA_DIR);
  }

  if (process.platform === "win32") {
    const roots = [
      process.env["ProgramFiles"] ?? "C:\\Program Files",
      process.env["ProgramFiles(x86)"] ?? "C:\\Program Files (x86)",
    ];
    for (const root of roots) {
      if (!root || !fs.existsSync(root)) continue;
      try {
        for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
          if (entry.isDirectory() && entry.name.toLowerCase().startsWith("ida")) {
            dirs.push(path.join(root, entry.name));
          }
        }
      } catch {
        // ignore permission errors
      }
    }
  } else if (process.platform === "darwin") {
    const appRoots = ["/Applications", path.join(os.homedir(), "Applications")];
    for (const root of appRoots) {
      if (!fs.existsSync(root)) continue;
      try {
        for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
          if (entry.isDirectory() && entry.name.toLowerCase().includes("ida")) {
            dirs.push(path.join(root, entry.name, "Contents", "MacOS"));
            dirs.push(path.join(root, entry.name));
          }
        }
      } catch {
        // ignore
      }
    }
  } else {
    for (const root of ["/opt", os.homedir()]) {
      if (!fs.existsSync(root)) continue;
      try {
        for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
          if (entry.isDirectory() && entry.name.toLowerCase().startsWith("ida")) {
            dirs.push(path.join(root, entry.name));
          }
        }
      } catch {
        // ignore
      }
    }
  }

  return dirs;
}

export function findIdaHeadlessExecutable(): string | undefined {
  const candidates =
    process.platform === "win32"
      ? ["idat64.exe", "idat.exe", "ida64.exe", "ida.exe"]
      : ["idat64", "idat", "ida64", "ida"];

  for (const dir of findIdaDirs()) {
    for (const exe of candidates) {
      const full = path.join(dir, exe);
      if (fs.existsSync(full)) return full;
    }
  }
  return undefined;
}

function getIdaHeadlessScriptPath(): string {
  const thisDir = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(thisDir, "../../bridge/ida/maa_ida_bridge.py");
}

async function computeFileSha256(filePath: string): Promise<string> {
  const buf = await fsp.readFile(filePath);
  return crypto.createHash("sha256").update(buf).digest("hex");
}

export async function runIdaHeadlessExtract(
  filePath: string,
  opts: ReSessionOptions = {}
): Promise<IdaHeadlessExtraction> {
  const absTarget = path.resolve(filePath);
  const sha256 = await computeFileSha256(absTarget);
  const cacheDir = path.join(os.homedir(), ".maa", "cache", sha256);
  const cachedJson = path.join(cacheDir, "ida_extract.json");

  if (fs.existsSync(cachedJson)) {
    const raw = await fsp.readFile(cachedJson, "utf8");
    return JSON.parse(raw) as IdaHeadlessExtraction;
  }

  const idaExe = findIdaHeadlessExecutable();
  if (!idaExe) {
    throw new Error(
      "IDA Pro headless executable (idat64/idat) not found. Install IDA Pro or set IDA_DIR."
    );
  }

  await fsp.mkdir(cacheDir, { recursive: true });
  const scriptPath = getIdaHeadlessScriptPath();
  const idbPath = path.join(cacheDir, "analysis.i64");

  await execFileAsync(
    idaExe,
    ["-A", `-o${idbPath}`, `-S${scriptPath}`, absTarget],
    {
      timeout: opts.timeoutMs ?? DEFAULT_HEADLESS_TIMEOUT_MS,
      maxBuffer: 16 * 1024 * 1024,
      windowsHide: true,
      env: { ...process.env, MAA_IDA_OUT: cachedJson },
    }
  );

  const raw = await fsp.readFile(cachedJson, "utf8");
  return JSON.parse(raw) as IdaHeadlessExtraction;
}

export async function idaListFunctions(
  target: string,
  opts: ReListFunctionsOptions & ReSessionOptions = {}
): Promise<ReListFunctionsResult> {
  const start = Date.now();
  const live = await pingIdaLive(opts);
  if (live.connected) {
    const res = await callIdaLive<{
      total: number;
      offset: number;
      limit: number;
      functions: ReFunctionInfo[];
    }>(
      "list_functions",
      {
        filter: opts.filter ?? "",
        limit: opts.limit ?? 200,
        offset: opts.offset ?? 0,
      },
      opts
    );
    return {
      backend: "ida-live",
      target,
      total: res.total,
      offset: res.offset,
      limit: res.limit,
      functions: res.functions,
      durationMs: Date.now() - start,
    };
  }

  const extracted = await runIdaHeadlessExtract(target, opts);
  const flt = (opts.filter ?? "").trim().toLowerCase();
  const decompApis = new Map<string, string[]>();
  for (const df of extracted.decompiledFunctions) {
    decompApis.set(df.entry.toLowerCase(), df.suspiciousApis);
  }
  const allFns: ReFunctionInfo[] =
    extracted.functions && extracted.functions.length > 0
      ? extracted.functions.map((f) => ({
          address: f.address,
          name: f.name,
          size: f.size,
          referencedApis: decompApis.get(f.address.toLowerCase()),
          decompilable: extracted.hasHexRays,
        }))
      : extracted.decompiledFunctions.map((f) => ({
          address: f.entry,
          name: f.name,
          size: 0,
          referencedApis: f.suspiciousApis,
          decompilable: extracted.hasHexRays,
        }));

  const filtered = flt
    ? allFns.filter(
        (f) => f.name.toLowerCase().includes(flt) || f.address.toLowerCase().includes(flt)
      )
    : allFns;

  const offset = Math.max(0, opts.offset ?? 0);
  const limit = Math.max(1, opts.limit ?? 200);
  return {
    backend: "ida-headless",
    target,
    total: filtered.length,
    offset,
    limit,
    functions: filtered.slice(offset, offset + limit),
    durationMs: Date.now() - start,
  };
}

export async function idaDecompile(
  target: string,
  fnOrAddr: string,
  opts: ReSessionOptions = {}
): Promise<ReDecompileResult> {
  const start = Date.now();
  const live = await pingIdaLive(opts);
  if (live.connected) {
    const res = await callIdaLive<{
      functionName: string;
      address: string;
      language: "c" | "asm";
      isFallbackDisasm: boolean;
      code: string;
      disassembly?: string;
      warning?: string;
    }>("decompile", { target: fnOrAddr }, opts);
    return {
      backend: "ida-live",
      target,
      functionName: res.functionName,
      address: res.address,
      code: res.code,
      language: res.language,
      isFallbackDisasm: res.isFallbackDisasm,
      disassembly: res.disassembly,
      warning: res.warning,
      durationMs: Date.now() - start,
    };
  }

  const extracted = await runIdaHeadlessExtract(target, opts);
  const q = fnOrAddr.trim().toLowerCase();
  const match = extracted.decompiledFunctions.find(
    (f) => f.name.toLowerCase() === q || f.entry.toLowerCase() === q || f.name.toLowerCase().includes(q)
  );
  if (!match) {
    throw new Error(
      `Function "${fnOrAddr}" not found in IDA headless extraction cache. Open target in IDA Live for arbitrary function decompilation.`
    );
  }
  return {
    backend: "ida-headless",
    target,
    functionName: match.name,
    address: match.entry,
    code: match.cCode,
    language: "c",
    isFallbackDisasm: false,
    durationMs: Date.now() - start,
  };
}

export async function idaDisassemble(
  target: string,
  addrOrFn: string,
  count = 80,
  opts: ReSessionOptions = {}
): Promise<ReDisasmResult> {
  const start = Date.now();
  const live = await pingIdaLive(opts);
  if (!live.connected) {
    throw new Error(
      "IDA Live is not running. Start IDA Pro with maa_ida_live.py or use Ghidra/Rizin backend for headless disassembly."
    );
  }
  const res = await callIdaLive<{
    address: string;
    functionName?: string;
    instructions: ReDisasmResult["instructions"];
    text: string;
  }>("disassemble", { target: addrOrFn, count }, opts);
  return {
    backend: "ida-live",
    target,
    address: res.address,
    functionName: res.functionName,
    instructions: res.instructions,
    text: res.text,
    durationMs: Date.now() - start,
  };
}

export async function idaGetXrefs(
  target: string,
  query: string,
  opts: ReSessionOptions = {}
): Promise<ReXrefsResult> {
  const start = Date.now();
  const live = await pingIdaLive(opts);
  if (live.connected) {
    const res = await callIdaLive<{
      address?: string;
      xrefs: ReXref[];
    }>("xrefs", { target: query }, opts);
    return {
      backend: "ida-live",
      target,
      query,
      address: res.address,
      xrefs: res.xrefs,
      durationMs: Date.now() - start,
    };
  }

  const extracted = await runIdaHeadlessExtract(target, opts);
  const q = query.trim().toLowerCase();
  const xrefs: ReXref[] = extracted.suspiciousApiXrefs
    .filter(
      (x) =>
        x.api.toLowerCase().includes(q) ||
        x.callSite.toLowerCase() === q ||
        (x.callerFunction?.toLowerCase().includes(q) ?? false)
    )
    .map((x) => ({
      direction: "to",
      fromAddress: x.callSite,
      toAddress: x.api,
      fromFunction: x.callerFunction ?? undefined,
      toFunction: x.api,
      type: "call",
    }));

  return {
    backend: "ida-headless",
    target,
    query,
    xrefs,
    durationMs: Date.now() - start,
  };
}

export async function idaReadBytes(
  target: string,
  address: string,
  size = 64,
  opts: ReSessionOptions = {}
): Promise<ReBytesResult> {
  const live = await pingIdaLive(opts);
  if (!live.connected) {
    throw new Error(
      "IDA Live is not running. Use Rizin/Ghidra or direct file-offset reading when IDA Live is offline."
    );
  }
  const res = await callIdaLive<{
    address: string;
    size: number;
    hex: string;
    ascii: string;
    bytes: number[];
    base64: string;
  }>("read_bytes", { address, size }, opts);
  return {
    backend: "ida-live",
    target,
    ...res,
  };
}

export async function idaAnnotate(
  target: string,
  address: string,
  annotateOpts: ReAnnotateOptions,
  opts: ReSessionOptions = {}
): Promise<ReAnnotateResult> {
  const live = await pingIdaLive(opts);
  if (!live.connected) {
    throw new Error("re_annotate requires IDA Pro Live (maa_ida_live.py) to be running.");
  }
  const res = await callIdaLive<{
    address: string;
    action: "rename" | "comment" | "both";
    success: boolean;
    newName?: string;
    comment?: string;
  }>(
    "annotate",
    {
      address,
      newName: annotateOpts.newName,
      comment: annotateOpts.comment,
      repeatable: annotateOpts.repeatable ?? false,
    },
    opts
  );
  return {
    backend: "ida-live",
    target,
    ...res,
  };
}
