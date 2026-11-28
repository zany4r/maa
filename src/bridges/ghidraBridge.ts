import { execFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import {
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
import { getGhidraHeadlessPath } from "./engineManager.js";

const execFileAsync = promisify(execFile);
const DEFAULT_TIMEOUT_MS = 180_000;
const PROJECT_NAME = "maa_project";

export function getGhidraCacheDir(sha256: string): string {
  return path.join(os.homedir(), ".maa", "cache", sha256, "ghidra");
}

export function isGhidraProjectCached(sha256: string): boolean {
  const dir = getGhidraCacheDir(sha256);
  return fs.existsSync(path.join(dir, `${PROJECT_NAME}.gpr`));
}

function getGhidraScriptDir(): string {
  const thisDir = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(thisDir, "../../bridge/ghidra");
}

async function computeFileSha256(filePath: string): Promise<string> {
  const buf = await fsp.readFile(filePath);
  return crypto.createHash("sha256").update(buf).digest("hex");
}

export function buildGhidraHeadlessArgs(opts: {
  projectDir: string;
  targetPath: string;
  programName: string;
  cached: boolean;
  scriptDir: string;
  outJsonPath: string;
}): string[] {
  const baseArgs = opts.cached
    ? [
        opts.projectDir,
        PROJECT_NAME,
        "-process",
        opts.programName,
        "-noanalysis",
      ]
    : [
        opts.projectDir,
        PROJECT_NAME,
        "-import",
        opts.targetPath,
        "-overwrite",
      ];

  return [
    ...baseArgs,
    "-scriptPath",
    opts.scriptDir,
    "-postScript",
    "MaaGhidraAnalyzer.java",
    opts.outJsonPath,
  ];
}

async function runGhidraAction<T>(
  target: string,
  action: "list_functions" | "decompile" | "disassemble" | "xrefs" | "read_bytes",
  envParams: Record<string, string>,
  opts: ReSessionOptions = {}
): Promise<T> {
  const headlessPath = getGhidraHeadlessPath();
  if (!headlessPath) {
    throw new Error(
      "Ghidra analyzeHeadless not found. Install Ghidra or set GHIDRA_INSTALL_DIR."
    );
  }

  const absTarget = path.resolve(target);
  const sha256 = await computeFileSha256(absTarget);
  const projectDir = getGhidraCacheDir(sha256);
  await fsp.mkdir(projectDir, { recursive: true });

  const cached = isGhidraProjectCached(sha256);
  const outJsonPath = path.join(
    projectDir,
    `query_${action}_${Date.now()}_${process.pid}.json`
  );
  const scriptDir = getGhidraScriptDir();
  const programName = path.basename(absTarget);

  const args = buildGhidraHeadlessArgs({
    projectDir,
    targetPath: absTarget,
    programName,
    cached,
    scriptDir,
    outJsonPath,
  });

  const env: NodeJS.ProcessEnv = {
    ...process.env,
    MAA_GHIDRA_ACTION: action,
    ...envParams,
  };

  try {
    if (process.platform === "win32") {
      await execFileAsync("cmd.exe", ["/c", headlessPath, ...args], {
        timeout: opts.timeoutMs ?? DEFAULT_TIMEOUT_MS,
        maxBuffer: 16 * 1024 * 1024,
        windowsHide: true,
        env,
      });
    } else {
      await execFileAsync(headlessPath, args, {
        timeout: opts.timeoutMs ?? DEFAULT_TIMEOUT_MS,
        maxBuffer: 16 * 1024 * 1024,
        env,
      });
    }

    const raw = await fsp.readFile(outJsonPath, "utf8");
    return JSON.parse(raw) as T;
  } finally {
    await fsp.rm(outJsonPath, { force: true }).catch(() => undefined);
  }
}

export async function ghidraListFunctions(
  target: string,
  opts: ReListFunctionsOptions & ReSessionOptions = {}
): Promise<ReListFunctionsResult> {
  const start = Date.now();
  const res = await runGhidraAction<{
    total: number;
    offset: number;
    limit: number;
    functions: ReFunctionInfo[];
  }>(
    target,
    "list_functions",
    {
      MAA_GHIDRA_FILTER: opts.filter ?? "",
      MAA_GHIDRA_LIMIT: String(opts.limit ?? 200),
      MAA_GHIDRA_OFFSET: String(opts.offset ?? 0),
    },
    opts
  );

  return {
    backend: "ghidra",
    target,
    total: res.total,
    offset: res.offset,
    limit: res.limit,
    functions: res.functions,
    durationMs: Date.now() - start,
  };
}

export async function ghidraDecompile(
  target: string,
  fnOrAddr: string,
  opts: ReSessionOptions = {}
): Promise<ReDecompileResult> {
  const start = Date.now();
  const res = await runGhidraAction<{
    functionName: string;
    address: string;
    language: "c" | "asm";
    isFallbackDisasm: boolean;
    code: string;
    disassembly?: string;
  }>(
    target,
    "decompile",
    { MAA_GHIDRA_TARGET: fnOrAddr },
    opts
  );

  return {
    backend: "ghidra",
    target,
    functionName: res.functionName,
    address: res.address,
    code: res.code,
    language: res.language,
    isFallbackDisasm: res.isFallbackDisasm,
    disassembly: res.disassembly,
    durationMs: Date.now() - start,
  };
}

export async function ghidraDisassemble(
  target: string,
  addrOrFn: string,
  count = 80,
  opts: ReSessionOptions = {}
): Promise<ReDisasmResult> {
  const start = Date.now();
  const res = await runGhidraAction<{
    address: string;
    functionName?: string;
    instructions: ReDisasmResult["instructions"];
    text: string;
  }>(
    target,
    "disassemble",
    {
      MAA_GHIDRA_TARGET: addrOrFn,
      MAA_GHIDRA_COUNT: String(count),
    },
    opts
  );

  return {
    backend: "ghidra",
    target,
    address: res.address,
    functionName: res.functionName,
    instructions: res.instructions,
    text: res.text,
    durationMs: Date.now() - start,
  };
}

export async function ghidraGetXrefs(
  target: string,
  query: string,
  opts: ReSessionOptions = {}
): Promise<ReXrefsResult> {
  const start = Date.now();
  const res = await runGhidraAction<{
    address?: string;
    xrefs: ReXref[];
  }>(
    target,
    "xrefs",
    { MAA_GHIDRA_TARGET: query },
    opts
  );

  return {
    backend: "ghidra",
    target,
    query,
    address: res.address,
    xrefs: res.xrefs,
    durationMs: Date.now() - start,
  };
}

export async function ghidraReadBytes(
  target: string,
  address: string,
  size = 64,
  opts: ReSessionOptions = {}
): Promise<ReBytesResult> {
  const res = await runGhidraAction<{
    address: string;
    size: number;
    hex: string;
    ascii: string;
    bytes: number[];
    base64: string;
  }>(
    target,
    "read_bytes",
    {
      MAA_GHIDRA_TARGET: address,
      MAA_GHIDRA_SIZE: String(size),
    },
    opts
  );

  return {
    backend: "ghidra",
    target,
    ...res,
  };
}
