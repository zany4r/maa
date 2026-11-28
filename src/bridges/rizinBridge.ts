import { execFile, execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import {
  ReBytesResult,
  ReDecompileResult,
  ReDisasmInstruction,
  ReDisasmResult,
  ReFunctionInfo,
  ReListFunctionsOptions,
  ReListFunctionsResult,
  ReSessionOptions,
  ReXref,
  ReXrefsResult,
} from "../types/index.js";

const execFileAsync = promisify(execFile);
const DEFAULT_TIMEOUT_MS = 60_000;
const MAX_BUFFER_BYTES = 16 * 1024 * 1024;

function whichCmd(cmd: string): string | undefined {
  try {
    const checker = process.platform === "win32" ? "where.exe" : "which";
    const out = execFileSync(checker, [cmd], {
      encoding: "utf8",
      timeout: 3000,
      stdio: ["ignore", "pipe", "ignore"],
    });
    return out
      .split(/\r?\n/)
      .map((s) => s.trim())
      .find(Boolean);
  } catch {
    return undefined;
  }
}

function findRecursiveBin(rootDir: string, binNames: string[], maxDepth = 4): string | undefined {
  if (!fs.existsSync(rootDir) || maxDepth < 0) return undefined;
  try {
    const entries = fs.readdirSync(rootDir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isFile() && binNames.includes(entry.name)) {
        return path.join(rootDir, entry.name);
      }
    }
    for (const entry of entries) {
      if (entry.isDirectory()) {
        const found = findRecursiveBin(path.join(rootDir, entry.name), binNames, maxDepth - 1);
        if (found) return found;
      }
    }
  } catch {
    // ignore permission errors
  }
  return undefined;
}

export function findRizinExecutable(): string | undefined {
  const envPath = process.env.RIZIN_PATH?.trim();
  if (envPath && fs.existsSync(envPath)) {
    return envPath;
  }

  const binNames = process.platform === "win32" ? ["rizin.exe"] : ["rizin"];
  const portableRoot = path.join(os.homedir(), ".maa", "engines", "rizin");
  const portable = findRecursiveBin(portableRoot, binNames, 4);
  if (portable) return portable;

  for (const name of binNames) {
    const onPath = whichCmd(name);
    if (onPath) return onPath;
  }
  return undefined;
}

/**
 * Sanitizes a symbol or address before embedding in a Rizin `-c` command string
 * to prevent Rizin command-chaining injection (`;`, pipes, redirects, newlines).
 */
export function sanitizeRizinTarget(input: string): string {
  const trimmed = input.trim();
  if (!trimmed) {
    throw new Error("Empty Rizin target address or symbol.");
  }
  if (!/^[a-zA-Z0-9_.:@+-]+$/.test(trimmed)) {
    throw new Error(`Invalid characters in Rizin target: "${trimmed}"`);
  }
  return trimmed;
}

function formatHexAddress(val: unknown): string {
  if (typeof val === "number" && Number.isFinite(val)) {
    return `0x${val.toString(16)}`;
  }
  if (typeof val === "string") {
    const t = val.trim();
    if (t.startsWith("0x") || t.startsWith("0X")) return t.toLowerCase();
    const num = Number(t);
    if (Number.isFinite(num)) return `0x${num.toString(16)}`;
    return t;
  }
  return "0x0";
}

function parseJsonSafe<T>(raw: string): T | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    return JSON.parse(trimmed) as T;
  } catch {
    // Try extracting last JSON array/object line
    const lines = trimmed.split(/\r?\n/).reverse();
    for (const line of lines) {
      const l = line.trim();
      if (l.startsWith("[") || l.startsWith("{")) {
        try {
          return JSON.parse(l) as T;
        } catch {
          // continue
        }
      }
    }
    return null;
  }
}

export function parseRizinFunctionsJson(raw: string): ReFunctionInfo[] {
  const arr = parseJsonSafe<Array<Record<string, unknown>>>(raw);
  if (!Array.isArray(arr)) return [];
  return arr.map((item) => ({
    address: formatHexAddress(item.offset ?? item.addr ?? 0),
    name: typeof item.name === "string" ? item.name : `fcn_${formatHexAddress(item.offset ?? 0)}`,
    size: typeof item.size === "number" ? item.size : Number(item.realsz ?? 0) || 0,
    callingConvention: typeof item.cc === "string" ? item.cc : undefined,
    decompilable: true,
  }));
}

export function parseRizinDisasmJson(raw: string): ReDisasmInstruction[] {
  const parsed = parseJsonSafe<Record<string, unknown> | Array<Record<string, unknown>>>(raw);
  const ops: Array<Record<string, unknown>> = Array.isArray(parsed)
    ? parsed
    : parsed && Array.isArray((parsed as { ops?: unknown }).ops)
      ? ((parsed as { ops: Array<Record<string, unknown>> }).ops)
      : [];

  return ops.map((op) => {
    const disasm = typeof op.disasm === "string" ? op.disasm : typeof op.opcode === "string" ? op.opcode : "";
    const parts = disasm.trim().split(/\s+/);
    const mnemonic = parts[0] ?? "";
    const operands = parts.slice(1).join(" ");
    return {
      address: formatHexAddress(op.offset ?? op.addr ?? 0),
      bytes: typeof op.bytes === "string" ? op.bytes : undefined,
      mnemonic,
      operands,
      opstr: disasm,
      comment: typeof op.comment === "string" ? op.comment : undefined,
    };
  });
}

export function parseRizinXrefsJson(
  raw: string,
  direction: "to" | "from"
): ReXref[] {
  const arr = parseJsonSafe<Array<Record<string, unknown>>>(raw);
  if (!Array.isArray(arr)) return [];
  return arr.map((x) => ({
    direction,
    fromAddress: formatHexAddress(x.from ?? x.addr ?? 0),
    toAddress: formatHexAddress(x.to ?? x.addr ?? 0),
    fromFunction: typeof x.fcn_name === "string" ? x.fcn_name : undefined,
    type: typeof x.type === "string" ? x.type : undefined,
    context: typeof x.opcode === "string" ? x.opcode : undefined,
  }));
}

export function parseRizinBytesJson(raw: string, address: string): Omit<ReBytesResult, "backend" | "target"> {
  const arr = parseJsonSafe<number[]>(raw);
  const bytes = Array.isArray(arr) ? arr.map((n) => Number(n) & 0xff) : [];
  const buf = Buffer.from(bytes);
  const ascii = bytes.map((b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : ".")).join("");
  return {
    address,
    size: bytes.length,
    hex: buf.toString("hex"),
    ascii,
    bytes,
    base64: buf.toString("base64"),
  };
}

async function execRizinCmd(
  target: string,
  rizinCmd: string,
  opts: ReSessionOptions = {}
): Promise<string> {
  const rizinBin = findRizinExecutable();
  if (!rizinBin) {
    throw new Error(
      "Rizin not found. Run `maa setup --install-decompiler` or set RIZIN_PATH."
    );
  }
  const absTarget = path.resolve(target);
  const { stdout } = await execFileAsync(
    rizinBin,
    ["-q", "-c", rizinCmd, absTarget],
    {
      timeout: opts.timeoutMs ?? DEFAULT_TIMEOUT_MS,
      maxBuffer: MAX_BUFFER_BYTES,
      windowsHide: true,
    }
  );
  return stdout ?? "";
}

export async function rizinListFunctions(
  target: string,
  opts: ReListFunctionsOptions & ReSessionOptions = {}
): Promise<ReListFunctionsResult> {
  const start = Date.now();
  const stdout = await execRizinCmd(target, "aaa;aflj", opts);
  const allFns = parseRizinFunctionsJson(stdout);
  const flt = (opts.filter ?? "").trim().toLowerCase();
  const filtered = flt
    ? allFns.filter(
        (f) => f.name.toLowerCase().includes(flt) || f.address.toLowerCase().includes(flt)
      )
    : allFns;
  const offset = Math.max(0, opts.offset ?? 0);
  const limit = Math.max(1, opts.limit ?? 200);
  return {
    backend: "rizin",
    target,
    total: filtered.length,
    offset,
    limit,
    functions: filtered.slice(offset, offset + limit),
    durationMs: Date.now() - start,
  };
}

export async function rizinDecompile(
  target: string,
  fnOrAddr: string,
  opts: ReSessionOptions = {}
): Promise<ReDecompileResult> {
  const start = Date.now();
  const safeTarget = sanitizeRizinTarget(fnOrAddr);

  let code = "";
  let isFallback = false;
  let warning: string | undefined;

  try {
    const pdgOut = await execRizinCmd(target, `aaa;s ${safeTarget};pdg`, opts);
    if (pdgOut.trim() && !/Cannot find function|Unknown command|rz-ghidra/i.test(pdgOut)) {
      code = pdgOut.trim();
    }
  } catch {
    // Fall back to disassembly below
  }

  const disasmOut = await execRizinCmd(target, `aaa;s ${safeTarget};pdf`, opts).catch(() => "");
  if (!code) {
    isFallback = true;
    code = disasmOut.trim() || "(no disassembly output)";
    warning = "rz-ghidra (pdg) unavailable or failed; returning Rizin disassembly (pdf).";
  }

  return {
    backend: "rizin",
    target,
    functionName: safeTarget,
    address: safeTarget.startsWith("0x") ? safeTarget : safeTarget,
    code,
    language: isFallback ? "asm" : "c",
    isFallbackDisasm: isFallback,
    disassembly: disasmOut.trim() || undefined,
    warning,
    durationMs: Date.now() - start,
  };
}

export async function rizinDisassemble(
  target: string,
  addrOrFn: string,
  count = 80,
  opts: ReSessionOptions = {}
): Promise<ReDisasmResult> {
  const start = Date.now();
  const safeTarget = sanitizeRizinTarget(addrOrFn);
  const safeCount = Math.max(1, Math.min(Math.floor(count), 1000));
  const stdout = await execRizinCmd(target, `aaa;s ${safeTarget};pdj ${safeCount}`, opts);
  const instructions = parseRizinDisasmJson(stdout);
  const text = instructions
    .map((ins) => `${ins.address}: ${ins.opstr || `${ins.mnemonic} ${ins.operands}`.trim()}`)
    .join("\n");

  return {
    backend: "rizin",
    target,
    address: instructions[0]?.address ?? safeTarget,
    instructions,
    text,
    durationMs: Date.now() - start,
  };
}

export async function rizinGetXrefs(
  target: string,
  query: string,
  opts: ReSessionOptions = {}
): Promise<ReXrefsResult> {
  const start = Date.now();
  const safeTarget = sanitizeRizinTarget(query);
  const [toOut, fromOut] = await Promise.all([
    execRizinCmd(target, `aaa;axtj @ ${safeTarget}`, opts).catch(() => "[]"),
    execRizinCmd(target, `aaa;axfj @ ${safeTarget}`, opts).catch(() => "[]"),
  ]);

  const xrefs: ReXref[] = [
    ...parseRizinXrefsJson(toOut, "to"),
    ...parseRizinXrefsJson(fromOut, "from"),
  ];

  return {
    backend: "rizin",
    target,
    query,
    address: safeTarget.startsWith("0x") ? safeTarget : undefined,
    xrefs,
    durationMs: Date.now() - start,
  };
}

export async function rizinReadBytes(
  target: string,
  address: string,
  size = 64,
  opts: ReSessionOptions = {}
): Promise<ReBytesResult> {
  const safeAddr = sanitizeRizinTarget(address);
  const safeSize = Math.max(1, Math.min(Math.floor(size), 65536));
  const stdout = await execRizinCmd(target, `s ${safeAddr};pxj ${safeSize}`, opts);
  const parsed = parseRizinBytesJson(stdout, safeAddr);
  return {
    backend: "rizin",
    target,
    ...parsed,
  };
}

export async function rizinInfoBundle(
  target: string,
  opts: ReSessionOptions = {}
): Promise<{
  imports: Array<{ name: string; libname?: string; plt?: number }>;
  exports: Array<{ name: string; vaddr?: number }>;
  strings: Array<{ string: string; vaddr?: number; paddr?: number; type?: string }>;
  sections: Array<{ name: string; vaddr?: number; vsize?: number; paddr?: number; size?: number; perm?: string }>;
}> {
  const stdout = await execRizinCmd(target, "iij;echo ---MAA_SPLIT---;iEj;echo ---MAA_SPLIT---;izj;echo ---MAA_SPLIT---;iSj", opts);
  const parts = stdout.split("---MAA_SPLIT---");
  return {
    imports: parseJsonSafe<Array<{ name: string; libname?: string; plt?: number }>>(parts[0] ?? "") ?? [],
    exports: parseJsonSafe<Array<{ name: string; vaddr?: number }>>(parts[1] ?? "") ?? [],
    strings: parseJsonSafe<Array<{ string: string; vaddr?: number; paddr?: number; type?: string }>>(parts[2] ?? "") ?? [],
    sections: parseJsonSafe<Array<{ name: string; vaddr?: number; vsize?: number; paddr?: number; size?: number; perm?: string }>>(parts[3] ?? "") ?? [],
  };
}
