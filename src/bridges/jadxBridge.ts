import { execFile, execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import {
  ReDecompileResult,
  ReFunctionInfo,
  ReListFunctionsOptions,
  ReListFunctionsResult,
  ReSessionOptions,
  ReXref,
  ReXrefsResult,
} from "../types/index.js";

const execFileAsync = promisify(execFile);
const DEFAULT_TIMEOUT_MS = 180_000;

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

export function findJadxExecutable(): string | undefined {
  const envPath = process.env.JADX_PATH?.trim();
  if (envPath && fs.existsSync(envPath)) {
    return envPath;
  }

  const binNames =
    process.platform === "win32" ? ["jadx.bat", "jadx.exe", "jadx"] : ["jadx"];

  const portableRoot = path.join(os.homedir(), ".maa", "engines", "jadx");
  const portable = findRecursiveBin(portableRoot, binNames, 4);
  if (portable) return portable;

  for (const name of binNames) {
    const onPath = whichCmd(name);
    if (onPath) return onPath;
  }

  return undefined;
}

async function computeFileSha256(filePath: string): Promise<string> {
  const buf = await fsp.readFile(filePath);
  return crypto.createHash("sha256").update(buf).digest("hex");
}

export async function ensureJadxDecompiled(
  target: string,
  opts: ReSessionOptions = {}
): Promise<string> {
  const absTarget = path.resolve(target);
  const sha256 = await computeFileSha256(absTarget);
  const outDir = path.join(os.homedir(), ".maa", "cache", sha256, "jadx");
  const marker = path.join(outDir, ".maa_jadx_done");

  if (fs.existsSync(marker)) {
    return outDir;
  }

  const jadxBin = findJadxExecutable();
  if (!jadxBin) {
    throw new Error("JADX not found. Install JADX or set JADX_PATH.");
  }

  await fsp.mkdir(outDir, { recursive: true });
  const args = ["-d", outDir, "--no-res", absTarget];

  try {
    if (process.platform === "win32" && /\.(bat|cmd)$/i.test(jadxBin)) {
      await execFileAsync("cmd.exe", ["/c", jadxBin, ...args], {
        timeout: opts.timeoutMs ?? DEFAULT_TIMEOUT_MS,
        maxBuffer: 16 * 1024 * 1024,
        windowsHide: true,
      });
    } else {
      await execFileAsync(jadxBin, args, {
        timeout: opts.timeoutMs ?? DEFAULT_TIMEOUT_MS,
        maxBuffer: 16 * 1024 * 1024,
        windowsHide: true,
      });
    }
  } catch (err) {
    // JADX sometimes exits non-zero when partial methods fail to decompile even though sources were written
    const sourcesDir = path.join(outDir, "sources");
    if (!fs.existsSync(sourcesDir)) {
      throw err;
    }
  }

  await fsp.writeFile(marker, new Date().toISOString(), "utf8");
  return outDir;
}

async function collectJavaFiles(dir: string, limit = 2000): Promise<string[]> {
  const results: string[] = [];
  async function walk(current: string): Promise<void> {
    if (results.length >= limit) return;
    let entries: fs.Dirent[];
    try {
      entries = await fsp.readdir(current, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (results.length >= limit) return;
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        await walk(full);
      } else if (entry.isFile() && entry.name.endsWith(".java")) {
        results.push(full);
      }
    }
  }
  await walk(dir);
  return results;
}

export async function jadxListFunctions(
  target: string,
  opts: ReListFunctionsOptions & ReSessionOptions = {}
): Promise<ReListFunctionsResult> {
  const start = Date.now();
  const outDir = await ensureJadxDecompiled(target, opts);
  const sourcesDir = fs.existsSync(path.join(outDir, "sources"))
    ? path.join(outDir, "sources")
    : outDir;
  const javaFiles = await collectJavaFiles(sourcesDir, 1000);

  const flt = (opts.filter ?? "").trim().toLowerCase();
  const fns: ReFunctionInfo[] = [];

  for (const file of javaFiles) {
    const rel = path.relative(sourcesDir, file).replace(/\\/g, "/");
    const className = rel.replace(/\.java$/, "").replace(/\//g, ".");
    if (flt && !className.toLowerCase().includes(flt)) continue;
    const stat = await fsp.stat(file).catch(() => null);
    fns.push({
      address: rel,
      name: className,
      size: stat?.size ?? 0,
      decompilable: true,
    });
  }

  const offset = Math.max(0, opts.offset ?? 0);
  const limit = Math.max(1, opts.limit ?? 200);
  return {
    backend: "jadx",
    target,
    total: fns.length,
    offset,
    limit,
    functions: fns.slice(offset, offset + limit),
    durationMs: Date.now() - start,
  };
}

export async function jadxDecompile(
  target: string,
  classOrPath: string,
  opts: ReSessionOptions = {}
): Promise<ReDecompileResult> {
  const start = Date.now();
  const outDir = await ensureJadxDecompiled(target, opts);
  const sourcesDir = fs.existsSync(path.join(outDir, "sources"))
    ? path.join(outDir, "sources")
    : outDir;
  const javaFiles = await collectJavaFiles(sourcesDir, 2000);

  const q = classOrPath.trim().toLowerCase().replace(/\./g, "/");
  const match =
    javaFiles.find((f) => path.relative(sourcesDir, f).replace(/\\/g, "/").toLowerCase() === `${q}.java`) ??
    javaFiles.find((f) => path.relative(sourcesDir, f).replace(/\\/g, "/").toLowerCase().includes(q));

  if (!match) {
    throw new Error(`Class or Java file matching "${classOrPath}" not found in JADX output.`);
  }

  const rel = path.relative(sourcesDir, match).replace(/\\/g, "/");
  const className = rel.replace(/\.java$/, "").replace(/\//g, ".");
  const code = await fsp.readFile(match, "utf8");

  return {
    backend: "jadx",
    target,
    functionName: className,
    address: rel,
    code,
    language: "java",
    isFallbackDisasm: false,
    durationMs: Date.now() - start,
  };
}

export async function jadxGetXrefs(
  target: string,
  query: string,
  opts: ReSessionOptions = {}
): Promise<ReXrefsResult> {
  const start = Date.now();
  const outDir = await ensureJadxDecompiled(target, opts);
  const sourcesDir = fs.existsSync(path.join(outDir, "sources"))
    ? path.join(outDir, "sources")
    : outDir;
  const javaFiles = await collectJavaFiles(sourcesDir, 1500);

  const q = query.trim().toLowerCase();
  const xrefs: ReXref[] = [];

  for (const file of javaFiles) {
    if (xrefs.length >= 100) break;
    const content = await fsp.readFile(file, "utf8").catch(() => "");
    if (!content.toLowerCase().includes(q)) continue;
    const rel = path.relative(sourcesDir, file).replace(/\\/g, "/");
    const className = rel.replace(/\.java$/, "").replace(/\//g, ".");
    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      if (lines[i].toLowerCase().includes(q)) {
        xrefs.push({
          direction: "to",
          fromAddress: `${rel}:${i + 1}`,
          toAddress: query,
          fromFunction: className,
          type: "java_reference",
          context: lines[i].trim().slice(0, 160),
        });
        if (xrefs.length >= 100) break;
      }
    }
  }

  return {
    backend: "jadx",
    target,
    query,
    xrefs,
    durationMs: Date.now() - start,
  };
}
