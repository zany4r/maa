import fsp from "node:fs/promises";
import path from "node:path";
import {
  EnginesDiscoveryResult,
  ReAnnotateOptions,
  ReAnnotateResult,
  ReBackendId,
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
import { discoverReBackends } from "./engineManager.js";
import {
  ghidraDecompile,
  ghidraDisassemble,
  ghidraGetXrefs,
  ghidraListFunctions,
  ghidraReadBytes,
} from "./ghidraBridge.js";
import {
  idaAnnotate,
  idaDecompile,
  idaDisassemble,
  idaGetXrefs,
  idaListFunctions,
  idaReadBytes,
} from "./idaBridge.js";
import {
  jadxDecompile,
  jadxGetXrefs,
  jadxListFunctions,
} from "./jadxBridge.js";
import {
  decompileWithRea,
  listProceduresWithRea,
  xrefsWithRea,
} from "./reaBridge.js";
import {
  rizinDecompile,
  rizinDisassemble,
  rizinGetXrefs,
  rizinListFunctions,
  rizinReadBytes,
} from "./rizinBridge.js";

export const RE_BACKEND_PRIORITY: readonly ReBackendId[] = [
  "ida-live",
  "ida-headless",
  "ghidra",
  "rizin",
  "rea",
  "jadx",
];

const JAVA_ARCHIVE_EXTS = new Set([".apk", ".jar", ".dex", ".aar", ".class"]);

export function isJavaTarget(targetPath: string): boolean {
  return JAVA_ARCHIVE_EXTS.has(path.extname(targetPath).toLowerCase());
}

export async function selectReBackend(
  targetPath: string,
  preferred?: ReBackendId,
  discovery?: EnginesDiscoveryResult,
  opts: ReSessionOptions = {}
): Promise<{ backend: ReBackendId; discovery: EnginesDiscoveryResult }> {
  const disc = discovery ?? (await discoverReBackends(opts));

  if (preferred) {
    const found = disc.backends.find((b) => b.id === preferred);
    if (!found || !found.ready) {
      throw new Error(
        `Requested RE backend "${preferred}" is not ready. Available: ${disc.availableBackends.join(", ") || "none"}.`
      );
    }
    return { backend: preferred, discovery: disc };
  }

  if (isJavaTarget(targetPath) && disc.availableBackends.includes("jadx")) {
    return { backend: "jadx", discovery: disc };
  }

  for (const id of RE_BACKEND_PRIORITY) {
    if (disc.availableBackends.includes(id)) {
      return { backend: id, discovery: disc };
    }
  }

  throw new Error(
    "No interactive RE backend is ready (checked: ida-live, ida-headless, ghidra, rizin, rea, jadx). Run `maa setup --install-decompiler` or `maa setup --ida-plugin`."
  );
}

function parseAddressOrOffset(input: string): number {
  const t = input.trim();
  if (t.toLowerCase().startsWith("0x")) {
    return Number.parseInt(t.slice(2), 16);
  }
  if (/^[0-9a-fA-F]+$/.test(t) && /[a-fA-F]/.test(t)) {
    return Number.parseInt(t, 16);
  }
  return Number.parseInt(t, 10);
}

async function readFileBytesDirect(
  target: string,
  addressOrOffset: string,
  size: number,
  backend: ReBackendId
): Promise<ReBytesResult> {
  const offset = parseAddressOrOffset(addressOrOffset);
  if (!Number.isFinite(offset) || offset < 0) {
    throw new Error(`Invalid file offset or address: "${addressOrOffset}"`);
  }
  const capped = Math.max(1, Math.min(Math.floor(size), 65536));
  const fh = await fsp.open(path.resolve(target), "r");
  try {
    const buf = Buffer.alloc(capped);
    const { bytesRead } = await fh.read(buf, 0, capped, offset);
    const slice = buf.subarray(0, bytesRead);
    const bytes = Array.from(slice);
    const ascii = bytes
      .map((b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : "."))
      .join("");
    return {
      backend,
      target,
      address: `0x${offset.toString(16)}`,
      offset,
      size: bytesRead,
      hex: slice.toString("hex"),
      ascii,
      bytes,
      base64: slice.toString("base64"),
    };
  } finally {
    await fh.close();
  }
}

export class ReSession {
  public readonly target: string;
  private readonly options: ReSessionOptions;
  private activeBackend: ReBackendId | null = null;
  private cachedDiscovery: EnginesDiscoveryResult | null = null;

  constructor(target: string, options: ReSessionOptions = {}) {
    this.target = path.resolve(target);
    this.options = options;
    if (options.backend) {
      this.activeBackend = options.backend;
    }
  }

  static async open(
    target: string,
    options: ReSessionOptions = {}
  ): Promise<ReSession> {
    const session = new ReSession(target, options);
    await session.resolveBackend(options.backend);
    return session;
  }

  async resolveBackend(override?: ReBackendId): Promise<ReBackendId> {
    const preferred = override ?? this.options.backend ?? this.activeBackend ?? undefined;
    const { backend, discovery } = await selectReBackend(
      this.target,
      preferred,
      this.cachedDiscovery ?? undefined,
      this.options
    );
    this.cachedDiscovery = discovery;
    this.activeBackend = backend;
    return backend;
  }

  getActiveBackend(): ReBackendId | null {
    return this.activeBackend;
  }

  async listFunctions(
    opts: ReListFunctionsOptions = {}
  ): Promise<ReListFunctionsResult> {
    const backend = await this.resolveBackend(opts.backend);
    switch (backend) {
      case "ida-live":
      case "ida-headless":
        return idaListFunctions(this.target, { ...this.options, ...opts });
      case "ghidra":
        return ghidraListFunctions(this.target, { ...this.options, ...opts });
      case "rizin":
        return rizinListFunctions(this.target, { ...this.options, ...opts });
      case "jadx":
        return jadxListFunctions(this.target, { ...this.options, ...opts });
      case "rea": {
        const start = Date.now();
        const res = await listProceduresWithRea(this.target, {
          timeoutMs: this.options.timeoutMs,
        });
        if (!res.available || !res.evidence) {
          throw new Error(res.error ?? "REA list-procedures failed.");
        }
        const rawProcs =
          (res.evidence.normalized_result.procedures as Array<Record<string, unknown>>) ?? [];
        const flt = (opts.filter ?? "").trim().toLowerCase();
        const fns: ReFunctionInfo[] = rawProcs
          .map((p) => ({
            address: String(p.address ?? p.entry ?? "0x0"),
            name: String(p.name ?? p.symbol ?? "unknown"),
            size: Number(p.size ?? 0) || 0,
            decompilable: true,
          }))
          .filter(
            (f) =>
              !flt ||
              f.name.toLowerCase().includes(flt) ||
              f.address.toLowerCase().includes(flt)
          );
        const offset = Math.max(0, opts.offset ?? 0);
        const limit = Math.max(1, opts.limit ?? 200);
        return {
          backend: "rea",
          target: this.target,
          total: fns.length,
          offset,
          limit,
          functions: fns.slice(offset, offset + limit),
          durationMs: Date.now() - start,
        };
      }
    }
  }

  async decompile(
    fnOrAddr: string,
    opts: ReSessionOptions = {}
  ): Promise<ReDecompileResult> {
    const backend = await this.resolveBackend(opts.backend);
    const merged = { ...this.options, ...opts };
    switch (backend) {
      case "ida-live":
      case "ida-headless":
        return idaDecompile(this.target, fnOrAddr, merged);
      case "ghidra":
        return ghidraDecompile(this.target, fnOrAddr, merged);
      case "rizin":
        return rizinDecompile(this.target, fnOrAddr, merged);
      case "jadx":
        return jadxDecompile(this.target, fnOrAddr, merged);
      case "rea": {
        const start = Date.now();
        const res = await decompileWithRea(this.target, fnOrAddr, {
          timeoutMs: merged.timeoutMs,
        });
        if (!res.available || !res.evidence) {
          throw new Error(res.error ?? "REA decompile failed.");
        }
        const nr = res.evidence.normalized_result;
        const code = String(nr.pseudocode ?? nr.code ?? nr.cCode ?? "");
        return {
          backend: "rea",
          target: this.target,
          functionName: String(nr.name ?? fnOrAddr),
          address: String(nr.address ?? nr.entry ?? fnOrAddr),
          code,
          language: "c",
          isFallbackDisasm: false,
          durationMs: Date.now() - start,
        };
      }
    }
  }

  async disassemble(
    addrOrFn: string,
    count = 80,
    opts: ReSessionOptions = {}
  ): Promise<ReDisasmResult> {
    const backend = await this.resolveBackend(opts.backend);
    const merged = { ...this.options, ...opts };
    switch (backend) {
      case "ida-live":
        return idaDisassemble(this.target, addrOrFn, count, merged);
      case "ghidra":
        return ghidraDisassemble(this.target, addrOrFn, count, merged);
      case "rizin":
        return rizinDisassemble(this.target, addrOrFn, count, merged);
      case "ida-headless":
      case "rea":
      case "jadx":
        throw new Error(
          `Disassembly is not supported directly by "${backend}". Use "ida-live", "ghidra", or "rizin".`
        );
    }
  }

  async getXrefs(
    query: string,
    opts: ReSessionOptions = {}
  ): Promise<ReXrefsResult> {
    const backend = await this.resolveBackend(opts.backend);
    const merged = { ...this.options, ...opts };
    switch (backend) {
      case "ida-live":
      case "ida-headless":
        return idaGetXrefs(this.target, query, merged);
      case "ghidra":
        return ghidraGetXrefs(this.target, query, merged);
      case "rizin":
        return rizinGetXrefs(this.target, query, merged);
      case "jadx":
        return jadxGetXrefs(this.target, query, merged);
      case "rea": {
        const start = Date.now();
        const res = await xrefsWithRea(this.target, query, {
          timeoutMs: merged.timeoutMs,
        });
        if (!res.available || !res.evidence) {
          throw new Error(res.error ?? "REA xrefs failed.");
        }
        const rawXrefs =
          (res.evidence.normalized_result.xrefs as Array<Record<string, unknown>>) ?? [];
        const xrefs: ReXref[] = rawXrefs.map((x) => ({
          direction: x.direction === "from" ? "from" : "to",
          fromAddress: String(x.from ?? x.fromAddress ?? "0x0"),
          toAddress: String(x.to ?? x.toAddress ?? query),
          fromFunction: typeof x.fromFunction === "string" ? x.fromFunction : undefined,
          toFunction: typeof x.toFunction === "string" ? x.toFunction : undefined,
          type: typeof x.type === "string" ? x.type : undefined,
        }));
        return {
          backend: "rea",
          target: this.target,
          query,
          xrefs,
          durationMs: Date.now() - start,
        };
      }
    }
  }

  async readBytes(
    addressOrOffset: string,
    size = 64,
    opts: ReSessionOptions = {}
  ): Promise<ReBytesResult> {
    const backend = await this.resolveBackend(opts.backend);
    const merged = { ...this.options, ...opts };
    switch (backend) {
      case "ida-live":
        return idaReadBytes(this.target, addressOrOffset, size, merged);
      case "ghidra":
        return ghidraReadBytes(this.target, addressOrOffset, size, merged);
      case "rizin":
        return rizinReadBytes(this.target, addressOrOffset, size, merged);
      case "ida-headless":
      case "rea":
      case "jadx":
        return readFileBytesDirect(this.target, addressOrOffset, size, backend);
    }
  }

  async annotate(
    address: string,
    annotateOpts: ReAnnotateOptions,
    opts: ReSessionOptions = {}
  ): Promise<ReAnnotateResult> {
    return idaAnnotate(this.target, address, annotateOpts, {
      ...this.options,
      ...opts,
    });
  }
}
