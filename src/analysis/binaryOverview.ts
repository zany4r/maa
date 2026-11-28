import fsp from "node:fs/promises";
import path from "node:path";
import { discoverReBackends } from "../bridges/engineManager.js";
import { isJavaTarget } from "../bridges/reSession.js";
import { parseElfMacho } from "../engines/static/elfMachoParser.js";
import { isPeBuffer, parsePe } from "../engines/static/peParser.js";
import { analyzeStringsAndEntropy } from "../engines/static/stringsAndEntropy.js";
import { hashBuffer } from "../evidence/ledger.js";
import type {
  ReBackendId,
  ReOverviewExport,
  ReOverviewImport,
  ReOverviewResult,
  ReOverviewSection,
  ReOverviewString,
  SampleFormat,
} from "../types/index.js";

export function detectSampleFormat(buffer: Uint8Array, filePath?: string): SampleFormat {
  if (isPeBuffer(buffer)) {
    const pe = parsePe(buffer);
    return pe.is64Bit ? "pe32+" : "pe32";
  }

  if (
    buffer.length >= 4 &&
    buffer[0] === 0x7f &&
    buffer[1] === 0x45 &&
    buffer[2] === 0x4c &&
    buffer[3] === 0x46
  ) {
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
  if (
    buffer.length >= 4 &&
    buffer[0] === 0x50 &&
    buffer[1] === 0x4b &&
    (buffer[2] === 0x03 || buffer[2] === 0x05)
  ) {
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

export interface BinaryOverviewOptions {
  maxStrings?: number;
  stringFilter?: string;
  skipBackendDiscovery?: boolean;
}

/**
 * Build a strictly factual navigation overview of a binary or artifact
 * (entry points, TLS callbacks, sections, imports, exports, indexed strings).
 * Never emits heuristic malware verdicts or threat scores.
 */
export async function buildBinaryOverview(
  filePath: string,
  options: BinaryOverviewOptions = {}
): Promise<ReOverviewResult> {
  const absPath = path.resolve(filePath);
  const buffer = await fsp.readFile(absPath);
  const fileName = path.basename(absPath);
  const format = detectSampleFormat(buffer, absPath);
  const hashes = hashBuffer(buffer);

  let architecture = "unknown";
  let bitness = 0;
  let imageBase: string | undefined;
  const entryPoints: string[] = [];
  const tlsCallbacks: string[] = [];
  const sections: ReOverviewSection[] = [];
  const imports: ReOverviewImport[] = [];
  const exports: ReOverviewExport[] = [];
  const notes: string[] = [];

  if (format === "pe32" || format === "pe32+") {
    const pe = parsePe(buffer);
    architecture = pe.architecture;
    bitness = pe.is64Bit ? 64 : 32;
    imageBase = pe.imageBase;
    if (pe.entryPointRva > 0) {
      entryPoints.push(`0x${pe.entryPointRva.toString(16)}`);
    }
    tlsCallbacks.push(...pe.tlsCallbacks);

    for (const s of pe.sections) {
      const perms = [
        s.isReadable ? "r" : "-",
        s.isWritable ? "w" : "-",
        s.isExecutable ? "x" : "-",
      ].join("");
      sections.push({
        name: s.name,
        virtualAddress: `0x${s.virtualAddress.toString(16)}`,
        virtualSize: s.virtualSize,
        rawAddress: s.rawAddress,
        rawSize: s.rawSize,
        entropy: s.entropy,
        permissions: perms,
        isExecutable: s.isExecutable,
        isWritable: s.isWritable,
      });
    }

    for (const dll of pe.imports) {
      for (const fn of dll.functions) {
        imports.push({
          library: dll.dll,
          name: fn.name,
          ordinal: fn.ordinal,
        });
      }
    }

    for (const exp of pe.exports) {
      exports.push({
        name: exp.name,
        address: `0x${exp.rva.toString(16)}`,
        ordinal: exp.ordinal,
      });
    }

    notes.push(`Subsystem: ${pe.subsystem}`);
    if (pe.imphash) notes.push(`Imphash: ${pe.imphash}`);
    if (pe.timestampIso) notes.push(`PE Timestamp: ${pe.timestampIso}`);
    notes.push(
      `Authenticode signed: ${pe.securityDirectory.hasAuthenticode ? "yes" : "no"}`
    );
  } else if (
    format === "elf32" ||
    format === "elf64" ||
    format === "macho32" ||
    format === "macho64" ||
    format === "macho_fat"
  ) {
    const elfMacho = parseElfMacho(buffer);
    architecture = elfMacho.architecture;
    bitness = format === "elf64" || format === "macho64" ? 64 : 32;
    if (elfMacho.entryPoint) {
      entryPoints.push(elfMacho.entryPoint);
    }
    for (const s of elfMacho.sections) {
      sections.push({
        name: s.name,
        virtualAddress: `0x${s.offset.toString(16)}`,
        virtualSize: s.size,
        rawAddress: s.offset,
        rawSize: s.size,
        entropy: s.entropy,
        permissions: s.flags.join(","),
        isExecutable: s.isExecutable,
        isWritable: s.isWritable,
      });
    }
    notes.push(`Endianness: ${elfMacho.endianness}`);
    notes.push(`File type: ${elfMacho.fileType}`);
  }

  const stringData = analyzeStringsAndEntropy(buffer);
  const maxStrings = Math.max(1, Math.min(options.maxStrings ?? 200, 1000));
  const flt = options.stringFilter?.trim().toLowerCase();
  const filteredStrings = flt
    ? stringData.strings.filter((s) => s.value.toLowerCase().includes(flt))
    : stringData.strings;

  const strings: ReOverviewString[] = filteredStrings.slice(0, maxStrings).map((s) => ({
    value: s.value,
    offset: s.offset,
    address: `0x${s.offset.toString(16)}`,
    encoding: s.encoding,
  }));

  let availableBackends: ReBackendId[] = [];
  let recommendedBackend: ReBackendId | null = null;
  if (!options.skipBackendDiscovery) {
    const discovery = await discoverReBackends().catch(() => null);
    if (discovery) {
      availableBackends = discovery.availableBackends;
      if (isJavaTarget(absPath) && availableBackends.includes("jadx")) {
        recommendedBackend = "jadx";
      } else {
        recommendedBackend = discovery.primaryBackend;
      }
    }
  }

  return {
    target: absPath,
    fileName,
    format,
    architecture,
    bitness,
    imageBase,
    entryPoints,
    tlsCallbacks,
    hashes,
    sections,
    imports,
    exports,
    strings,
    availableBackends,
    recommendedBackend,
    notes,
  };
}
