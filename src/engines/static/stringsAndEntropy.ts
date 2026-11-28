import { computeShannonEntropy } from "../../evidence/ledger.js";
import type {
  Base64Blob,
  EntropyWindow,
  ExtractedString,
  PackerSignature,
  StringExtractionResult,
} from "../../types/index.js";

export interface StringsAndEntropyOptions {
  minLength?: number;
  maxStrings?: number;
  windowSize?: number;
  windowStep?: number;
}

const PACKER_RULES: Array<{
  name: string;
  confidence: number;
  markers: string[];
}> = [
  { name: "UPX", confidence: 0.95, markers: ["UPX!", "UPX0", "UPX1", "UPX2"] },
  { name: "Themida / WinLicense", confidence: 0.9, markers: ["Themida", ".themida", "WinLicense"] },
  { name: "VMProtect", confidence: 0.9, markers: [".vmp0", ".vmp1", ".vmp2", "VMProtect"] },
  { name: "ASPack", confidence: 0.9, markers: [".aspack", ".adata", "ASPack"] },
  {
    name: "PyInstaller",
    confidence: 0.95,
    markers: ["MEI\x0c\x0b\x0a\x0b\x0e", "PYZ-00.pyz", "pyi-windows-manifest-filename", "_MEIPASS"],
  },
  { name: "MPRESS", confidence: 0.9, markers: [".MPRESS1", ".MPRESS2", "MPRESS1", "MPRESS2"] },
  { name: "NSIS Installer", confidence: 0.85, markers: ["NullsoftInst", "Nullsoft.NSIS"] },
  { name: "Inno Setup", confidence: 0.85, markers: ["Inno Setup", "InnoSetupLdrWindow"] },
  { name: "ConfuserEx (.NET)", confidence: 0.85, markers: ["ConfuserEx", "Confuser.Core"] },
  { name: "Enigma Protector", confidence: 0.85, markers: [".enigma1", ".enigma2", "Enigma protector"] },
  { name: "PECompact", confidence: 0.85, markers: ["PEC2", "PECompact2"] },
  { name: "Go Binary", confidence: 0.8, markers: ["Go build ID:", "runtime.main"] },
  { name: "Rust Binary", confidence: 0.75, markers: ["rustc/", "RUST_BACKTRACE"] },
];

function isPrintableAscii(b: number): boolean {
  return (b >= 0x20 && b <= 0x7e) || b === 0x09;
}

function categorizeString(val: string): string {
  const lower = val.toLowerCase();
  if (/^https?:\/\/|^wss?:\/\/|^ftp:\/\//i.test(val)) return "url";
  const ipMatch = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?::\d+)?$/.exec(val);
  if (ipMatch && [1, 2, 3, 4].every((i) => Number(ipMatch[i]) <= 255)) return "ip";
  if (/^(?:hkey_|hkcu\\|hklm\\|software\\|system\\currentcontrolset)/i.test(val)) return "registry";
  if (/^[a-z]:\\|^\/(?:etc|tmp|var|usr|bin|dev|proc)\//i.test(val) || /%appdata%|%temp%|%localappdata%/i.test(val)) {
    return "path";
  }
  if (
    lower.includes("powershell") ||
    lower.includes("cmd.exe") ||
    lower.includes("wscript") ||
    lower.includes("certutil") ||
    lower.includes("bitsadmin") ||
    lower.includes("rundll32") ||
    lower.includes("regsvr32")
  ) {
    return "command";
  }
  if (
    lower.includes("virtualalloc") ||
    lower.includes("writeprocessmemory") ||
    lower.includes("createremotethread") ||
    lower.includes("isdebuggerpresent") ||
    lower.includes("urldownloadtofile")
  ) {
    return "api";
  }
  return "general";
}

function extractAsciiStrings(
  buffer: Uint8Array,
  minLength: number,
  maxStrings: number,
): ExtractedString[] {
  const out: ExtractedString[] = [];
  let start = -1;

  for (let i = 0; i <= buffer.length; i++) {
    const b = i < buffer.length ? buffer[i] : 0;
    if (i < buffer.length && isPrintableAscii(b)) {
      if (start === -1) start = i;
    } else if (start !== -1) {
      const len = i - start;
      if (len >= minLength) {
        const value = Buffer.from(buffer.subarray(start, Math.min(i, start + 1024))).toString("ascii");
        out.push({
          value,
          encoding: "ascii",
          offset: start,
          category: categorizeString(value),
        });
        if (out.length >= maxStrings) break;
      }
      start = -1;
    }
  }
  return out;
}

function extractUtf16LeStrings(
  buffer: Uint8Array,
  minLength: number,
  maxStrings: number,
): ExtractedString[] {
  const out: ExtractedString[] = [];
  let i = 0;
  while (i + 1 < buffer.length && out.length < maxStrings) {
    if (isPrintableAscii(buffer[i]) && buffer[i + 1] === 0x00) {
      const start = i;
      const chars: number[] = [];
      while (
        i + 1 < buffer.length &&
        isPrintableAscii(buffer[i]) &&
        buffer[i + 1] === 0x00 &&
        chars.length < 512
      ) {
        chars.push(buffer[i]);
        i += 2;
      }
      if (chars.length >= minLength) {
        const value = Buffer.from(chars).toString("ascii");
        out.push({
          value,
          encoding: "utf16le",
          offset: start,
          category: categorizeString(value),
        });
      }
    } else {
      i++;
    }
  }
  return out;
}

/**
 * Scan raw buffer for known packer, crypter, and compiler signatures.
 */
export function detectPackers(buffer: Uint8Array): PackerSignature[] {
  const rawBin = Buffer.from(buffer).toString("latin1");
  const hits: PackerSignature[] = [];

  for (const rule of PACKER_RULES) {
    const matchedMarkers: string[] = [];
    for (const marker of rule.markers) {
      if (rawBin.includes(marker)) {
        matchedMarkers.push(marker.replace(/[^\x20-\x7e]/g, (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, "0")}`));
      }
    }
    if (matchedMarkers.length > 0) {
      hits.push({
        name: rule.name,
        confidence: rule.confidence,
        evidence: `Matched marker(s): ${matchedMarkers.join(", ")}`,
      });
    }
  }
  return hits;
}

function detectStackStrings(buffer: Uint8Array, strings: ExtractedString[]): string[] {
  const found = new Set<string>();

  // 1. Detect x86/x64 mov byte/dword immediate stack-string construction:
  //    C6 45 xx <char>  or  C6 44 24 xx <char>
  let current = "";
  let i = 0;
  while (i + 3 < buffer.length) {
    if (buffer[i] === 0xc6 && buffer[i + 1] === 0x45 && isPrintableAscii(buffer[i + 3])) {
      current += String.fromCharCode(buffer[i + 3]);
      i += 4;
      continue;
    }
    if (
      i + 4 < buffer.length &&
      buffer[i] === 0xc6 &&
      buffer[i + 1] === 0x44 &&
      buffer[i + 2] === 0x24 &&
      isPrintableAscii(buffer[i + 4])
    ) {
      current += String.fromCharCode(buffer[i + 4]);
      i += 5;
      continue;
    }
    if (current.length >= 4) {
      found.add(current);
    }
    current = "";
    i++;
  }
  if (current.length >= 4) found.add(current);

  // 2. Detect script-style single-char concatenation like 'p'+'o'+'w'+'e'+'r'
  const charConcatRe = /(?:['"][\x20-\x7e]['"]\s*\+\s*){3,}['"][\x20-\x7e]['"]/g;
  for (const s of strings) {
    const matches = s.value.match(charConcatRe);
    if (matches) {
      for (const m of matches) {
        const joined = m.replace(/['"\s+]/g, "");
        if (joined.length >= 4) found.add(joined);
      }
    }
  }

  return Array.from(found).slice(0, 50);
}

function detectBase64Blobs(strings: ExtractedString[]): Base64Blob[] {
  const blobs: Base64Blob[] = [];
  const b64Re = /(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])/g;

  for (const s of strings) {
    let m: RegExpExecArray | null;
    b64Re.lastIndex = 0;
    while ((m = b64Re.exec(s.value)) !== null) {
      const candidate = m[1];
      if (candidate.length % 4 !== 0) continue;
      // Skip pure hex strings or repeated single chars
      if (/^[0-9a-fA-F]+$/.test(candidate)) continue;
      if (/^(.)\1+$/.test(candidate)) continue;

      try {
        const decoded = Buffer.from(candidate, "base64");
        if (decoded.length < 12) continue;
        const entropy = computeShannonEntropy(decoded);
        let printableCount = 0;
        for (let i = 0; i < decoded.length; i++) {
          if (isPrintableAscii(decoded[i]) || decoded[i] === 0x0a || decoded[i] === 0x0d || decoded[i] === 0x00) {
            printableCount++;
          }
        }
        const printableRatio = printableCount / decoded.length;
        // Keep if it decodes to mostly readable text or high-entropy binary payload
        if (printableRatio >= 0.7 || entropy >= 5.5) {
          const preview = decoded
            .subarray(0, 120)
            .toString("utf8")
            .replace(/[^\x20-\x7e]/g, ".");
          blobs.push({
            offset: s.offset + m.index,
            encoded: candidate.length > 160 ? `${candidate.slice(0, 160)}...` : candidate,
            decodedPreview: preview,
            entropy,
          });
          if (blobs.length >= 30) return blobs;
        }
      } catch {
        // Ignore invalid base64
      }
    }
  }
  return blobs;
}

/**
 * Extract ASCII & UTF-16LE strings, compute overall & sliding-window Shannon entropy,
 * detect packer/crypter signatures, and surface stack-string & Base64-blob heuristics.
 */
export function analyzeStringsAndEntropy(
  buffer: Uint8Array,
  options: StringsAndEntropyOptions = {},
): StringExtractionResult {
  const minLength = options.minLength ?? 4;
  const maxStrings = options.maxStrings ?? 1500;
  const windowSize = options.windowSize ?? (buffer.length < 2048 ? Math.max(64, Math.floor(buffer.length / 4)) : 256);
  const windowStep = options.windowStep ?? windowSize;

  const ascii = extractAsciiStrings(buffer, minLength, maxStrings);
  const utf16 = extractUtf16LeStrings(buffer, minLength, Math.max(100, maxStrings - ascii.length));
  const combined = [...ascii, ...utf16].sort((a, b) => a.offset - b.offset);

  const overallEntropy = computeShannonEntropy(buffer);
  const entropyWindows: EntropyWindow[] = [];
  const highEntropyRegions: EntropyWindow[] = [];

  if (buffer.length > 0 && windowSize > 0) {
    for (let off = 0; off < buffer.length; off += windowStep) {
      const end = Math.min(buffer.length, off + windowSize);
      if (end - off < 16 && entropyWindows.length > 0) break;
      const ent = computeShannonEntropy(buffer.subarray(off, end));
      const win: EntropyWindow = { offset: off, size: end - off, entropy: ent };
      entropyWindows.push(win);
      if (ent >= 7.0) {
        highEntropyRegions.push(win);
      }
      if (entropyWindows.length >= 512) break;
    }
  }

  const packerSignatures = detectPackers(buffer);
  const stackStrings = detectStackStrings(buffer, combined);
  const base64Blobs = detectBase64Blobs(combined);

  return {
    totalCount: combined.length,
    asciiCount: ascii.length,
    utf16leCount: utf16.length,
    strings: combined,
    overallEntropy,
    entropyWindows,
    highEntropyRegions,
    packerSignatures,
    stackStrings,
    base64Blobs,
  };
}
