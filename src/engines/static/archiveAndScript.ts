import type {
  ArchiveEntry,
  ArchiveInventory,
  PycHeaderInfo,
  ShellcodeFinding,
} from "../../types/index.js";

const EXECUTABLE_EXT_RE =
  /\.(exe|dll|sys|scr|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|sh|elf|so|dylib|dex|jar|msi|node)$/i;

const DOUBLE_EXT_RE =
  /\.(pdf|doc|docx|xls|xlsx|ppt|pptx|txt|jpg|png|zip)\.(exe|scr|bat|cmd|ps1|vbs|js|hta)$/i;

const PYC_MAGIC_MAP: Record<number, string> = {
  3379: "Python 3.6",
  3393: "Python 3.7",
  3394: "Python 3.7",
  3412: "Python 3.8",
  3413: "Python 3.8",
  3425: "Python 3.9",
  3439: "Python 3.10",
  3495: "Python 3.11",
  3531: "Python 3.12",
  3571: "Python 3.13",
};

function toHexSnippet(buf: Uint8Array, offset: number, len = 16): string {
  const end = Math.min(buf.length, offset + len);
  const parts: string[] = [];
  for (let i = offset; i < end; i++) {
    parts.push(buf[i].toString(16).padStart(2, "0"));
  }
  return parts.join(" ");
}

/**
 * Parse a CPython .pyc header (magic, Python version, flags, timestamp).
 */
export function parsePycHeader(buffer: Uint8Array): PycHeaderInfo | undefined {
  if (buffer.length < 16) return undefined;
  if (buffer[2] !== 0x0d || buffer[3] !== 0x0a) return undefined;
  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  const magicNum = view.getUint16(0, true);
  const pythonVersion = PYC_MAGIC_MAP[magicNum];
  if (!pythonVersion && (magicNum < 3000 || magicNum > 4000)) {
    return undefined;
  }

  const flags = view.getUint32(4, true);
  const isHashBased = (flags & 0x01) !== 0;
  const timestamp = !isHashBased ? view.getUint32(8, true) : undefined;

  return {
    magic: `0x${magicNum.toString(16)} (${magicNum})`,
    pythonVersion: pythonVersion ?? `Python 3.x (magic ${magicNum})`,
    timestamp,
    flags,
  };
}

/**
 * Heuristic scanner for x86/x64 shellcode prologues, PEB API-hashing,
 * GetPC gadgets, NOP sleds, egg-hunters, and raw syscall sequences.
 */
export function scanShellcode(buffer: Uint8Array): ShellcodeFinding[] {
  const findings: ShellcodeFinding[] = [];
  if (buffer.length < 4) return findings;

  // 1. NOP sleds (>= 8 consecutive 0x90)
  let nopRun = 0;
  let nopStart = 0;
  for (let i = 0; i <= buffer.length; i++) {
    if (i < buffer.length && buffer[i] === 0x90) {
      if (nopRun === 0) nopStart = i;
      nopRun++;
    } else {
      if (nopRun >= 8) {
        findings.push({
          offset: nopStart,
          kind: "nop_sled",
          description: `x86/x64 NOP sled (${nopRun} consecutive 0x90 bytes)`,
          confidence: Math.min(0.95, 0.65 + nopRun * 0.01),
          snippetHex: toHexSnippet(buffer, nopStart, 16),
        });
      }
      nopRun = 0;
    }
  }

  // 2. Signature-based shellcode gadgets
  const sigs: Array<{
    kind: string;
    bytes: number[];
    description: string;
    confidence: number;
  }> = [
    {
      kind: "peb_x86",
      bytes: [0x64, 0xa1, 0x30, 0x00, 0x00, 0x00],
      description: "x86 PEB access (mov eax, fs:[0x30]) — classic shellcode API resolution",
      confidence: 0.92,
    },
    {
      kind: "peb_x64",
      bytes: [0x65, 0x48, 0x8b, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00],
      description: "x64 PEB access (mov rax, gs:[0x60]) — x64 shellcode API resolution",
      confidence: 0.95,
    },
    {
      kind: "metasploit_x64_prologue",
      bytes: [0xfc, 0x48, 0x83, 0xe4, 0xf0],
      description: "Metasploit x64 shellcode prologue (cld; and rsp, -16)",
      confidence: 0.95,
    },
    {
      kind: "metasploit_x86_prologue",
      bytes: [0xfc, 0xe8],
      description: "Metasploit/Stephen Fewer x86 shellcode prologue (cld; call)",
      confidence: 0.78,
    },
    {
      kind: "getpc_call_pop",
      bytes: [0xe8, 0x00, 0x00, 0x00, 0x00],
      description: "GetPC call $+5 gadget (position-independent shellcode)",
      confidence: 0.85,
    },
    {
      kind: "getpc_fnstenv",
      bytes: [0xd9, 0xee, 0xd9, 0x74, 0x24, 0xf4],
      description: "FPU fnstenv GetPC gadget (fldz; fnstenv [esp-12])",
      confidence: 0.94,
    },
    {
      kind: "egghunter_ntdisplaystring",
      bytes: [0x66, 0x81, 0xca, 0xff, 0x0f, 0x42, 0x52, 0x6a, 0x02, 0x58, 0xcd, 0x2e],
      description: "x86 NtDisplayString egg-hunter loop (OR DX,0x0FFF; INT 0x2E)",
      confidence: 0.98,
    },
  ];

  // Double SCASD egg-tag comparison (af 75 <disp> af 75)
  for (let i = 0; i <= buffer.length - 5 && findings.length < 64; i++) {
    if (
      buffer[i] === 0xaf &&
      buffer[i + 1] === 0x75 &&
      buffer[i + 3] === 0xaf &&
      buffer[i + 4] === 0x75
    ) {
      findings.push({
        offset: i,
        kind: "egghunter_scas",
        description: "Double SCASD egg-tag comparison sequence",
        confidence: 0.8,
        snippetHex: toHexSnippet(buffer, i, 16),
      });
    }
  }

  for (const sig of sigs) {
    const pat = sig.bytes;
    for (let i = 0; i <= buffer.length - pat.length; i++) {
      let match = true;
      for (let j = 0; j < pat.length; j++) {
        if (buffer[i + j] !== pat[j]) {
          match = false;
          break;
        }
      }
      if (match) {
        findings.push({
          offset: i,
          kind: sig.kind,
          description: sig.description,
          confidence: sig.confidence,
          snippetHex: toHexSnippet(buffer, i, 16),
        });
        if (findings.length >= 64) return findings;
      }
    }
  }

  return findings;
}

function classifyZipEntry(path: string, isEncrypted: boolean): {
  isExecutable: boolean;
  suspiciousReason?: string;
} {
  const isExecutable = EXECUTABLE_EXT_RE.test(path);
  if (path.includes("../") || path.includes("..\\") || path.startsWith("/")) {
    return { isExecutable, suspiciousReason: "Zip Slip path traversal" };
  }
  if (DOUBLE_EXT_RE.test(path)) {
    return { isExecutable: true, suspiciousReason: "Double-extension masquerading" };
  }
  if (isExecutable && isEncrypted) {
    return { isExecutable, suspiciousReason: "Password-encrypted executable inside archive" };
  }
  return { isExecutable };
}

function parseZip(buffer: Uint8Array, fileName?: string): ArchiveInventory {
  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  const anomalies: string[] = [];
  const entries: ArchiveEntry[] = [];

  // Find EOCD (0x06054b50) searching backwards up to 64KB
  const minPos = Math.max(0, buffer.length - 65557);
  let eocdOff = -1;
  for (let i = buffer.length - 22; i >= minPos; i--) {
    if (view.getUint32(i, true) === 0x06054b50) {
      eocdOff = i;
      break;
    }
  }

  if (eocdOff >= 0) {
    const totalEntries = Math.min(view.getUint16(eocdOff + 10, true), 4096);
    const cdOffset = view.getUint32(eocdOff + 16, true);
    let pos = cdOffset;
    for (let i = 0; i < totalEntries; i++) {
      if (pos + 46 > buffer.length) break;
      if (view.getUint32(pos, true) !== 0x02014b50) break;

      const flags = view.getUint16(pos + 8, true);
      const isEncrypted = (flags & 0x01) !== 0;
      const compressedSize = view.getUint32(pos + 20, true);
      const size = view.getUint32(pos + 24, true);
      const nameLen = view.getUint16(pos + 28, true);
      const extraLen = view.getUint16(pos + 30, true);
      const commentLen = view.getUint16(pos + 32, true);
      const localOffset = view.getUint32(pos + 42, true);

      if (pos + 46 + nameLen > buffer.length) break;
      const path = Buffer.from(buffer.subarray(pos + 46, pos + 46 + nameLen)).toString("utf8");
      const { isExecutable, suspiciousReason } = classifyZipEntry(path, isEncrypted);
      if (suspiciousReason) anomalies.push(`${suspiciousReason}: ${path}`);

      entries.push({
        path,
        size,
        compressedSize,
        offset: localOffset,
        isEncrypted,
        isExecutable,
        suspiciousReason,
      });

      pos += 46 + nameLen + extraLen + commentLen;
    }
  } else {
    anomalies.push("ZIP End-of-Central-Directory (EOCD) not found — truncated or malformed archive");
  }

  let format: ArchiveInventory["format"] = "zip";
  const paths = new Set(entries.map((e) => e.path.toLowerCase()));
  if (paths.has("androidmanifest.xml") || paths.has("classes.dex") || fileName?.toLowerCase().endsWith(".apk")) {
    format = "apk";
  } else if (paths.has("meta-inf/manifest.mf") || fileName?.toLowerCase().endsWith(".jar")) {
    format = "jar";
  }

  return {
    format,
    entryCount: entries.length,
    entries,
    shellcodeFindings: [],
    anomalies,
  };
}

function parseAsar(buffer: Uint8Array): ArchiveInventory | undefined {
  if (buffer.length < 24) return undefined;
  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  const pickleSize = view.getUint32(0, true);
  const headerSize = view.getUint32(4, true);
  const jsonLen = view.getUint32(12, true);

  if (pickleSize !== 4 || headerSize < 12 || jsonLen === 0 || 16 + jsonLen > buffer.length) {
    return undefined;
  }

  const jsonStr = Buffer.from(buffer.subarray(16, 16 + jsonLen)).toString("utf8");
  let parsed: { files?: Record<string, unknown> };
  try {
    parsed = JSON.parse(jsonStr) as { files?: Record<string, unknown> };
  } catch {
    return undefined;
  }
  if (!parsed || typeof parsed.files !== "object") return undefined;

  const entries: ArchiveEntry[] = [];
  const anomalies: string[] = [];
  const dataBase = 8 + headerSize;

  const walk = (node: Record<string, unknown>, prefix: string): void => {
    for (const [name, val] of Object.entries(node)) {
      if (!val || typeof val !== "object") continue;
      const obj = val as Record<string, unknown>;
      const fullPath = prefix ? `${prefix}/${name}` : name;
      if (obj.files && typeof obj.files === "object") {
        walk(obj.files as Record<string, unknown>, fullPath);
      } else {
        const size = typeof obj.size === "number" ? obj.size : 0;
        const offset = typeof obj.offset === "string" ? Number.parseInt(obj.offset, 10) + dataBase : undefined;
        const isExecutable = EXECUTABLE_EXT_RE.test(fullPath);
        let suspiciousReason: string | undefined;
        if (fullPath.endsWith(".node")) {
          suspiciousReason = "Native Electron .node addon";
        }
        entries.push({ path: fullPath, size, offset, isExecutable, suspiciousReason });
      }
    }
  };

  walk(parsed.files, "");
  return {
    format: "asar",
    entryCount: entries.length,
    entries,
    shellcodeFindings: [],
    anomalies,
  };
}

function parseOle2(buffer: Uint8Array): ArchiveInventory {
  const entries: ArchiveEntry[] = [];
  const anomalies: string[] = [];
  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);

  if (buffer.length >= 512) {
    const sectorShift = view.getUint16(30, true);
    const sectorSize = sectorShift >= 7 && sectorShift <= 16 ? 1 << sectorShift : 512;
    const firstDirSector = view.getUint32(48, true);
    const dirOffset = (firstDirSector + 1) * sectorSize;

    if (dirOffset > 0 && dirOffset + 128 <= buffer.length) {
      const maxDirs = Math.min(256, Math.floor((buffer.length - dirOffset) / 128));
      for (let i = 0; i < maxDirs; i++) {
        const off = dirOffset + i * 128;
        const nameLen = view.getUint16(off + 64, true);
        const objType = buffer[off + 66];
        if (objType === 0 || nameLen < 2 || nameLen > 64) continue;
        const name = Buffer.from(buffer.subarray(off, off + nameLen - 2))
          .toString("utf16le")
          .replace(/\0+$/, "");
        const size = view.getUint32(off + 120, true);
        const lower = name.toLowerCase();
        let suspiciousReason: string | undefined;
        if (lower.includes("vba") || lower.includes("macro")) {
          suspiciousReason = "VBA Macro storage/stream present";
          anomalies.push(`OLE2 macro stream detected: '${name}'`);
        }
        entries.push({ path: name, size, suspiciousReason });
      }
    }
  }

  return {
    format: "ole2",
    entryCount: entries.length,
    entries,
    shellcodeFindings: [],
    anomalies,
  };
}

function detectPyInstaller(buffer: Uint8Array): ArchiveInventory | undefined {
  const magic = Buffer.from("MEI\x0c\x0b\x0a\x0b\x0e", "latin1");
  const idx = Buffer.from(buffer).lastIndexOf(magic);
  if (idx < 0 || idx + 24 > buffer.length) return undefined;

  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  const pkgLen = view.getUint32(idx + 8, false);
  const tocOffset = view.getUint32(idx + 12, false);
  const tocLen = view.getUint32(idx + 16, false);
  const pyvers = view.getUint32(idx + 20, false);

  return {
    format: "pyinstaller",
    entryCount: 1,
    entries: [
      {
        path: `PyInstaller CArchive (Python ${pyvers}, pkg=${pkgLen} bytes, tocLen=${tocLen})`,
        size: pkgLen,
        offset: tocOffset,
        suspiciousReason: "Packaged PyInstaller CArchive executable",
      },
    ],
    shellcodeFindings: [],
    anomalies: [`PyInstaller CArchive cookie at offset 0x${idx.toString(16)} (Python ${pyvers})`],
  };
}

/**
 * Inspect archives (ZIP, APK, JAR, Electron ASAR, PyInstaller CArchive, OLE2),
 * CPython .pyc headers, and scan for x86/x64 shellcode heuristics.
 */
export function inspectArchiveAndScript(
  buffer: Uint8Array,
  fileName?: string,
): ArchiveInventory {
  const shellcodeFindings = scanShellcode(buffer);

  // 1. ZIP / APK / JAR
  if (buffer.length >= 4 && buffer[0] === 0x50 && buffer[1] === 0x4b && (buffer[2] === 0x03 || buffer[2] === 0x05)) {
    const inv = parseZip(buffer, fileName);
    inv.shellcodeFindings = shellcodeFindings;
    return inv;
  }

  // 2. OLE2 Compound Document
  if (
    buffer.length >= 8 &&
    buffer[0] === 0xd0 &&
    buffer[1] === 0xcf &&
    buffer[2] === 0x11 &&
    buffer[3] === 0xe0 &&
    buffer[4] === 0xa1 &&
    buffer[5] === 0xb1 &&
    buffer[6] === 0x1a &&
    buffer[7] === 0xe1
  ) {
    const inv = parseOle2(buffer);
    inv.shellcodeFindings = shellcodeFindings;
    return inv;
  }

  // 3. Electron ASAR
  const asar = parseAsar(buffer);
  if (asar) {
    asar.shellcodeFindings = shellcodeFindings;
    return asar;
  }

  // 4. PyInstaller CArchive
  const pyi = detectPyInstaller(buffer);
  if (pyi) {
    pyi.shellcodeFindings = shellcodeFindings;
    return pyi;
  }

  // 5. CPython .pyc
  const pycHeader = parsePycHeader(buffer);
  if (pycHeader) {
    return {
      format: "pyc",
      entryCount: 1,
      entries: [
        {
          path: fileName ?? "bytecode.pyc",
          size: buffer.length,
          offset: 0,
        },
      ],
      pycHeader,
      shellcodeFindings,
      anomalies: [],
    };
  }

  return {
    format: "unknown",
    entryCount: 0,
    entries: [],
    shellcodeFindings,
    anomalies: [],
  };
}
