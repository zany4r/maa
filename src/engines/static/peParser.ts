import { createHash } from "node:crypto";
import { computeShannonEntropy } from "../../evidence/ledger.js";
import type {
  PeExport,
  PeImportDll,
  PeImportFunction,
  PeInfo,
  PeOverlayInfo,
  PeResourceSummary,
  PeSection,
  PeSecurityDirectory,
  Severity,
  SuspiciousApiCluster,
} from "../../types/index.js";

const IMAGE_DOS_SIGNATURE = 0x5a4d; // MZ
const IMAGE_NT_SIGNATURE = 0x00004550; // PE\0\0
const IMAGE_NT_OPTIONAL_HDR32_MAGIC = 0x010b;
const IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x020b;

const IMAGE_SCN_MEM_EXECUTE = 0x20000000;
const IMAGE_SCN_MEM_READ = 0x40000000;
const IMAGE_SCN_MEM_WRITE = 0x80000000;

const PACKER_SECTION_NAMES = new Set([
  "upx0",
  "upx1",
  "upx2",
  ".upx0",
  ".upx1",
  ".themida",
  ".vmp0",
  ".vmp1",
  ".vmp2",
  ".aspack",
  ".adata",
  ".mpress1",
  ".mpress2",
  ".petite",
  ".nsp0",
  ".nsp1",
  ".enigma1",
  ".enigma2",
]);

const SUSPICIOUS_API_CLUSTERS: Array<{
  category: string;
  risk: Severity;
  apis: Set<string>;
}> = [
  {
    category: "Process Injection & Memory Manipulation",
    risk: "critical",
    apis: new Set([
      "virtualallocex",
      "writeprocessmemory",
      "createremotethread",
      "createremotethreadex",
      "ntcreatethreadex",
      "queueuserapc",
      "setthreadcontext",
      "getthreadcontext",
      "resumethread",
      "ntunmapviewofsection",
      "zwunmapviewofsection",
      "rtlcreateuserthread",
      "ntwritevirtualmemory",
      "ntallocatevirtualmemory",
      "virtualprotectex",
    ]),
  },
  {
    category: "Credential Access & LSASS",
    risk: "critical",
    apis: new Set([
      "minidumpwritedump",
      "lsaenumeratelogonsessions",
      "credenumeratea",
      "credenumeratew",
      "cryptunprotectdata",
      "samqueryinformationuser",
      "ntquerysysteminformation",
      "adjusttokenprivileges",
      "lookupprivilegevaluea",
      "lookupprivilegevaluew",
    ]),
  },
  {
    category: "Anti-Debug & Defense Evasion",
    risk: "high",
    apis: new Set([
      "isdebuggerpresent",
      "checkremotedebuggerpresent",
      "ntqueryinformationprocess",
      "ntsetinformationthread",
      "outputdebugstringa",
      "outputdebugstringw",
      "virtualprotect",
      "amsiscanbuffer",
      "etweventwrite",
      "addvectoredexceptionhandler",
    ]),
  },
  {
    category: "Network & C2 Communication",
    risk: "high",
    apis: new Set([
      "internetopena",
      "internetopenw",
      "internetopenurla",
      "internetopenurlw",
      "internetconnecta",
      "internetconnectw",
      "httpsendrequesta",
      "httpsendrequestw",
      "urldownloadtofilea",
      "urldownloadtofilew",
      "winhttpopen",
      "winhttpconnect",
      "wsastartup",
      "wsasocketa",
      "connect",
      "send",
      "recv",
    ]),
  },
  {
    category: "Persistence & Service Control",
    risk: "high",
    apis: new Set([
      "regsetvalueexa",
      "regsetvalueexw",
      "regcreatekeyexa",
      "regcreatekeyexw",
      "createservicea",
      "createservicew",
      "startservicea",
      "startservicew",
      "setwindowshookexa",
      "setwindowshookexw",
    ]),
  },
  {
    category: "Cryptography & Ransomware Primitives",
    risk: "medium",
    apis: new Set([
      "cryptencrypt",
      "cryptdecrypt",
      "cryptgenkey",
      "cryptacquirecontexta",
      "cryptacquirecontextw",
      "bcryptencrypt",
      "bcryptgeneratesymmetrickey",
      "cryptimportkey",
    ]),
  },
  {
    category: "Process Execution & Shell",
    risk: "medium",
    apis: new Set([
      "createprocessa",
      "createprocessw",
      "shellexecutea",
      "shellexecutew",
      "shellexecuteexa",
      "shellexecuteexw",
      "winexec",
    ]),
  },
];

const RESOURCE_TYPE_NAMES: Record<number, string> = {
  1: "RT_CURSOR",
  2: "RT_BITMAP",
  3: "RT_ICON",
  4: "RT_MENU",
  5: "RT_DIALOG",
  6: "RT_STRING",
  7: "RT_FONTDIR",
  8: "RT_FONT",
  9: "RT_ACCELERATOR",
  10: "RT_RCDATA",
  11: "RT_MESSAGETABLE",
  12: "RT_GROUP_CURSOR",
  14: "RT_GROUP_ICON",
  16: "RT_VERSION",
  24: "RT_MANIFEST",
};

function readCString(buf: Uint8Array, offset: number, maxLen = 256): string {
  if (offset < 0 || offset >= buf.length) return "";
  const end = Math.min(buf.length, offset + maxLen);
  let i = offset;
  while (i < end && buf[i] !== 0) {
    i++;
  }
  return Buffer.from(buf.subarray(offset, i)).toString("ascii");
}

function rvaToOffset(
  rva: number,
  sections: PeSection[],
  sizeOfHeaders: number,
): number {
  if (rva < 0) {
    return -1;
  }
  if (rva < sizeOfHeaders) {
    return rva;
  }
  for (const sec of sections) {
    const span = Math.max(sec.virtualSize, sec.rawSize);
    if (rva >= sec.virtualAddress && rva < sec.virtualAddress + span) {
      const delta = rva - sec.virtualAddress;
      if (delta < sec.rawSize) {
        return sec.rawAddress + delta;
      }
      return -1;
    }
  }
  return -1;
}

function mapArchitecture(
  machine: number,
): PeInfo["architecture"] {
  switch (machine) {
    case 0x014c:
      return "x86";
    case 0x8664:
      return "x64";
    case 0x01c0:
    case 0x01c4:
      return "arm";
    case 0xaa64:
      return "arm64";
    default:
      return "unknown";
  }
}

function mapSubsystem(subsystem: number): string {
  switch (subsystem) {
    case 1:
      return "Native (Driver)";
    case 2:
      return "Windows GUI";
    case 3:
      return "Windows CUI (Console)";
    case 5:
      return "OS/2 CUI";
    case 7:
      return "POSIX CUI";
    case 9:
      return "Windows CE GUI";
    case 10:
      return "EFI Application";
    case 11:
      return "EFI Boot Service Driver";
    case 12:
      return "EFI Runtime Driver";
    case 14:
      return "Xbox";
    case 16:
      return "Windows Boot Application";
    default:
      return `Unknown (${subsystem})`;
  }
}

function computeImphash(imports: PeImportDll[]): string {
  const parts: string[] = [];
  for (const imp of imports) {
    const lowerDll = imp.dll.toLowerCase();
    const dotIdx = lowerDll.lastIndexOf(".");
    const ext = dotIdx >= 0 ? lowerDll.slice(dotIdx) : "";
    const baseDll =
      ext === ".dll" || ext === ".ocx" || ext === ".sys"
        ? lowerDll.slice(0, dotIdx)
        : lowerDll;

    for (const fn of imp.functions) {
      if (fn.name && !fn.name.startsWith("ord")) {
        parts.push(`${baseDll}.${fn.name.toLowerCase()}`);
      } else if (fn.ordinal !== undefined) {
        parts.push(`${baseDll}.ord${fn.ordinal}`);
      }
    }
  }
  if (parts.length === 0) return "";
  return createHash("md5").update(parts.join(",")).digest("hex");
}

function detectSuspiciousApiClusters(
  imports: PeImportDll[],
): SuspiciousApiCluster[] {
  const importedNames = new Map<string, string>();
  for (const dll of imports) {
    for (const fn of dll.functions) {
      if (fn.name) {
        importedNames.set(fn.name.toLowerCase(), fn.name);
      }
    }
  }

  const clusters: SuspiciousApiCluster[] = [];
  for (const def of SUSPICIOUS_API_CLUSTERS) {
    const matched: string[] = [];
    for (const api of def.apis) {
      const original = importedNames.get(api);
      if (original) matched.push(original);
    }
    if (matched.length > 0) {
      clusters.push({
        category: def.category,
        apis: matched.sort(),
        risk: def.risk,
      });
    }
  }
  return clusters;
}

/**
 * Quick check whether a buffer starts with a valid MZ + PE\0\0 header.
 */
export function isPeBuffer(buffer: Uint8Array): boolean {
  if (buffer.length < 0x40) return false;
  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  if (view.getUint16(0, true) !== IMAGE_DOS_SIGNATURE) return false;
  const eLfanew = view.getUint32(0x3c, true);
  if (eLfanew < 0x40 || eLfanew + 24 > buffer.length) return false;
  return view.getUint32(eLfanew, true) === IMAGE_NT_SIGNATURE;
}

/**
 * Parse a PE32 / PE32+ binary buffer into structured headers, sections,
 * imports (with imphash & suspicious API clusters), exports, TLS callbacks,
 * resource summary, overlay info, Authenticode presence, and anomalies.
 */
export function parsePe(buffer: Uint8Array): PeInfo {
  const emptyResult: PeInfo = {
    isPe: false,
    architecture: "unknown",
    is64Bit: false,
    isDll: false,
    isDriver: false,
    subsystem: "Unknown",
    timestamp: 0,
    timestampIso: "",
    entryPointRva: 0,
    imageBase: "0x0",
    numberOfSections: 0,
    sections: [],
    imports: [],
    imphash: "",
    suspiciousApiClusters: [],
    exports: [],
    tlsCallbacks: [],
    resources: { count: 0, types: [], totalBytes: 0, highEntropyResources: 0 },
    overlay: { present: false, offset: 0, size: 0, entropy: 0 },
    securityDirectory: { hasAuthenticode: false, virtualAddress: 0, size: 0 },
    anomalies: [],
  };

  if (buffer.length < 0x40) {
    return emptyResult;
  }

  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  if (view.getUint16(0, true) !== IMAGE_DOS_SIGNATURE) {
    return emptyResult;
  }

  const eLfanew = view.getUint32(0x3c, true);
  if (eLfanew < 0x40 || eLfanew + 24 > buffer.length) {
    return emptyResult;
  }
  if (view.getUint32(eLfanew, true) !== IMAGE_NT_SIGNATURE) {
    return emptyResult;
  }

  const anomalies: string[] = [];
  const coffOffset = eLfanew + 4;
  const machine = view.getUint16(coffOffset, true);
  const numberOfSections = view.getUint16(coffOffset + 2, true);
  const timestamp = view.getUint32(coffOffset + 4, true);
  const sizeOfOptionalHeader = view.getUint16(coffOffset + 16, true);
  const characteristics = view.getUint16(coffOffset + 18, true);

  const isDll = (characteristics & 0x2000) !== 0;
  const timestampIso =
    timestamp > 0 ? new Date(timestamp * 1000).toISOString() : "1970-01-01T00:00:00.000Z";

  if (timestamp === 0) {
    anomalies.push("Zeroed COFF TimeDateStamp (possible timestomping or reproducible build)");
  } else if (timestamp > Math.floor(Date.now() / 1000) + 86400 * 30) {
    anomalies.push(`Future COFF TimeDateStamp (${timestampIso}) — likely timestomped`);
  } else if (timestamp < 788918400) {
    anomalies.push(`Pre-1995 COFF TimeDateStamp (${timestampIso}) — likely timestomped`);
  }

  const optOffset = coffOffset + 20;
  if (optOffset + 2 > buffer.length || sizeOfOptionalHeader < 24) {
    return {
      ...emptyResult,
      isPe: true,
      architecture: mapArchitecture(machine),
      isDll,
      timestamp,
      timestampIso,
      numberOfSections,
      anomalies: [...anomalies, "Truncated Optional Header"],
    };
  }

  const optMagic = view.getUint16(optOffset, true);
  const is64Bit = optMagic === IMAGE_NT_OPTIONAL_HDR64_MAGIC;
  if (optMagic !== IMAGE_NT_OPTIONAL_HDR32_MAGIC && !is64Bit) {
    anomalies.push(`Unusual Optional Header magic: 0x${optMagic.toString(16)}`);
  }

  const entryPointRva =
    optOffset + 20 <= buffer.length ? view.getUint32(optOffset + 16, true) : 0;

  let imageBaseBig = 0n;
  if (is64Bit && optOffset + 32 <= buffer.length) {
    imageBaseBig = view.getBigUint64(optOffset + 24, true);
  } else if (!is64Bit && optOffset + 32 <= buffer.length) {
    imageBaseBig = BigInt(view.getUint32(optOffset + 28, true));
  }
  const imageBase = `0x${imageBaseBig.toString(16)}`;

  const sizeOfHeaders =
    optOffset + 64 <= buffer.length ? view.getUint32(optOffset + 60, true) : 0x400;
  const subsystemVal =
    optOffset + 70 <= buffer.length ? view.getUint16(optOffset + 68, true) : 0;
  const subsystem = mapSubsystem(subsystemVal);
  const isDriver = subsystemVal === 1;

  const dataDirCountOffset = is64Bit ? optOffset + 108 : optOffset + 92;
  const dataDirStartOffset = is64Bit ? optOffset + 112 : optOffset + 96;
  const numDataDirs =
    dataDirCountOffset + 4 <= buffer.length
      ? Math.min(view.getUint32(dataDirCountOffset, true), 16)
      : 0;

  const getDataDir = (index: number): { rva: number; size: number } => {
    if (index >= numDataDirs) return { rva: 0, size: 0 };
    const off = dataDirStartOffset + index * 8;
    if (off + 8 > buffer.length) return { rva: 0, size: 0 };
    return {
      rva: view.getUint32(off, true),
      size: view.getUint32(off + 4, true),
    };
  };

  // Parse sections
  const sectionsOffset = optOffset + sizeOfOptionalHeader;
  const sections: PeSection[] = [];
  const safeSectionCount = Math.min(numberOfSections, 96);
  let maxRawEnd = sizeOfHeaders;

  for (let i = 0; i < safeSectionCount; i++) {
    const secOff = sectionsOffset + i * 40;
    if (secOff + 40 > buffer.length) break;

    const rawName = Buffer.from(buffer.subarray(secOff, secOff + 8)).toString("utf8");
    const name = rawName.replace(/\0+$/, "");
    const virtualSize = view.getUint32(secOff + 8, true);
    const virtualAddress = view.getUint32(secOff + 12, true);
    const rawSize = view.getUint32(secOff + 16, true);
    const rawAddress = view.getUint32(secOff + 20, true);
    const secChars = view.getUint32(secOff + 36, true);

    const isExecutable = (secChars & IMAGE_SCN_MEM_EXECUTE) !== 0;
    const isWritable = (secChars & IMAGE_SCN_MEM_WRITE) !== 0;
    const isReadable = (secChars & IMAGE_SCN_MEM_READ) !== 0;
    const isRwx = isExecutable && isWritable;

    let entropy = 0;
    if (rawSize > 0 && rawAddress < buffer.length) {
      const end = Math.min(buffer.length, rawAddress + rawSize);
      entropy = computeShannonEntropy(buffer.subarray(rawAddress, end));
      if (end > maxRawEnd) maxRawEnd = end;
    }

    const isPackedAnomaly =
      entropy >= 7.0 ||
      (rawSize === 0 && virtualSize > 0) ||
      (rawSize > 0 && virtualSize > rawSize * 4) ||
      PACKER_SECTION_NAMES.has(name.toLowerCase());

    if (isRwx) {
      anomalies.push(`Section '${name}' is RWX (Read+Write+Execute)`);
    }
    if (entropy >= 7.2) {
      anomalies.push(`Section '${name}' has very high entropy (${entropy.toFixed(2)}) — likely packed/encrypted`);
    }
    if (PACKER_SECTION_NAMES.has(name.toLowerCase())) {
      anomalies.push(`Packer/protector section name detected: '${name}'`);
    }

    sections.push({
      name,
      virtualAddress,
      virtualSize,
      rawAddress,
      rawSize,
      characteristics: secChars,
      entropy,
      isExecutable,
      isWritable,
      isReadable,
      isRwx,
      isPackedAnomaly,
    });
  }

  // Check entry point section anomaly
  if (entryPointRva > 0 && sections.length > 0) {
    const epSec = sections.find(
      (s) =>
        entryPointRva >= s.virtualAddress &&
        entryPointRva < s.virtualAddress + Math.max(s.virtualSize, s.rawSize),
    );
    if (!epSec) {
      anomalies.push(`Entry point RVA 0x${entryPointRva.toString(16)} is outside all sections`);
    } else if (!epSec.isExecutable) {
      anomalies.push(`Entry point RVA lies in non-executable section '${epSec.name}'`);
    }
  }

  // Parse Imports (Data Directory 1)
  const imports: PeImportDll[] = [];
  const importDir = getDataDir(1);
  if (importDir.rva > 0) {
    let descOff = rvaToOffset(importDir.rva, sections, sizeOfHeaders);
    let dllGuard = 0;
    while (descOff >= 0 && descOff + 20 <= buffer.length && dllGuard < 256) {
      const origFirstThunk = view.getUint32(descOff, true);
      const nameRva = view.getUint32(descOff + 12, true);
      const firstThunk = view.getUint32(descOff + 16, true);
      if (origFirstThunk === 0 && nameRva === 0 && firstThunk === 0) break;

      const nameOff = rvaToOffset(nameRva, sections, sizeOfHeaders);
      const dllName = nameOff >= 0 ? readCString(buffer, nameOff, 128) : "";
      const thunkRva = origFirstThunk !== 0 ? origFirstThunk : firstThunk;
      const functions: PeImportFunction[] = [];

      if (thunkRva > 0) {
        let thunkOff = rvaToOffset(thunkRva, sections, sizeOfHeaders);
        const step = is64Bit ? 8 : 4;
        let fnGuard = 0;
        while (thunkOff >= 0 && thunkOff + step <= buffer.length && fnGuard < 2048) {
          if (is64Bit) {
            const val = view.getBigUint64(thunkOff, true);
            if (val === 0n) break;
            if ((val & 0x8000000000000000n) !== 0n) {
              const ord = Number(val & 0xffffn);
              functions.push({ name: `ord${ord}`, ordinal: ord });
            } else {
              const hintNameOff = rvaToOffset(Number(val & 0x7fffffffn), sections, sizeOfHeaders);
              if (hintNameOff >= 0 && hintNameOff + 2 < buffer.length) {
                const hint = view.getUint16(hintNameOff, true);
                const fnName = readCString(buffer, hintNameOff + 2, 256);
                if (fnName) functions.push({ name: fnName, hint });
              }
            }
          } else {
            const val = view.getUint32(thunkOff, true);
            if (val === 0) break;
            if ((val & 0x80000000) !== 0) {
              const ord = val & 0xffff;
              functions.push({ name: `ord${ord}`, ordinal: ord });
            } else {
              const hintNameOff = rvaToOffset(val, sections, sizeOfHeaders);
              if (hintNameOff >= 0 && hintNameOff + 2 < buffer.length) {
                const hint = view.getUint16(hintNameOff, true);
                const fnName = readCString(buffer, hintNameOff + 2, 256);
                if (fnName) functions.push({ name: fnName, hint });
              }
            }
          }
          thunkOff += step;
          fnGuard++;
        }
      }

      if (dllName) {
        imports.push({ dll: dllName, functions });
      }
      descOff += 20;
      dllGuard++;
    }
  }

  if (imports.length === 0) {
    anomalies.push("Empty Import Directory (possible packed binary or dynamic API resolution)");
  }

  const imphash = computeImphash(imports);
  const suspiciousApiClusters = detectSuspiciousApiClusters(imports);

  // Parse Exports (Data Directory 0)
  const exports: PeExport[] = [];
  const exportDir = getDataDir(0);
  if (exportDir.rva > 0) {
    const expOff = rvaToOffset(exportDir.rva, sections, sizeOfHeaders);
    if (expOff >= 0 && expOff + 40 <= buffer.length) {
      const ordinalBase = view.getUint32(expOff + 16, true);
      const numFunctions = Math.min(view.getUint32(expOff + 20, true), 4096);
      const numNames = Math.min(view.getUint32(expOff + 24, true), 4096);
      const addrFuncsOff = rvaToOffset(view.getUint32(expOff + 28, true), sections, sizeOfHeaders);
      const addrNamesOff = rvaToOffset(view.getUint32(expOff + 32, true), sections, sizeOfHeaders);
      const addrOrdsOff = rvaToOffset(view.getUint32(expOff + 36, true), sections, sizeOfHeaders);

      if (addrFuncsOff >= 0 && addrNamesOff >= 0 && addrOrdsOff >= 0) {
        for (let i = 0; i < numNames; i++) {
          if (addrNamesOff + (i + 1) * 4 > buffer.length) break;
          if (addrOrdsOff + (i + 1) * 2 > buffer.length) break;
          const nameRva = view.getUint32(addrNamesOff + i * 4, true);
          const ordIndex = view.getUint16(addrOrdsOff + i * 2, true);
          if (ordIndex >= numFunctions) continue;
          if (addrFuncsOff + (ordIndex + 1) * 4 > buffer.length) continue;
          const fnRva = view.getUint32(addrFuncsOff + ordIndex * 4, true);
          const fnNameOff = rvaToOffset(nameRva, sections, sizeOfHeaders);
          const fnName = fnNameOff >= 0 ? readCString(buffer, fnNameOff, 256) : `ord_${ordinalBase + ordIndex}`;
          exports.push({
            name: fnName,
            ordinal: ordinalBase + ordIndex,
            rva: fnRva,
          });
        }
      }
    }
  }

  // Parse TLS Callbacks (Data Directory 9)
  const tlsCallbacks: string[] = [];
  const tlsDir = getDataDir(9);
  if (tlsDir.rva > 0) {
    const tlsOff = rvaToOffset(tlsDir.rva, sections, sizeOfHeaders);
    if (tlsOff >= 0) {
      const cbFieldOff = is64Bit ? tlsOff + 24 : tlsOff + 12;
      const ptrSize = is64Bit ? 8 : 4;
      if (cbFieldOff + ptrSize <= buffer.length) {
        const cbVa = is64Bit
          ? view.getBigUint64(cbFieldOff, true)
          : BigInt(view.getUint32(cbFieldOff, true));
        if (cbVa > imageBaseBig) {
          const cbRva = Number(cbVa - imageBaseBig);
          let cbOff = rvaToOffset(cbRva, sections, sizeOfHeaders);
          let guard = 0;
          while (cbOff >= 0 && cbOff + ptrSize <= buffer.length && guard < 32) {
            const targetVa = is64Bit
              ? view.getBigUint64(cbOff, true)
              : BigInt(view.getUint32(cbOff, true));
            if (targetVa === 0n) break;
            tlsCallbacks.push(`0x${targetVa.toString(16)}`);
            cbOff += ptrSize;
            guard++;
          }
        }
      }
    }
  }
  if (tlsCallbacks.length > 0) {
    anomalies.push(`TLS Callbacks present (${tlsCallbacks.length}) — executes before EntryPoint`);
  }

  // Parse .rsrc Resource Summary (Data Directory 2)
  const resources: PeResourceSummary = {
    count: 0,
    types: [],
    totalBytes: 0,
    highEntropyResources: 0,
  };
  const rsrcDir = getDataDir(2);
  if (rsrcDir.rva > 0) {
    const rsrcRootOff = rvaToOffset(rsrcDir.rva, sections, sizeOfHeaders);
    if (rsrcRootOff >= 0) {
      const typeSet = new Set<string>();
      const walkRsrc = (dirOff: number, depth: number, currentType: string): void => {
        if (depth > 3 || dirOff < 0 || dirOff + 16 > buffer.length || resources.count > 512) return;
        const numNamed = view.getUint16(dirOff + 12, true);
        const numId = view.getUint16(dirOff + 14, true);
        const total = Math.min(numNamed + numId, 128);
        for (let i = 0; i < total; i++) {
          const entryOff = dirOff + 16 + i * 8;
          if (entryOff + 8 > buffer.length) break;
          const nameOrId = view.getUint32(entryOff, true);
          const dataOrSub = view.getUint32(entryOff + 4, true);

          let label = currentType;
          if (depth === 0) {
            if ((nameOrId & 0x80000000) === 0) {
              label = RESOURCE_TYPE_NAMES[nameOrId] ?? `RT_${nameOrId}`;
            } else {
              label = "NAMED_RESOURCE";
            }
            typeSet.add(label);
          }

          if ((dataOrSub & 0x80000000) !== 0) {
            const subOff = rsrcRootOff + (dataOrSub & 0x7fffffff);
            walkRsrc(subOff, depth + 1, label);
          } else {
            const dataEntryOff = rsrcRootOff + dataOrSub;
            if (dataEntryOff + 16 <= buffer.length) {
              const dataRva = view.getUint32(dataEntryOff, true);
              const dataSize = view.getUint32(dataEntryOff + 4, true);
              resources.count++;
              resources.totalBytes += dataSize;
              const dataFileOff = rvaToOffset(dataRva, sections, sizeOfHeaders);
              if (dataFileOff >= 0 && dataSize >= 64 && dataFileOff + dataSize <= buffer.length) {
                const ent = computeShannonEntropy(
                  buffer.subarray(dataFileOff, dataFileOff + dataSize),
                );
                if (ent >= 7.0) {
                  resources.highEntropyResources++;
                }
              }
            }
          }
        }
      };
      walkRsrc(rsrcRootOff, 0, "");
      resources.types = Array.from(typeSet);
    }
  }
  if (resources.highEntropyResources > 0) {
    anomalies.push(`${resources.highEntropyResources} high-entropy resource(s) in .rsrc (possible embedded payload)`);
  }

  // Overlay Detection
  const overlay: PeOverlayInfo = {
    present: false,
    offset: 0,
    size: 0,
    entropy: 0,
  };
  if (maxRawEnd > 0 && buffer.length > maxRawEnd) {
    const ovSize = buffer.length - maxRawEnd;
    const ovEntropy = computeShannonEntropy(buffer.subarray(maxRawEnd));
    overlay.present = true;
    overlay.offset = maxRawEnd;
    overlay.size = ovSize;
    overlay.entropy = ovEntropy;
    if (ovSize > 4096 && ovEntropy >= 6.8) {
      anomalies.push(`High-entropy overlay detected (${ovSize} bytes, entropy ${ovEntropy.toFixed(2)})`);
    }
  }

  // Security Directory (Data Directory 4 — virtualAddress is a file offset in PE!)
  const secDir = getDataDir(4);
  const hasAuthenticode =
    secDir.rva > 0 &&
    secDir.size > 0 &&
    secDir.rva + secDir.size <= buffer.length;
  const securityDirectory: PeSecurityDirectory = {
    hasAuthenticode,
    virtualAddress: secDir.rva,
    size: secDir.size,
  };

  return {
    isPe: true,
    architecture: mapArchitecture(machine),
    is64Bit,
    isDll,
    isDriver,
    subsystem,
    timestamp,
    timestampIso,
    entryPointRva,
    imageBase,
    numberOfSections,
    sections,
    imports,
    imphash,
    suspiciousApiClusters,
    exports,
    tlsCallbacks,
    resources,
    overlay,
    securityDirectory,
    anomalies,
  };
}
