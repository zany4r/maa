import { computeShannonEntropy } from "../../evidence/ledger.js";
import type {
  BinaryHardeningInfo,
  ElfMachoInfo,
  ElfMachoSection,
  ElfMachoSegment,
} from "../../types/index.js";

const ELF_MAGIC = 0x7f454c46; // \x7fELF
const MACHO_MH_MAGIC = 0xfeedface;
const MACHO_MH_CIGAM = 0xcefaedfe;
const MACHO_MH_MAGIC_64 = 0xfeedfacf;
const MACHO_MH_CIGAM_64 = 0xcffaedfe;
const MACHO_FAT_MAGIC = 0xcafebabe;
const MACHO_FAT_CIGAM = 0xbebafeca;

const SUSPICIOUS_UNIX_SYMBOLS = new Set([
  "ptrace",
  "_ptrace",
  "prctl",
  "mprotect",
  "dlopen",
  "dlsym",
  "execve",
  "system",
  "popen",
  "socket",
  "connect",
  "bind",
  "listen",
  "accept",
  "fork",
  "vfork",
  "clone",
  "memfd_create",
  "process_vm_writev",
  "task_for_pid",
  "_task_for_pid",
  "mach_vm_write",
  "mach_vm_protect",
  "ld_preload",
  "dyld_insert_libraries",
]);

function readCString(buf: Uint8Array, offset: number, maxLen = 256): string {
  if (offset < 0 || offset >= buf.length) return "";
  const end = Math.min(buf.length, offset + maxLen);
  let i = offset;
  while (i < end && buf[i] !== 0) i++;
  return Buffer.from(buf.subarray(offset, i)).toString("utf8");
}

function readUint64AsHex(
  view: DataView,
  offset: number,
  le: boolean,
): string {
  return `0x${view.getBigUint64(offset, le).toString(16)}`;
}

function mapElfMachine(machine: number): string {
  switch (machine) {
    case 3:
      return "x86";
    case 8:
      return "MIPS";
    case 20:
      return "PowerPC";
    case 21:
      return "PowerPC64";
    case 40:
      return "ARM";
    case 62:
      return "x86-64";
    case 183:
      return "AArch64";
    case 243:
      return "RISC-V";
    default:
      return `Machine(${machine})`;
  }
}

function mapElfType(eType: number): string {
  switch (eType) {
    case 1:
      return "ET_REL (Relocatable)";
    case 2:
      return "ET_EXEC (Executable)";
    case 3:
      return "ET_DYN (Shared/PIE)";
    case 4:
      return "ET_CORE (Core)";
    default:
      return `Unknown (${eType})`;
  }
}

function mapElfPhType(pType: number): string {
  switch (pType) {
    case 0:
      return "PT_NULL";
    case 1:
      return "PT_LOAD";
    case 2:
      return "PT_DYNAMIC";
    case 3:
      return "PT_INTERP";
    case 4:
      return "PT_NOTE";
    case 6:
      return "PT_PHDR";
    case 7:
      return "PT_TLS";
    case 0x6474e550:
      return "PT_GNU_EH_FRAME";
    case 0x6474e551:
      return "PT_GNU_STACK";
    case 0x6474e552:
      return "PT_GNU_RELRO";
    default:
      return `PT_0x${pType.toString(16)}`;
  }
}

function parseElf(buffer: Uint8Array): ElfMachoInfo {
  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  const eiClass = buffer[4]; // 1 = 32-bit, 2 = 64-bit
  const eiData = buffer[5]; // 1 = LE, 2 = BE
  const le = eiData !== 2;
  const is64 = eiClass === 2;
  const format = is64 ? "elf64" : "elf32";

  const anomalies: string[] = [];
  if (buffer.length < (is64 ? 64 : 52)) {
    return {
      format,
      architecture: "unknown",
      endianness: le ? "little" : "big",
      entryPoint: "0x0",
      fileType: "Truncated ELF",
      sections: [],
      segments: [],
      suspiciousSymbols: [],
      initializers: [],
      hardening: { nx: null, pie: null, canary: null, relro: null, stripped: null },
      anomalies: ["Truncated ELF header"],
    };
  }

  const eType = view.getUint16(16, le);
  const eMachine = view.getUint16(18, le);
  const entryPoint = is64
    ? readUint64AsHex(view, 24, le)
    : `0x${view.getUint32(24, le).toString(16)}`;

  const ePhoff = is64 ? Number(view.getBigUint64(32, le)) : view.getUint32(28, le);
  const eShoff = is64 ? Number(view.getBigUint64(40, le)) : view.getUint32(32, le);
  const ePhentsize = view.getUint16(is64 ? 54 : 42, le);
  const ePhnum = Math.min(view.getUint16(is64 ? 56 : 44, le), 128);
  const eShentsize = view.getUint16(is64 ? 58 : 46, le);
  const eShnum = Math.min(view.getUint16(is64 ? 60 : 48, le), 256);
  const eShstrndx = view.getUint16(is64 ? 62 : 50, le);

  // Segments (Program Headers)
  const segments: ElfMachoSegment[] = [];
  let hasGnuStack = false;
  let gnuStackExec = false;
  let hasGnuRelro = false;
  let dynamicOffset = 0;
  let dynamicSize = 0;

  for (let i = 0; i < ePhnum; i++) {
    const off = ePhoff + i * ePhentsize;
    if (off < 0 || off + ePhentsize > buffer.length || ePhentsize < (is64 ? 56 : 32)) break;

    const pType = view.getUint32(off, le);
    const pFlags = is64 ? view.getUint32(off + 4, le) : view.getUint32(off + 24, le);
    const pOffset = is64 ? Number(view.getBigUint64(off + 8, le)) : view.getUint32(off + 4, le);
    const pFilesz = is64 ? Number(view.getBigUint64(off + 32, le)) : view.getUint32(off + 16, le);
    const pMemsz = is64 ? Number(view.getBigUint64(off + 40, le)) : view.getUint32(off + 20, le);

    const flags: string[] = [];
    if ((pFlags & 4) !== 0) flags.push("R");
    if ((pFlags & 2) !== 0) flags.push("W");
    if ((pFlags & 1) !== 0) flags.push("X");

    const typeName = mapElfPhType(pType);
    if (pType === 0x6474e551) {
      hasGnuStack = true;
      gnuStackExec = (pFlags & 1) !== 0;
    } else if (pType === 0x6474e552) {
      hasGnuRelro = true;
    } else if (pType === 2) {
      dynamicOffset = pOffset;
      dynamicSize = pFilesz;
    }

    if ((pFlags & 2) !== 0 && (pFlags & 1) !== 0) {
      anomalies.push(`Writable+Executable segment (${typeName})`);
    }

    segments.push({
      type: typeName,
      offset: pOffset,
      fileSize: pFilesz,
      memSize: pMemsz,
      flags,
    });
  }

  // Check DT_BIND_NOW in PT_DYNAMIC for Full RELRO
  let hasBindNow = false;
  if (dynamicOffset > 0 && dynamicSize > 0 && dynamicOffset + dynamicSize <= buffer.length) {
    const entrySize = is64 ? 16 : 8;
    for (let pos = dynamicOffset; pos + entrySize <= dynamicOffset + dynamicSize; pos += entrySize) {
      const tag = is64 ? Number(view.getBigInt64(pos, le)) : view.getInt32(pos, le);
      const val = is64 ? Number(view.getBigUint64(pos + 8, le)) : view.getUint32(pos + 4, le);
      if (tag === 0) break;
      if (tag === 24 /* DT_BIND_NOW */) hasBindNow = true;
      if (tag === 30 /* DT_FLAGS */ && (val & 0x8) !== 0) hasBindNow = true;
      if (tag === 0x6ffffffb /* DT_FLAGS_1 */ && (val & 0x1) !== 0) hasBindNow = true;
    }
  }

  // Sections
  interface RawElfSec {
    shName: number;
    shType: number;
    shFlags: number;
    shOffset: number;
    shSize: number;
    shLink: number;
    shEntsize: number;
  }
  const rawSecs: RawElfSec[] = [];
  for (let i = 0; i < eShnum; i++) {
    const off = eShoff + i * eShentsize;
    if (off < 0 || off + eShentsize > buffer.length || eShentsize < (is64 ? 64 : 40)) break;
    rawSecs.push({
      shName: view.getUint32(off, le),
      shType: view.getUint32(off + 4, le),
      shFlags: is64 ? Number(view.getBigUint64(off + 8, le)) : view.getUint32(off + 8, le),
      shOffset: is64 ? Number(view.getBigUint64(off + 24, le)) : view.getUint32(off + 16, le),
      shSize: is64 ? Number(view.getBigUint64(off + 32, le)) : view.getUint32(off + 20, le),
      shLink: view.getUint32(is64 ? off + 40 : off + 24, le),
      shEntsize: is64 ? Number(view.getBigUint64(off + 56, le)) : view.getUint32(off + 36, le),
    });
  }

  const shstrtabSec = eShstrndx < rawSecs.length ? rawSecs[eShstrndx] : undefined;
  const sections: ElfMachoSection[] = [];
  const initializers: string[] = [];
  let hasSymtab = false;
  let hasAnySymbolTable = false;
  const symbolNames = new Set<string>();

  for (const rs of rawSecs) {
    const name = shstrtabSec
      ? readCString(buffer, shstrtabSec.shOffset + rs.shName, 128)
      : "";
    const isWrite = (rs.shFlags & 0x1) !== 0;
    const isAlloc = (rs.shFlags & 0x2) !== 0;
    const isExec = (rs.shFlags & 0x4) !== 0;

    const flags: string[] = [];
    if (isWrite) flags.push("WRITE");
    if (isAlloc) flags.push("ALLOC");
    if (isExec) flags.push("EXEC");

    let entropy = 0;
    if (rs.shType !== 8 /* SHT_NOBITS */ && rs.shSize > 0 && rs.shOffset < buffer.length) {
      const end = Math.min(buffer.length, rs.shOffset + rs.shSize);
      entropy = computeShannonEntropy(buffer.subarray(rs.shOffset, end));
      if (entropy >= 7.2) {
        anomalies.push(`High-entropy ELF section '${name}' (${entropy.toFixed(2)})`);
      }
    }

    if (
      name === ".init" ||
      name === ".init_array" ||
      name === ".fini_array" ||
      name === ".preinit_array" ||
      name === ".ctors"
    ) {
      initializers.push(name);
    }

    if (rs.shType === 2 /* SHT_SYMTAB */) hasSymtab = true;

    // Parse .symtab (2) and .dynsym (11)
    if ((rs.shType === 2 || rs.shType === 11) && rs.shEntsize > 0 && rs.shLink < rawSecs.length) {
      hasAnySymbolTable = true;
      const strSec = rawSecs[rs.shLink];
      const count = Math.min(Math.floor(rs.shSize / rs.shEntsize), 4096);
      for (let j = 0; j < count; j++) {
        const symOff = rs.shOffset + j * rs.shEntsize;
        if (symOff + 4 > buffer.length) break;
        const stName = view.getUint32(symOff, le);
        if (stName > 0 && strSec.shOffset + stName < buffer.length) {
          const sym = readCString(buffer, strSec.shOffset + stName, 128);
          if (sym) symbolNames.add(sym);
        }
      }
    }

    sections.push({
      name,
      offset: rs.shOffset,
      size: rs.shSize,
      entropy,
      flags,
      isExecutable: isExec,
      isWritable: isWrite,
    });
  }

  const suspiciousSymbols = Array.from(symbolNames)
    .filter((s) => SUSPICIOUS_UNIX_SYMBOLS.has(s.toLowerCase()))
    .sort();

  const hasCanary =
    symbolNames.has("__stack_chk_fail") || symbolNames.has("__stack_chk_guard");

  const hardening: BinaryHardeningInfo = {
    nx: hasGnuStack ? !gnuStackExec : null,
    pie: eType === 3 ? true : eType === 2 ? false : null,
    canary: hasAnySymbolTable ? hasCanary : null,
    relro: hasGnuRelro ? (hasBindNow ? "full" : "partial") : "none",
    stripped: rawSecs.length > 0 ? !hasSymtab : null,
  };

  if (hardening.nx === false) anomalies.push("NX disabled (executable PT_GNU_STACK)");
  if (hardening.pie === false) anomalies.push("PIE disabled (ET_EXEC fixed base)");
  if (hardening.stripped === true) anomalies.push("Binary is stripped (.symtab absent)");

  return {
    format,
    architecture: mapElfMachine(eMachine),
    endianness: le ? "little" : "big",
    entryPoint,
    fileType: mapElfType(eType),
    sections,
    segments,
    suspiciousSymbols,
    initializers,
    hardening,
    anomalies,
  };
}

function mapMachoCpu(cputype: number): string {
  switch (cputype) {
    case 7:
      return "x86";
    case 0x01000007:
      return "x86-64";
    case 12:
      return "ARM";
    case 0x0100000c:
      return "ARM64";
    default:
      return `CPU(0x${cputype.toString(16)})`;
  }
}

function mapMachoFileType(ft: number): string {
  switch (ft) {
    case 1:
      return "MH_OBJECT";
    case 2:
      return "MH_EXECUTE";
    case 6:
      return "MH_DYLIB";
    case 8:
      return "MH_BUNDLE";
    default:
      return `MH_TYPE_${ft}`;
  }
}

function parseSingleMacho(buffer: Uint8Array, baseOffset = 0): ElfMachoInfo {
  const view = new DataView(buffer.buffer, buffer.byteOffset + baseOffset, buffer.byteLength - baseOffset);
  const magic = view.getUint32(0, false);
  const is64 = magic === MACHO_MH_MAGIC_64 || magic === MACHO_MH_CIGAM_64;
  // In memory (big-endian read of magic): 0xfeedfacf is BE, 0xcffaedfe is LE
  const le = magic === MACHO_MH_CIGAM || magic === MACHO_MH_CIGAM_64;
  const format = is64 ? "macho64" : "macho32";

  const headerSize = is64 ? 32 : 28;
  if (view.byteLength < headerSize) {
    return {
      format,
      architecture: "unknown",
      endianness: le ? "little" : "big",
      entryPoint: "0x0",
      fileType: "Truncated Mach-O",
      sections: [],
      segments: [],
      suspiciousSymbols: [],
      initializers: [],
      hardening: { nx: null, pie: null, canary: null, relro: null, stripped: null },
      anomalies: ["Truncated Mach-O header"],
    };
  }

  const cputype = view.getInt32(4, le);
  const filetype = view.getUint32(12, le);
  const ncmds = Math.min(view.getUint32(16, le), 256);
  const flags = view.getUint32(24, le);

  const pie = (flags & 0x200000) !== 0; // MH_PIE
  const allowStackExec = (flags & 0x20000) !== 0; // MH_ALLOW_STACK_EXECUTION

  const segments: ElfMachoSegment[] = [];
  const sections: ElfMachoSection[] = [];
  const anomalies: string[] = [];
  const initializers: string[] = [];
  const symbolNames = new Set<string>();
  let entryPoint = "0x0";
  let hasCodeSignature = false;
  let symtabPresent = false;

  let cmdOff = headerSize;
  for (let i = 0; i < ncmds; i++) {
    if (cmdOff + 8 > view.byteLength) break;
    const cmd = view.getUint32(cmdOff, le);
    const cmdsize = view.getUint32(cmdOff + 4, le);
    if (cmdsize < 8 || cmdOff + cmdsize > view.byteLength) break;

    if (cmd === 0x1 || cmd === 0x19) {
      // LC_SEGMENT / LC_SEGMENT_64
      const seg64 = cmd === 0x19;
      const segName = readCString(
        buffer,
        baseOffset + cmdOff + 8,
        16,
      );
      const vmsize = seg64
        ? Number(view.getBigUint64(cmdOff + 32, le))
        : view.getUint32(cmdOff + 28, le);
      const fileoff = seg64
        ? Number(view.getBigUint64(cmdOff + 40, le))
        : view.getUint32(cmdOff + 32, le);
      const filesize = seg64
        ? Number(view.getBigUint64(cmdOff + 48, le))
        : view.getUint32(cmdOff + 36, le);
      const initprot = view.getUint32(cmdOff + (seg64 ? 60 : 44), le);
      const nsects = Math.min(view.getUint32(cmdOff + (seg64 ? 64 : 48), le), 128);

      const segFlags: string[] = [];
      if ((initprot & 1) !== 0) segFlags.push("R");
      if ((initprot & 2) !== 0) segFlags.push("W");
      if ((initprot & 4) !== 0) segFlags.push("X");

      if ((initprot & 2) !== 0 && (initprot & 4) !== 0) {
        anomalies.push(`Writable+Executable Mach-O segment '${segName}'`);
      }

      segments.push({
        type: segName || "SEGMENT",
        offset: fileoff,
        fileSize: filesize,
        memSize: vmsize,
        flags: segFlags,
      });

      const sectStructSize = seg64 ? 80 : 68;
      let sectOff = cmdOff + (seg64 ? 72 : 56);
      for (let s = 0; s < nsects; s++) {
        if (sectOff + sectStructSize > cmdOff + cmdsize) break;
        const sectName = readCString(buffer, baseOffset + sectOff, 16);
        const sSize = seg64
          ? Number(view.getBigUint64(sectOff + 40, le))
          : view.getUint32(sectOff + 36, le);
        const sOffset = view.getUint32(sectOff + (seg64 ? 48 : 40), le);
        const sFlags = view.getUint32(sectOff + (seg64 ? 64 : 56), le);

        let entropy = 0;
        const absOff = baseOffset + sOffset;
        if (sSize > 0 && absOff < buffer.length) {
          const end = Math.min(buffer.length, absOff + sSize);
          entropy = computeShannonEntropy(buffer.subarray(absOff, end));
          if (entropy >= 7.2) {
            anomalies.push(`High-entropy Mach-O section '${sectName}' (${entropy.toFixed(2)})`);
          }
        }

        if (sectName === "__mod_init_func") {
          initializers.push("__mod_init_func");
        }

        const isExec = (sFlags & 0x80000000) !== 0 || (initprot & 4) !== 0;
        const isWrite = (initprot & 2) !== 0;

        sections.push({
          name: `${segName},${sectName}`,
          offset: sOffset,
          size: sSize,
          entropy,
          flags: segFlags,
          isExecutable: isExec,
          isWritable: isWrite,
        });

        sectOff += sectStructSize;
      }
    } else if (cmd === 0x80000028 /* LC_MAIN */ && cmdsize >= 16) {
      const entryOff = view.getBigUint64(cmdOff + 8, le);
      entryPoint = `0x${entryOff.toString(16)}`;
    } else if (cmd === 0x1d /* LC_CODE_SIGNATURE */) {
      hasCodeSignature = true;
    } else if (cmd === 0x2 /* LC_SYMTAB */ && cmdsize >= 24) {
      symtabPresent = true;
      const symoff = view.getUint32(cmdOff + 8, le);
      const nsyms = Math.min(view.getUint32(cmdOff + 12, le), 4096);
      const stroff = view.getUint32(cmdOff + 16, le);
      const strsize = view.getUint32(cmdOff + 20, le);
      const nlistSize = is64 ? 16 : 12;
      for (let j = 0; j < nsyms; j++) {
        const nOff = symoff + j * nlistSize;
        if (nOff + 4 > view.byteLength) break;
        const strIdx = view.getUint32(nOff, le);
        if (strIdx > 0 && strIdx < strsize && baseOffset + stroff + strIdx < buffer.length) {
          const sym = readCString(buffer, baseOffset + stroff + strIdx, 128);
          if (sym) symbolNames.add(sym);
        }
      }
    }

    cmdOff += cmdsize;
  }

  if (!hasCodeSignature) {
    anomalies.push("No LC_CODE_SIGNATURE load command (unsigned Mach-O)");
  }
  if (!pie && filetype === 2) {
    anomalies.push("MH_PIE flag not set on Mach-O executable");
  }

  const suspiciousSymbols = Array.from(symbolNames)
    .filter((s) => SUSPICIOUS_UNIX_SYMBOLS.has(s.toLowerCase()))
    .sort();

  const hasCanary =
    symbolNames.has("___stack_chk_fail") || symbolNames.has("___stack_chk_guard");

  return {
    format,
    architecture: mapMachoCpu(cputype),
    endianness: le ? "little" : "big",
    entryPoint,
    fileType: mapMachoFileType(filetype),
    sections,
    segments,
    suspiciousSymbols,
    initializers,
    hardening: {
      nx: !allowStackExec,
      pie,
      canary: symtabPresent ? hasCanary : null,
      relro: null,
      stripped: symtabPresent ? symbolNames.size === 0 : true,
    },
    anomalies,
  };
}

/**
 * Parse an ELF32/ELF64 or Mach-O (32/64/Fat) binary buffer, extracting
 * headers, segments/sections with entropy, suspicious symbols, initializers,
 * and NX/PIE/canary/RELRO hardening checks.
 */
export function parseElfMacho(buffer: Uint8Array): ElfMachoInfo {
  const unknown: ElfMachoInfo = {
    format: "unknown",
    architecture: "unknown",
    endianness: "little",
    entryPoint: "0x0",
    fileType: "Unknown",
    sections: [],
    segments: [],
    suspiciousSymbols: [],
    initializers: [],
    hardening: { nx: null, pie: null, canary: null, relro: null, stripped: null },
    anomalies: [],
  };

  if (buffer.length < 16) return unknown;
  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  const magicBE = view.getUint32(0, false);

  if (magicBE === ELF_MAGIC) {
    return parseElf(buffer);
  }

  if (
    magicBE === MACHO_MH_MAGIC ||
    magicBE === MACHO_MH_CIGAM ||
    magicBE === MACHO_MH_MAGIC_64 ||
    magicBE === MACHO_MH_CIGAM_64
  ) {
    return parseSingleMacho(buffer, 0);
  }

  if (magicBE === MACHO_FAT_MAGIC || magicBE === MACHO_FAT_CIGAM) {
    const le = magicBE === MACHO_FAT_CIGAM;
    const nfat = view.getUint32(4, le);
    // Distinguish Mach-O Fat from Java .class (which also starts with 0xCAFEBABE, version >= 45)
    if (nfat > 0 && nfat <= 16 && 8 + nfat * 20 <= buffer.length) {
      const firstSliceOffset = view.getUint32(8 + 8, le);
      const firstSliceSize = view.getUint32(8 + 12, le);
      if (firstSliceOffset > 0 && firstSliceOffset + firstSliceSize <= buffer.length) {
        const inner = parseSingleMacho(buffer, firstSliceOffset);
        return {
          ...inner,
          format: "macho_fat",
          fileType: `Universal/Fat (${nfat} slices) -> ${inner.fileType}`,
        };
      }
    }
  }

  return unknown;
}
