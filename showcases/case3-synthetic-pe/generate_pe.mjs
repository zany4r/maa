import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

/**
 * Generates a minimal, structurally valid PE32+ (AMD64) binary fixture
 * for static triage demonstration. Contains NO executable payload — only
 * benign stub bytes (`ret`), standard PE headers, import directory entries,
 * and defanged RFC-5737 / RFC-2606 indicator strings.
 */
function buildSyntheticPE64() {
  const totalSize = 0xe00; // headers (0x400) + .text (0x200) + .rdata (0x400) + .idata (0x400)
  const buf = Buffer.alloc(totalSize, 0);

  // 1. DOS Header (0x00 - 0x40)
  buf.write("MZ", 0x00, "ascii");
  buf.writeUInt32LE(0x80, 0x3c); // e_lfanew -> 0x80

  // 2. PE Signature (0x80)
  buf.write("PE\0\0", 0x80, "ascii");

  // 3. COFF File Header (0x84 - 0x98, 20 bytes)
  const coff = 0x84;
  buf.writeUInt16LE(0x8664, coff + 0x00); // Machine: IMAGE_FILE_MACHINE_AMD64
  buf.writeUInt16LE(3, coff + 0x02); // NumberOfSections: 3
  buf.writeUInt32LE(0x67400000, coff + 0x04); // TimeDateStamp (fixed deterministic)
  buf.writeUInt32LE(0, coff + 0x08); // PointerToSymbolTable
  buf.writeUInt32LE(0, coff + 0x0c); // NumberOfSymbols
  buf.writeUInt16LE(0xf0, coff + 0x10); // SizeOfOptionalHeader (240 bytes for PE32+)
  buf.writeUInt16LE(0x0022, coff + 0x12); // Characteristics: EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

  // 4. Optional Header PE32+ (0x98 - 0x188, 240 bytes)
  const opt = 0x98;
  buf.writeUInt16LE(0x020b, opt + 0x00); // Magic: PE32+
  buf.writeUInt8(14, opt + 0x02); // MajorLinkerVersion
  buf.writeUInt8(0, opt + 0x03); // MinorLinkerVersion
  buf.writeUInt32LE(0x200, opt + 0x04); // SizeOfCode
  buf.writeUInt32LE(0x800, opt + 0x08); // SizeOfInitializedData
  buf.writeUInt32LE(0, opt + 0x0c); // SizeOfUninitializedData
  buf.writeUInt32LE(0x1000, opt + 0x10); // AddressOfEntryPoint
  buf.writeUInt32LE(0x1000, opt + 0x14); // BaseOfCode
  buf.writeBigUInt64LE(0x140000000n, opt + 0x18); // ImageBase
  buf.writeUInt32LE(0x1000, opt + 0x20); // SectionAlignment
  buf.writeUInt32LE(0x200, opt + 0x24); // FileAlignment
  buf.writeUInt16LE(6, opt + 0x28); // MajorOperatingSystemVersion
  buf.writeUInt16LE(0, opt + 0x2a); // MinorOperatingSystemVersion
  buf.writeUInt16LE(6, opt + 0x30); // MajorSubsystemVersion
  buf.writeUInt16LE(0, opt + 0x32); // MinorSubsystemVersion
  buf.writeUInt32LE(0x4000, opt + 0x38); // SizeOfImage
  buf.writeUInt32LE(0x400, opt + 0x3c); // SizeOfHeaders
  buf.writeUInt16LE(3, opt + 0x44); // Subsystem: IMAGE_SUBSYSTEM_WINDOWS_CUI
  buf.writeUInt16LE(0x8160, opt + 0x46); // DllCharacteristics: HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER_AWARE
  buf.writeBigUInt64LE(0x100000n, opt + 0x48); // SizeOfStackReserve
  buf.writeBigUInt64LE(0x1000n, opt + 0x50); // SizeOfStackCommit
  buf.writeBigUInt64LE(0x100000n, opt + 0x58); // SizeOfHeapReserve
  buf.writeBigUInt64LE(0x1000n, opt + 0x60); // SizeOfHeapCommit
  buf.writeUInt32LE(16, opt + 0x6c); // NumberOfRvaAndSizes

  // DataDirectory[1]: Import Table (at opt + 0x70 + 8)
  buf.writeUInt32LE(0x3000, opt + 0x78); // Import Directory RVA
  buf.writeUInt32LE(0x50, opt + 0x7c); // Import Directory Size (4 descriptors * 20 bytes)

  // 5. Section Headers (0x188, 3 * 40 bytes = 120 bytes)
  const writeSection = (idx, name, vsize, rva, rawSize, rawPtr, chars) => {
    const off = 0x188 + idx * 40;
    buf.write(name.slice(0, 8), off, "ascii");
    buf.writeUInt32LE(vsize, off + 0x08);
    buf.writeUInt32LE(rva, off + 0x0c);
    buf.writeUInt32LE(rawSize, off + 0x10);
    buf.writeUInt32LE(rawPtr, off + 0x14);
    buf.writeUInt32LE(chars, off + 0x24);
  };

  writeSection(0, ".text", 0x200, 0x1000, 0x200, 0x400, 0x60000020);
  writeSection(1, ".rdata", 0x400, 0x2000, 0x400, 0x600, 0x40000040);
  writeSection(2, ".idata", 0x400, 0x3000, 0x400, 0xa00, 0xc0000040);

  // 6. .text section (0x400): benign `xor eax, eax; ret` stub
  buf.writeUInt8(0x31, 0x400);
  buf.writeUInt8(0xc0, 0x401);
  buf.writeUInt8(0xc3, 0x402);

  // 7. .rdata section (0x600): defanged indicator strings
  const rdataStrings = [
    "http://192.0.2.99/gate.php",
    "http://telemetry.example.invalid/v1/report",
    "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
    "Global\\SyntheticLoaderShowcase_01",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
    "SeDebugPrivilege",
  ];
  let strCursor = 0x600;
  for (const s of rdataStrings) {
    buf.write(s + "\0", strCursor, "ascii");
    strCursor += s.length + 1;
  }

  // 8. .idata section (0xa00, RVA 0x3000)
  // Layout inside .idata:
  //   0x000 - 0x050: 3 IMAGE_IMPORT_DESCRIPTORs + 1 null terminator (4 * 20 bytes)
  //   0x060 - 0x100: ILTs (64-bit entries, 8 bytes each + 8-byte null per DLL)
  //   0x120 - 0x1c0: IATs (mirror of ILTs)
  //   0x1e0 - ...  : DLL names + Hint/Name entries
  const idataBase = 0xa00;
  const idataRva = 0x3000;

  const imports = [
    {
      dll: "KERNEL32.dll",
      funcs: [
        "VirtualAlloc",
        "WriteProcessMemory",
        "CreateRemoteThread",
        "GetProcAddress",
        "LoadLibraryA",
        "IsDebuggerPresent",
      ],
    },
    {
      dll: "WININET.dll",
      funcs: ["InternetOpenA", "InternetOpenUrlA"],
    },
    {
      dll: "ADVAPI32.dll",
      funcs: ["RegSetValueExA"],
    },
  ];

  let iltOffset = 0x60;
  let iatOffset = 0x120;
  let strOffset = 0x1e0;

  imports.forEach((imp, idx) => {
    const descOff = idataBase + idx * 20;
    const iltRva = idataRva + iltOffset;
    const iatRva = idataRva + iatOffset;

    // Write DLL name
    const dllNameRva = idataRva + strOffset;
    buf.write(imp.dll + "\0", idataBase + strOffset, "ascii");
    strOffset += imp.dll.length + 1;
    if (strOffset % 2 !== 0) strOffset++;

    // IMAGE_IMPORT_DESCRIPTOR
    buf.writeUInt32LE(iltRva, descOff + 0x00); // OriginalFirstThunk
    buf.writeUInt32LE(0, descOff + 0x04); // TimeDateStamp
    buf.writeUInt32LE(0, descOff + 0x08); // ForwarderChain
    buf.writeUInt32LE(dllNameRva, descOff + 0x0c); // Name
    buf.writeUInt32LE(iatRva, descOff + 0x10); // FirstThunk

    for (const fn of imp.funcs) {
      const hintNameRva = idataRva + strOffset;
      buf.writeUInt16LE(0, idataBase + strOffset); // Hint = 0
      buf.write(fn + "\0", idataBase + strOffset + 2, "ascii");
      strOffset += 2 + fn.length + 1;
      if (strOffset % 2 !== 0) strOffset++;

      buf.writeBigUInt64LE(BigInt(hintNameRva), idataBase + iltOffset);
      buf.writeBigUInt64LE(BigInt(hintNameRva), idataBase + iatOffset);
      iltOffset += 8;
      iatOffset += 8;
    }

    // Null-terminate ILT and IAT for this DLL
    iltOffset += 8;
    iatOffset += 8;
  });

  return buf;
}

const pe = buildSyntheticPE64();
const outPath = path.join(__dirname, "synthetic_loader.bin");
fs.writeFileSync(outPath, pe);
console.log(`Wrote synthetic_loader.bin (${pe.length} bytes)`);
