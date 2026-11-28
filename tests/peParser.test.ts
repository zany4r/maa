import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { isPeBuffer, parsePe } from "../src/engines/static/peParser.js";
import { parseElfMacho } from "../src/engines/static/elfMachoParser.js";
import {
  analyzeStringsAndEntropy,
  detectPackers,
} from "../src/engines/static/stringsAndEntropy.js";
import {
  parsePycHeader,
  scanShellcode,
} from "../src/engines/static/archiveAndScript.js";
import { detectSampleFormat } from "../src/mcp/server.js";

/**
 * Build a minimal, harmless synthetic PE32 buffer with .text (RX) and .rwxsec (RWX).
 */
export function buildSyntheticPe32(): Buffer {
  const buf = Buffer.alloc(0x600, 0);
  buf.write("MZ", 0, "ascii");
  buf.writeUInt32LE(0x80, 0x3c); // e_lfanew

  buf.write("PE\0\0", 0x80, "ascii");
  buf.writeUInt16LE(0x014c, 0x84); // Machine: x86
  buf.writeUInt16LE(2, 0x86); // NumberOfSections
  buf.writeUInt32LE(0x65000000, 0x88); // TimeDateStamp
  buf.writeUInt16LE(0xe0, 0x94); // SizeOfOptionalHeader
  buf.writeUInt16LE(0x0102, 0x96); // Characteristics

  buf.writeUInt16LE(0x010b, 0x98); // Magic: PE32
  buf.writeUInt32LE(0x1000, 0xa8); // AddressOfEntryPoint
  buf.writeUInt32LE(0x00400000, 0xb4); // ImageBase
  buf.writeUInt32LE(0x1000, 0xb8); // SectionAlignment
  buf.writeUInt32LE(0x200, 0xbc); // FileAlignment
  buf.writeUInt32LE(0x4000, 0xd0); // SizeOfImage
  buf.writeUInt32LE(0x200, 0xd4); // SizeOfHeaders
  buf.writeUInt16LE(3, 0xdc); // Subsystem: CUI
  buf.writeUInt32LE(16, 0xf4); // NumberOfRvaAndSizes

  // Section 1: .text
  buf.write(".text\0\0\0", 0x178, "ascii");
  buf.writeUInt32LE(0x100, 0x180);
  buf.writeUInt32LE(0x1000, 0x184);
  buf.writeUInt32LE(0x200, 0x188);
  buf.writeUInt32LE(0x200, 0x18c);
  buf.writeUInt32LE(0x60000020, 0x19c);

  // Section 2: .rwxsec
  buf.write(".rwxsec\0", 0x1a0, "ascii");
  buf.writeUInt32LE(0x200, 0x1a8);
  buf.writeUInt32LE(0x2000, 0x1ac);
  buf.writeUInt32LE(0x200, 0x1b0);
  buf.writeUInt32LE(0x400, 0x1b4);
  buf.writeUInt32LE(0xe0000020, 0x1c4);

  buf.write("SyntheticBenignTextSection", 0x200, "ascii");
  for (let i = 0; i < 0x200; i++) {
    buf[0x400 + i] = (i * 73 + 19) & 0xff;
  }
  return buf;
}

describe("PE / ELF / Static Binary Parsers", () => {
  it("parses synthetic PE32 headers, RWX sections, and entropy anomalies", () => {
    const peBuf = buildSyntheticPe32();
    assert.equal(isPeBuffer(peBuf), true);
    assert.equal(detectSampleFormat(peBuf, "synthetic.exe"), "pe32");

    const pe = parsePe(peBuf);
    assert.equal(pe.isPe, true);
    assert.equal(pe.is64Bit, false);
    assert.equal(pe.architecture, "x86");
    assert.equal(pe.sections.length, 2);
    assert.equal(pe.sections[0].name, ".text");
    assert.equal(pe.sections[1].name, ".rwxsec");
    assert.equal(pe.sections[1].isRwx, true);
    assert.ok(pe.sections[1].entropy > 7.5, "RWX section should have high entropy");
    assert.ok(pe.anomalies.some((a) => /rwx/i.test(a)));
  });

  it("rejects malformed or truncated PE headers consistently", () => {
    const tooShort = Buffer.from("MZ\x00\x00");
    assert.equal(isPeBuffer(tooShort), false);
    assert.equal(parsePe(tooShort).isPe, false);

    // e_lfanew pointing inside DOS header (< 0x40)
    const badLfanew = Buffer.alloc(0x80, 0);
    badLfanew.write("MZ", 0, "ascii");
    badLfanew.writeUInt32LE(0x10, 0x3c);
    badLfanew.write("PE\0\0", 0x10, "ascii");
    assert.equal(isPeBuffer(badLfanew), false);
    assert.equal(parsePe(badLfanew).isPe, false);
  });

  it("parses synthetic ELF64 header safely", () => {
    const elf = Buffer.alloc(64, 0);
    elf.write("\x7fELF", 0, "latin1");
    elf[4] = 2; // 64-bit
    elf[5] = 1; // little endian
    elf[6] = 1; // ELF version
    elf.writeUInt16LE(2, 16); // ET_EXEC
    elf.writeUInt16LE(0x3e, 18); // EM_X86_64
    elf.writeUInt32LE(1, 20);
    elf.writeBigUInt64LE(0x401000n, 24); // e_entry

    const info = parseElfMacho(elf);
    assert.equal(info.format, "elf64");
    assert.equal(info.architecture, "x86-64");
    assert.equal(info.endianness, "little");
    assert.equal(info.entryPoint, "0x401000");
  });

  it("avoids MPRESS false positives on benign words like COMPRESS/DECOMPRESS", () => {
    const benign = Buffer.from("DECOMPRESS_BUFFER_OK COMPRESSION_LEVEL=9");
    const packers = detectPackers(benign);
    assert.equal(
      packers.some((p) => p.name === "MPRESS"),
      false,
      "Common word COMPRESS must not trigger MPRESS packer detection"
    );

    const realMpress = Buffer.from("header .MPRESS1 section");
    assert.ok(detectPackers(realMpress).some((p) => p.name === "MPRESS"));
  });

  it("extracts strings, validates IPv4 octets, and detects padded Base64 blobs", () => {
    const b64Payload = Buffer.from("https://c2.example.invalid/beacon?id=1").toString("base64");
    assert.ok(b64Payload.endsWith("="), "Test fixture should exercise = padding");
    const buf = Buffer.from(`config="${b64Payload}" version=300.400.500.600 ip=198.51.100.42`);

    const res = analyzeStringsAndEntropy(buf);
    assert.ok(res.base64Blobs.some((b) => b.decodedPreview.includes("beacon")));
    const fakeIp = res.strings.find((s) => s.value === "300.400.500.600");
    if (fakeIp) {
      assert.notEqual(fakeIp.category, "ip");
    }
  });

  it("parses .pyc header and detects shellcode gadgets without 2-byte SCASD noise", () => {
    // Synthetic Python 3.12 .pyc header
    const pyc = Buffer.alloc(16, 0);
    pyc.writeUInt16LE(3531, 0);
    pyc[2] = 0x0d;
    pyc[3] = 0x0a;
    pyc.writeUInt32LE(0, 4);
    pyc.writeUInt32LE(1700000000, 8);
    const pycInfo = parsePycHeader(pyc);
    assert.ok(pycInfo);
    assert.equal(pycInfo.pythonVersion, "Python 3.12");

    // Single 0xaf 0x75 should not trigger egghunter_scas
    const benignBytes = Buffer.from([0x01, 0x02, 0xaf, 0x75, 0x03, 0x04]);
    assert.equal(
      scanShellcode(benignBytes).some((f) => f.kind === "egghunter_scas"),
      false
    );

    // Double scasd; jnz (af 75 <disp> af 75) should trigger
    const eggHunter = Buffer.from([0xaf, 0x75, 0xfd, 0xaf, 0x75, 0xf8]);
    assert.ok(scanShellcode(eggHunter).some((f) => f.kind === "egghunter_scas"));
  });
});
