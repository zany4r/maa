import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { gzipSync, deflateSync } from "node:zlib";

import { discoverReBackends } from "../src/bridges/engineManager.js";
import {
  DEFAULT_IDA_HOST,
  DEFAULT_IDA_PORT,
  buildIdaRpcPayload,
  getIdaLiveEndpoint,
} from "../src/bridges/idaBridge.js";
import {
  buildGhidraHeadlessArgs,
  getGhidraCacheDir,
} from "../src/bridges/ghidraBridge.js";
import {
  parseRizinBytesJson,
  parseRizinDisasmJson,
  parseRizinFunctionsJson,
  parseRizinXrefsJson,
  sanitizeRizinTarget,
} from "../src/bridges/rizinBridge.js";
import { isJavaTarget, selectReBackend } from "../src/bridges/reSession.js";
import {
  bruteforceSingleByteXor,
  decodeBase64,
  decodeBytes,
  decodeHex,
  decodeRc4,
  decodeRepeatingXor,
  decodeSingleByteXor,
  decompressBuffer,
} from "../src/analysis/byteDecoder.js";
import { deobfuscateScript } from "../src/analysis/deobfuscator.js";
import { buildYaraRule } from "../src/analysis/yaraEngine.js";
import { buildSigmaFromFindings } from "../src/analysis/sigmaGenerator.js";
import { formatAnalystReport } from "../src/analysis/reportFormatter.js";
import { buildBinaryOverview } from "../src/analysis/binaryOverview.js";
import type { EnginesDiscoveryResult } from "../src/types/index.js";

function buildPeWithSuspiciousIndicators(): Buffer {
  const buf = Buffer.alloc(0x800, 0);
  buf.write("MZ", 0, "ascii");
  buf.writeUInt32LE(0x80, 0x3c);
  buf.write("PE\0\0", 0x80, "ascii");
  buf.writeUInt16LE(0x014c, 0x84);
  buf.writeUInt16LE(2, 0x86);
  buf.writeUInt32LE(0x65000000, 0x88);
  buf.writeUInt16LE(0xe0, 0x94);
  buf.writeUInt16LE(0x0102, 0x96);
  buf.writeUInt16LE(0x010b, 0x98);
  buf.writeUInt32LE(0x1000, 0xa8);
  buf.writeUInt32LE(0x00400000, 0xb4);
  buf.writeUInt32LE(0x1000, 0xb8);
  buf.writeUInt32LE(0x200, 0xbc);
  buf.writeUInt32LE(0x4000, 0xd0);
  buf.writeUInt32LE(0x200, 0xd4);
  buf.writeUInt16LE(3, 0xdc);
  buf.writeUInt32LE(16, 0xf4);
  buf.write(".text\0\0\0", 0x178, "ascii");
  buf.writeUInt32LE(0x100, 0x180);
  buf.writeUInt32LE(0x1000, 0x184);
  buf.writeUInt32LE(0x200, 0x188);
  buf.writeUInt32LE(0x200, 0x18c);
  buf.writeUInt32LE(0x60000020, 0x19c);
  buf.write(".rwx\0\0\0\0", 0x1a0, "ascii");
  buf.writeUInt32LE(0x200, 0x1a8);
  buf.writeUInt32LE(0x2000, 0x1ac);
  buf.writeUInt32LE(0x200, 0x1b0);
  buf.writeUInt32LE(0x400, 0x1b4);
  buf.writeUInt32LE(0xe0000020, 0x1c4);

  const indicators = [
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "http://198.51.100.77/gate.php",
    "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
  ];
  let off = 0x200;
  for (const s of indicators) {
    buf.write(s + "\0", off, "ascii");
    off += s.length + 1;
  }
  return buf;
}

describe("MAA v2.0 Interactive RE Architecture", () => {
  it("discovers RE backends in priority order and selects Java vs native backends", async () => {
    const discovery = await discoverReBackends();
    assert.ok(Array.isArray(discovery.backends));
    const ids = discovery.backends.map((b) => b.id);
    for (const expected of ["ida-live", "ida-headless", "ghidra", "rizin", "rea", "jadx"] as const) {
      assert.ok(ids.includes(expected), `Missing backend ${expected} in discoverReBackends`);
    }

    assert.equal(isJavaTarget("sample.apk"), true);
    assert.equal(isJavaTarget("library.jar"), true);
    assert.equal(isJavaTarget("implant.exe"), false);

    const mockDiscovery: EnginesDiscoveryResult = {
      backends: [
        { id: "ida-live", name: "IDA Live", available: false, ready: false, priority: 1, capabilities: [] },
        { id: "ida-headless", name: "IDA Headless", available: false, ready: false, priority: 2, capabilities: [] },
        { id: "ghidra", name: "Ghidra", available: true, ready: true, priority: 3, capabilities: ["decompile"] },
        { id: "rizin", name: "Rizin", available: true, ready: true, priority: 4, capabilities: ["decompile"] },
        { id: "rea", name: "REA", available: false, ready: false, priority: 5, capabilities: [] },
        { id: "jadx", name: "JADX", available: true, ready: true, priority: 6, capabilities: ["decompile"] },
      ],
      primaryBackend: "ghidra",
      availableBackends: ["ghidra", "rizin", "jadx"],
      idaPluginInstalled: false,
      idaLiveConnected: false,
      summary: { total: 6, availableCount: 3, readyCount: 3 },
    };

    assert.equal((await selectReBackend("sample.exe", undefined, mockDiscovery)).backend, "ghidra");
    assert.equal((await selectReBackend("sample.apk", undefined, mockDiscovery)).backend, "jadx");
    assert.equal((await selectReBackend("sample.exe", "rizin", mockDiscovery)).backend, "rizin");
  });

  it("enforces loopback-only IDA Live endpoints and formats JSON-RPC payloads", () => {
    assert.equal(getIdaLiveEndpoint(), `http://${DEFAULT_IDA_HOST}:${DEFAULT_IDA_PORT}`);
    assert.equal(getIdaLiveEndpoint("localhost", 19000), "http://localhost:19000");
    assert.throws(() => getIdaLiveEndpoint("192.168.1.50", 18473), /non-loopback/i);

    const payload = buildIdaRpcPayload("decompile", { target: "0x401000" }, 42);
    assert.deepEqual(payload, {
      jsonrpc: "2.0",
      id: 42,
      method: "decompile",
      params: { target: "0x401000" },
    });
  });

  it("builds safe Ghidra headless args (cached vs fresh) and sanitizes Rizin targets", () => {
    const cacheDir = getGhidraCacheDir("abc123");
    assert.ok(cacheDir.endsWith(path.join(".maa", "cache", "abc123", "ghidra")));

    const freshArgs = buildGhidraHeadlessArgs({
      projectDir: cacheDir,
      targetPath: "/tmp/sample.exe",
      programName: "sample.exe",
      cached: false,
      scriptDir: "/tmp/scripts",
      outJsonPath: "/tmp/out.json",
    });
    assert.ok(freshArgs.includes("-import"));
    assert.ok(freshArgs.includes("-overwrite"));
    assert.equal(freshArgs.includes("-noanalysis"), false);

    const cachedArgs = buildGhidraHeadlessArgs({
      projectDir: cacheDir,
      targetPath: "/tmp/sample.exe",
      programName: "sample.exe",
      cached: true,
      scriptDir: "/tmp/scripts",
      outJsonPath: "/tmp/out.json",
    });
    assert.ok(cachedArgs.includes("-process"));
    assert.ok(cachedArgs.includes("-noanalysis"));
    assert.equal(cachedArgs.includes("-import"), false);

    assert.equal(sanitizeRizinTarget("0x00401000"), "0x00401000");
    assert.equal(sanitizeRizinTarget("sym.imp.VirtualAlloc"), "sym.imp.VirtualAlloc");
    assert.throws(() => sanitizeRizinTarget("0x401000; !rm -rf /"), /Invalid characters/i);
    assert.throws(() => sanitizeRizinTarget("   "), /Empty Rizin target/i);
  });

  it("parses Rizin JSON outputs for functions, disassembly, xrefs, and bytes", () => {
    const fns = parseRizinFunctionsJson(
      JSON.stringify([
        { offset: 4198400, name: "entry0", size: 64, cc: "cdecl" },
        { offset: "0x401100", name: "fcn.00401100", size: 128 },
      ])
    );
    assert.equal(fns.length, 2);
    assert.equal(fns[0].address, "0x401000");
    assert.equal(fns[0].name, "entry0");
    assert.equal(fns[1].address, "0x401100");

    const disasm = parseRizinDisasmJson(
      JSON.stringify({
        ops: [{ offset: 4198400, bytes: "55", disasm: "push ebp" }],
      })
    );
    assert.equal(disasm.length, 1);
    assert.equal(disasm[0].mnemonic, "push");
    assert.equal(disasm[0].operands, "ebp");

    const xrefs = parseRizinXrefsJson(
      JSON.stringify([{ from: 4198416, to: 4202496, fcn_name: "main", type: "CALL", opcode: "call sym.imp.CreateFileA" }]),
      "to"
    );
    assert.equal(xrefs.length, 1);
    assert.equal(xrefs[0].direction, "to");
    assert.equal(xrefs[0].fromFunction, "main");

    const bytes = parseRizinBytesJson(JSON.stringify([0x4d, 0x5a, 0x90, 0x00]), "0x400000");
    assert.equal(bytes.size, 4);
    assert.equal(bytes.hex, "4d5a9000");
    assert.equal(bytes.ascii, "MZ..");
  });

  it("decodes XOR, repeating XOR, RC4, Base64, hex, and zlib/gzip/deflate buffers", () => {
    const plain = Buffer.from("http://198.51.100.42/c2", "utf8");

    // Single-byte XOR + bruteforce (0x9b flips high bit so key=0 is non-printable)
    const xorKey = 0x9b;
    const xored = decodeSingleByteXor(plain, xorKey);
    assert.equal(decodeSingleByteXor(xored, xorKey).toString("utf8"), plain.toString("utf8"));
    const candidates = bruteforceSingleByteXor(xored, 256);
    assert.equal(candidates[0].printableRatio, 1);
    assert.ok(
      candidates.some(
        (c) => c.key === xorKey && c.buffer.toString("utf8").includes("198.51.100.42")
      )
    );

    // Repeating XOR
    const repKey = Buffer.from("KEY", "utf8");
    const repEnc = decodeRepeatingXor(plain, repKey);
    assert.equal(decodeRepeatingXor(repEnc, repKey).toString("utf8"), plain.toString("utf8"));

    // RC4
    const rc4Key = Buffer.from("secret_rc4", "utf8");
    const rc4Enc = decodeRc4(plain, rc4Key);
    assert.equal(decodeRc4(rc4Enc, rc4Key).toString("utf8"), plain.toString("utf8"));

    // Hex & Base64
    assert.equal(decodeHex("0x4d 0x5a").toString("ascii"), "MZ");
    assert.equal(decodeBase64("aGVsbG8tdjI=").toString("utf8"), "hello-v2");

    // Gzip / Deflate decompression
    const gz = gzipSync(plain);
    assert.equal(decompressBuffer(gz, "gzip").buffer.toString("utf8"), plain.toString("utf8"));
    const defl = deflateSync(plain);
    assert.equal(decompressBuffer(defl, "zlib").buffer.toString("utf8"), plain.toString("utf8"));

    // Chained decodeBytes: base64 -> xor
    const b64Xor = xored.toString("base64");
    const chained = decodeBytes({
      input: b64Xor,
      inputEncoding: "utf8",
      operation: ["base64", "xor"],
      key: "0x9b",
    });
    assert.equal(chained.outputUtf8, plain.toString("utf8"));
    assert.equal(chained.printableRatio, 1);
  });

  it("deobfuscates scripts and builds YARA, Sigma, and Analyst Markdown reports from code-verified findings", () => {
    const b64Cmd = Buffer.from("Write-Output 'SyntheticStage2'", "utf16le").toString("base64");
    const psRes = deobfuscateScript(`powershell -enc ${b64Cmd}`, "powershell");
    assert.ok(psRes.layersDecoded >= 1);
    assert.ok(psRes.deobfuscatedText.includes("SyntheticStage2"));

    const yara = buildYaraRule({
      ruleName: "Verified_Loader_String",
      description: "Code-verified loader config string",
      severity: "high",
      strings: ["/gate.php"],
      hexPatterns: ["4D 5A 90 00"],
      mitre: ["T1055"],
    });
    assert.equal(yara.valid, true);
    assert.ok(yara.rule.includes("rule Verified_Loader_String"));
    assert.ok(yara.rule.includes("{ 4D 5A 90 00 }"));

    const sigma = buildSigmaFromFindings({
      title: "Verified C2 Callback",
      domains: ["c2.example.invalid"],
      ips: ["198.51.100.77"],
      mitreTags: ["attack.t1071"],
    });
    assert.equal(sigma.valid, true);
    assert.ok(sigma.rules.length >= 1);

    const report = formatAnalystReport({
      sampleName: "loader.exe",
      sha256: "a".repeat(64),
      format: "pe32",
      engine: "ghidra",
      conclusion: "Decompiled sub_401000 performs process injection.",
      codeFindings: [
        {
          functionName: "sub_401000",
          address: "0x00401000",
          behavior: "process_injection",
          summary: "Calls VirtualAllocEx + WriteProcessMemory + CreateRemoteThread.",
        },
      ],
      mitreTechniques: [{ id: "T1055", name: "Process Injection" }],
    });
    assert.ok(report.includes("sub_401000"));
    assert.ok(report.includes("0x00401000"));
    assert.ok(report.includes("T1055"));
  });

  it("never emits blind MALICIOUS verdicts from buildBinaryOverview (re_binary_overview)", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "maa-v2-overview-"));
    try {
      const samplePath = path.join(tmpDir, "suspicious_indicators.exe");
      await fs.writeFile(samplePath, buildPeWithSuspiciousIndicators());

      const overview = await buildBinaryOverview(samplePath, { skipBackendDiscovery: true });
      assert.equal(overview.format, "pe32");
      assert.equal(overview.bitness, 32);
      assert.ok(overview.sections.some((s) => s.name === ".rwx"));
      assert.ok(overview.strings.some((s) => s.value.includes("VirtualAllocEx")));

      // Strict check: no verdict, no threatScore, no MALICIOUS string anywhere in overview
      const raw = JSON.stringify(overview);
      assert.equal("verdict" in overview, false);
      assert.equal("threatScore" in overview, false);
      assert.equal(/MALICIOUS/i.test(raw), false);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});
