import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";

import {
  isSupportedReaNodeVersion,
  resolveReaCommand,
  parseReaEvidenceOutput,
  analyzeWithRea,
  decompileWithRea,
  checkReaStatus,
} from "../src/bridges/reaBridge.js";
import {
  analyzeDecompiledCode,
  analyzeReaCodeArtifacts,
} from "../src/analysis/codeAnalyzer.js";
import { computeVerdict, generateVerdict } from "../src/analysis/verdictEngine.js";
import { triageBuffer } from "../src/mcp/server.js";

function buildSuspiciousPe32(): Buffer {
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
  buf.write(".rwxsec\0", 0x1a0, "ascii");
  buf.writeUInt32LE(0x200, 0x1a8);
  buf.writeUInt32LE(0x2000, 0x1ac);
  buf.writeUInt32LE(0x200, 0x1b0);
  buf.writeUInt32LE(0x400, 0x1b4);
  buf.writeUInt32LE(0xe0000020, 0x1c4);

  const suspiciousStrings = [
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "IsDebuggerPresent",
    "http://198.51.100.77/gate.php",
    "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
  ].join("\0");
  buf.write(suspiciousStrings, 0x200, "ascii");

  for (let i = 0; i < 0x200; i++) {
    buf[0x400 + i] = (i * 73 + 19) & 0xff;
  }
  return buf;
}

describe("REA Bridge, Code-Chain Verification & Verdict Enforcement", () => {
  it("validates supported Node.js versions for rea-agents", () => {
    assert.equal(isSupportedReaNodeVersion("v22.23.4"), true);
    assert.equal(isSupportedReaNodeVersion("v22.24.0"), true);
    assert.equal(isSupportedReaNodeVersion("v24.22.1"), true);
    assert.equal(isSupportedReaNodeVersion("v26.12.1"), true);
    assert.equal(isSupportedReaNodeVersion("v27.0.0"), true);

    assert.equal(isSupportedReaNodeVersion("v20.18.0"), false);
    assert.equal(isSupportedReaNodeVersion("v22.14.0"), false);
    assert.equal(isSupportedReaNodeVersion("v24.10.0"), false);
    assert.equal(isSupportedReaNodeVersion("v26.0.0"), false);
    assert.equal(isSupportedReaNodeVersion("not-a-version"), false);
  });

  it("resolves MAA_REA_BIN override cleanly without shell interpolation", () => {
    const prev = process.env.MAA_REA_BIN;
    try {
      process.env.MAA_REA_BIN = "C:\\tools\\custom-rea.js";
      const resolved = resolveReaCommand();
      assert.equal(resolved.command, "C:\\tools\\custom-rea.js");
      assert.equal(resolved.viaNpx, false);
      assert.deepEqual(resolved.prefixArgs, []);
    } finally {
      if (prev === undefined) {
        delete process.env.MAA_REA_BIN;
      } else {
        process.env.MAA_REA_BIN = prev;
      }
    }
  });

  it("parses REA Evidence v2 JSON even when surrounded by CLI notices", () => {
    const noisyStdout = [
      "[rea] Notice: initializing ghidra provider...",
      JSON.stringify({
        evidence_id: "ev_rea_001",
        normalized_result: {
          procedures: [{ name: "sub_401000", address: "0x401000" }],
        },
        raw_result: { exit: 0 },
        analysis_profile: "default",
      }),
      "[rea] Done.",
    ].join("\n");

    const parsed = parseReaEvidenceOutput(noisyStdout);
    assert.ok(parsed);
    assert.equal(parsed.evidence_id, "ev_rea_001");
    assert.deepEqual(parsed.normalized_result, {
      procedures: [{ name: "sub_401000", address: "0x401000" }],
    });
    assert.equal(parsed.analysis_profile, "default");
    assert.equal(parseReaEvidenceOutput("not json at all"), null);
  });

  it("executes REA bridge with execFile arg arrays (no shell injection) and handles Node-version errors", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "maa-rea-mock-"));
    try {
      const okMockPath = path.join(tmpDir, "mock-rea-ok.mjs");
      await fs.writeFile(
        okMockPath,
        [
          "const args = process.argv.slice(2);",
          "if (args[0] === 'providers') {",
          "  console.log(JSON.stringify([{ name: 'ghidra', available: true }]));",
          "} else if (args[0] === 'decompile') {",
          "  console.log(JSON.stringify({",
          "    evidence_id: 'ev_mock_dec_1',",
          "    normalized_result: {",
          "      functionName: args[2],",
          "      pseudocode: 'HANDLE h = OpenProcess(PROCESS_ALL_ACCESS, 0, pid); LPVOID m = VirtualAllocEx(h, 0, sz, 0x3000, 0x40); WriteProcessMemory(h, m, buf, sz, 0); CreateRemoteThread(h, 0, 0, m, 0, 0, 0);'",
          "    },",
          "    raw_result: { argv: args },",
          "    analysis_profile: 'mock'",
          "  }));",
          "} else {",
          "  console.log(JSON.stringify({",
          "    evidence_id: 'ev_mock_ana_1',",
          "    normalized_result: { target: args[1], argv: args },",
          "    raw_result: null,",
          "    analysis_profile: 'mock'",
          "  }));",
          "}",
        ].join("\n"),
        "utf8"
      );

      // Metacharacters in target/procedure must be passed literally as an arg array, never shell-interpreted.
      const weirdTarget = path.join(tmpDir, "sample & echo PWNED.exe");
      const anaRes = await analyzeWithRea(weirdTarget, { binPath: okMockPath });
      assert.equal(anaRes.available, true);
      assert.equal(anaRes.evidence?.evidence_id, "ev_mock_ana_1");
      assert.equal(
        (anaRes.evidence?.normalized_result as Record<string, unknown>).target,
        weirdTarget
      );

      const decRes = await decompileWithRea(weirdTarget, "sub_401000", { binPath: okMockPath });
      assert.equal(decRes.available, true);
      assert.equal(decRes.evidence?.evidence_id, "ev_mock_dec_1");

      const statusRes = await checkReaStatus({ binPath: okMockPath });
      assert.equal(statusRes.available, true);
      assert.ok(statusRes.providers.some((p) => p.name === "ghidra" && p.available));

      // Mock Node-version mismatch failure from rea-agents
      const nodeErrMockPath = path.join(tmpDir, "mock-rea-node-err.mjs");
      await fs.writeFile(
        nodeErrMockPath,
        [
          "console.error('REA requires Node.js ^22.23.4 || ^24.22.1 || >=26.12.1 (found v20.18.0)');",
          "process.exit(1);",
        ].join("\n"),
        "utf8"
      );

      const failRes = await analyzeWithRea("sample.exe", { binPath: nodeErrMockPath });
      assert.equal(failRes.available, false);
      assert.match(failRes.error ?? "", /requires Node\.js/i);
      assert.match(failRes.hint ?? "", /MAA_REA_BIN|Upgrade Node\.js/i);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("distinguishes multi-step malicious code chains from benign isolated API usage", () => {
    const benignCode = `
      void* alloc_scratch(size_t sz) {
        return VirtualAlloc(NULL, sz, MEM_COMMIT, PAGE_READWRITE);
      }
      int check_health(void) {
        HINTERNET h = InternetOpenA("MyApp/1.0", 0, NULL, NULL, 0);
        return h != NULL;
      }
    `;
    const benignRes = analyzeDecompiledCode(benignCode, { languageHint: "c", provider: "ghidra" });
    assert.equal(benignRes.chains?.length ?? 0, 0);

    const maliciousReaPayload = {
      evidence_id: "ev_rea_chain_1",
      normalized_result: {
        procedures: [
          {
            name: "inject_and_exfil",
            address: "0x401200",
            language: "c",
            pseudocode: `
              HANDLE h = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
              LPVOID mem = VirtualAllocEx(h, NULL, sz, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
              WriteProcessMemory(h, mem, buf, sz, NULL);
              CreateRemoteThread(h, NULL, 0, (LPTHREAD_START_ROUTINE)mem, NULL, 0, NULL);
            `,
          },
          {
            name: "steal_creds",
            address: "0x401500",
            language: "c",
            pseudocode: `
              char* p = getenv("LOCALAPPDATA\\\\Google\\\\Chrome\\\\User Data\\\\Login Data");
              CryptUnprotectData(&inBlob, NULL, NULL, NULL, NULL, 0, &outBlob);
              HttpSendRequestA(hReq, NULL, 0, outBlob.pbData, outBlob.cbData);
            `,
          },
        ],
      },
    };

    const malRes = analyzeReaCodeArtifacts(maliciousReaPayload, { provider: "ghidra" });
    assert.equal(malRes.inspectedUnits, 2);
    assert.ok((malRes.chains?.length ?? 0) >= 2);
    assert.ok(malRes.chains?.some((c) => c.chainType === "process_injection"));
    assert.ok(malRes.chains?.some((c) => c.chainType === "infostealer_exfil"));
  });

  it("enforces SURFACE_TRIAGE_ONLY cap on shallow PE triage vs CODE_VERIFIED with chains", () => {
    const peBuf = buildSuspiciousPe32();
    const triage = triageBuffer(peBuf, "suspicious_pe.exe");

    // Shallow PE triage alone must NOT scream MALICIOUS without code verification
    assert.equal(triage.verdict.verificationMode, "SURFACE_TRIAGE_ONLY");
    assert.ok(triage.verdict.threatScore <= 39);
    assert.notEqual(triage.verdict.verdict, "malicious");
    assert.notEqual(triage.verdict.verdict, "likely_malicious");
    assert.ok(
      triage.verdict.unknownGaps.some((g) => /No-Blind-Verdict/i.test(g)),
      "Must explain No-Blind-Verdict policy in unknownGaps"
    );

    // Once REA-decompiled code with a verified malicious chain is supplied, CODE_VERIFIED unlocks full verdict
    const codeAnalysis = analyzeDecompiledCode(
      `
      void run_implant(DWORD pid, void* payload, SIZE_T sz) {
        HANDLE h = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
        LPVOID mem = VirtualAllocEx(h, NULL, sz, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        WriteProcessMemory(h, mem, payload, sz, NULL);
        CreateRemoteThread(h, NULL, 0, (LPTHREAD_START_ROUTINE)mem, NULL, 0, NULL);
      }
      `,
      { languageHint: "c", provider: "ghidra", functionName: "run_implant", address: "0x401000" }
    );

    const verifiedVerdict = computeVerdict({
      sampleName: "suspicious_pe.exe",
      format: "pe32",
      hashes: triage.hashes,
      pe: triage.pe,
      strings: triage.strings,
      iocs: triage.iocs,
      antiAnalysis: triage.antiAnalysis,
      mitre: triage.mitre,
      yaraMatches: triage.yaraMatches,
      codeAnalysis,
      verificationMode: "CODE_VERIFIED",
      reaProvider: "ghidra",
      reaEvidenceId: "ev_rea_verified_1",
    });

    assert.equal(verifiedVerdict.verificationMode, "CODE_VERIFIED");
    assert.ok((verifiedVerdict.codeChains?.length ?? 0) >= 1);
    assert.ok(verifiedVerdict.threatScore >= 70);
    assert.equal(verifiedVerdict.verdict, "malicious");
    assert.match(verifiedVerdict.markdownReport, /CODE_VERIFIED/);
    assert.match(verifiedVerdict.markdownReport, /ev_rea_verified_1/);

    // Requesting CODE_VERIFIED without codeAnalysis/deobfuscation must downgrade to SURFACE_TRIAGE_ONLY
    const downgraded = generateVerdict({
      sampleName: "suspicious_pe.exe",
      format: "pe32",
      hashes: triage.hashes,
      pe: triage.pe,
      verificationMode: "CODE_VERIFIED",
    });
    assert.equal(downgraded.verificationMode, "SURFACE_TRIAGE_ONLY");
    assert.ok(downgraded.threatScore <= 39);
  });
});
