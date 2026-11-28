import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { extractIocs } from "../src/analysis/iocExtractor.js";
import { detectAntiAnalysis } from "../src/analysis/antiAnalysis.js";
import { mapMitreAttack } from "../src/analysis/mitreMapper.js";

describe("IOC Extraction, Anti-Analysis & MITRE ATT&CK Mapping", () => {
  it("extracts Network, Host, and Crypto IOCs from synthetic artifact text", () => {
    const syntheticArtifact = `
      C2: http://203.0.113.55:8443/gate.php
      Onion: http://aaaaaaaaaaaaaaaa.onion/api
      Webhook: https://discord.com/api/webhooks/123456789012345678/SyntheticTokenValueHere
      Persistence: HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\UpdaterSvc
      Mutex: Global\\SyntheticBotMutex_991
      BTC: 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
    `;

    const iocs = extractIocs(syntheticArtifact);
    assert.ok(iocs.network.ipv4.includes("203.0.113.55"));
    assert.ok(iocs.network.onionUrls.some((d) => d.includes(".onion")));
    assert.ok(iocs.network.webhooks.length >= 1);
    assert.ok(iocs.host.registryKeys.some((k) => /CurrentVersion\\Run/i.test(k)));
    assert.ok(iocs.host.mutexes.some((m) => m.includes("SyntheticBotMutex_991")));
    assert.ok(iocs.crypto.btc.includes("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"));
  });

  it("refangs defanged indicators and filters loopback/benign domains", () => {
    const defanged = `
      C2: hxxps://203[.]0[.]113[.]88/stage2
      Benign: https://schemas.microsoft.com/2003/10/Serialization/
      Loopback: 127.0.0.1
      Version: 1.2.3.4.5
      File: kernel32.dll
    `;
    const iocs = extractIocs(defanged);
    assert.ok(iocs.network.ipv4.includes("203.0.113.88"));
    assert.equal(iocs.network.ipv4.includes("127.0.0.1"), false);
    assert.equal(iocs.network.ipv4.includes("1.2.3.4"), false);
    assert.equal(iocs.network.domains.includes("schemas.microsoft.com"), false);
    assert.equal(iocs.network.domains.includes("kernel32.dll"), false);
  });

  it("detects anti-analysis techniques and maps MITRE ATT&CK tactics", () => {
    const indicators = [
      "IsDebuggerPresent",
      "NtQueryInformationProcess",
      "AmsiScanBuffer",
      "VirtualAllocEx",
      "WriteProcessMemory",
      "CreateRemoteThread",
      "CryptEncrypt",
      "SOFTWARE\\VMware, Inc.\\VMware Tools",
    ].join("\n");

    const anti = detectAntiAnalysis(indicators);
    assert.ok(anti.totalDetected >= 5);
    assert.ok(anti.categories.antiDebug.length >= 1);
    assert.ok(anti.categories.amsiEtwBypass.length >= 1);
    assert.ok(anti.categories.processInjection.length >= 1);

    const mitre = mapMitreAttack({
      text: indicators,
      imports: ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
    });
    assert.ok(mitre.techniques.some((t) => t.id === "T1055"));
    assert.ok(mitre.tactics.length >= 2);
    assert.ok(mitre.primaryFamily.length > 0);
  });
});
