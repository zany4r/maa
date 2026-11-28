import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { extractIocs } from "../src/analysis/iocExtractor.js";
import { mapMitreAttack } from "../src/analysis/mitreMapper.js";
import {
  scanWithYara,
  generateYaraRule,
} from "../src/analysis/yaraEngine.js";
import { generateSigmaRules } from "../src/analysis/sigmaGenerator.js";
import { hashBuffer } from "../src/index.js";

const UUID_V4_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

/**
 * Lightweight structural validator for generated Sigma YAML:
 * - No tabs
 * - Consistent 2-space indentation steps
 * - Under `detection:`, all sibling keys (`selection*`, `condition`) share 2-space indent
 */
function assertValidSigmaYaml(yaml: string): void {
  assert.ok(!yaml.includes("\t"), "YAML must not contain tabs");
  const lines = yaml.split("\n").filter((l) => l.trim().length > 0);

  let inDetection = false;
  const detectionChildIndents = new Set<number>();

  for (const line of lines) {
    const indent = line.length - line.trimStart().length;
    assert.equal(indent % 2, 0, `Odd indentation (${indent}) in line: ${line}`);

    if (indent === 0) {
      inDetection = line.trim() === "detection:";
      continue;
    }

    if (inDetection && !line.trimStart().startsWith("- ")) {
      if (indent === 2 || indent === 4) {
        // Direct children of detection: should be at indent 2 (selection*, condition)
        if (/^(?:selection\w*|condition):/.test(line.trim())) {
          detectionChildIndents.add(indent);
        }
      }
    }
  }

  assert.deepEqual(
    Array.from(detectionChildIndents),
    [2],
    `All detection child keys must be indented 2 spaces, got: ${JSON.stringify(
      Array.from(detectionChildIndents)
    )}\n${yaml}`
  );
}

describe("Sigma YAML & YARA Engine", () => {
  it("detects EICAR standard test string via built-in YARA and custom YARA rules", () => {
    const eicar = [
      "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR",
      "STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
    ].join("-");

    const matches = scanWithYara(eicar);
    assert.ok(matches.some((m) => m.ruleName === "EICAR_Test_File"));

    const customRule = `
rule Synthetic_Custom_Marker : test {
  meta:
    description = "Matches synthetic marker"
    severity = "low"
  strings:
    $s1 = "SYNTHETIC_MAA_MARKER_2026" ascii // "comment with quotes"
  condition:
    $s1
}`;
    const customMatches = scanWithYara("hello SYNTHETIC_MAA_MARKER_2026 world", customRule);
    assert.ok(customMatches.some((m) => m.ruleName === "Synthetic_Custom_Marker"));
  });

  it("supports nocase on wide (UTF-16LE) YARA strings and proper boolean precedence", () => {
    const wideRule = `
rule Wide_Nocase_And_Precedence : test {
  meta:
    severity = "medium"
  strings:
    $w1 = "ShadowCopy Delete" nocase wide
    $a1 = "MARKER_A" ascii
    $a2 = "MARKER_B" ascii
  condition:
    ($w1 or $a1) and $a2
}`;
    // UTF-16LE uppercase "SHADOWCOPY DELETE" + MARKER_B -> should match
    const utf16 = Buffer.from("SHADOWCOPY DELETE", "utf16le");
    const combined = Buffer.concat([utf16, Buffer.from(" MARKER_B", "ascii")]);
    const hits = scanWithYara(combined, wideRule);
    assert.ok(hits.some((h) => h.ruleName === "Wide_Nocase_And_Precedence"));

    // Only $w1 without $a2 -> should NOT match
    const missingA2 = scanWithYara(utf16, wideRule);
    assert.equal(
      missingA2.some((h) => h.ruleName === "Wide_Nocase_And_Precedence"),
      false
    );
  });

  it("generates valid YARA rules with escaped special characters", () => {
    const iocs = extractIocs(
      "http://203.0.113.99/drop.bin HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Demo"
    );
    const yaraRule = generateYaraRule({
      ruleName: "Synthetic_Demo_Rule",
      description: 'Test "quoted" rule\nwith newline',
      severity: "high",
      tags: ["synthetic", "test"],
      iocs,
      hashes: hashBuffer(Buffer.from("synthetic-sample-bytes")),
    });
    assert.ok(yaraRule.includes("rule Synthetic_Demo_Rule"));
    assert.ok(yaraRule.includes('description = "Test \\"quoted\\" rule\\nwith newline"'));
    assert.ok(yaraRule.includes("sha256 ="));
  });

  it("generates Sigma YAML with valid 2-space indentation, safe quoting, and RFC-4122 v4 UUIDs", () => {
    const iocs = extractIocs(
      [
        "http://203.0.113.99/drop.bin",
        "https://c2.evil-domain.invalid/api",
        "https://discord.com/api/webhooks/123456789012345678/SyntheticTokenValueHere",
        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Demo",
      ].join("\n")
    );
    const mitre = mapMitreAttack("VirtualAllocEx WriteProcessMemory CurrentVersion\\Run");

    const sigmaRules = generateSigmaRules({
      title: "Synthetic: Demo #1 'Quoted'",
      description: "Line 1: details # comment\nLine 2",
      iocs,
      mitre,
    });

    assert.ok(sigmaRules.length >= 2);
    for (const rule of sigmaRules) {
      assert.match(rule.id, UUID_V4_RE, `Invalid RFC-4122 v4 UUID: ${rule.id}`);
      assert.notEqual(rule.id, "00000000-0000-0000-0000-000000000000");
      assertValidSigmaYaml(rule.yaml);
      assert.ok(rule.yaml.includes("title: 'Synthetic: Demo #1 ''Quoted'' - "));
      assert.ok(
        rule.yaml.includes("description: 'Line 1: details # comment Line 2'") ||
          rule.yaml.includes("description: Detects registry modifications")
      );
    }
  });
});
