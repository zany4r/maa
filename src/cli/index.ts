#!/usr/bin/env node
import fs from "node:fs/promises";
import path from "node:path";
import { detectAntiAnalysis } from "../analysis/antiAnalysis.js";
import { analyzeDecompiledCode } from "../analysis/codeAnalyzer.js";
import { deobfuscateScript } from "../analysis/deobfuscator.js";
import { extractIocs } from "../analysis/iocExtractor.js";
import { generateSigmaRules } from "../analysis/sigmaGenerator.js";
import { generateYaraRule, scanWithYara } from "../analysis/yaraEngine.js";
import { discoverEnginesWithRea } from "../bridges/engineManager.js";
import { inspectArchiveAndScript, scanShellcode } from "../engines/static/archiveAndScript.js";
import { analyzeStringsAndEntropy } from "../engines/static/stringsAndEntropy.js";
import { auditSample, startMcpServer, triageBuffer } from "../mcp/server.js";
import type { Severity } from "../types/index.js";
import { runSetup } from "./setup.js";

const USE_COLOR = process.stdout.isTTY !== false && !process.env.NO_COLOR;
const c = {
  reset: USE_COLOR ? "\x1b[0m" : "",
  bold: USE_COLOR ? "\x1b[1m" : "",
  dim: USE_COLOR ? "\x1b[2m" : "",
  red: USE_COLOR ? "\x1b[31m" : "",
  green: USE_COLOR ? "\x1b[32m" : "",
  yellow: USE_COLOR ? "\x1b[33m" : "",
  blue: USE_COLOR ? "\x1b[34m" : "",
  magenta: USE_COLOR ? "\x1b[35m" : "",
  cyan: USE_COLOR ? "\x1b[36m" : "",
  white: USE_COLOR ? "\x1b[37m" : "",
};

function severityColor(sev: Severity): string {
  switch (sev) {
    case "critical":
    case "high":
      return c.red;
    case "medium":
      return c.yellow;
    case "low":
      return c.cyan;
    default:
      return c.green;
  }
}

function printBanner(): void {
  console.log(
    `${c.cyan}${c.bold}Malware Analysis Anything (maa)${c.reset} ${c.dim}v1.0.3${c.reset}`
  );
  console.log(
    `${c.dim}REA-powered, code-first malware auditing, deobfuscation, YARA/Sigma & MITRE ATT&CK.${c.reset}\n`
  );
}

function printHelp(): void {
  printBanner();
  console.log(`${c.bold}USAGE:${c.reset}
  maa audit <file> [options]         REA-first deep code audit (CODE_VERIFIED verdict, chains, IOCs, YARA, Sigma)
  maa triage <file> [options]        Fast static surface triage (PE/ELF/Mach-O, IOCs, YARA, MITRE)
  maa scan <file> [options]          Scan with YARA, anti-analysis, archive & shellcode hunters
  maa iocs <file> [options]          Extract Network, Host, and Crypto IOCs
  maa yara <file> [options]          Scan with built-in/custom YARA rules (or --generate)
  maa sigma <file> [options]         Auto-generate Sigma YAML behavioral detection rules
  maa deobf <file> [options]         Multi-layer script deobfuscator (PS, Batch, JS, VBA)
  maa analyze-code <file> [options]  Analyze decompiled C/C++/C#/JS/Py/Go/Rust for malware routines
  maa mitre <file> [options]         Map behaviors/APIs to MITRE ATT&CK & classify family
  maa report <file> [options]        Generate full analyst Markdown report (+ YARA/Sigma)
  maa engines [--json]               Check REA, active RE providers (IDA/Ghidra/Hopper/Rizin/JS) & tools
  maa setup [options]                Auto-detect & register maa in installed MCP clients
  maa mcp                            Start the stdio Model Context Protocol (MCP) server

${c.bold}OPTIONS:${c.reset}
  --provider <name>      Preferred REA provider for 'audit' (idapro, ghidra, hopper, rizin, js)
  --max-decompile <n>    Max suspicious procedures to decompile in 'audit' (default: 5)
  --json                 Emit machine-readable JSON output
  --out <path>           Write output (JSON, Markdown, YARA, or Sigma) to a file
  --rules <path>         Custom YARA rule file for 'yara' or 'scan'
  --generate             Generate a new YARA rule from the target sample ('yara' command)
  --lang <language>      Language hint for 'deobf' or 'analyze-code'
  --client <name>        Target specific MCP client(s) for 'setup' (or 'all')
  -y, --yes              Apply 'setup' changes without interactive confirmation
  --dry-run              Preview 'setup' config diff without modifying any files
  --local                Register local 'node dist/mcp/server.js' instead of npx in 'setup'
  -h, --help             Show this help message
  -v, --version          Show version
`);
}

function getFlag(args: string[], flag: string): string | undefined {
  const prefix = `${flag}=`;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === flag && i + 1 < args.length) {
      return args[i + 1];
    }
    if (arg.startsWith(prefix)) {
      return arg.slice(prefix.length);
    }
  }
  return undefined;
}

function hasFlag(args: string[], flag: string): boolean {
  return args.includes(flag);
}

function getPositionalTarget(args: string[]): string | undefined {
  for (let i = 1; i < args.length; i++) {
    const arg = args[i];
    if (
      arg === "--out" ||
      arg === "--rules" ||
      arg === "--lang" ||
      arg === "--client" ||
      arg === "--provider" ||
      arg === "--max-decompile"
    ) {
      i++;
      continue;
    }
    if (!arg.startsWith("-")) {
      return arg;
    }
  }
  return undefined;
}

async function emitOutput(
  data: unknown,
  prettyPrinter: () => void,
  opts: { json: boolean; outPath?: string; rawText?: string }
): Promise<void> {
  if (opts.outPath) {
    const content =
      opts.json || opts.rawText === undefined
        ? JSON.stringify(data, null, 2)
        : opts.rawText;
    await fs.writeFile(path.resolve(opts.outPath), content, "utf8");
    if (!opts.json) {
      console.log(`${c.green}Saved output to:${c.reset} ${path.resolve(opts.outPath)}`);
    }
  }

  if (opts.json) {
    console.log(JSON.stringify(data, null, 2));
  } else {
    prettyPrinter();
  }
}

function requireTarget(target: string | undefined, cmd: string): string {
  if (!target) {
    console.error(`${c.red}Error:${c.reset} Missing <file> argument for '${cmd}'. Run 'maa --help' for usage.`);
    process.exit(1);
  }
  return path.resolve(target);
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (!cmd || cmd === "-h" || cmd === "--help") {
    printHelp();
    return;
  }

  if (cmd === "-v" || cmd === "--version") {
    console.log("1.0.0");
    return;
  }

  const jsonMode = hasFlag(args, "--json");
  const outPath = getFlag(args, "--out");
  const rulesPath = getFlag(args, "--rules");
  const langHint = getFlag(args, "--lang");
  const targetArg = getPositionalTarget(args);

  if (cmd === "mcp") {
    await startMcpServer();
    return;
  }

  if (cmd === "setup") {
    await runSetup(
      {
        client: getFlag(args, "--client"),
        yes: hasFlag(args, "--yes") || hasFlag(args, "-y"),
        dryRun: hasFlag(args, "--dry-run"),
        local: hasFlag(args, "--local"),
        json: jsonMode,
      },
      c,
      printBanner
    );
    return;
  }

  if (cmd === "engines") {
    const report = await discoverEnginesWithRea();
    await emitOutput(
      report,
      () => {
        printBanner();
        console.log(`${c.bold}Primary Reverse Engineering Engine (REA):${c.reset}`);
        const reaBadge = report.rea.available
          ? `${c.green}[READY]${c.reset}`
          : `${c.yellow}[UNAVAILABLE]${c.reset}`;
        const reaLoc = report.rea.path ? ` -> ${c.cyan}${report.rea.path}${c.reset}` : "";
        console.log(`  ${reaBadge} ${c.bold}${report.rea.name}${c.reset}${reaLoc}`);
        if (report.rea.notes) {
          console.log(`    ${c.dim}${report.rea.notes}${c.reset}`);
        }
        if (report.rea.hint) {
          console.log(`    ${c.yellow}Hint:${c.reset} ${report.rea.hint}`);
        }
        if (report.reaProviders.length > 0) {
          console.log(`\n${c.bold}REA Providers:${c.reset}`);
          for (const p of report.reaProviders) {
            const pBadge = p.available
              ? `${c.green}[ACTIVE]${c.reset}`
              : `${c.dim}[INACTIVE]${c.reset}`;
            const pVer = p.version ? ` ${c.dim}(${p.version})${c.reset}` : "";
            console.log(`  ${pBadge} ${c.bold}${p.name ?? p.id}${c.reset}${pVer}`);
          }
        }

        console.log(`\n${c.bold}Local & Fallback Engines:${c.reset}`);
        const entries = [
          report.builtin,
          report.ghidra,
          report.idaPro,
          report.jadx,
          report.rizin,
          report.yara,
          report.floss,
          report.diec,
          report.java,
        ];
        for (const eng of entries) {
          const badge = eng.available
            ? `${c.green}[READY]${c.reset}`
            : `${c.dim}[MISSING]${c.reset}`;
          const ver = eng.version ? ` ${c.dim}(${eng.version})${c.reset}` : "";
          const loc = eng.path ? ` -> ${c.cyan}${eng.path}${c.reset}` : "";
          console.log(`  ${badge} ${c.bold}${eng.name}${c.reset}${ver}${loc}`);
        }
        console.log(
          `\n${c.dim}Primary: ${report.primaryEngine.toUpperCase()} | Available: ${report.summary.availableCount}/${report.summary.total} (external: ${report.summary.externalAvailableCount}, fallbackActive: ${report.summary.fallbackActive})${c.reset}`
        );
      },
      { json: jsonMode, outPath }
    );
    return;
  }

  if (cmd === "audit") {
    const filePath = requireTarget(targetArg, cmd);
    const provider = getFlag(args, "--provider");
    const maxDecRaw = getFlag(args, "--max-decompile");
    const maxDecompile = maxDecRaw ? Number.parseInt(maxDecRaw, 10) : undefined;
    const bundle = await auditSample(filePath, {
      provider,
      maxDecompile: Number.isFinite(maxDecompile) ? maxDecompile : undefined,
    });
    await emitOutput(
      bundle,
      () => {
        printBanner();
        const sc = severityColor(bundle.verdict.severity);
        const modeBadge =
          bundle.verdict.verificationMode === "CODE_VERIFIED"
            ? `${c.green}[CODE_VERIFIED]${c.reset}`
            : `${c.yellow}[SURFACE_TRIAGE_ONLY]${c.reset}`;
        console.log(`${c.bold}Sample:${c.reset}       ${bundle.sampleName} (${bundle.format})`);
        console.log(`${c.bold}SHA-256:${c.reset}      ${bundle.hashes.sha256}`);
        console.log(`${c.bold}Verification:${c.reset} ${modeBadge} ${c.dim}(REA: ${bundle.rea.available ? bundle.rea.provider ?? "ready" : "unavailable"}, decompiled=${bundle.rea.decompiledCount}/${bundle.rea.proceduresCount})${c.reset}`);
        if (bundle.rea.diagnostic && bundle.verdict.verificationMode !== "CODE_VERIFIED") {
          console.log(`${c.bold}REA Note:${c.reset}     ${c.yellow}${bundle.rea.diagnostic}${c.reset}`);
        }
        if (bundle.rea.hint) {
          console.log(`${c.bold}REA Hint:${c.reset}     ${c.dim}${bundle.rea.hint}${c.reset}`);
        }
        console.log(
          `${c.bold}Verdict:${c.reset}      ${sc}${c.bold}${bundle.verdict.verdict.toUpperCase()}${c.reset} (${bundle.verdict.threatScore}/100, ${bundle.verdict.severity.toUpperCase()})`
        );
        console.log(`${c.bold}Family:${c.reset}       ${bundle.verdict.classification}`);
        console.log(
          `${c.bold}Counts:${c.reset}       Chains=${bundle.codeAnalysis?.chains?.length ?? 0} | IOCs=${bundle.iocs.totalCount} | AntiAnalysis=${bundle.antiAnalysis.totalDetected} | YARA=${bundle.yaraMatches.length} | MITRE=${bundle.mitre.techniques.length} | Sigma=${bundle.sigmaRules?.length ?? 0}`
        );
        if (bundle.codeAnalysis?.chains && bundle.codeAnalysis.chains.length > 0) {
          console.log(`\n${c.bold}Verified Code Chains:${c.reset}`);
          for (const ch of bundle.codeAnalysis.chains) {
            console.log(`  ${severityColor(ch.severity)}• [${ch.id}] ${ch.title}${c.reset} (${ch.mitreId}) ${ch.functionName ? `@ ${ch.functionName}` : ""}`);
          }
        }
        if (bundle.mitre.techniques.length > 0) {
          console.log(`\n${c.bold}MITRE ATT&CK:${c.reset}`);
          for (const t of bundle.mitre.techniques.slice(0, 8)) {
            console.log(`  ${c.yellow}• ${t.id}${c.reset} ${t.name} (${t.tactic})`);
          }
        }
        console.log(`\n${c.bold}Summary:${c.reset} ${bundle.verdict.summary}`);
      },
      { json: jsonMode, outPath }
    );
    return;
  }

  if (cmd === "triage") {
    const filePath = requireTarget(targetArg, cmd);
    const buffer = await fs.readFile(filePath);
    const bundle = triageBuffer(buffer, path.basename(filePath));
    await emitOutput(
      bundle,
      () => {
        printBanner();
        const sc = severityColor(bundle.verdict.severity);
        console.log(`${c.bold}Sample:${c.reset}         ${bundle.sampleName} (${bundle.format})`);
        console.log(`${c.bold}SHA-256:${c.reset}        ${bundle.hashes.sha256}`);
        console.log(`${c.bold}Size / Entropy:${c.reset} ${bundle.hashes.sizeBytes} bytes / ${bundle.hashes.entropy.toFixed(4)} bits`);
        console.log(
          `${c.bold}Verdict:${c.reset}        ${sc}${c.bold}${bundle.verdict.verdict.toUpperCase()}${c.reset} (${bundle.verdict.threatScore}/100, ${bundle.verdict.severity.toUpperCase()})`
        );
        console.log(`${c.bold}Family:${c.reset}         ${bundle.verdict.classification}`);
        console.log(
          `${c.bold}Counts:${c.reset}         IOCs=${bundle.iocs.totalCount} | AntiAnalysis=${bundle.antiAnalysis.totalDetected} | YARA=${bundle.yaraMatches.length} | MITRE=${bundle.mitre.techniques.length}`
        );
        if (bundle.yaraMatches.length > 0) {
          console.log(`\n${c.bold}YARA Matches:${c.reset}`);
          for (const m of bundle.yaraMatches) {
            console.log(`  ${severityColor(m.severity)}• ${m.ruleName}${c.reset} [${m.tags.join(", ")}]`);
          }
        }
        if (bundle.mitre.techniques.length > 0) {
          console.log(`\n${c.bold}MITRE ATT&CK:${c.reset}`);
          for (const t of bundle.mitre.techniques.slice(0, 8)) {
            console.log(`  ${c.yellow}• ${t.id}${c.reset} ${t.name} (${t.tactic})`);
          }
        }
        console.log(`\n${c.bold}Summary:${c.reset} ${bundle.verdict.summary}`);
      },
      { json: jsonMode, outPath }
    );
    return;
  }

  if (cmd === "scan") {
    const filePath = requireTarget(targetArg, cmd);
    const buffer = await fs.readFile(filePath);
    const customRules = rulesPath ? await fs.readFile(path.resolve(rulesPath), "utf8") : undefined;
    const yaraMatches = scanWithYara(buffer, customRules);
    const strRes = analyzeStringsAndEntropy(buffer, { maxStrings: 1500 });
    const antiAnalysis = detectAntiAnalysis({ strings: strRes.strings.map((s) => s.value) });
    const shellcode = scanShellcode(buffer);
    const archive = inspectArchiveAndScript(buffer, path.basename(filePath));
    const result = { yaraMatches, antiAnalysis, shellcode, archive };

    await emitOutput(
      result,
      () => {
        printBanner();
        console.log(`${c.bold}Scan Target:${c.reset} ${path.basename(filePath)}`);
        console.log(`  YARA Matches:   ${yaraMatches.length}`);
        console.log(`  Anti-Analysis:  ${antiAnalysis.totalDetected} (score=${antiAnalysis.evasionScore})`);
        console.log(`  Shellcode Hits: ${shellcode.length}`);
        console.log(`  Packers:        ${strRes.packerSignatures.map((p) => p.name).join(", ") || "none"}`);
        if (archive.format !== "unknown") {
          console.log(`  Archive:        ${archive.format} (${archive.entryCount} entries)`);
        }
      },
      { json: jsonMode, outPath }
    );
    return;
  }

  if (cmd === "iocs") {
    const filePath = requireTarget(targetArg, cmd);
    const buffer = await fs.readFile(filePath);
    const strRes = analyzeStringsAndEntropy(buffer, { maxStrings: 2500 });
    const iocs = extractIocs(strRes.strings.map((s) => s.value).join("\n"));

    await emitOutput(
      iocs,
      () => {
        printBanner();
        console.log(`${c.bold}Extracted IOCs (${iocs.totalCount} total):${c.reset}`);
        const printList = (label: string, items: string[]) => {
          if (items.length > 0) {
            console.log(`  ${c.cyan}${label}:${c.reset}`);
            for (const item of items.slice(0, 20)) console.log(`    - ${item}`);
          }
        };
        printList("URLs", iocs.network.urls);
        printList("Domains", iocs.network.domains);
        printList("IPv4", iocs.network.ipv4);
        printList("Webhooks", iocs.network.webhooks);
        printList("Registry Keys", iocs.host.registryKeys);
        printList("Mutexes", iocs.host.mutexes);
        printList("Suspicious Paths", iocs.host.suspiciousPaths);
        printList("BTC/ETH/XMR/SOL", [
          ...iocs.crypto.btc,
          ...iocs.crypto.eth,
          ...iocs.crypto.xmr,
          ...iocs.crypto.sol,
        ]);
      },
      { json: jsonMode, outPath }
    );
    return;
  }

  if (cmd === "yara") {
    const filePath = requireTarget(targetArg, cmd);
    const buffer = await fs.readFile(filePath);

    if (hasFlag(args, "--generate") || hasFlag(args, "--gen")) {
      const bundle = triageBuffer(buffer, path.basename(filePath));
      const ruleName = `MAA_${path.basename(filePath).replace(/[^A-Za-z0-9_]/g, "_")}`;
      const rule = generateYaraRule({
        ruleName,
        severity: bundle.verdict.severity,
        strings: bundle.strings.strings.map((s) => s.value).slice(0, 12),
        iocs: bundle.iocs,
        hashes: bundle.hashes,
      });
      await emitOutput(
        { ruleName, rule },
        () => {
          console.log(rule);
        },
        { json: jsonMode, outPath, rawText: rule }
      );
      return;
    }

    const customRules = rulesPath ? await fs.readFile(path.resolve(rulesPath), "utf8") : undefined;
    const matches = scanWithYara(buffer, customRules);
    await emitOutput(
      { matches },
      () => {
        printBanner();
        if (matches.length === 0) {
          console.log(`${c.green}No YARA rules matched.${c.reset}`);
        } else {
          for (const m of matches) {
            console.log(`${severityColor(m.severity)}[MATCH]${c.reset} ${c.bold}${m.ruleName}${c.reset} (${m.severity})`);
            for (const s of m.matchedStrings.slice(0, 5)) {
              console.log(`  ${c.dim}@0x${s.offset.toString(16)}${c.reset} ${s.identifier}: ${s.matchedData}`);
            }
          }
        }
      },
      { json: jsonMode, outPath }
    );
    return;
  }

  if (cmd === "sigma") {
    const filePath = requireTarget(targetArg, cmd);
    const buffer = await fs.readFile(filePath);
    const bundle = triageBuffer(buffer, path.basename(filePath));
    const rules = generateSigmaRules({
      title: `MAA - ${bundle.sampleName}`,
      iocs: bundle.iocs,
      mitre: bundle.mitre,
      antiAnalysis: bundle.antiAnalysis,
    });
    const combinedYaml = rules.map((r) => r.yaml).join("\n---\n");

    await emitOutput(
      { count: rules.length, rules },
      () => {
        if (rules.length === 0) {
          console.log(`${c.yellow}No behavioral indicators found to generate Sigma rules.${c.reset}`);
        } else {
          console.log(combinedYaml);
        }
      },
      { json: jsonMode, outPath, rawText: combinedYaml }
    );
    return;
  }

  if (cmd === "deobf") {
    const filePath = requireTarget(targetArg, cmd);
    const code = await fs.readFile(filePath, "utf8");
    const result = deobfuscateScript(
      code,
      langHint as Parameters<typeof deobfuscateScript>[1]
    );
    await emitOutput(
      result,
      () => {
        printBanner();
        console.log(`${c.bold}Language:${c.reset}       ${result.language}`);
        console.log(`${c.bold}Layers Decoded:${c.reset} ${result.layersDecoded}`);
        if (result.extractedUrls.length > 0) {
          console.log(`${c.bold}Extracted URLs:${c.reset} ${result.extractedUrls.join(", ")}`);
        }
        console.log(`\n${c.bold}Deobfuscated Output:${c.reset}\n${result.deobfuscatedText}`);
      },
      { json: jsonMode, outPath, rawText: result.deobfuscatedText }
    );
    return;
  }

  if (cmd === "analyze-code") {
    const filePath = requireTarget(targetArg, cmd);
    const code = await fs.readFile(filePath, "utf8");
    const result = analyzeDecompiledCode(code, langHint);
    await emitOutput(
      result,
      () => {
        printBanner();
        console.log(`${c.bold}Language:${c.reset}   ${result.language}`);
        console.log(`${c.bold}Risk Score:${c.reset} ${result.riskScore}/100`);
        console.log(`${c.bold}Capabilities:${c.reset} ${result.capabilities.join(", ") || "none"}`);
        for (const f of result.findings) {
          console.log(
            `  ${severityColor(f.severity)}[${f.severity.toUpperCase()}]${c.reset} ${f.title}${f.mitreId ? ` (${f.mitreId})` : ""}`
          );
          console.log(`    ${c.dim}${f.snippet}${c.reset}`);
        }
      },
      { json: jsonMode, outPath }
    );
    return;
  }

  if (cmd === "mitre") {
    const filePath = requireTarget(targetArg, cmd);
    const buffer = await fs.readFile(filePath);
    const bundle = triageBuffer(buffer, path.basename(filePath));
    await emitOutput(
      bundle.mitre,
      () => {
        printBanner();
        console.log(
          `${c.bold}Primary Family:${c.reset} ${bundle.mitre.primaryFamily} (${(bundle.mitre.familyConfidence * 100).toFixed(0)}%)`
        );
        console.log(`${c.bold}Tactics:${c.reset}        ${bundle.mitre.tactics.join(", ") || "none"}`);
        console.log(`${c.bold}Techniques (${bundle.mitre.techniques.length}):${c.reset}`);
        for (const t of bundle.mitre.techniques) {
          console.log(`  ${c.yellow}${t.id}${c.reset} ${t.name} [${t.tactic}] (conf=${t.confidence.toFixed(2)})`);
        }
      },
      { json: jsonMode, outPath }
    );
    return;
  }

  if (cmd === "report") {
    const filePath = requireTarget(targetArg, cmd);
    const buffer = await fs.readFile(filePath);
    const bundle = triageBuffer(buffer, path.basename(filePath));
    await emitOutput(
      bundle.verdict,
      () => {
        console.log(bundle.verdict.markdownReport);
      },
      { json: jsonMode, outPath, rawText: bundle.verdict.markdownReport }
    );
    return;
  }

  console.error(`${c.red}Unknown command:${c.reset} ${cmd}`);
  printHelp();
  process.exit(1);
}

main().catch((err) => {
  console.error(`${c.red}Error:${c.reset}`, err instanceof Error ? err.message : String(err));
  process.exit(1);
});
