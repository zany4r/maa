#!/usr/bin/env node
import fsSync from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildBinaryOverview } from "../analysis/binaryOverview.js";
import { type ByteDecodeOperation, decodeBytes } from "../analysis/byteDecoder.js";
import { deobfuscateScript } from "../analysis/deobfuscator.js";
import { discoverReBackends } from "../bridges/engineManager.js";
import { ReSession } from "../bridges/reSession.js";
import { startMcpServer } from "../mcp/server.js";
import type { ReBackendId } from "../types/index.js";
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

function readPackageVersion(): string {
  try {
    const here = path.dirname(fileURLToPath(import.meta.url));
    const pkgPath = path.resolve(here, "..", "..", "package.json");
    const raw = fsSync.readFileSync(pkgPath, "utf8");
    const pkg = JSON.parse(raw) as { version?: string };
    return pkg.version ?? "2.0.0";
  } catch {
    return "2.0.0";
  }
}

const VERSION = readPackageVersion();

function printBanner(): void {
  console.log(
    `${c.cyan}${c.bold}Malware Analysis Anything (maa)${c.reset} ${c.dim}v${VERSION}${c.reset}`
  );
  console.log(
    `${c.dim}Interactive RE-first MCP & CLI (IDA Pro, Ghidra, Rizin/rz-ghidra, JADX, REA).${c.reset}\n`
  );
}

function printHelp(): void {
  printBanner();
  console.log(`${c.bold}USAGE:${c.reset}
  maa info <file> [--json]                                  Factual binary overview (hashes, format, sections, imports, strings)
  maa functions <file> [--filter <q>] [--limit <n>] [opts]  List & filter functions via active RE backend
  maa decompile <file> <fn_or_addr> [--backend <id>]        Decompile function to C/Java pseudocode (with disasm fallback)
  maa xrefs <file> <symbol_or_addr> [--backend <id>]        Cross-references (XREFs) to/from a symbol, string, or address
  maa bytes <file> <addr> <len> [--backend <id>]            Read raw bytes at virtual address or file offset
  maa decode <hex_or_b64> [--xor <k>] [--rc4 <k>] [opts]    Decode extracted buffers (XOR, RC4, Base64, hex, zlib)
  maa deobf <file> [--lang <lang>] [--json]                 Multi-layer script deobfuscator (PowerShell, Batch, JS, VBA)
  maa engines [--json]                                      Discover RE backends (IDA Live/Headless, Ghidra, Rizin, JADX, REA)
  maa setup [options]                                       Register maa in MCP clients & inspect RE engine readiness
  maa mcp                                                   Start the stdio Model Context Protocol (MCP) server

${c.bold}SETUP OPTIONS:${c.reset}
  --ida-plugin           Install bridge/ida/maa_ida_live.py into IDA Pro plugins/
  --install-decompiler   Download & install portable Rizin + rz-ghidra into ~/.maa/engines/rizin/
  --client <name>        Target specific MCP client(s) (claude-desktop, claude-code, cursor, antigravity, windsurf, vscode, all)
  -y, --yes              Apply setup changes without interactive confirmation
  --dry-run              Preview setup changes without modifying files
  --local                Register local 'node dist/mcp/server.js' instead of npx

${c.bold}COMMON OPTIONS:${c.reset}
  --backend <id>         Select RE backend: ida-live, ida-headless, ghidra, rizin, rea, jadx
  --filter <q>           Filter function names/addresses ('functions')
  --limit <n>            Max functions to return ('functions', default: 100)
  --xor <key>            XOR key (hex like 0x41 / deadbeef or ASCII) for 'decode'
  --rc4 <key>            RC4 key (hex or ASCII) for 'decode'
  --b64                  Base64-decode input first in 'decode'
  --zlib                 Decompress zlib/gzip/deflate in 'decode'
  --lang <language>      Language hint for 'deobf' (powershell, batch, javascript, vba)
  --json                 Emit machine-readable JSON output
  --out <path>           Write output to a file
  -h, --help             Show this help message
  -v, --version          Show version
`);
}

const VALUE_FLAGS = new Set([
  "--out",
  "--lang",
  "--client",
  "--backend",
  "--filter",
  "--limit",
  "--xor",
  "--rc4",
]);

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

function getPositionalArgs(args: string[]): string[] {
  const positionals: string[] = [];
  for (let i = 1; i < args.length; i++) {
    const arg = args[i];
    if (VALUE_FLAGS.has(arg)) {
      i++;
      continue;
    }
    if (arg.startsWith("-")) {
      continue;
    }
    positionals.push(arg);
  }
  return positionals;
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

function requireArg(val: string | undefined, label: string, cmd: string): string {
  if (!val) {
    console.error(`${c.red}Error:${c.reset} Missing ${label} argument for '${cmd}'. Run 'maa --help' for usage.`);
    process.exit(1);
  }
  return val;
}

function parseBackend(raw?: string): ReBackendId | undefined {
  if (!raw) return undefined;
  const valid: ReBackendId[] = [
    "ida-live",
    "ida-headless",
    "ghidra",
    "rizin",
    "rea",
    "jadx",
  ];
  if (!valid.includes(raw as ReBackendId)) {
    throw new Error(`Invalid backend '${raw}'. Valid backends: ${valid.join(", ")}`);
  }
  return raw as ReBackendId;
}

function looksLikeHex(input: string): boolean {
  const cleaned = input
    .replace(/0x/gi, "")
    .replace(/\\x/gi, "")
    .replace(/[\s,:;-]+/g, "");
  return cleaned.length > 0 && cleaned.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(cleaned);
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (!cmd || cmd === "-h" || cmd === "--help") {
    printHelp();
    return;
  }

  if (cmd === "-v" || cmd === "--version") {
    console.log(VERSION);
    return;
  }

  const jsonMode = hasFlag(args, "--json");
  const outPath = getFlag(args, "--out");
  const backend = parseBackend(getFlag(args, "--backend"));
  const pos = getPositionalArgs(args);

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
        idaPlugin: hasFlag(args, "--ida-plugin"),
        installDecompiler: hasFlag(args, "--install-decompiler"),
      },
      c,
      printBanner
    );
    return;
  }

  if (cmd === "engines") {
    const report = await discoverReBackends();
    await emitOutput(
      report,
      () => {
        printBanner();
        console.log(`${c.bold}Interactive RE Backends:${c.reset}`);
        for (const b of report.backends) {
          const badge = b.ready
            ? `${c.green}[READY]${c.reset}`
            : b.available
              ? `${c.yellow}[INSTALLED]${c.reset}`
              : `${c.dim}[MISSING]${c.reset}`;
          const ver = b.version ? ` ${c.dim}(${b.version})${c.reset}` : "";
          const loc = b.path ? ` -> ${c.cyan}${b.path}${c.reset}` : "";
          console.log(`  ${badge} ${c.bold}${b.name}${c.reset}${ver}${loc}`);
          if (b.notes) {
            console.log(`    ${c.dim}${b.notes}${c.reset}`);
          }
          if (!b.ready && b.installHint) {
            console.log(`    ${c.yellow}Setup:${c.reset} ${b.installHint}`);
          }
        }
        console.log(
          `\n${c.dim}Primary: ${report.primaryBackend ?? "none"} | Ready: ${report.summary.readyCount}/${report.summary.total}${c.reset}`
        );
      },
      { json: jsonMode, outPath }
    );
    return;
  }

  if (cmd === "info") {
    const filePath = path.resolve(requireArg(pos[0], "<file>", cmd));
    const overview = await buildBinaryOverview(filePath);
    await emitOutput(
      overview,
      () => {
        printBanner();
        console.log(`${c.bold}File:${c.reset}         ${overview.fileName} (${overview.format}, ${overview.architecture}/${overview.bitness}-bit)`);
        console.log(`${c.bold}SHA-256:${c.reset}      ${overview.hashes.sha256}`);
        console.log(`${c.bold}MD5:${c.reset}          ${overview.hashes.md5}`);
        console.log(`${c.bold}Size/Entropy:${c.reset} ${overview.hashes.sizeBytes} bytes / ${overview.hashes.entropy.toFixed(4)} bits`);
        if (overview.imageBase) {
          console.log(`${c.bold}Image Base:${c.reset}   ${overview.imageBase}`);
        }
        if (overview.entryPoints.length > 0) {
          console.log(`${c.bold}Entry Points:${c.reset} ${overview.entryPoints.join(", ")}`);
        }
        if (overview.tlsCallbacks.length > 0) {
          console.log(`${c.bold}TLS Callbacks:${c.reset} ${overview.tlsCallbacks.join(", ")}`);
        }
        console.log(
          `${c.bold}Summary:${c.reset}      Sections=${overview.sections.length} | Imports=${overview.imports.length} | Exports=${overview.exports.length} | Strings=${overview.strings.length}`
        );
        if (overview.sections.length > 0) {
          console.log(`\n${c.bold}Sections:${c.reset}`);
          for (const s of overview.sections.slice(0, 12)) {
            console.log(
              `  ${c.cyan}${s.name.padEnd(10)}${c.reset} VA=${s.virtualAddress} Size=${s.virtualSize} Perm=${s.permissions ?? "?"} Entropy=${s.entropy?.toFixed(2) ?? "?"}`
            );
          }
        }
        if (overview.imports.length > 0) {
          console.log(`\n${c.bold}Sample Imports (${overview.imports.length} total):${c.reset}`);
          for (const imp of overview.imports.slice(0, 15)) {
            console.log(`  ${c.dim}${imp.library}${c.reset}!${imp.name}`);
          }
        }
        if (overview.notes.length > 0) {
          console.log(`\n${c.bold}Notes:${c.reset}`);
          for (const n of overview.notes) {
            console.log(`  ${c.dim}• ${n}${c.reset}`);
          }
        }
      },
      { json: jsonMode, outPath }
    );
    return;
  }

  if (cmd === "functions") {
    const filePath = path.resolve(requireArg(pos[0], "<file>", cmd));
    const filter = getFlag(args, "--filter");
    const limitRaw = getFlag(args, "--limit");
    const limit = limitRaw ? Number.parseInt(limitRaw, 10) : 100;
    const session = await ReSession.open(filePath, { backend });
    const result = await session.listFunctions({
      filter,
      limit: Number.isFinite(limit) ? limit : 100,
      backend,
    });
    await emitOutput(
      result,
      () => {
        printBanner();
        console.log(
          `${c.bold}Functions (${result.functions.length}/${result.total})${c.reset} ${c.dim}[backend: ${result.backend}]${c.reset}`
        );
        for (const fn of result.functions) {
          console.log(
            `  ${c.cyan}${fn.address.padEnd(14)}${c.reset} ${String(fn.size).padStart(6)}B  ${c.bold}${fn.name}${c.reset}`
          );
        }
      },
      { json: jsonMode, outPath }
    );
    return;
  }

  if (cmd === "decompile") {
    const filePath = path.resolve(requireArg(pos[0], "<file>", cmd));
    const fnOrAddr = requireArg(pos[1], "<fn_or_addr>", cmd);
    const session = await ReSession.open(filePath, { backend });
    const result = await session.decompile(fnOrAddr, { backend });
    await emitOutput(
      result,
      () => {
        printBanner();
        console.log(
          `${c.bold}Function:${c.reset} ${result.functionName} @ ${c.cyan}${result.address}${c.reset} ${c.dim}[backend: ${result.backend}, lang: ${result.language}${result.isFallbackDisasm ? ", disasm fallback" : ""}]${c.reset}`
        );
        if (result.warning) {
          console.log(`${c.yellow}Warning:${c.reset} ${result.warning}`);
        }
        console.log(`\n${result.code}`);
      },
      { json: jsonMode, outPath, rawText: result.code }
    );
    return;
  }

  if (cmd === "xrefs") {
    const filePath = path.resolve(requireArg(pos[0], "<file>", cmd));
    const symbolOrAddr = requireArg(pos[1], "<symbol_or_addr>", cmd);
    const session = await ReSession.open(filePath, { backend });
    const result = await session.getXrefs(symbolOrAddr, { backend });
    await emitOutput(
      result,
      () => {
        printBanner();
        console.log(
          `${c.bold}XREFs for '${result.query}' (${result.xrefs.length})${c.reset} ${c.dim}[backend: ${result.backend}]${c.reset}`
        );
        for (const x of result.xrefs) {
          const fromLabel = x.fromFunction ? `${x.fromFunction} (${x.fromAddress})` : x.fromAddress;
          const toLabel = x.toFunction ? `${x.toFunction} (${x.toAddress})` : x.toAddress;
          console.log(
            `  ${c.cyan}[${x.direction}]${c.reset} ${fromLabel} -> ${toLabel}${x.type ? ` ${c.dim}(${x.type})${c.reset}` : ""}`
          );
        }
      },
      { json: jsonMode, outPath }
    );
    return;
  }

  if (cmd === "bytes") {
    const filePath = path.resolve(requireArg(pos[0], "<file>", cmd));
    const addr = requireArg(pos[1], "<addr>", cmd);
    const lenRaw = requireArg(pos[2], "<len>", cmd);
    const size = Number.parseInt(lenRaw, 10);
    if (!Number.isFinite(size) || size <= 0) {
      throw new Error(`Invalid byte length '${lenRaw}'. Must be a positive integer.`);
    }
    const session = await ReSession.open(filePath, { backend });
    const result = await session.readBytes(addr, size, { backend });
    await emitOutput(
      result,
      () => {
        printBanner();
        console.log(
          `${c.bold}Bytes @ ${result.address}${c.reset} (${result.size} bytes) ${c.dim}[backend: ${result.backend}]${c.reset}`
        );
        console.log(`${c.bold}Hex:${c.reset}    ${result.hex}`);
        console.log(`${c.bold}ASCII:${c.reset}  ${result.ascii}`);
        console.log(`${c.bold}Base64:${c.reset} ${result.base64}`);
      },
      { json: jsonMode, outPath }
    );
    return;
  }

  if (cmd === "decode") {
    const input = requireArg(pos[0], "<hex_or_b64>", cmd);
    const xorKey = getFlag(args, "--xor");
    const rc4Key = getFlag(args, "--rc4");
    const useB64 = hasFlag(args, "--b64");
    const useZlib = hasFlag(args, "--zlib");

    const ops: ByteDecodeOperation[] = [];
    if (useB64) ops.push("base64");
    if (xorKey !== undefined) ops.push("xor");
    if (rc4Key !== undefined) ops.push("rc4");
    if (useZlib) ops.push("zlib");
    if (ops.length === 0) {
      ops.push(looksLikeHex(input) ? "hex" : "base64");
    }

    const inputEncoding =
      ops[0] === "hex" || ops[0] === "base64"
        ? "utf8"
        : looksLikeHex(input)
          ? "hex"
          : "base64";

    const result = decodeBytes({
      input,
      inputEncoding,
      operation: ops,
      key: xorKey ?? rc4Key,
    });

    await emitOutput(
      result,
      () => {
        printBanner();
        console.log(`${c.bold}Operations:${c.reset} ${result.operations.join(" -> ")}`);
        console.log(`${c.bold}Sizes:${c.reset}      ${result.inputBytes}B -> ${result.outputBytes}B (printable=${(result.printableRatio * 100).toFixed(1)}%)`);
        console.log(`${c.bold}UTF-8:${c.reset}      ${result.outputUtf8}`);
        console.log(`${c.bold}Hex:${c.reset}        ${result.outputHex}`);
      },
      { json: jsonMode, outPath, rawText: result.outputUtf8 }
    );
    return;
  }

  if (cmd === "deobf") {
    const filePath = path.resolve(requireArg(pos[0], "<file>", cmd));
    const langHint = getFlag(args, "--lang");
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

  console.error(`${c.red}Unknown command:${c.reset} ${cmd}`);
  printHelp();
  process.exit(1);
}

main().catch((err) => {
  console.error(`${c.red}Error:${c.reset}`, err instanceof Error ? err.message : String(err));
  process.exit(1);
});
