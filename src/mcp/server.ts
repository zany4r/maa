#!/usr/bin/env node
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import fs from "node:fs/promises";
import path from "node:path";
import { z } from "zod";
import { buildBinaryOverview, detectSampleFormat } from "../analysis/binaryOverview.js";
import { decodeBytes } from "../analysis/byteDecoder.js";
import { deobfuscateScript } from "../analysis/deobfuscator.js";
import { extractIocs } from "../analysis/iocExtractor.js";
import { formatAnalystReport } from "../analysis/reportFormatter.js";
import { buildSigmaFromFindings } from "../analysis/sigmaGenerator.js";
import { buildYaraRule } from "../analysis/yaraEngine.js";
import { discoverReBackends } from "../bridges/engineManager.js";
import { ReSession } from "../bridges/reSession.js";
import type { IocBundle, ReBackendId } from "../types/index.js";

export { buildBinaryOverview, detectSampleFormat };

const RE_BACKEND_ENUM = z.enum([
  "ida-live",
  "ida-headless",
  "ghidra",
  "rizin",
  "rea",
  "jadx",
]);

const BYTE_DECODE_OP_ENUM = z.enum([
  "xor",
  "xor-single",
  "xor-bruteforce",
  "rc4",
  "base64",
  "hex",
  "zlib",
  "gzip",
  "deflate",
]);

function jsonContent(payload: unknown) {
  return {
    content: [
      {
        type: "text" as const,
        text: JSON.stringify(payload, null, 2),
      },
    ],
  };
}

function errorContent(err: unknown) {
  const message = err instanceof Error ? err.message : String(err);
  return {
    isError: true,
    content: [
      {
        type: "text" as const,
        text: JSON.stringify({ error: message }, null, 2),
      },
    ],
  };
}

function defangIndicator(value: string): string {
  return value
    .replace(/^https?:\/\//i, (m) => (m.toLowerCase().startsWith("https") ? "hxxps://" : "hxxp://"))
    .replace(/\./g, "[.]");
}

function defangIocBundle(bundle: IocBundle) {
  return {
    ipv4: bundle.network.ipv4.map(defangIndicator),
    ipv6: bundle.network.ipv6,
    domains: bundle.network.domains.map(defangIndicator),
    urls: bundle.network.urls.map(defangIndicator),
    onionUrls: bundle.network.onionUrls.map(defangIndicator),
    webhooks: bundle.network.webhooks.map(defangIndicator),
    suspiciousUserAgents: bundle.network.suspiciousUserAgents,
    suspiciousPaths: bundle.host.suspiciousPaths,
    registryKeys: bundle.host.registryKeys,
    mutexes: bundle.host.mutexes,
    scheduledTasks: bundle.host.scheduledTasks,
    services: bundle.host.services,
    crypto: bundle.crypto,
  };
}

export function createMcpServer(): McpServer {
  const server = new McpServer({
    name: "malware-analysis-anything",
    version: "2.0.0",
  });

  // ==========================================================================
  // Interactive RE Tools (8)
  // ==========================================================================

  // 1. re_engines_status
  server.tool(
    "re_engines_status",
    "Discover available interactive reverse-engineering backends (ida-live, ida-headless, ghidra, rizin, rea, jadx) and return actionable 1-command setup instructions if any backend is missing.",
    {
      idaHost: z.string().optional().describe("Optional IDA Live JSON-RPC host (default: 127.0.0.1)."),
      idaPort: z.number().int().positive().optional().describe("Optional IDA Live JSON-RPC port (default: 18473)."),
    },
    async ({ idaHost, idaPort }) => {
      try {
        const discovery = await discoverReBackends({ idaHost, idaPort });
        const hasNativeDecompiler = discovery.availableBackends.some(
          (b) => b === "ida-live" || b === "ida-headless" || b === "ghidra" || b === "rizin"
        );
        return jsonContent({
          ...discovery,
          setupFixes: {
            installDecompiler: "maa setup --install-decompiler",
            installIdaPlugin: "maa setup --ida-plugin",
          },
          guidance: hasNativeDecompiler
            ? `Active primary backend: ${discovery.primaryBackend}. Proceed to re_binary_overview.`
            : "No native decompiler backend is currently ready. Run `maa setup --install-decompiler` (Rizin + rz-ghidra) or `maa setup --ida-plugin` (IDA Pro Live).",
        });
      } catch (err) {
        return errorContent(err);
      }
    }
  );

  // 2. re_binary_overview
  server.tool(
    "re_binary_overview",
    "Return strictly factual static navigation metadata for a binary (hashes, format, architecture, entry points, TLS callbacks, sections, imports, exports, indexed strings with addresses). Never emits a malware verdict.",
    {
      filePath: z.string().describe("Path to the target binary or artifact."),
      maxStrings: z.number().int().positive().max(1000).optional().describe("Maximum indexed strings to return (default: 200)."),
      stringFilter: z.string().optional().describe("Optional case-insensitive substring filter for indexed strings."),
    },
    async ({ filePath, maxStrings, stringFilter }) => {
      try {
        const overview = await buildBinaryOverview(filePath, { maxStrings, stringFilter });
        return jsonContent(overview);
      } catch (err) {
        return errorContent(err);
      }
    }
  );

  // 3. re_list_functions
  server.tool(
    "re_list_functions",
    "List and filter functions in a binary using the active RE backend (address, size, name, referenced APIs).",
    {
      filePath: z.string().describe("Path to the target binary or APK/JAR."),
      filter: z.string().optional().describe("Case-insensitive filter on function name, address, or referenced API."),
      limit: z.number().int().positive().max(1000).optional().describe("Maximum number of functions to return (default: 200)."),
      offset: z.number().int().min(0).optional().describe("Pagination offset (default: 0)."),
      backend: RE_BACKEND_ENUM.optional().describe("Optional RE backend override."),
    },
    async ({ filePath, filter, limit, offset, backend }) => {
      try {
        const session = await ReSession.open(filePath, { backend: backend as ReBackendId | undefined });
        const result = await session.listFunctions({
          filter,
          limit,
          offset,
          backend: backend as ReBackendId | undefined,
        });
        return jsonContent(result);
      } catch (err) {
        return errorContent(err);
      }
    }
  );

  // 4. re_decompile_function
  server.tool(
    "re_decompile_function",
    "Decompile a specific function by name or virtual address into C/Java pseudocode (with disassembly fallback when decompilation is unavailable).",
    {
      filePath: z.string().describe("Path to the target binary or APK/JAR."),
      functionOrAddress: z.string().describe("Function name (e.g. main, sub_401000) or hex address (e.g. 0x401000)."),
      backend: RE_BACKEND_ENUM.optional().describe("Optional RE backend override."),
    },
    async ({ filePath, functionOrAddress, backend }) => {
      try {
        const session = await ReSession.open(filePath, { backend: backend as ReBackendId | undefined });
        const result = await session.decompile(functionOrAddress, {
          backend: backend as ReBackendId | undefined,
        });
        return jsonContent(result);
      } catch (err) {
        return errorContent(err);
      }
    }
  );

  // 5. re_disassemble
  server.tool(
    "re_disassemble",
    "Disassemble instructions at a virtual address or function name using the active RE backend (ida-live, ghidra, rizin).",
    {
      filePath: z.string().describe("Path to the target binary."),
      addressOrFunction: z.string().describe("Hex virtual address or function name."),
      count: z.number().int().positive().max(500).optional().describe("Number of instructions to disassemble (default: 80)."),
      backend: RE_BACKEND_ENUM.optional().describe("Optional RE backend override."),
    },
    async ({ filePath, addressOrFunction, count, backend }) => {
      try {
        const session = await ReSession.open(filePath, { backend: backend as ReBackendId | undefined });
        const result = await session.disassemble(addressOrFunction, count ?? 80, {
          backend: backend as ReBackendId | undefined,
        });
        return jsonContent(result);
      } catch (err) {
        return errorContent(err);
      }
    }
  );

  // 6. re_get_xrefs
  server.tool(
    "re_get_xrefs",
    "Query incoming and outgoing cross-references (XREFs) for an API import, string, symbol, or address.",
    {
      filePath: z.string().describe("Path to the target binary or APK/JAR."),
      query: z.string().describe("API name (e.g. VirtualAlloc), string, symbol, or hex address."),
      backend: RE_BACKEND_ENUM.optional().describe("Optional RE backend override."),
    },
    async ({ filePath, query, backend }) => {
      try {
        const session = await ReSession.open(filePath, { backend: backend as ReBackendId | undefined });
        const result = await session.getXrefs(query, {
          backend: backend as ReBackendId | undefined,
        });
        return jsonContent(result);
      } catch (err) {
        return errorContent(err);
      }
    }
  );

  // 7. re_read_bytes
  server.tool(
    "re_read_bytes",
    "Read raw bytes at a virtual address or file offset for inspection or decoding with helper_decode_bytes.",
    {
      filePath: z.string().describe("Path to the target binary."),
      addressOrOffset: z.string().describe("Virtual address (in IDA/Ghidra/Rizin) or file offset (e.g. 0x402000 or 1024)."),
      size: z.number().int().positive().max(65536).optional().describe("Number of bytes to read (default: 64, max: 65536)."),
      backend: RE_BACKEND_ENUM.optional().describe("Optional RE backend override."),
    },
    async ({ filePath, addressOrOffset, size, backend }) => {
      try {
        const session = await ReSession.open(filePath, { backend: backend as ReBackendId | undefined });
        const result = await session.readBytes(addressOrOffset, size ?? 64, {
          backend: backend as ReBackendId | undefined,
        });
        return jsonContent(result);
      } catch (err) {
        return errorContent(err);
      }
    }
  );

  // 8. re_annotate
  server.tool(
    "re_annotate",
    "Rename a function or add an analyst comment at an address in a live IDA Pro session (via IDA Live JSON-RPC).",
    {
      filePath: z.string().describe("Path to the target binary."),
      address: z.string().describe("Target hex address (e.g. 0x4012a0)."),
      newName: z.string().optional().describe("New symbol/function name."),
      comment: z.string().optional().describe("Analyst comment to attach at the address."),
      repeatable: z.boolean().optional().describe("Whether the IDA comment should be repeatable (default: false)."),
    },
    async ({ filePath, address, newName, comment, repeatable }) => {
      try {
        if (!newName && !comment) {
          throw new Error("Provide at least one of `newName` or `comment`.");
        }
        const session = await ReSession.open(filePath, { backend: "ida-live" });
        const result = await session.annotate(address, { newName, comment, repeatable });
        return jsonContent(result);
      } catch (err) {
        return errorContent(err);
      }
    }
  );

  // ==========================================================================
  // Analyst Helper Tools (6)
  // ==========================================================================

  // 9. helper_decode_bytes
  server.tool(
    "helper_decode_bytes",
    "Decode extracted byte buffers using single-byte XOR, single-byte XOR brute-force, repeating XOR, RC4, Base64, hex, or zlib/gzip/deflate decompression.",
    {
      input: z.string().describe("Encoded buffer as hex, base64, or utf8 text."),
      inputEncoding: z.enum(["hex", "base64", "utf8"]).optional().describe("Encoding of `input` (default: hex for binary ops, utf8 for hex/base64)."),
      operation: z
        .union([BYTE_DECODE_OP_ENUM, z.array(BYTE_DECODE_OP_ENUM).min(1)])
        .describe("Single decode operation or ordered pipeline of operations."),
      key: z.string().optional().describe("Key for XOR/RC4 (e.g. '0x41', 'hex:deadbeef', or ASCII string)."),
      keyEncoding: z.enum(["auto", "hex", "utf8"]).optional().describe("How to parse `key` (default: auto)."),
      topN: z.number().int().positive().max(25).optional().describe("Top printable candidates to return for xor-bruteforce (default: 5)."),
    },
    async ({ input, inputEncoding, operation, key, keyEncoding, topN }) => {
      try {
        const result = decodeBytes({
          input,
          inputEncoding,
          operation,
          key,
          keyEncoding,
          topN,
        });
        return jsonContent(result);
      } catch (err) {
        return errorContent(err);
      }
    }
  );

  // 10. helper_deobfuscate_script
  server.tool(
    "helper_deobfuscate_script",
    "Unwrap multi-layer script obfuscation (PowerShell -EncodedCommand/Gzip/backticks, JS char-code/Buffer.from, Batch/VBA) and return readable code for the analyst to inspect.",
    {
      code: z.string().optional().describe("Raw obfuscated script text."),
      filePath: z.string().optional().describe("Path to an obfuscated script file."),
      languageHint: z
        .enum(["powershell", "batch", "javascript", "vba", "generic", "unknown"])
        .optional()
        .describe("Optional script language hint."),
    },
    async ({ code, filePath, languageHint }) => {
      try {
        if (!code && !filePath) {
          throw new Error("Provide either `code` or `filePath`.");
        }
        const raw = code ?? (await fs.readFile(path.resolve(filePath!), "utf8"));
        const result = deobfuscateScript(raw, languageHint);
        return jsonContent(result);
      } catch (err) {
        return errorContent(err);
      }
    }
  );

  // 11. helper_extract_iocs
  server.tool(
    "helper_extract_iocs",
    "Extract and optionally defang network and host IOCs (IPv4, IPv6, domains, URLs, webhooks, registry keys, mutexes, file paths, crypto addresses) from text or decoded buffers.",
    {
      text: z.string().optional().describe("Text, decompiled code, or decoded buffer output."),
      filePath: z.string().optional().describe("Path to a text/script file to extract IOCs from."),
      defang: z.boolean().optional().describe("Include defanged representations (default: true)."),
    },
    async ({ text, filePath, defang = true }) => {
      try {
        if (!text && !filePath) {
          throw new Error("Provide either `text` or `filePath`.");
        }
        const raw = text ?? (await fs.readFile(path.resolve(filePath!), "utf8"));
        const iocs = extractIocs(raw);
        return jsonContent({
          totalCount: iocs.totalCount,
          iocs,
          ...(defang ? { defanged: defangIocBundle(iocs) } : {}),
        });
      } catch (err) {
        return errorContent(err);
      }
    }
  );

  // 12. helper_build_yara
  server.tool(
    "helper_build_yara",
    "Build and syntax-validate a YARA rule from the AI analyst's own code-verified strings, hex patterns, and metadata.",
    {
      ruleName: z.string().describe("Valid YARA rule identifier (e.g. AsyncRAT_Config_Loader)."),
      description: z.string().describe("Concise description of what the verified code/rule detects."),
      observedStrings: z.array(z.string()).optional().describe("Code-verified ASCII/wide strings observed during RE."),
      hexPatterns: z.array(z.string()).optional().describe("Code-verified hex byte patterns (e.g. '4D 5A ?? 00')."),
      mitre: z.array(z.string()).optional().describe("MITRE ATT&CK technique IDs (e.g. ['T1055', 'T1059'])."),
      author: z.string().optional().describe("Rule author."),
      severity: z.enum(["info", "low", "medium", "high", "critical"]).optional().describe("Rule severity (default: high)."),
      tags: z.array(z.string()).optional().describe("YARA rule tags."),
      condition: z.string().optional().describe("Optional custom YARA condition (default: '2 of them' or 'any of them')."),
      sha256: z.string().optional().describe("Optional sample SHA-256 metadata."),
      md5: z.string().optional().describe("Optional sample MD5 metadata."),
    },
    async ({
      ruleName,
      description,
      observedStrings,
      hexPatterns,
      mitre,
      author,
      severity,
      tags,
      condition,
      sha256,
      md5,
    }) => {
      try {
        const result = buildYaraRule({
          ruleName,
          description,
          strings: observedStrings,
          hexPatterns,
          mitre,
          author,
          severity,
          tags,
          condition,
          hashes:
            sha256 || md5
              ? {
                  sha256: sha256 ?? "",
                  sha1: "",
                  md5: md5 ?? "",
                  sizeBytes: 0,
                  entropy: 0,
                }
              : undefined,
        });
        return jsonContent(result);
      } catch (err) {
        return errorContent(err);
      }
    }
  );

  // 13. helper_build_sigma
  server.tool(
    "helper_build_sigma",
    "Build and validate Sigma YAML detection rules from the AI analyst's own code-verified network, command, registry, and MITRE indicators.",
    {
      title: z.string().describe("Base title for the Sigma rule(s)."),
      description: z.string().optional().describe("Rule description."),
      author: z.string().optional().describe("Rule author."),
      level: z.enum(["low", "medium", "high", "critical"]).optional().describe("Sigma severity level."),
      domains: z.array(z.string()).optional().describe("Code-verified C2/callback domains."),
      ips: z.array(z.string()).optional().describe("Code-verified IPv4 addresses."),
      commands: z.array(z.string()).optional().describe("Code-verified command-line indicators."),
      registryKeys: z.array(z.string()).optional().describe("Code-verified registry persistence keys."),
      mitreTags: z.array(z.string()).optional().describe("MITRE ATT&CK IDs or tags (e.g. ['T1055', 'T1547'])."),
    },
    async ({ title, description, author, level, domains, ips, commands, registryKeys, mitreTags }) => {
      try {
        const result = buildSigmaFromFindings({
          title,
          description,
          author,
          level,
          domains,
          ips,
          commands,
          registryKeys,
          mitreTags,
        });
        return jsonContent(result);
      } catch (err) {
        return errorContent(err);
      }
    }
  );

  // 14. helper_format_report
  server.tool(
    "helper_format_report",
    "Format the AI analyst's own code-verified findings (function/address citations, decoded artifacts, IOCs, MITRE ATT&CK, YARA/Sigma) into a clean Markdown report.",
    {
      sampleName: z.string().describe("Name of the analyzed sample."),
      sha256: z.string().optional().describe("Sample SHA-256 hash."),
      format: z.string().optional().describe("Binary/script format (e.g. pe32+, elf64, powershell)."),
      engine: z.string().optional().describe("RE backend used (e.g. ida-live, ghidra, rizin, jadx)."),
      severity: z.enum(["info", "low", "medium", "high", "critical"]).optional().describe("Analyst-assigned severity."),
      classification: z.string().optional().describe("Analyst-assigned classification (e.g. Loader, Stealer, Benign Utility)."),
      conclusion: z.string().describe("Code-verified analytical conclusion."),
      codeFindings: z
        .array(
          z.object({
            functionName: z.string(),
            address: z.string().optional(),
            behavior: z.string().optional(),
            summary: z.string(),
          })
        )
        .describe("Citations to inspected functions/addresses and what their code actually does."),
      decodedArtifacts: z
        .array(
          z.object({
            label: z.string(),
            method: z.string().optional(),
            address: z.string().optional(),
            value: z.string(),
          })
        )
        .optional(),
      iocs: z
        .object({
          ipv4: z.array(z.string()).optional(),
          domains: z.array(z.string()).optional(),
          urls: z.array(z.string()).optional(),
          registryKeys: z.array(z.string()).optional(),
          mutexes: z.array(z.string()).optional(),
          filePaths: z.array(z.string()).optional(),
          hashes: z.array(z.string()).optional(),
        })
        .optional(),
      mitreTechniques: z
        .array(
          z.object({
            id: z.string(),
            name: z.string().optional(),
            tactic: z.string().optional(),
            evidence: z.string().optional(),
          })
        )
        .optional(),
      yaraRule: z.string().optional(),
      sigmaYaml: z.string().optional(),
      unknownGaps: z.array(z.string()).optional(),
    },
    async (args) => {
      try {
        const markdown = formatAnalystReport(args);
        return jsonContent({ markdown });
      } catch (err) {
        return errorContent(err);
      }
    }
  );

  return server;
}

export async function startMcpServer(): Promise<void> {
  const server = createMcpServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

const isMain =
  process.argv[1] &&
  (process.argv[1].endsWith("server.js") || process.argv[1].endsWith("server.ts"));

if (isMain) {
  startMcpServer().catch((err) => {
    console.error("MCP server error:", err);
    process.exit(1);
  });
}
