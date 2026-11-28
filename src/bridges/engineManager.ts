import { execFile, execFileSync } from "node:child_process";
import fs from "node:fs";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import {
  EnginesDiscoveryResult,
  EngineStatus,
  ReBackendId,
  ReBackendStatus,
  ReaInvokeOptions,
  ReaProviderStatus,
  ReSessionOptions,
} from "../types/index.js";
import {
  findIdaHeadlessExecutable,
  isIdaLivePluginInstalled,
  pingIdaLive,
} from "./idaBridge.js";
import { findJadxExecutable } from "./jadxBridge.js";
import {
  checkReaStatus,
  isSupportedReaNodeVersion,
  resolveReaCommand,
} from "./reaBridge.js";
import { findRizinExecutable } from "./rizinBridge.js";

const execFileAsync = promisify(execFile);

export interface EnginesReport {
  rea: EngineStatus;
  builtin: EngineStatus;
  ghidra: EngineStatus;
  idaPro: EngineStatus;
  jadx: EngineStatus;
  rizin: EngineStatus;
  yara: EngineStatus;
  floss: EngineStatus;
  diec: EngineStatus;
  java: EngineStatus;
  primaryEngine: "rea" | "builtin";
  reaProviders: ReaProviderStatus[];
  summary: {
    total: number;
    availableCount: number;
    externalAvailableCount: number;
    fallbackActive: boolean;
  };
}

export interface GhidraBridgeOutput {
  engine: "ghidra";
  programName: string;
  executableFormat: string;
  languageId: string;
  compilerSpec: string;
  imageBase: string;
  functionCount: number;
  imports: Array<{
    library: string;
    name: string;
    address: string;
    suspicious: boolean;
  }>;
  suspiciousApiXrefs: Array<{
    api: string;
    callSite: string;
    callerFunction: string | null;
    callerEntry: string | null;
  }>;
  strings: Array<{
    id: string;
    text: string;
    virtualAddress: string;
    fileOffset: number;
    byteLength: number;
    dataType: string;
    xrefFunctions: string[];
  }>;
  decompiledFunctions: Array<{
    name: string;
    entry: string;
    cCode: string;
    suspiciousApis: string[];
  }>;
}

export interface GhidraInvokeOptions {
  includeDecompile?: boolean;
  maxDecompile?: number;
  maxStrings?: number;
  processor?: string;
  timeoutMs?: number;
}

export interface ExternalCliResult {
  available: boolean;
  engine: string;
  rawOutput?: string;
  error?: string;
}

export interface YaraCliResult extends ExternalCliResult {
  matched: boolean;
  matches: Array<{ rule: string; target: string }>;
}

function whichCmd(cmd: string): string | undefined {
  try {
    const checker = process.platform === "win32" ? "where.exe" : "which";
    const out = execFileSync(checker, [cmd], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
    const first = out
      .split(/\r?\n/)
      .map((s) => s.trim())
      .find(Boolean);
    return first;
  } catch {
    return undefined;
  }
}

function resolveEnvOrCmd(envVar: string, cmds: string[]): string | undefined {
  const envVal = process.env[envVar];
  if (envVal && fs.existsSync(envVal)) {
    return envVal;
  }
  for (const cmd of cmds) {
    const found = whichCmd(cmd);
    if (found) return found;
  }
  return undefined;
}

function probeVersion(binPath: string, args: string[]): string | undefined {
  try {
    const out = execFileSync(binPath, args, {
      encoding: "utf8",
      timeout: 3000,
      stdio: ["ignore", "pipe", "pipe"],
    });
    const line = out
      .split(/\r?\n/)
      .map((s) => s.trim())
      .find(Boolean);
    return line ? line.slice(0, 80) : undefined;
  } catch {
    return undefined;
  }
}

export function findGhidraInstallDir(): string | undefined {
  const envDir = process.env.GHIDRA_INSTALL_DIR;
  if (envDir && fs.existsSync(envDir)) {
    return envDir;
  }

  const headlessName =
    process.platform === "win32" ? "analyzeHeadless.bat" : "analyzeHeadless";
  const onPath = whichCmd(headlessName);
  if (onPath) {
    return path.resolve(path.dirname(onPath), "..");
  }

  const home = os.homedir();
  const candidates =
    process.platform === "win32"
      ? [
          "C:\\ghidra",
          "C:\\",
          "C:\\Program Files\\ghidra",
          "C:\\Program Files",
          "C:\\tools\\ghidra",
          "C:\\tools",
          path.join(home, "Downloads"),
          path.join(home, ".maa", "engines", "ghidra"),
          path.join(home, ".maa", "engines"),
        ]
      : [
          "/opt/ghidra",
          "/opt",
          "/usr/local/share/ghidra",
          "/usr/local/share",
          path.join(home, "ghidra"),
          path.join(home, "Downloads"),
          path.join(home, ".maa", "engines", "ghidra"),
          path.join(home, ".maa", "engines"),
        ];

  for (const base of candidates) {
    if (!base || !fs.existsSync(base)) continue;
    const direct = path.join(base, "support", headlessName);
    if (fs.existsSync(direct)) return base;

    try {
      const entries = fs.readdirSync(base, { withFileTypes: true });
      for (const entry of entries) {
        if (entry.isDirectory() && entry.name.toLowerCase().includes("ghidra")) {
          const sub = path.join(base, entry.name);
          if (fs.existsSync(path.join(sub, "support", headlessName))) {
            return sub;
          }
        }
      }
    } catch {
      // ignore permission errors
    }
  }

  return undefined;
}

export function getGhidraHeadlessPath(): string | undefined {
  const dir = findGhidraInstallDir();
  if (!dir) return undefined;
  const headlessName =
    process.platform === "win32" ? "analyzeHeadless.bat" : "analyzeHeadless";
  const full = path.join(dir, "support", headlessName);
  return fs.existsSync(full) ? full : undefined;
}

export function findIdaPro(): string | undefined {
  if (process.env.IDA_DIR && fs.existsSync(process.env.IDA_DIR)) {
    return process.env.IDA_DIR;
  }
  const cmds =
    process.platform === "win32"
      ? ["idat64.exe", "ida64.exe", "idat.exe"]
      : ["idat64", "ida64", "idat"];
  for (const c of cmds) {
    const found = whichCmd(c);
    if (found) return found;
  }
  if (process.platform === "win32") {
    try {
      const pf = "C:\\Program Files";
      const dirs = fs.readdirSync(pf).filter((d) => d.toLowerCase().startsWith("ida"));
      if (dirs.length > 0) {
        return path.join(pf, dirs[0]);
      }
    } catch {
      // ignore permission errors
    }
  }
  return undefined;
}

export function discoverEngines(): EnginesReport {
  const ghidraDir = findGhidraInstallDir();
  const ghidraHeadless = getGhidraHeadlessPath();
  const idaPath = findIdaPro();
  const jadxPath = findJadxExecutable();
  const rizinPath = findRizinExecutable();
  const yaraPath = resolveEnvOrCmd(
    "YARA_PATH",
    process.platform === "win32" ? ["yara64.exe", "yara.exe", "yara"] : ["yara"]
  );
  const flossPath = resolveEnvOrCmd(
    "FLOSS_PATH",
    process.platform === "win32" ? ["floss.exe", "floss"] : ["floss"]
  );
  const diecPath = resolveEnvOrCmd(
    "DIEC_PATH",
    process.platform === "win32" ? ["diec.exe", "diec"] : ["diec"]
  );
  const javaPath = whichCmd(process.platform === "win32" ? "java.exe" : "java");

  const reaCmd = resolveReaCommand();
  const nodeSupported = isSupportedReaNodeVersion(process.version);
  const reaDetected = (!reaCmd.viaNpx || Boolean(process.env.MAA_REA_BIN)) && nodeSupported;

  const inferredReaProviders: ReaProviderStatus[] = [
    {
      id: "ida",
      name: "IDA Pro",
      available: Boolean(idaPath || process.env.IDA_MCP_URL),
    },
    {
      id: "ghidra",
      name: "Ghidra",
      available: Boolean(ghidraHeadless),
    },
    {
      id: "hopper",
      name: "Hopper",
      available: Boolean(whichCmd("hopper")),
    },
    {
      id: "kuna",
      name: "Kuna",
      available: Boolean(whichCmd("kuna")),
    },
    {
      id: "rizin",
      name: "Rizin",
      available: Boolean(rizinPath),
    },
    {
      id: "jadx",
      name: "JADX",
      available: Boolean(jadxPath),
    },
    {
      id: "frida",
      name: "Frida",
      available: Boolean(whichCmd(process.platform === "win32" ? "frida.exe" : "frida")),
    },
    {
      id: "javascript",
      name: "JavaScript / Electron",
      available: true,
    },
  ];

  const rea: EngineStatus = {
    name: "REA (Reverse Engineer Anything)",
    available: reaDetected,
    kind: "external",
    path: reaCmd.displayPath,
    capabilities: [
      "unified-re-orchestration",
      "binary-overview",
      "decompile-procedure",
      "xrefs-trace",
      "javascript-electron-asar",
      "managed-dotnet-inspection",
      "evidence-v2",
    ],
    providers: inferredReaProviders,
    notes: reaDetected
      ? "Primary unified RE engine ready (providers: IDA Pro, Ghidra, Hopper, Kuna, Rizin, JADX, Frida, JavaScript/Electron)."
      : !nodeSupported
        ? `REA requires Node.js ^22.23.4 || ^24.22.1 || >=26.12.1 (current: ${process.version}). Built-in static engine active as pre-filter/fallback.`
        : "REA CLI not on PATH (can run via npx -y rea-agents@latest or set MAA_REA_BIN). Built-in static engine active as pre-filter/fallback.",
    hint: !nodeSupported
      ? `Upgrade Node.js to >=22.23.4 (22.x), >=24.22.1 (24.x), or >=26.12.1, or set MAA_REA_BIN.`
      : undefined,
  };

  const builtin: EngineStatus = {
    name: "MAA Built-in Universal Engine",
    available: true,
    kind: "builtin",
    version: "1.0.0",
    capabilities: [
      "pe-elf-macho-parser",
      "strings-entropy-packer",
      "archive-asar-pyinstaller-pyc",
      "ioc-extraction",
      "anti-analysis-detection",
      "multi-layer-deobfuscation",
      "yara-sigma-engine",
      "mitre-attack-mapping",
      "decompiled-code-hunting",
      "shellcode-heuristics",
    ],
    notes: "Lightweight pure-TS static pre-filter & fallback engine always active.",
  };

  const ghidra: EngineStatus = {
    name: "Ghidra Headless Decompiler",
    available: Boolean(ghidraHeadless),
    kind: "external",
    path: ghidraHeadless ?? ghidraDir,
    capabilities: ["decompile-c", "suspicious-api-xrefs", "defined-strings"],
    notes: ghidraHeadless
      ? "Ready (bridge/ghidra/MaaGhidraAnalyzer.java)."
      : "Not detected. Falling back to Built-in Universal Engine. Set GHIDRA_INSTALL_DIR if installed.",
  };

  const idaPro: EngineStatus = {
    name: "IDA Pro / Hex-Rays",
    available: Boolean(idaPath || process.env.IDA_MCP_URL),
    kind: "external",
    path: idaPath ?? process.env.IDA_MCP_URL,
    capabilities: ["hexrays-decompile", "imports-xrefs", "strings"],
    notes:
      idaPath || process.env.IDA_MCP_URL
        ? "Ready (bridge/ida/maa_ida_bridge.py)."
        : "Not detected. Optional commercial engine; Built-in Universal Engine remains active.",
  };

  const jadx: EngineStatus = {
    name: "JADX Android Decompiler",
    available: Boolean(jadxPath),
    kind: "external",
    path: jadxPath,
    version: jadxPath ? probeVersion(jadxPath, ["--version"]) : undefined,
    capabilities: ["apk-dex-decompile", "android-manifest"],
    notes: jadxPath
      ? "Ready for APK/DEX Java decompilation."
      : "Not detected. Built-in ZIP/APK archive inspector handles static triage.",
  };

  const rizin: EngineStatus = {
    name: "Rizin / Radare2",
    available: Boolean(rizinPath),
    kind: "external",
    path: rizinPath,
    version: rizinPath ? probeVersion(rizinPath, ["-v"]) : undefined,
    capabilities: ["disassembly", "cfg-analysis", "binary-info"],
    notes: rizinPath
      ? "Ready for supplementary disassembly and binary inspection."
      : "Not detected. Built-in PE/ELF/Mach-O parser handles static triage.",
  };

  const yara: EngineStatus = {
    name: "YARA CLI",
    available: Boolean(yaraPath),
    kind: "external",
    path: yaraPath,
    version: yaraPath ? probeVersion(yaraPath, ["--version"]) : undefined,
    capabilities: ["yara-rule-scan"],
    notes: yaraPath
      ? "Native YARA CLI available for external .yar rule scanning."
      : "Not detected. Built-in MAA YARA rule scanner/generator remains active.",
  };

  const floss: EngineStatus = {
    name: "FLARE FLOSS",
    available: Boolean(flossPath),
    kind: "external",
    path: flossPath,
    capabilities: ["stack-strings", "decoded-strings"],
    notes: flossPath
      ? "FLARE FLOSS available for advanced stack/decoded string extraction."
      : "Not detected. Built-in ASCII/UTF-16LE/stack-string extractor remains active.",
  };

  const diec: EngineStatus = {
    name: "Detect-It-Easy (diec)",
    available: Boolean(diecPath),
    kind: "external",
    path: diecPath,
    capabilities: ["packer-compiler-id", "entropy-scan"],
    notes: diecPath
      ? "Detect-It-Easy CLI available for compiler/packer fingerprinting."
      : "Not detected. Built-in packer/entropy signature scanner remains active.",
  };

  const java: EngineStatus = {
    name: "Java Runtime (for Ghidra/JADX)",
    available: Boolean(javaPath),
    kind: "external",
    path: javaPath,
    capabilities: ["jvm-runtime"],
    notes: javaPath ? "Java runtime available." : "Not detected (needed only for Ghidra/JADX).",
  };

  const externals = [rea, ghidra, idaPro, jadx, rizin, yara, floss, diec, java];
  const externalAvailableCount = externals.filter((e) => e.available).length;

  return {
    rea,
    builtin,
    ghidra,
    idaPro,
    jadx,
    rizin,
    yara,
    floss,
    diec,
    java,
    primaryEngine: rea.available ? "rea" : "builtin",
    reaProviders: inferredReaProviders,
    summary: {
      total: externals.length + 1,
      availableCount: externalAvailableCount + 1,
      externalAvailableCount,
      fallbackActive: !rea.available && externalAvailableCount === 0,
    },
  };
}

/**
 * Asynchronous engine discovery that queries `rea providers --json` live
 * so REA's exact provider readiness and any Node/runtime diagnostic hints are surfaced.
 */
export async function discoverEnginesWithRea(
  opts: ReaInvokeOptions = {}
): Promise<EnginesReport> {
  const base = discoverEngines();
  const reaStatus = await checkReaStatus(opts);

  const providers =
    reaStatus.providers.length > 0 ? reaStatus.providers : base.reaProviders;

  const readyNames = providers
    .filter((p) => p.available)
    .map((p) => p.name ?? p.id);

  const rea: EngineStatus = {
    ...base.rea,
    available: reaStatus.available,
    path: reaStatus.command ?? base.rea.path,
    providers,
    notes: reaStatus.available
      ? `Primary unified RE engine ready (active providers: ${readyNames.length > 0 ? readyNames.join(", ") : "none reported"}).`
      : reaStatus.error ?? base.rea.notes,
    hint: reaStatus.hint ?? base.rea.hint,
  };

  const externals = [
    rea,
    base.ghidra,
    base.idaPro,
    base.jadx,
    base.rizin,
    base.yara,
    base.floss,
    base.diec,
    base.java,
  ];
  const externalAvailableCount = externals.filter((e) => e.available).length;

  return {
    ...base,
    rea,
    primaryEngine: rea.available ? "rea" : "builtin",
    reaProviders: providers,
    summary: {
      total: externals.length + 1,
      availableCount: externalAvailableCount + 1,
      externalAvailableCount,
      fallbackActive: !rea.available && externalAvailableCount === 0,
    },
  };
}

export function listEngineStatuses(): EngineStatus[] {
  const report = discoverEngines();
  return [
    report.rea,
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
}

function getGhidraBridgeScriptDir(): string {
  const thisDir = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(thisDir, "../../bridge/ghidra");
}

export async function invokeGhidraHeadless(
  filePath: string,
  options: GhidraInvokeOptions = {}
): Promise<GhidraBridgeOutput> {
  const headlessPath = getGhidraHeadlessPath();
  if (!headlessPath) {
    throw new Error(
      "Ghidra analyzeHeadless not found. Install Ghidra or set GHIDRA_INSTALL_DIR; use Built-in Universal Engine otherwise."
    );
  }

  const absTarget = path.resolve(filePath);
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "maa-ghidra-"));
  const projectDir = path.join(tmpDir, "proj");
  await fsp.mkdir(projectDir, { recursive: true });
  const outJson = path.join(tmpDir, "ghidra_out.json");
  const scriptDir = getGhidraBridgeScriptDir();

  const args: string[] = [
    projectDir,
    "maa_project",
    "-import",
    absTarget,
    "-overwrite",
    "-deleteProject",
    "-scriptPath",
    scriptDir,
    "-postScript",
    "MaaGhidraAnalyzer.java",
    outJson,
    options.includeDecompile === false ? "false" : "true",
    String(options.maxDecompile ?? 30),
    String(options.maxStrings ?? 500),
  ];

  if (options.processor) {
    args.push("-processor", options.processor);
  }

  try {
    if (process.platform === "win32") {
      await execFileAsync("cmd.exe", ["/c", headlessPath, ...args], {
        timeout: options.timeoutMs ?? 180_000,
        maxBuffer: 16 * 1024 * 1024,
      });
    } else {
      await execFileAsync(headlessPath, args, {
        timeout: options.timeoutMs ?? 180_000,
        maxBuffer: 16 * 1024 * 1024,
      });
    }

    const raw = await fsp.readFile(outJson, "utf8");
    return JSON.parse(raw) as GhidraBridgeOutput;
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true }).catch(() => undefined);
  }
}

export async function invokeRizin(
  filePath: string,
  commands: string[] = ["aa", "iI", "ii", "iz~.."],
  timeoutMs = 30_000
): Promise<ExternalCliResult> {
  const status = discoverEngines().rizin;
  if (!status.available || !status.path) {
    return {
      available: false,
      engine: "rizin",
      error: "Rizin/radare2 not detected on PATH or RIZIN_PATH; use Built-in Universal Engine.",
    };
  }

  const absTarget = path.resolve(filePath);
  const joined = commands.join(";");
  try {
    const { stdout, stderr } = await execFileAsync(
      status.path,
      ["-q", "-c", joined, absTarget],
      { timeout: timeoutMs, maxBuffer: 8 * 1024 * 1024 }
    );
    return {
      available: true,
      engine: "rizin",
      rawOutput: stdout || stderr,
    };
  } catch (err) {
    return {
      available: true,
      engine: "rizin",
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function invokeYaraCli(
  rulePath: string,
  targetPath: string,
  options: { recursive?: boolean; timeoutMs?: number } = {}
): Promise<YaraCliResult> {
  const status = discoverEngines().yara;
  if (!status.available || !status.path) {
    return {
      available: false,
      engine: "yara",
      matched: false,
      matches: [],
      error: "YARA CLI not detected on PATH or YARA_PATH; use Built-in YARA scanner.",
    };
  }

  const args: string[] = [];
  if (options.recursive) args.push("-r");
  args.push(path.resolve(rulePath), path.resolve(targetPath));

  try {
    const { stdout } = await execFileAsync(status.path, args, {
      timeout: options.timeoutMs ?? 30_000,
      maxBuffer: 8 * 1024 * 1024,
    });
    const matches = stdout
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line) => {
        const spaceIdx = line.indexOf(" ");
        if (spaceIdx === -1) return { rule: line, target: targetPath };
        return {
          rule: line.slice(0, spaceIdx),
          target: line.slice(spaceIdx + 1).trim(),
        };
      });

    return {
      available: true,
      engine: "yara",
      matched: matches.length > 0,
      matches,
      rawOutput: stdout,
    };
  } catch (err) {
    return {
      available: true,
      engine: "yara",
      matched: false,
      matches: [],
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function invokeDiec(
  filePath: string,
  timeoutMs = 20_000
): Promise<ExternalCliResult> {
  const status = discoverEngines().diec;
  if (!status.available || !status.path) {
    return {
      available: false,
      engine: "diec",
      error: "Detect-It-Easy (diec) not detected on PATH or DIEC_PATH; use Built-in packer detector.",
    };
  }

  try {
    const { stdout, stderr } = await execFileAsync(
      status.path,
      ["-j", path.resolve(filePath)],
      { timeout: timeoutMs, maxBuffer: 4 * 1024 * 1024 }
    );
    return {
      available: true,
      engine: "diec",
      rawOutput: stdout || stderr,
    };
  } catch (err) {
    return {
      available: true,
      engine: "diec",
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * Discovers all v2.0 interactive reverse-engineering backends in priority order:
 * ida-live -> ida-headless -> ghidra -> rizin -> rea -> jadx
 */
export async function discoverReBackends(
  opts: ReSessionOptions = {}
): Promise<EnginesDiscoveryResult> {
  const [idaLive, reaStatus] = await Promise.all([
    pingIdaLive(opts),
    checkReaStatus({ timeoutMs: 4000 }).catch(() => ({
      available: false,
      providers: [],
      error: "REA probe failed",
    })),
  ]);

  const idaPluginInstalled = isIdaLivePluginInstalled();
  const idaHeadlessPath = findIdaHeadlessExecutable();
  const ghidraHeadlessPath = getGhidraHeadlessPath();
  const rizinPath = findRizinExecutable();
  const jadxPath = findJadxExecutable();
  const reaCmd = resolveReaCommand();
  const nodeSupported = isSupportedReaNodeVersion(process.version);
  const reaReady = Boolean(reaStatus.available && nodeSupported);

  const backends: ReBackendStatus[] = [
    {
      id: "ida-live",
      name: "IDA Pro Live (JSON-RPC Plugin)",
      available: idaLive.connected || idaPluginInstalled,
      ready: idaLive.connected,
      priority: 1,
      path: idaLive.endpoint,
      version: idaLive.info?.idaVersion,
      capabilities: [
        "list_functions",
        "decompile",
        "disassemble",
        "xrefs",
        "read_bytes",
        "annotate",
      ],
      notes: idaLive.connected
        ? `Connected to live IDA (${idaLive.info?.programName ?? "unknown"}, Hex-Rays=${Boolean(idaLive.info?.hasHexRays)})`
        : idaPluginInstalled
          ? "Plugin installed; open target in IDA Pro to activate live bridge."
          : "Live plugin not running on 127.0.0.1:18473.",
      installHint: !idaPluginInstalled ? "maa setup --ida-plugin" : undefined,
    },
    {
      id: "ida-headless",
      name: "IDA Pro Headless (idat64)",
      available: Boolean(idaHeadlessPath),
      ready: Boolean(idaHeadlessPath),
      priority: 2,
      path: idaHeadlessPath,
      capabilities: ["list_functions", "decompile", "xrefs"],
      notes: idaHeadlessPath
        ? `Ready (${idaHeadlessPath})`
        : "IDA Pro headless executable (idat64/idat) not found.",
    },
    {
      id: "ghidra",
      name: "Ghidra Headless (Cached Project)",
      available: Boolean(ghidraHeadlessPath),
      ready: Boolean(ghidraHeadlessPath),
      priority: 3,
      path: ghidraHeadlessPath,
      capabilities: [
        "list_functions",
        "decompile",
        "disassemble",
        "xrefs",
        "read_bytes",
      ],
      notes: ghidraHeadlessPath
        ? `Ready (${ghidraHeadlessPath})`
        : "Ghidra analyzeHeadless not found.",
      installHint: !ghidraHeadlessPath
        ? "Set GHIDRA_INSTALL_DIR or install Ghidra to C:\\ghidra or /opt/ghidra"
        : undefined,
    },
    {
      id: "rizin",
      name: "Rizin + rz-ghidra",
      available: Boolean(rizinPath),
      ready: Boolean(rizinPath),
      priority: 4,
      path: rizinPath,
      version: rizinPath ? probeVersion(rizinPath, ["-v"]) : undefined,
      capabilities: [
        "list_functions",
        "decompile",
        "disassemble",
        "xrefs",
        "read_bytes",
      ],
      notes: rizinPath
        ? `Ready (${rizinPath})`
        : "Rizin not found on PATH or ~/.maa/engines/rizin.",
      installHint: !rizinPath ? "maa setup --install-decompiler" : undefined,
    },
    {
      id: "rea",
      name: "REA (Reverse Engineer Anything)",
      available: reaReady || (!reaCmd.viaNpx && nodeSupported),
      ready: reaReady,
      priority: 5,
      path: reaCmd.displayPath,
      capabilities: ["list_functions", "decompile", "xrefs"],
      notes: reaReady
        ? "REA CLI ready."
        : !nodeSupported
          ? `Requires Node.js ^22.23.4 || ^24.22.1 || >=26.12.1 (current: ${process.version}).`
          : "REA CLI not ready.",
    },
    {
      id: "jadx",
      name: "JADX Android / Java Decompiler",
      available: Boolean(jadxPath),
      ready: Boolean(jadxPath),
      priority: 6,
      path: jadxPath,
      version: jadxPath ? probeVersion(jadxPath, ["--version"]) : undefined,
      capabilities: ["list_functions", "decompile", "xrefs"],
      notes: jadxPath
        ? `Ready (${jadxPath})`
        : "JADX not found on PATH or ~/.maa/engines/jadx.",
      installHint: !jadxPath ? "Install JADX or set JADX_PATH" : undefined,
    },
  ];

  const availableBackends: ReBackendId[] = backends
    .filter((b) => b.ready)
    .map((b) => b.id);

  return {
    backends,
    primaryBackend: availableBackends[0] ?? null,
    availableBackends,
    idaPluginInstalled,
    idaLiveConnected: idaLive.connected,
    summary: {
      total: backends.length,
      availableCount: backends.filter((b) => b.available).length,
      readyCount: availableBackends.length,
    },
  };
}
