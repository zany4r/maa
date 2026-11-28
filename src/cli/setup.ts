import { execFile } from "node:child_process";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import readline from "node:readline/promises";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { discoverReBackends } from "../bridges/engineManager.js";
import { getIdaUserPluginsDirs } from "../bridges/idaBridge.js";
import { findRizinExecutable } from "../bridges/rizinBridge.js";
import type { EnginesDiscoveryResult } from "../types/index.js";

const execFileAsync = promisify(execFile);

export type McpClientId =
  | "claude-desktop"
  | "claude-code"
  | "cursor"
  | "antigravity"
  | "windsurf"
  | "vscode";

export interface McpClientSpec {
  id: McpClientId;
  name: string;
  configPath: string;
  serversKey: "mcpServers" | "servers";
  includeTypeStdio: boolean;
  detected: boolean;
}

export interface SetupOptions {
  client?: string;
  yes: boolean;
  dryRun: boolean;
  local: boolean;
  json: boolean;
  idaPlugin?: boolean;
  installDecompiler?: boolean;
}

export interface ClientSetupPlan {
  id: McpClientId;
  name: string;
  configPath: string;
  detected: boolean;
  status: "create" | "update" | "unchanged" | "error";
  error?: string;
  backupPath?: string;
  diffLines: DiffLine[];
  beforeText: string;
  afterText: string;
  applied: boolean;
}

export interface DiffLine {
  type: "context" | "add" | "remove" | "header";
  text: string;
}

export interface SetupReport {
  serverName: string;
  entry: {
    type?: "stdio";
    command: string;
    args: string[];
  };
  dryRun: boolean;
  applied: boolean;
  aborted: boolean;
  clients: ClientSetupPlan[];
  engines?: EnginesDiscoveryResult;
}

export interface IdaPluginSetupReport {
  mode: "ida-plugin";
  sourcePath: string;
  targetDir: string;
  targetPath: string;
  backupPath?: string;
  status: "install" | "update" | "unchanged";
  dryRun: boolean;
  applied: boolean;
  aborted: boolean;
}

export interface DecompilerInstallReport {
  mode: "install-decompiler";
  engine: "rizin";
  releaseTag: string;
  assetName: string;
  downloadUrl: string;
  installDir: string;
  executablePath?: string;
  rizinVersion?: string;
  pdgAvailable: boolean;
  dryRun: boolean;
  applied: boolean;
  aborted: boolean;
}

export interface CliColors {
  reset: string;
  bold: string;
  dim: string;
  red: string;
  green: string;
  yellow: string;
  cyan: string;
}

const SERVER_NAME = "malware-analysis-anything";
const RIZIN_RELEASES_API = "https://api.github.com/repos/rizinorg/rizin/releases/latest";

const CLIENT_ALIASES: Record<string, McpClientId> = {
  "claude-desktop": "claude-desktop",
  claudedesktop: "claude-desktop",
  claude_desktop: "claude-desktop",
  "claude-code": "claude-code",
  claudecode: "claude-code",
  claude_code: "claude-code",
  cursor: "cursor",
  antigravity: "antigravity",
  agy: "antigravity",
  windsurf: "windsurf",
  vscode: "vscode",
  "vs-code": "vscode",
  vs_code: "vscode",
  code: "vscode",
};

function commandExistsOnPath(cmd: string): boolean {
  const pathEnv = process.env.PATH || "";
  const dirs = pathEnv.split(path.delimiter).filter(Boolean);
  const exts =
    process.platform === "win32"
      ? (process.env.PATHEXT || ".EXE;.CMD;.BAT;.COM").split(";")
      : [""];
  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, `${cmd}${ext}`);
      if (fsSync.existsSync(candidate)) {
        return true;
      }
    }
  }
  return false;
}

async function confirmAction(promptText: string, yes: boolean): Promise<boolean> {
  if (yes) return true;
  if (!process.stdin.isTTY) {
    throw new Error(
      "Non-interactive terminal detected. Pass --yes (-y) to apply changes or --dry-run to preview."
    );
  }
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
  });
  try {
    const answer = await rl.question(`${promptText} [y/N] `);
    const normalized = answer.trim().toLowerCase();
    return normalized === "y" || normalized === "yes";
  } finally {
    rl.close();
  }
}

export function getKnownClients(): McpClientSpec[] {
  const home = os.homedir();
  const platform = process.platform;
  const appData = process.env.APPDATA || path.join(home, "AppData", "Roaming");
  const xdgConfig = process.env.XDG_CONFIG_HOME || path.join(home, ".config");

  const claudeDesktopPath =
    platform === "win32"
      ? path.join(appData, "Claude", "claude_desktop_config.json")
      : platform === "darwin"
        ? path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
        : path.join(xdgConfig, "Claude", "claude_desktop_config.json");

  const claudeCodePath = path.join(home, ".claude.json");
  const cursorPath = path.join(home, ".cursor", "mcp.json");
  const antigravityPath = path.join(home, ".gemini", "antigravity", "mcp_config.json");
  const windsurfPath = path.join(home, ".codeium", "windsurf", "mcp_config.json");

  const vscodePath =
    platform === "win32"
      ? path.join(appData, "Code", "User", "mcp.json")
      : platform === "darwin"
        ? path.join(home, "Library", "Application Support", "Code", "User", "mcp.json")
        : path.join(xdgConfig, "Code", "User", "mcp.json");

  return [
    {
      id: "claude-desktop",
      name: "Claude Desktop",
      configPath: claudeDesktopPath,
      serversKey: "mcpServers",
      includeTypeStdio: false,
      detected:
        fsSync.existsSync(claudeDesktopPath) ||
        fsSync.existsSync(path.dirname(claudeDesktopPath)),
    },
    {
      id: "claude-code",
      name: "Claude Code",
      configPath: claudeCodePath,
      serversKey: "mcpServers",
      includeTypeStdio: false,
      detected:
        fsSync.existsSync(claudeCodePath) ||
        fsSync.existsSync(path.join(home, ".claude")) ||
        commandExistsOnPath("claude"),
    },
    {
      id: "cursor",
      name: "Cursor",
      configPath: cursorPath,
      serversKey: "mcpServers",
      includeTypeStdio: false,
      detected:
        fsSync.existsSync(cursorPath) || fsSync.existsSync(path.dirname(cursorPath)),
    },
    {
      id: "antigravity",
      name: "Antigravity",
      configPath: antigravityPath,
      serversKey: "mcpServers",
      includeTypeStdio: false,
      detected:
        fsSync.existsSync(antigravityPath) ||
        fsSync.existsSync(path.dirname(antigravityPath)),
    },
    {
      id: "windsurf",
      name: "Windsurf",
      configPath: windsurfPath,
      serversKey: "mcpServers",
      includeTypeStdio: false,
      detected:
        fsSync.existsSync(windsurfPath) ||
        fsSync.existsSync(path.dirname(windsurfPath)),
    },
    {
      id: "vscode",
      name: "VS Code",
      configPath: vscodePath,
      serversKey: "servers",
      includeTypeStdio: true,
      detected:
        fsSync.existsSync(vscodePath) ||
        fsSync.existsSync(path.dirname(vscodePath)),
    },
  ];
}

export function resolveServerCommand(local: boolean): { command: string; args: string[] } {
  if (local) {
    const here = path.dirname(fileURLToPath(import.meta.url));
    const serverPath = path.resolve(here, "..", "mcp", "server.js");
    return {
      command: process.execPath,
      args: [serverPath],
    };
  }
  return {
    command: "npx",
    args: ["-y", "malware-analysis-anything", "mcp"],
  };
}

function computeLineDiff(beforeText: string, afterText: string): DiffLine[] {
  const beforeLines = beforeText === "" ? [] : beforeText.replace(/\r\n/g, "\n").split("\n");
  const afterLines = afterText === "" ? [] : afterText.replace(/\r\n/g, "\n").split("\n");

  if (beforeLines.length > 0 && beforeLines[beforeLines.length - 1] === "") {
    beforeLines.pop();
  }
  if (afterLines.length > 0 && afterLines[afterLines.length - 1] === "") {
    afterLines.pop();
  }

  const m = beforeLines.length;
  const n = afterLines.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));

  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (beforeLines[i] === afterLines[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = Math.max(dp[i + 1][j], dp[i][j + 1]);
      }
    }
  }

  const raw: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (beforeLines[i] === afterLines[j]) {
      raw.push({ type: "context", text: beforeLines[i] });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      raw.push({ type: "remove", text: beforeLines[i] });
      i++;
    } else {
      raw.push({ type: "add", text: afterLines[j] });
      j++;
    }
  }
  while (i < m) {
    raw.push({ type: "remove", text: beforeLines[i++] });
  }
  while (j < n) {
    raw.push({ type: "add", text: afterLines[j++] });
  }

  const contextRadius = 2;
  const keep = new Array<boolean>(raw.length).fill(false);
  for (let idx = 0; idx < raw.length; idx++) {
    if (raw[idx].type !== "context") {
      const start = Math.max(0, idx - contextRadius);
      const end = Math.min(raw.length - 1, idx + contextRadius);
      for (let k = start; k <= end; k++) {
        keep[k] = true;
      }
    }
  }

  const compact: DiffLine[] = [];
  let inSkip = false;
  for (let idx = 0; idx < raw.length; idx++) {
    if (keep[idx]) {
      inSkip = false;
      compact.push(raw[idx]);
    } else if (!inSkip) {
      inSkip = true;
      compact.push({ type: "header", text: "..." });
    }
  }
  return compact;
}

function entriesEqual(
  existing: unknown,
  desired: { type?: "stdio"; command: string; args: string[] }
): boolean {
  if (!existing || typeof existing !== "object" || Array.isArray(existing)) {
    return false;
  }
  const obj = existing as Record<string, unknown>;
  if (obj.command !== desired.command) return false;
  if (desired.type && obj.type !== desired.type) return false;
  if (!Array.isArray(obj.args) || obj.args.length !== desired.args.length) return false;
  return obj.args.every((v, idx) => v === desired.args[idx]);
}

function selectClients(allClients: McpClientSpec[], clientFlag?: string): McpClientSpec[] {
  if (!clientFlag) {
    return allClients.filter((c) => c.detected);
  }
  const tokens = clientFlag
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);

  if (tokens.includes("all")) {
    return allClients;
  }

  const selectedIds = new Set<McpClientId>();
  for (const token of tokens) {
    const mapped = CLIENT_ALIASES[token];
    if (!mapped) {
      const valid = allClients.map((c) => c.id).join(", ");
      throw new Error(`Unknown MCP client '${token}'. Valid clients: ${valid}, all`);
    }
    selectedIds.add(mapped);
  }
  return allClients.filter((c) => selectedIds.has(c.id));
}

async function planClientSetup(
  spec: McpClientSpec,
  baseEntry: { command: string; args: string[] }
): Promise<ClientSetupPlan> {
  const entry = spec.includeTypeStdio
    ? { type: "stdio" as const, ...baseEntry }
    : { ...baseEntry };

  const exists = fsSync.existsSync(spec.configPath);
  let beforeText = "";
  let parsed: Record<string, unknown> = {};

  if (exists) {
    beforeText = await fs.readFile(spec.configPath, "utf8");
    const trimmed = beforeText.trim();
    if (trimmed.length > 0) {
      try {
        const raw = JSON.parse(trimmed) as unknown;
        if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
          return {
            id: spec.id,
            name: spec.name,
            configPath: spec.configPath,
            detected: spec.detected,
            status: "error",
            error: "Existing config root is not a JSON object",
            diffLines: [],
            beforeText,
            afterText: beforeText,
            applied: false,
          };
        }
        parsed = raw as Record<string, unknown>;
      } catch (err) {
        return {
          id: spec.id,
          name: spec.name,
          configPath: spec.configPath,
          detected: spec.detected,
          status: "error",
          error: `Invalid JSON in existing config: ${err instanceof Error ? err.message : String(err)}`,
          diffLines: [],
          beforeText,
          afterText: beforeText,
          applied: false,
        };
      }
    }
  }

  const currentServers =
    parsed[spec.serversKey] &&
    typeof parsed[spec.serversKey] === "object" &&
    !Array.isArray(parsed[spec.serversKey])
      ? (parsed[spec.serversKey] as Record<string, unknown>)
      : {};

  if (entriesEqual(currentServers[SERVER_NAME], entry)) {
    return {
      id: spec.id,
      name: spec.name,
      configPath: spec.configPath,
      detected: spec.detected,
      status: "unchanged",
      diffLines: [],
      beforeText,
      afterText: beforeText,
      applied: false,
    };
  }

  const updated: Record<string, unknown> = {
    ...parsed,
    [spec.serversKey]: {
      ...currentServers,
      [SERVER_NAME]: entry,
    },
  };
  const afterText = `${JSON.stringify(updated, null, 2)}\n`;
  const diffLines = computeLineDiff(beforeText, afterText);

  return {
    id: spec.id,
    name: spec.name,
    configPath: spec.configPath,
    detected: spec.detected,
    status: exists ? "update" : "create",
    diffLines,
    beforeText,
    afterText,
    applied: false,
  };
}

function findIdaPluginCandidateDirs(): string[] {
  const dirs = [...getIdaUserPluginsDirs()];
  if (process.env.IDA_DIR) {
    dirs.push(path.join(process.env.IDA_DIR, "plugins"));
  }
  if (process.platform === "win32") {
    const roots = [
      process.env["ProgramFiles"] ?? "C:\\Program Files",
      process.env["ProgramFiles(x86)"] ?? "C:\\Program Files (x86)",
    ];
    for (const root of roots) {
      if (!root || !fsSync.existsSync(root)) continue;
      try {
        for (const entry of fsSync.readdirSync(root, { withFileTypes: true })) {
          if (entry.isDirectory() && entry.name.toLowerCase().startsWith("ida")) {
            dirs.push(path.join(root, entry.name, "plugins"));
          }
        }
      } catch {
        // ignore permission errors
      }
    }
  } else if (process.platform === "darwin") {
    for (const root of ["/Applications", path.join(os.homedir(), "Applications")]) {
      if (!fsSync.existsSync(root)) continue;
      try {
        for (const entry of fsSync.readdirSync(root, { withFileTypes: true })) {
          if (entry.isDirectory() && entry.name.toLowerCase().includes("ida")) {
            dirs.push(path.join(root, entry.name, "Contents", "MacOS", "plugins"));
          }
        }
      } catch {
        // ignore
      }
    }
  } else {
    for (const root of ["/opt", os.homedir()]) {
      if (!fsSync.existsSync(root)) continue;
      try {
        for (const entry of fsSync.readdirSync(root, { withFileTypes: true })) {
          if (entry.isDirectory() && entry.name.toLowerCase().startsWith("ida")) {
            dirs.push(path.join(root, entry.name, "plugins"));
          }
        }
      } catch {
        // ignore
      }
    }
  }
  return Array.from(new Set(dirs));
}

export async function runIdaPluginSetup(
  opts: SetupOptions,
  colors: CliColors,
  printBannerFn: () => void
): Promise<void> {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const sourcePath = path.resolve(here, "..", "..", "bridge", "ida", "maa_ida_live.py");
  if (!fsSync.existsSync(sourcePath)) {
    throw new Error(`IDA Live plugin source not found at ${sourcePath}`);
  }

  const userPluginsDirs = getIdaUserPluginsDirs();
  const candidateDirs = findIdaPluginCandidateDirs();
  const existingUserDir = userPluginsDirs.find(
    (d) => fsSync.existsSync(d) || fsSync.existsSync(path.dirname(d))
  );
  const existingAnyDir = candidateDirs.find((d) => fsSync.existsSync(d));
  const targetDir = existingUserDir ?? userPluginsDirs[0] ?? existingAnyDir;
  const targetPath = path.join(targetDir, "maa_ida_live.py");

  const sourceBytes = await fs.readFile(sourcePath);
  let status: IdaPluginSetupReport["status"] = "install";
  if (fsSync.existsSync(targetPath)) {
    const existingBytes = await fs.readFile(targetPath);
    status = Buffer.compare(sourceBytes, existingBytes) === 0 ? "unchanged" : "update";
  }

  const report: IdaPluginSetupReport = {
    mode: "ida-plugin",
    sourcePath,
    targetDir,
    targetPath,
    status,
    dryRun: opts.dryRun,
    applied: false,
    aborted: false,
  };

  if (!opts.json) {
    printBannerFn();
    console.log(`${colors.bold}IDA Pro Live Plugin Setup${colors.reset}`);
    console.log(`${colors.dim}Source:${colors.reset} ${sourcePath}`);
    console.log(`${colors.dim}Target:${colors.reset} ${targetPath}\n`);
  }

  if (status === "unchanged" || opts.dryRun) {
    if (opts.json) {
      console.log(JSON.stringify(report, null, 2));
    } else if (status === "unchanged") {
      console.log(`${colors.green}[OK]${colors.reset} maa_ida_live.py is already installed and up to date.`);
    } else {
      console.log(`${colors.cyan}[${status.toUpperCase()}]${colors.reset} Would copy maa_ida_live.py -> ${targetPath}`);
      console.log(`${colors.dim}Dry run complete. No files were modified.${colors.reset}`);
    }
    return;
  }

  const ok = await confirmAction(`Install maa_ida_live.py to ${targetPath}?`, opts.yes);
  if (!ok) {
    report.aborted = true;
    if (opts.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`${colors.yellow}Aborted. No files were modified.${colors.reset}`);
    }
    return;
  }

  await fs.mkdir(targetDir, { recursive: true });
  if (status === "update" && fsSync.existsSync(targetPath)) {
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    const backupPath = `${targetPath}.bak.${stamp}`;
    await fs.copyFile(targetPath, backupPath);
    report.backupPath = backupPath;
  }
  await fs.copyFile(sourcePath, targetPath);
  report.applied = true;

  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  console.log(`${colors.green}✓${colors.reset} Installed ${colors.bold}maa_ida_live.py${colors.reset} -> ${targetPath}`);
  if (report.backupPath) {
    console.log(`  ${colors.dim}Backup saved: ${report.backupPath}${colors.reset}`);
  }
  console.log(`\n${colors.dim}Restart IDA Pro (or open a binary in IDA) to start the loopback JSON-RPC bridge on 127.0.0.1:18473.${colors.reset}`);
}

interface GithubAsset {
  name: string;
  browser_download_url: string;
  size?: number;
}

interface GithubRelease {
  tag_name: string;
  assets: GithubAsset[];
}

export function selectRizinReleaseAsset(
  assets: GithubAsset[],
  platform: NodeJS.Platform = process.platform,
  arch: string = process.arch
): GithubAsset | undefined {
  const isIgnored = (name: string): boolean => {
    const n = name.toLowerCase();
    return (
      n.endsWith(".sha256") ||
      n.endsWith(".sig") ||
      n.endsWith(".asc") ||
      n.endsWith(".pdb") ||
      n.includes("src") ||
      n.includes("source")
    );
  };

  const candidates = assets.filter((a) => !isIgnored(a.name));

  if (platform === "win32") {
    const zips = candidates.filter((a) => a.name.toLowerCase().endsWith(".zip"));
    if (arch === "arm64") {
      return (
        zips.find((a) => /win.*(arm64|aarch64)/i.test(a.name)) ??
        zips.find((a) => /win/i.test(a.name))
      );
    }
    return (
      zips.find((a) => /(win64|win-x64|windows.*x86_64|x86_64.*msvc|win.*64)/i.test(a.name)) ??
      zips.find((a) => /win/i.test(a.name))
    );
  }

  if (platform === "darwin") {
    const archives = candidates.filter((a) => /\.(tar\.xz|tar\.gz|tgz|zip)$/i.test(a.name));
    if (arch === "arm64") {
      return (
        archives.find((a) => /(darwin|macos|osx).*(arm64|aarch64)/i.test(a.name)) ??
        archives.find((a) => /(darwin|macos|osx)/i.test(a.name))
      );
    }
    return (
      archives.find((a) => /(darwin|macos|osx).*(x86_64|x64|amd64)/i.test(a.name)) ??
      archives.find((a) => /(darwin|macos|osx)/i.test(a.name))
    );
  }

  // Linux / Unix
  const linuxArchives = candidates.filter((a) => /\.(tar\.xz|tar\.gz|tgz|zip)$/i.test(a.name));
  if (arch === "arm64") {
    return (
      linuxArchives.find((a) => /linux.*(arm64|aarch64)/i.test(a.name)) ??
      linuxArchives.find((a) => /linux/i.test(a.name))
    );
  }
  return (
    linuxArchives.find((a) => /linux.*(x86_64|amd64|x64)/i.test(a.name)) ??
    linuxArchives.find((a) => /linux/i.test(a.name))
  );
}

async function extractRizinArchive(archivePath: string, destDir: string): Promise<void> {
  const lower = archivePath.toLowerCase();
  if (process.platform === "win32" && lower.endsWith(".zip")) {
    await execFileAsync(
      "powershell.exe",
      [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "Expand-Archive",
        "-Path",
        archivePath,
        "-DestinationPath",
        destDir,
        "-Force",
      ],
      { timeout: 120_000 }
    );
    return;
  }

  if (lower.endsWith(".zip")) {
    await execFileAsync("unzip", ["-o", archivePath, "-d", destDir], { timeout: 120_000 });
    return;
  }

  await execFileAsync("tar", ["-xf", archivePath, "-C", destDir], { timeout: 120_000 });
}

async function verifyRizinAndPdg(rizinExe: string): Promise<{ version?: string; pdgAvailable: boolean }> {
  let version: string | undefined;
  try {
    const { stdout } = await execFileAsync(rizinExe, ["-v"], { timeout: 10_000 });
    version = stdout.split(/\r?\n/)[0]?.trim() || undefined;
  } catch {
    // ignore
  }

  let pdgAvailable = false;
  try {
    const { stdout, stderr } = await execFileAsync(rizinExe, ["-q", "-c", "pdg?", "-"], {
      timeout: 15_000,
    });
    const combined = `${stdout}\n${stderr}`.toLowerCase();
    pdgAvailable = combined.includes("pdg") && !combined.includes("invalid command");
  } catch {
    pdgAvailable = false;
  }

  return { version, pdgAvailable };
}

export async function runDecompilerInstall(
  opts: SetupOptions,
  colors: CliColors,
  printBannerFn: () => void
): Promise<void> {
  const installDir = path.join(os.homedir(), ".maa", "engines", "rizin");

  const res = await fetch(RIZIN_RELEASES_API, {
    headers: {
      "User-Agent": "malware-analysis-anything",
      Accept: "application/vnd.github+json",
    },
  });
  if (!res.ok) {
    throw new Error(`Failed to query Rizin GitHub releases: HTTP ${res.status} ${res.statusText}`);
  }
  const release = (await res.json()) as GithubRelease;
  const asset = selectRizinReleaseAsset(release.assets ?? []);
  if (!asset) {
    throw new Error(
      `No compatible portable Rizin release asset found for ${process.platform}/${process.arch} in ${release.tag_name}.`
    );
  }

  const report: DecompilerInstallReport = {
    mode: "install-decompiler",
    engine: "rizin",
    releaseTag: release.tag_name,
    assetName: asset.name,
    downloadUrl: asset.browser_download_url,
    installDir,
    pdgAvailable: false,
    dryRun: opts.dryRun,
    applied: false,
    aborted: false,
  };

  if (!opts.json) {
    printBannerFn();
    console.log(`${colors.bold}Portable Decompiler Installer (Rizin + rz-ghidra)${colors.reset}`);
    console.log(`${colors.dim}Release:${colors.reset}  ${release.tag_name}`);
    console.log(`${colors.dim}Asset:${colors.reset}    ${asset.name}`);
    console.log(`${colors.dim}Target:${colors.reset}   ${installDir}\n`);
  }

  if (opts.dryRun) {
    if (opts.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`${colors.dim}Dry run complete. No files were downloaded or extracted.${colors.reset}`);
    }
    return;
  }

  const ok = await confirmAction(
    `Download and install portable Rizin (${release.tag_name}) into ${installDir}?`,
    opts.yes
  );
  if (!ok) {
    report.aborted = true;
    if (opts.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`${colors.yellow}Aborted.${colors.reset}`);
    }
    return;
  }

  if (!opts.json) {
    console.log(`${colors.cyan}Downloading ${asset.name}...${colors.reset}`);
  }

  const dlRes = await fetch(asset.browser_download_url, {
    headers: { "User-Agent": "malware-analysis-anything" },
  });
  if (!dlRes.ok) {
    throw new Error(`Failed to download ${asset.name}: HTTP ${dlRes.status} ${dlRes.statusText}`);
  }
  const arrayBuf = await dlRes.arrayBuffer();
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "maa-rizin-"));
  const archivePath = path.join(tmpDir, asset.name);

  try {
    await fs.writeFile(archivePath, Buffer.from(arrayBuf));
    await fs.mkdir(installDir, { recursive: true });
    if (!opts.json) {
      console.log(`${colors.cyan}Extracting to ${installDir}...${colors.reset}`);
    }
    await extractRizinArchive(archivePath, installDir);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => undefined);
  }

  const rizinExe = findRizinExecutable();
  if (!rizinExe) {
    throw new Error(
      `Extraction completed, but rizin executable was not found under ${installDir}.`
    );
  }

  const verification = await verifyRizinAndPdg(rizinExe);
  report.executablePath = rizinExe;
  report.rizinVersion = verification.version;
  report.pdgAvailable = verification.pdgAvailable;
  report.applied = true;

  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  console.log(`${colors.green}✓${colors.reset} Installed Rizin: ${colors.cyan}${rizinExe}${colors.reset}`);
  if (verification.version) {
    console.log(`  ${colors.dim}rizin -v:${colors.reset} ${verification.version}`);
  }
  console.log(
    `  ${colors.dim}rz-ghidra (pdg):${colors.reset} ${
      verification.pdgAvailable
        ? `${colors.green}available${colors.reset}`
        : `${colors.yellow}not detected (disassembly fallback still active)${colors.reset}`
    }`
  );
}

function printEngineReadinessSummary(
  engines: EnginesDiscoveryResult,
  colors: CliColors
): void {
  console.log(`\n${colors.bold}RE Engine Readiness Summary:${colors.reset}`);
  for (const backend of engines.backends) {
    const badge = backend.ready
      ? `${colors.green}[READY]${colors.reset}`
      : backend.available
        ? `${colors.yellow}[INSTALLED]${colors.reset}`
        : `${colors.dim}[MISSING]${colors.reset}`;
    const ver = backend.version ? ` ${colors.dim}(${backend.version})${colors.reset}` : "";
    console.log(`  ${badge} ${colors.bold}${backend.name}${colors.reset}${ver}`);
    if (backend.notes) {
      console.log(`    ${colors.dim}${backend.notes}${colors.reset}`);
    }
    if (!backend.ready && backend.installHint) {
      console.log(`    ${colors.yellow}Hint:${colors.reset} ${backend.installHint}`);
    }
  }
  console.log(
    `\n${colors.dim}Primary Backend: ${engines.primaryBackend ?? "none"} | Ready: ${engines.summary.readyCount}/${engines.summary.total}${colors.reset}`
  );
}

export async function runSetup(
  opts: SetupOptions,
  colors: CliColors,
  printBannerFn: () => void
): Promise<void> {
  if (opts.idaPlugin) {
    await runIdaPluginSetup(opts, colors, printBannerFn);
    return;
  }

  if (opts.installDecompiler) {
    await runDecompilerInstall(opts, colors, printBannerFn);
    return;
  }

  const allClients = getKnownClients();
  const targets = selectClients(allClients, opts.client);
  const baseEntry = resolveServerCommand(opts.local);

  const plans: ClientSetupPlan[] = [];
  for (const spec of targets) {
    plans.push(await planClientSetup(spec, baseEntry));
  }

  const actionable = plans.filter((p) => p.status === "create" || p.status === "update");
  const engines = await discoverReBackends();

  const report: SetupReport = {
    serverName: SERVER_NAME,
    entry: baseEntry,
    dryRun: opts.dryRun,
    applied: false,
    aborted: false,
    clients: plans,
    engines,
  };

  if (!opts.json) {
    printBannerFn();
    console.log(`${colors.bold}MCP Setup (${SERVER_NAME})${colors.reset}`);
    console.log(
      `${colors.dim}Command:${colors.reset} ${baseEntry.command} ${baseEntry.args.join(" ")}\n`
    );

    if (plans.length === 0) {
      console.log(`${colors.yellow}No supported MCP clients detected on this system.${colors.reset}`);
      console.log(
        `${colors.dim}Tip: Pass --client <name> (e.g. claude-desktop, claude-code, cursor, antigravity, windsurf, vscode) to configure one explicitly.${colors.reset}`
      );
    } else {
      for (const plan of plans) {
        const badge =
          plan.status === "create"
            ? `${colors.green}[NEW]${colors.reset}`
            : plan.status === "update"
              ? `${colors.cyan}[UPDATE]${colors.reset}`
              : plan.status === "unchanged"
                ? `${colors.dim}[OK]${colors.reset}`
                : `${colors.red}[ERROR]${colors.reset}`;

        console.log(`${badge} ${colors.bold}${plan.name}${colors.reset} ${colors.dim}(${plan.configPath})${colors.reset}`);

        if (plan.status === "error") {
          console.log(`  ${colors.red}${plan.error}${colors.reset}\n`);
          continue;
        }

        if (plan.status === "unchanged") {
          console.log(`  ${colors.dim}Already configured.${colors.reset}\n`);
          continue;
        }

        for (const line of plan.diffLines) {
          if (line.type === "header") {
            console.log(`  ${colors.dim}${line.text}${colors.reset}`);
          } else if (line.type === "add") {
            console.log(`  ${colors.green}+ ${line.text}${colors.reset}`);
          } else if (line.type === "remove") {
            console.log(`  ${colors.red}- ${line.text}${colors.reset}`);
          } else {
            console.log(`  ${colors.dim}  ${line.text}${colors.reset}`);
          }
        }
        console.log();
      }
    }
  }

  if (opts.dryRun || actionable.length === 0) {
    if (opts.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      if (opts.dryRun && actionable.length > 0) {
        console.log(`${colors.dim}Dry run complete. No files were modified.${colors.reset}`);
      }
      printEngineReadinessSummary(engines, colors);
    }
    return;
  }

  const confirmed = await confirmAction(
    `Apply changes to ${actionable.length} client config(s)?`,
    opts.yes
  );
  if (!confirmed) {
    report.aborted = true;
    if (opts.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`${colors.yellow}Aborted. No files were modified.${colors.reset}`);
      printEngineReadinessSummary(engines, colors);
    }
    return;
  }

  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  for (const plan of actionable) {
    await fs.mkdir(path.dirname(plan.configPath), { recursive: true });
    if (plan.status === "update" && fsSync.existsSync(plan.configPath)) {
      const backupPath = `${plan.configPath}.bak.${stamp}`;
      await fs.copyFile(plan.configPath, backupPath);
      plan.backupPath = backupPath;
    }
    await fs.writeFile(plan.configPath, plan.afterText, "utf8");
    plan.applied = true;
  }

  report.applied = true;

  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  console.log(`${colors.green}${colors.bold}Configured ${actionable.length} client(s):${colors.reset}`);
  for (const plan of actionable) {
    const bakNote = plan.backupPath
      ? ` ${colors.dim}(backup: ${path.basename(plan.backupPath)})${colors.reset}`
      : "";
    console.log(`  ${colors.green}✓${colors.reset} ${plan.name}${bakNote}`);
  }
  console.log(`\n${colors.dim}Restart your MCP client(s) to load '${SERVER_NAME}'.${colors.reset}`);
  printEngineReadinessSummary(engines, colors);
}
