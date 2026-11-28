import fsSync from "node:fs";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import readline from "node:readline/promises";
import { fileURLToPath } from "node:url";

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
}

const SERVER_NAME = "malware-analysis-anything";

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
        fsSync.existsSync(vscodePath) || fsSync.existsSync(path.dirname(vscodePath)),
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

  // Trim trailing empty element from final newline for cleaner diff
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

  // Keep only hunks with 2 lines of context around changes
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

export async function runSetup(
  opts: SetupOptions,
  colors: {
    reset: string;
    bold: string;
    dim: string;
    red: string;
    green: string;
    yellow: string;
    cyan: string;
  },
  printBannerFn: () => void
): Promise<void> {
  const allClients = getKnownClients();
  const targets = selectClients(allClients, opts.client);
  const baseEntry = resolveServerCommand(opts.local);

  const plans: ClientSetupPlan[] = [];
  for (const spec of targets) {
    plans.push(await planClientSetup(spec, baseEntry));
  }

  const actionable = plans.filter((p) => p.status === "create" || p.status === "update");

  const report: SetupReport = {
    serverName: SERVER_NAME,
    entry: baseEntry,
    dryRun: opts.dryRun,
    applied: false,
    aborted: false,
    clients: plans,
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
      return;
    }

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

  if (opts.dryRun || actionable.length === 0) {
    if (opts.json) {
      console.log(JSON.stringify(report, null, 2));
    } else if (opts.dryRun && actionable.length > 0) {
      console.log(`${colors.dim}Dry run complete. No files were modified.${colors.reset}`);
    }
    return;
  }

  if (!opts.yes) {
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
      const answer = await rl.question(
        `Apply changes to ${actionable.length} client config(s)? [y/N] `
      );
      const normalized = answer.trim().toLowerCase();
      if (normalized !== "y" && normalized !== "yes") {
        report.aborted = true;
        if (opts.json) {
          console.log(JSON.stringify(report, null, 2));
        } else {
          console.log(`${colors.yellow}Aborted. No files were modified.${colors.reset}`);
        }
        return;
      }
    } finally {
      rl.close();
    }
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
}
