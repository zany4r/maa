import type {
  CryptoIocs,
  HostIocs,
  IocBundle,
  NetworkIocs,
} from "../types/index.js";

const BENIGN_DOMAINS = new Set([
  "microsoft.com",
  "windows.com",
  "w3.org",
  "schemas.microsoft.com",
  "purl.org",
  "xmlsoap.org",
  "digicert.com",
  "verisign.com",
  "symantec.com",
  "globalsign.com",
  "localhost.localdomain",
  "example.com",
  "example.org",
  "example.net",
]);

const BENIGN_EXTENSIONS = new Set([
  "dll",
  "exe",
  "sys",
  "ocx",
  "drv",
  "cpl",
  "pdb",
  "lib",
  "obj",
  "txt",
  "log",
  "xml",
  "json",
  "yaml",
  "yml",
  "ini",
  "cfg",
  "conf",
  "png",
  "jpg",
  "jpeg",
  "gif",
  "bmp",
  "ico",
  "svg",
  "css",
  "html",
  "htm",
  "js",
  "ts",
  "mjs",
  "cjs",
  "py",
  "pyc",
  "cpp",
  "hpp",
  "java",
  "class",
  "zip",
  "rar",
  "7z",
  "tar",
  "gz",
  "pdf",
  "doc",
  "docx",
  "xls",
  "xlsx",
  "ppt",
  "pptx",
  "md",
  "csv",
  "bin",
  "dat",
  "tmp",
  "bak",
]);

const VALID_TLDS = new Set([
  "com",
  "net",
  "org",
  "io",
  "info",
  "biz",
  "co",
  "me",
  "tv",
  "cc",
  "pw",
  "tk",
  "ml",
  "ga",
  "cf",
  "gq",
  "top",
  "xyz",
  "site",
  "online",
  "club",
  "vip",
  "icu",
  "fun",
  "work",
  "click",
  "link",
  "live",
  "pro",
  "dev",
  "app",
  "ai",
  "cloud",
  "tech",
  "store",
  "shop",
  "ru",
  "cn",
  "su",
  "ua",
  "by",
  "kz",
  "de",
  "uk",
  "fr",
  "nl",
  "br",
  "in",
  "jp",
  "kr",
  "us",
  "ca",
  "au",
  "eu",
  "ch",
  "se",
  "no",
  "pl",
  "cz",
  "ro",
  "bg",
  "tr",
  "ir",
  "vn",
  "id",
  "th",
  "onion",
  "bit",
  "edu",
  "gov",
  "mil",
]);

function dedupe(items: Iterable<string>): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const item of items) {
    const trimmed = item.trim();
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      result.push(trimmed);
    }
  }
  return result;
}

function normalizeText(input: string | Buffer | string[]): string {
  if (typeof input === "string") {
    return input;
  }
  if (Buffer.isBuffer(input)) {
    return input.toString("latin1");
  }
  return input.join("\n");
}

function isValidIpv4(ip: string): boolean {
  if (
    ip === "0.0.0.0" ||
    ip === "255.255.255.255" ||
    ip === "127.0.0.1"
  ) {
    return false;
  }
  const parts = ip.split(".");
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (part.length > 1 && part.startsWith("0")) return false;
    const num = Number(part);
    if (!Number.isInteger(num) || num < 0 || num > 255) return false;
  }
  return true;
}

function isValidIpv6(ip: string): boolean {
  if (ip === "::" || ip === "::1") return false;
  if (!ip.includes(":")) return false;
  const colonCount = (ip.match(/:/g) ?? []).length;
  if (colonCount < 2 || colonCount > 7) return false;
  // Avoid matching timestamps like 12:34:56
  if (!ip.includes("::") && colonCount < 3) return false;
  return /^[0-9a-fA-F:]+$/.test(ip);
}

function extractNetworkIocs(text: string): NetworkIocs {
  // Refang common defanged indicators
  const refanged = text
    .replace(/hxxps?:\/\//gi, (m) =>
      m.toLowerCase().startsWith("hxxps") ? "https://" : "http://"
    )
    .replace(/\[\.\]/g, ".")
    .replace(/\(\.\)/g, ".");

  // IPv4
  const ipv4Matches: string[] = [];
  const ipv4Re = /\b((?:\d{1,3}\.){3}\d{1,3})\b/g;
  let match: RegExpExecArray | null;
  while ((match = ipv4Re.exec(refanged)) !== null) {
    const candidate = match[1];
    // Skip if part of a longer dotted version like 1.2.3.4.5
    const before = refanged[match.index - 1] ?? "";
    const after = refanged[match.index + candidate.length] ?? "";
    if (before === "." || after === ".") continue;
    if (isValidIpv4(candidate)) {
      ipv4Matches.push(candidate);
    }
  }

  // IPv6
  const ipv6Matches: string[] = [];
  const ipv6Re =
    /\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}\b/g;
  while ((match = ipv6Re.exec(refanged)) !== null) {
    if (isValidIpv6(match[0])) {
      ipv6Matches.push(match[0]);
    }
  }

  // URLs
  const urlRe = /\b(?:https?|ftp|wss?):\/\/[^\s"'<>\]\)}]+/gi;
  const rawUrls = refanged.match(urlRe) ?? [];
  const urls = rawUrls.map((u) => u.replace(/[.,;:'")\]}>]+$/, ""));

  // Onion URLs / hostnames
  const onionRe = /\b(?:https?:\/\/)?[a-z2-7]{16,56}\.onion(?:\/[^\s"'<>]*)?/gi;
  const onionUrls = refanged.match(onionRe) ?? [];

  // Webhooks (Discord, Telegram, Slack, Teams)
  const webhookPatterns = [
    /https?:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]+/gi,
    /https?:\/\/api\.telegram\.org\/bot[0-9]+:[A-Za-z0-9_-]+(?:\/[^\s"'<>]*)?/gi,
    /https?:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/gi,
    /https?:\/\/[a-z0-9-]+\.webhook\.office\.com\/webhookb2\/[^\s"'<>]+/gi,
  ];
  const webhooks: string[] = [];
  for (const re of webhookPatterns) {
    const found = refanged.match(re);
    if (found) webhooks.push(...found);
  }

  // Domains
  const domainRe =
    /\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+([a-zA-Z]{2,10})\b/g;
  const domains: string[] = [];
  while ((match = domainRe.exec(refanged)) !== null) {
    const full = match[0].toLowerCase();
    const tld = match[1].toLowerCase();
    if (BENIGN_EXTENSIONS.has(tld)) continue;
    if (!VALID_TLDS.has(tld)) continue;
    if (BENIGN_DOMAINS.has(full)) continue;
    if (/^\d+\.\d+/.test(full)) continue;
    domains.push(full);
  }

  // Suspicious User-Agents
  const uaMatches: string[] = [];
  const uaHeaderRe = /User-Agent:\s*([^\r\n"']+)/gi;
  while ((match = uaHeaderRe.exec(text)) !== null) {
    uaMatches.push(match[1].trim());
  }
  const suspiciousUaTokens = [
    /Mozilla\/4\.0 \(compatible; MSIE [567]\.0/gi,
    /\b(?:curl|Wget|python-requests|Go-http-client|Nim httpclient|AutoIt|PowerShell)\/[0-9.]+/gi,
  ];
  for (const re of suspiciousUaTokens) {
    const found = text.match(re);
    if (found) uaMatches.push(...found);
  }

  return {
    ipv4: dedupe(ipv4Matches),
    ipv6: dedupe(ipv6Matches),
    urls: dedupe(urls),
    domains: dedupe(domains),
    onionUrls: dedupe(onionUrls),
    webhooks: dedupe(webhooks),
    suspiciousUserAgents: dedupe(uaMatches),
  };
}

function extractHostIocs(text: string): HostIocs {
  // Registry keys
  const regRe =
    /\b(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKEY_CURRENT_CONFIG|HKLM|HKCU|HKCR|HKU|HKCC)\\[^\r\n"';|<>]+/gi;
  const regKeys = (text.match(regRe) ?? []).map((k) => k.trim());
  const partialRegRe =
    /(?:Software\\Microsoft\\Windows\\CurrentVersion\\(?:Run|RunOnce|RunServices|Explorer\\Shell Folders)|SYSTEM\\CurrentControlSet\\Services\\[^\r\n"';|<>]+)/gi;
  const partialReg = text.match(partialRegRe) ?? [];

  // Mutexes
  const mutexes: string[] = [];
  const namedObjRe = /\b(?:Global|Local|BaseNamedObjects)\\[A-Za-z0-9_.-]{3,80}/g;
  const namedObj = text.match(namedObjRe) ?? [];
  mutexes.push(...namedObj);

  const createMutexRe =
    /(?:CreateMutex[AW]?|OpenMutex[AW]?|Mutant)\s*\([^)]*["']([^"']{3,80})["']/gi;
  let match: RegExpExecArray | null;
  while ((match = createMutexRe.exec(text)) !== null) {
    mutexes.push(match[1]);
  }

  // Suspicious paths
  const pathPatterns = [
    /%(?:APPDATA|LOCALAPPDATA|TEMP|TMP|USERPROFILE|PROGRAMDATA|PUBLIC|WINDIR)%\\[^\r\n"';<>|]+/gi,
    /[A-Za-z]:\\(?:Users\\Public|Windows\\Temp|ProgramData|Users\\[^\\]+\\AppData\\(?:Roaming|Local\\Temp))\\[^\r\n"';<>|]+/gi,
    /(?:\/tmp\/|\/dev\/shm\/|\/var\/tmp\/)[A-Za-z0-9_./-]+/g,
  ];
  const suspiciousPaths: string[] = [];
  for (const re of pathPatterns) {
    const found = text.match(re);
    if (found) suspiciousPaths.push(...found);
  }

  // Scheduled tasks
  const scheduledTasks: string[] = [];
  const schtasksRe =
    /(?:schtasks(?:\.exe)?\s+[^\r\n;|]+|Register-ScheduledTask\s+[^\r\n;|]+|\\Microsoft\\Windows\\[A-Za-z0-9_\\-]+)/gi;
  const schMatches = text.match(schtasksRe);
  if (schMatches) scheduledTasks.push(...schMatches);

  // Services
  const services: string[] = [];
  const svcRe =
    /(?:sc(?:\.exe)?\s+(?:create|config|start)\s+[^\r\n;|]+|New-Service\s+[^\r\n;|]+|\/etc\/systemd\/system\/[A-Za-z0-9_.-]+\.service)/gi;
  const svcMatches = text.match(svcRe);
  if (svcMatches) services.push(...svcMatches);

  return {
    registryKeys: dedupe([...regKeys, ...partialReg]),
    mutexes: dedupe(mutexes),
    suspiciousPaths: dedupe(suspiciousPaths),
    scheduledTasks: dedupe(scheduledTasks),
    services: dedupe(services),
  };
}

function extractCryptoIocs(text: string): CryptoIocs {
  // Bitcoin (Legacy 1..., P2SH 3..., Bech32 bc1...)
  const btcRe = /\b(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[ac-hj-np-z02-9]{25,59})\b/g;
  const btc = text.match(btcRe) ?? [];

  // Ethereum
  const ethRe = /\b0x[a-fA-F0-9]{40}\b/g;
  const eth = text.match(ethRe) ?? [];

  // Monero
  const xmrRe = /\b[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b/g;
  const xmr = text.match(xmrRe) ?? [];

  // Solana (require crypto context to avoid high false-positive rate on base64/identifiers)
  const sol: string[] = [];
  const solCtxRe =
    /(?:sol(?:ana)?|wallet|address|recipient|payout)[^A-Za-z0-9]{0,20}([1-9A-HJ-NP-Za-km-z]{32,44})\b/gi;
  let match: RegExpExecArray | null;
  while ((match = solCtxRe.exec(text)) !== null) {
    if (/[A-Z]/.test(match[1]) && /[a-z]/.test(match[1]) && /\d/.test(match[1])) {
      sol.push(match[1]);
    }
  }

  // Embedded cryptographic keys (PEM blocks or hex keys near key labels)
  const embeddedKeys: string[] = [];
  const pemRe =
    /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?(?:PRIVATE|PUBLIC) KEY-----[\s\S]{16,4096}?-----END [^-]+-----/g;
  const pemMatches = text.match(pemRe);
  if (pemMatches) {
    embeddedKeys.push(...pemMatches.map((p) => p.slice(0, 80) + "..."));
  }
  const hexKeyRe =
    /(?:aes|rc4|chacha|secret|encrypt|decrypt)[_-]?key\s*[:=]\s*["']?([0-9a-fA-F]{32,64})["']?/gi;
  while ((match = hexKeyRe.exec(text)) !== null) {
    embeddedKeys.push(match[1]);
  }

  // XOR keys
  const xorKeys: string[] = [];
  const xorRe =
    /(?:xor[_-]?key\s*[:=]\s*|(?:\^|xor)\s+)(0x[0-9a-fA-F]{1,8}|\b\d{1,3}\b|["'][A-Za-z0-9!@#$%^&*]{2,32}["'])/gi;
  while ((match = xorRe.exec(text)) !== null) {
    xorKeys.push(match[1]);
  }

  return {
    btc: dedupe(btc),
    eth: dedupe(eth),
    xmr: dedupe(xmr),
    sol: dedupe(sol),
    embeddedKeys: dedupe(embeddedKeys),
    xorKeys: dedupe(xorKeys),
  };
}

/**
 * Extract Network, Host, and Crypto IOCs from raw text, binary buffer, or string list.
 */
export function extractIocs(input: string | Buffer | string[]): IocBundle {
  const text = normalizeText(input);
  const network = extractNetworkIocs(text);
  const host = extractHostIocs(text);
  const crypto = extractCryptoIocs(text);

  const totalCount =
    network.ipv4.length +
    network.ipv6.length +
    network.urls.length +
    network.domains.length +
    network.onionUrls.length +
    network.webhooks.length +
    network.suspiciousUserAgents.length +
    host.registryKeys.length +
    host.mutexes.length +
    host.suspiciousPaths.length +
    host.scheduledTasks.length +
    host.services.length +
    crypto.btc.length +
    crypto.eth.length +
    crypto.xmr.length +
    crypto.sol.length +
    crypto.embeddedKeys.length +
    crypto.xorKeys.length;

  return {
    network,
    host,
    crypto,
    totalCount,
  };
}
