import type {
  FileHashes,
  IocBundle,
  Severity,
  YaraMatch,
  YaraMatchedString,
} from "../types/index.js";

interface ParsedYaraString {
  id: string;
  kind: "text" | "hex" | "regex";
  raw: string;
  nocase: boolean;
  wide: boolean;
  ascii: boolean;
}

interface ParsedYaraRule {
  name: string;
  tags: string[];
  meta: Record<string, string | number | boolean>;
  strings: ParsedYaraString[];
  condition: string;
}

export const BUILTIN_YARA_RULES = `
rule EICAR_Test_File : test eicar {
  meta:
    description = "Standard EICAR antivirus test string"
    severity = "info"
    author = "MAA Builtin"
  strings:
    $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
  condition:
    $eicar
}

rule Ransomware_ShadowCopy_Wiper : ransomware impact {
  meta:
    description = "Detects shadow copy deletion and ransom note indicators"
    severity = "critical"
    mitre = "T1490"
  strings:
    $vss1 = "vssadmin delete shadows" nocase ascii wide
    $vss2 = "shadowcopy delete" nocase ascii wide
    $bcd = "recoveryenabled no" nocase ascii wide
    $wb = "wbadmin delete catalog" nocase ascii wide
    $ransom = "Your files have been encrypted" nocase ascii wide
  condition:
    any of them
}

rule Infostealer_Browser_Webhook : infostealer exfil {
  meta:
    description = "Detects browser credential targeting combined with Discord/Telegram exfiltration"
    severity = "critical"
    mitre = "T1003"
  strings:
    $b1 = "Login Data" ascii wide
    $b2 = "Local State" ascii wide
    $b3 = "CryptUnprotectData" ascii wide
    $w1 = "discord.com/api/webhooks" nocase ascii wide
    $w2 = "api.telegram.org/bot" nocase ascii wide
  condition:
    any of ($b*) and any of ($w*)
}

rule RAT_Process_Injection_APIs : rat injection {
  meta:
    description = "Detects classic Windows remote process injection API triad"
    severity = "high"
    mitre = "T1055"
  strings:
    $a1 = "VirtualAllocEx" ascii wide
    $a2 = "WriteProcessMemory" ascii wide
    $a3 = "CreateRemoteThread" ascii wide
    $a4 = "NtUnmapViewOfSection" ascii wide
  condition:
    2 of them
}

rule Loader_PowerShell_Encoded_Dropper : loader powershell {
  meta:
    description = "Detects obfuscated PowerShell downloader/execution patterns"
    severity = "high"
    mitre = "T1059"
  strings:
    $ps1 = "FromBase64String" nocase ascii wide
    $ps2 = "-EncodedCommand" nocase ascii wide
    $ps3 = "Invoke-Expression" nocase ascii wide
    $ps4 = "DownloadString" nocase ascii wide
    $ps5 = "amsiInitFailed" nocase ascii wide
  condition:
    2 of them
}

rule Webshell_PHP_Eval_Exec : webshell php {
  meta:
    description = "Detects PHP webshell command execution patterns"
    severity = "critical"
    mitre = "T1505.003"
  strings:
    $r1 = /(?:shell_exec|passthru|system|proc_open|eval)\\s*\\(\\s*\\$_(?:GET|POST|REQUEST|COOKIE)/i
  condition:
    $r1
}

rule Cryptominer_Stratum_XMRig : cryptominer {
  meta:
    description = "Detects Stratum mining protocol and XMRig miner indicators"
    severity = "high"
    mitre = "T1496"
  strings:
    $s1 = "stratum+tcp://" nocase ascii wide
    $s2 = "stratum+ssl://" nocase ascii wide
    $s3 = "xmrig" nocase ascii wide
    $s4 = "cryptonight" nocase ascii wide
  condition:
    any of them
}

rule AMSI_ETW_Bypass_Indicators : evasion bypass {
  meta:
    description = "Detects AMSI or ETW memory-patching indicators"
    severity = "critical"
    mitre = "T1562"
  strings:
    $a1 = "AmsiScanBuffer" ascii wide
    $a2 = "EtwEventWrite" ascii wide
    $a3 = "amsiInitFailed" ascii wide
  condition:
    any of them
}
`;

function parseQuotedStringEnd(rhs: string): number {
  let escaped = false;
  for (let i = 1; i < rhs.length; i++) {
    const ch = rhs[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
      continue;
    }
    if (ch === '"') {
      return i;
    }
  }
  return -1;
}

function parseYaraRules(source: string): ParsedYaraRule[] {
  const rules: ParsedYaraRule[] = [];
  const ruleRe = /rule\s+([A-Za-z0-9_]+)(?:\s*:\s*([^{]+))?\s*\{([\s\S]*?)\n\s*\}/g;
  let match: RegExpExecArray | null;

  while ((match = ruleRe.exec(source)) !== null) {
    const name = match[1];
    const tags = match[2] ? match[2].trim().split(/\s+/).filter(Boolean) : [];
    const body = match[3];

    const meta: Record<string, string | number | boolean> = {};
    const strings: ParsedYaraString[] = [];
    let condition = "any of them";

    const metaMatch = /meta:\s*([\s\S]*?)(?=strings:|condition:|$)/i.exec(body);
    if (metaMatch) {
      const lineRe = /^\s*([A-Za-z0-9_]+)\s*=\s*(.+)$/gm;
      let mm: RegExpExecArray | null;
      while ((mm = lineRe.exec(metaMatch[1])) !== null) {
        const key = mm[1];
        const valRaw = mm[2].trim();
        if (valRaw.startsWith('"') && valRaw.endsWith('"')) {
          meta[key] = valRaw.slice(1, -1);
        } else if (valRaw === "true" || valRaw === "false") {
          meta[key] = valRaw === "true";
        } else if (/^\d+$/.test(valRaw)) {
          meta[key] = Number(valRaw);
        } else {
          meta[key] = valRaw;
        }
      }
    }

    const strMatch = /strings:\s*([\s\S]*?)(?=condition:|$)/i.exec(body);
    if (strMatch) {
      const sLineRe = /^\s*(\$[A-Za-z0-9_]+)\s*=\s*(.+)$/gm;
      let sm: RegExpExecArray | null;
      while ((sm = sLineRe.exec(strMatch[1])) !== null) {
        const id = sm[1];
        const rhs = sm[2].trim();
        if (rhs.startsWith('"')) {
          const endQuote = parseQuotedStringEnd(rhs);
          if (endQuote <= 0) continue;
          const literal = rhs
            .slice(1, endQuote)
            .replace(/\\"/g, '"')
            .replace(/\\\\/g, "\\");
          const mods = rhs.slice(endQuote + 1).toLowerCase();
          strings.push({
            id,
            kind: "text",
            raw: literal,
            nocase: mods.includes("nocase"),
            wide: mods.includes("wide"),
            ascii: mods.includes("ascii") || !mods.includes("wide"),
          });
        } else if (rhs.startsWith("{")) {
          const endBrace = rhs.indexOf("}");
          strings.push({
            id,
            kind: "hex",
            raw: rhs.slice(1, endBrace).trim(),
            nocase: false,
            wide: false,
            ascii: false,
          });
        } else if (rhs.startsWith("/")) {
          const lastSlash = rhs.lastIndexOf("/");
          const pattern = rhs.slice(1, lastSlash);
          const flags = rhs.slice(lastSlash + 1).trim();
          strings.push({
            id,
            kind: "regex",
            raw: pattern,
            nocase: flags.includes("i"),
            wide: false,
            ascii: true,
          });
        }
      }
    }

    const condMatch = /condition:\s*([\s\S]*)$/i.exec(body);
    if (condMatch) {
      condition = condMatch[1].trim();
    }

    rules.push({ name, tags, meta, strings, condition });
  }

  return rules;
}

function findStringMatches(
  buf: Buffer,
  asciiText: string,
  strDef: ParsedYaraString
): YaraMatchedString[] {
  const hits: YaraMatchedString[] = [];

  if (strDef.kind === "text") {
    if (strDef.ascii) {
      const hay = strDef.nocase ? asciiText.toLowerCase() : asciiText;
      const needle = strDef.nocase ? strDef.raw.toLowerCase() : strDef.raw;
      const idx = hay.indexOf(needle);
      if (idx !== -1) {
        hits.push({
          identifier: strDef.id,
          offset: idx,
          matchedData: asciiText.slice(idx, idx + strDef.raw.length),
        });
      }
    }
    if (strDef.wide && hits.length === 0) {
      if (!strDef.nocase) {
        const wideBuf = Buffer.from(strDef.raw, "utf16le");
        const idx = buf.indexOf(wideBuf);
        if (idx !== -1) {
          hits.push({
            identifier: strDef.id,
            offset: idx,
            matchedData: strDef.raw,
          });
        }
      } else {
        const lowerBuf = Buffer.from(strDef.raw.toLowerCase(), "utf16le");
        const upperBuf = Buffer.from(strDef.raw.toUpperCase(), "utf16le");
        const byteLen = lowerBuf.length;
        if (byteLen > 0 && byteLen === upperBuf.length && buf.length >= byteLen) {
          for (let i = 0; i <= buf.length - byteLen; i++) {
            let matched = true;
            for (let k = 0; k < byteLen; k += 2) {
              const b0 = buf[i + k];
              const b1 = buf[i + k + 1];
              const matchLower = b0 === lowerBuf[k] && b1 === lowerBuf[k + 1];
              const matchUpper = b0 === upperBuf[k] && b1 === upperBuf[k + 1];
              if (!matchLower && !matchUpper) {
                matched = false;
                break;
              }
            }
            if (matched) {
              hits.push({
                identifier: strDef.id,
                offset: i,
                matchedData: buf.subarray(i, i + byteLen).toString("utf16le"),
              });
              break;
            }
          }
        }
      }
    }
  } else if (strDef.kind === "regex") {
    try {
      const re = new RegExp(strDef.raw, strDef.nocase ? "i" : "");
      const m = re.exec(asciiText);
      if (m) {
        hits.push({
          identifier: strDef.id,
          offset: m.index,
          matchedData: m[0].slice(0, 120),
        });
      }
    } catch {
      // invalid regex
    }
  } else if (strDef.kind === "hex") {
    const tokens = strDef.raw.split(/\s+/).filter(Boolean);
    if (tokens.length > 0 && tokens.length <= 64) {
      const bytes: Array<number | null> = tokens.map((t) =>
        t === "??" || t === "?" ? null : parseInt(t, 16)
      );
      for (let i = 0; i <= buf.length - bytes.length; i++) {
        let ok = true;
        for (let j = 0; j < bytes.length; j++) {
          if (bytes[j] !== null && buf[i + j] !== bytes[j]) {
            ok = false;
            break;
          }
        }
        if (ok) {
          hits.push({
            identifier: strDef.id,
            offset: i,
            matchedData: buf.subarray(i, i + bytes.length).toString("hex"),
          });
          break;
        }
      }
    }
  }

  return hits;
}

function splitTopLevelBoolean(cond: string, op: "and" | "or"): string[] {
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  const target = ` ${op} `;
  const lower = cond.toLowerCase();

  for (let i = 0; i < cond.length; i++) {
    if (cond[i] === "(") depth++;
    else if (cond[i] === ")" && depth > 0) depth--;
    else if (depth === 0 && lower.startsWith(target, i)) {
      parts.push(cond.slice(start, i));
      i += target.length - 1;
      start = i + 1;
    }
  }
  parts.push(cond.slice(start));
  return parts;
}

function stripOuterParens(cond: string): string {
  let s = cond.trim();
  while (s.startsWith("(") && s.endsWith(")")) {
    let depth = 0;
    let wrapsAll = true;
    for (let i = 0; i < s.length - 1; i++) {
      if (s[i] === "(") depth++;
      else if (s[i] === ")") depth--;
      if (depth === 0) {
        wrapsAll = false;
        break;
      }
    }
    if (!wrapsAll) break;
    s = s.slice(1, -1).trim();
  }
  return s;
}

function evaluateCondition(
  condition: string,
  matchedIds: Set<string>,
  allIds: string[],
  buf: Buffer
): boolean {
  const cond = stripOuterParens(condition);

  // Split top-level 'or' before 'and' so 'and' binds tighter than 'or'
  const orParts = splitTopLevelBoolean(cond, "or");
  if (orParts.length > 1) {
    return orParts.some((part) => evaluateCondition(part, matchedIds, allIds, buf));
  }

  const andParts = splitTopLevelBoolean(cond, "and");
  if (andParts.length > 1) {
    return andParts.every((part) => evaluateCondition(part, matchedIds, allIds, buf));
  }

  if (cond === "all of them") {
    return allIds.length > 0 && allIds.every((id) => matchedIds.has(id));
  }
  if (cond === "any of them") {
    return matchedIds.size > 0;
  }
  const nOfThem = /^(\d+)\s+of\s+them$/i.exec(cond);
  if (nOfThem) {
    return matchedIds.size >= Number(nOfThem[1]);
  }

  const anyPrefix = /^any\s+of\s+\((\$[A-Za-z0-9_]+)\*\)$/i.exec(cond);
  if (anyPrefix) {
    const prefix = anyPrefix[1];
    return Array.from(matchedIds).some((id) => id.startsWith(prefix));
  }

  const allPrefix = /^all\s+of\s+\((\$[A-Za-z0-9_]+)\*\)$/i.exec(cond);
  if (allPrefix) {
    const prefix = allPrefix[1];
    const target = allIds.filter((id) => id.startsWith(prefix));
    return target.length > 0 && target.every((id) => matchedIds.has(id));
  }

  if (cond.startsWith("not ")) {
    return !evaluateCondition(cond.slice(4), matchedIds, allIds, buf);
  }

  if (/^\$[A-Za-z0-9_]+$/.test(cond)) {
    return matchedIds.has(cond);
  }

  const uint16Mz = /^uint16\(0\)\s*==\s*0x5a4d$/i.test(cond);
  if (uint16Mz) {
    return buf.length >= 2 && buf.readUInt16LE(0) === 0x5a4d;
  }

  return matchedIds.size > 0;
}

function resolveSeverity(meta: Record<string, string | number | boolean>): Severity {
  const sev = String(meta.severity ?? "medium").toLowerCase();
  if (sev === "info" || sev === "low" || sev === "medium" || sev === "high" || sev === "critical") {
    return sev;
  }
  return "medium";
}

/**
 * Scan a buffer or string with MAA's built-in YARA rulepack plus optional custom YARA rules.
 */
export function scanWithYara(
  target: Buffer | string,
  customRules?: string
): YaraMatch[] {
  const buf = Buffer.isBuffer(target) ? target : Buffer.from(target, "utf8");
  const asciiText = buf.toString("latin1");

  const ruleSources = customRules
    ? `${BUILTIN_YARA_RULES}\n${customRules}`
    : BUILTIN_YARA_RULES;
  const parsedRules = parseYaraRules(ruleSources);

  const matches: YaraMatch[] = [];

  for (const rule of parsedRules) {
    const matchedStrings: YaraMatchedString[] = [];
    const matchedIds = new Set<string>();
    const allIds = rule.strings.map((s) => s.id);

    for (const s of rule.strings) {
      const hits = findStringMatches(buf, asciiText, s);
      if (hits.length > 0) {
        matchedIds.add(s.id);
        matchedStrings.push(...hits);
      }
    }

    if (evaluateCondition(rule.condition, matchedIds, allIds, buf)) {
      matches.push({
        ruleName: rule.name,
        namespace: "maa_builtin",
        tags: rule.tags,
        meta: rule.meta,
        matchedStrings,
        severity: resolveSeverity(rule.meta),
      });
    }
  }

  return matches;
}

export interface GenerateYaraOptions {
  ruleName: string;
  description?: string;
  author?: string;
  severity?: Severity;
  tags?: string[];
  strings?: string[];
  hexPatterns?: string[];
  mitre?: string[];
  condition?: string;
  iocs?: IocBundle;
  hashes?: FileHashes;
}

export interface YaraBuildResult {
  ruleName: string;
  rule: string;
  valid: boolean;
  warnings: string[];
  stringCount: number;
}

/**
 * Validate a YARA rule's syntax using the built-in YARA parser.
 */
export function validateYaraRule(ruleSource: string): {
  valid: boolean;
  warnings: string[];
  ruleName?: string;
  stringCount: number;
} {
  const warnings: string[] = [];
  const parsed = parseYaraRules(ruleSource);
  if (parsed.length === 0) {
    warnings.push("Failed to parse YARA rule structure (expected `rule <name> { ... condition: ... }`).");
    return { valid: false, warnings, stringCount: 0 };
  }
  const first = parsed[0];
  if (!first.condition || first.condition.trim().length === 0) {
    warnings.push("YARA rule is missing a condition.");
  }
  if (first.strings.length === 0 && !/\bfilesize\b/i.test(first.condition)) {
    warnings.push("YARA rule has no strings/hex patterns defined.");
  }
  return {
    valid: warnings.length === 0,
    warnings,
    ruleName: first.name,
    stringCount: first.strings.length,
  };
}

function normalizeHexPattern(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
    return trimmed;
  }
  const tokens = trimmed
    .replace(/0x/gi, "")
    .replace(/\\x/gi, " ")
    .trim()
    .split(/[\s,]+/)
    .filter(Boolean);
  return `{ ${tokens.join(" ")} }`;
}

/**
 * Auto-generate a valid YARA rule from sample artifacts (strings, hex patterns, IOCs, hashes).
 */
export function generateYaraRule(options: GenerateYaraOptions): string {
  const safeName = options.ruleName.replace(/[^A-Za-z0-9_]/g, "_") || "MAA_Generated_Rule";
  const tags = options.tags?.length ? ` : ${options.tags.join(" ")}` : "";
  const description =
    options.description ?? "Auto-generated YARA rule by Malware Analysis Anything";
  const author = options.author ?? "Malware Analysis Anything (MAA)";
  const severity = options.severity ?? "high";

  const candidateStrings: string[] = [];
  if (options.strings) {
    for (const s of options.strings) {
      if (s.length >= 4 && s.length <= 240) candidateStrings.push(s);
    }
  }
  if (options.iocs) {
    candidateStrings.push(
      ...options.iocs.network.urls.slice(0, 4),
      ...options.iocs.network.webhooks.slice(0, 3),
      ...options.iocs.host.mutexes.slice(0, 3),
      ...options.iocs.host.registryKeys.slice(0, 3)
    );
  }

  const uniqueStrings = Array.from(new Set(candidateStrings)).slice(0, 12);
  const uniqueHex = Array.from(new Set(options.hexPatterns ?? [])).slice(0, 8);
  if (uniqueStrings.length === 0 && uniqueHex.length === 0) {
    uniqueStrings.push("MALWARE_PLACEHOLDER_ARTIFACT");
  }

  const escapeYaraString = (val: string): string =>
    val
      .replace(/\\/g, "\\\\")
      .replace(/"/g, '\\"')
      .replace(/\r/g, "\\r")
      .replace(/\n/g, "\\n")
      .replace(/\t/g, "\\t");

  const stringLines: string[] = [];
  uniqueStrings.forEach((s, idx) => {
    stringLines.push(`    $s${idx + 1} = "${escapeYaraString(s)}" ascii wide`);
  });
  uniqueHex.forEach((h, idx) => {
    stringLines.push(`    $h${idx + 1} = ${normalizeHexPattern(h)}`);
  });

  const hashMeta = options.hashes
    ? `\n    sha256 = "${options.hashes.sha256}"\n    md5 = "${options.hashes.md5}"`
    : "";
  const mitreMeta =
    options.mitre && options.mitre.length > 0
      ? `\n    mitre = "${escapeYaraString(options.mitre.join(", "))}"`
      : "";

  const totalPatterns = uniqueStrings.length + uniqueHex.length;
  const condition =
    options.condition?.trim() ||
    (totalPatterns >= 3 ? "2 of them" : "any of them");

  return `rule ${safeName}${tags} {
  meta:
    description = "${escapeYaraString(description)}"
    author = "${escapeYaraString(author)}"
    severity = "${severity}"${mitreMeta}${hashMeta}
  strings:
${stringLines.join("\n")}
  condition:
    ${condition}
}
`;
}

/**
 * Build and validate a YARA rule from the AI's code-verified findings.
 */
export function buildYaraRule(options: GenerateYaraOptions): YaraBuildResult {
  const rule = generateYaraRule(options);
  const validation = validateYaraRule(rule);
  return {
    ruleName: validation.ruleName ?? (options.ruleName.replace(/[^A-Za-z0-9_]/g, "_") || "MAA_Generated_Rule"),
    rule,
    valid: validation.valid,
    warnings: validation.warnings,
    stringCount: validation.stringCount,
  };
}
