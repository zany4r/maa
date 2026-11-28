import { gunzipSync, inflateRawSync } from "node:zlib";
import type { DeobfuscationResult, DeobfuscationStep } from "../types/index.js";

type ScriptLanguage = DeobfuscationResult["language"];

function detectLanguage(code: string, hint?: ScriptLanguage): ScriptLanguage {
  if (hint && hint !== "unknown") return hint;
  if (
    /\b(?:powershell|FromBase64String|Invoke-Expression|IEX|New-Object|AmsiUtils|-EncodedCommand|-enc)\b/i.test(
      code
    )
  ) {
    return "powershell";
  }
  if (
    /\b(?:@echo\s+off|set\s+[a-z0-9_]+=|cmd\.exe|%[a-z0-9_]+:~)/i.test(code)
  ) {
    return "batch";
  }
  if (
    /\b(?:Sub\s+\w+|Function\s+\w+|Dim\s+\w+|CreateObject|ChrW?\(|StrReverse)\b/i.test(
      code
    )
  ) {
    return "vba";
  }
  if (
    /\b(?:function\s*\(|const\s+|let\s+|var\s+|require\(|Buffer\.from|String\.fromCharCode|atob\(|eval\()\b/.test(
      code
    )
  ) {
    return "javascript";
  }
  return "generic";
}

function tryDecodeBase64(b64: string): string | null {
  try {
    const clean = b64.replace(/\s+/g, "");
    if (clean.length < 8 || !/^[A-Za-z0-9+/=]+$/.test(clean)) return null;
    const buf = Buffer.from(clean, "base64");
    if (buf.length === 0) return null;

    // Check gzip magic 1f 8b
    if (buf.length > 2 && buf[0] === 0x1f && buf[1] === 0x8b) {
      try {
        return gunzipSync(buf).toString("utf8");
      } catch {
        // fall through
      }
    }

    // Check UTF-16LE (common in PowerShell -EncodedCommand: every 2nd byte is 0x00 for ASCII)
    if (buf.length >= 4 && buf.length % 2 === 0) {
      let nullOdd = 0;
      const samplePairs = Math.min(buf.length / 2, 32);
      for (let i = 0; i < samplePairs; i++) {
        if (buf[i * 2 + 1] === 0x00 && buf[i * 2] >= 0x09 && buf[i * 2] <= 0x7e) {
          nullOdd++;
        }
      }
      if (nullOdd >= samplePairs * 0.7) {
        return buf.toString("utf16le");
      }
    }

    const utf8 = buf.toString("utf8");
    // Ensure mostly printable ASCII/whitespace
    let printable = 0;
    for (let i = 0; i < utf8.length; i++) {
      const c = utf8.charCodeAt(i);
      if ((c >= 0x20 && c <= 0x7e) || c === 0x0a || c === 0x0d || c === 0x09) {
        printable++;
      }
    }
    if (printable / utf8.length >= 0.75) {
      return utf8;
    }

    // Try raw deflate
    try {
      return inflateRawSync(buf).toString("utf8");
    } catch {
      return null;
    }
  } catch {
    return null;
  }
}

function deobfuscatePowerShellPass(text: string): {
  output: string;
  technique?: string;
  summary?: string;
} {
  // 1. -EncodedCommand / -enc
  const encMatch =
    /(?:-EncodedCommand|-enc|-e)\s+["']?([A-Za-z0-9+/=]{16,})["']?/i.exec(text);
  if (encMatch) {
    const decoded = tryDecodeBase64(encMatch[1]);
    if (decoded) {
      return {
        output: decoded,
        technique: "PowerShell Base64/UTF-16LE EncodedCommand",
        summary: `Decoded ${encMatch[1].length}-char EncodedCommand payload.`,
      };
    }
  }

  // 2. FromBase64String('...')
  const b64Match =
    /\[(?:System\.)?Convert\]::FromBase64String\(\s*["']([A-Za-z0-9+/=]{12,})["']\s*\)/i.exec(
      text
    );
  if (b64Match) {
    const decoded = tryDecodeBase64(b64Match[1]);
    if (decoded) {
      return {
        output: text.replace(b64Match[0], decoded),
        technique: "PowerShell FromBase64String + Gzip/UTF-16LE",
        summary: `Decoded FromBase64String blob (${b64Match[1].length} chars).`,
      };
    }
  }

  // 3. Backtick removal (preserve real PS escapes like `n, `r, `t, `0, `a, `b, `f, `v)
  const backtickStripped = text.replace(/`([A-Zcd-mo-qsuw-z1-9])/g, "$1");
  if (backtickStripped !== text) {
    return {
      output: backtickStripped,
      technique: "PowerShell Backtick Stripping",
      summary: "Removed obfuscation backticks from identifiers and commands.",
    };
  }

  // 4. [char] arrays or [char]N concatenation
  const charArrayRe = /\[char\[\]\]\s*\(\s*([\d,\s]+)\s*\)/gi;
  const charReplaced = text.replace(charArrayRe, (_, nums: string) => {
    const chars = nums
      .split(",")
      .map((n) => Number(n.trim()))
      .filter((n) => n >= 9 && n <= 126)
      .map((n) => String.fromCharCode(n))
      .join("");
    return `"${chars}"`;
  });
  if (charReplaced !== text) {
    return {
      output: charReplaced,
      technique: "PowerShell Char Array Reconstruction",
      summary: "Reconstructed [char[]] integer arrays into strings.",
    };
  }

  // 5. String concatenation 'a'+'b' or "a"+"b"
  const concatRe = /(["'])([^"'\\]{1,120})\1\s*\+\s*\1([^"'\\]{1,120})\1/g;
  if (concatRe.test(text)) {
    const collapsed = text.replace(concatRe, "$1$2$3$1");
    if (collapsed !== text) {
      return {
        output: collapsed,
        technique: "String Concatenation Collapse",
        summary: "Collapsed adjacent concatenated string literals.",
      };
    }
  }

  // 6. Format operator "{1}{0}" -f 'b','a'
  const fmtRe = /"((?:\{\d+\})+)"\s*-f\s*((?:["'][^"']*["']\s*,?\s*)+)/i;
  const fmtMatch = fmtRe.exec(text);
  if (fmtMatch) {
    const template = fmtMatch[1];
    const args = Array.from(fmtMatch[2].matchAll(/["']([^"']*)["']/g)).map(
      (m) => m[1]
    );
    const resolved = template.replace(/\{(\d+)\}/g, (_, idx) => args[Number(idx)] ?? "");
    return {
      output: text.replace(fmtMatch[0], `"${resolved}"`),
      technique: "PowerShell Format-Operator (-f) Resolution",
      summary: `Resolved format string into "${resolved}".`,
    };
  }

  return { output: text };
}

function deobfuscateBatchPass(text: string): {
  output: string;
  technique?: string;
  summary?: string;
} {
  // 1. Caret obfuscation stripping
  if (/\^[a-zA-Z0-9.:/\\-]/.test(text)) {
    const stripped = text.replace(/\^([a-zA-Z0-9.:/\\-])/g, "$1");
    if (stripped !== text) {
      return {
        output: stripped,
        technique: "Batch Caret (^) Stripping",
        summary: "Removed batch caret escape characters.",
      };
    }
  }

  // 2. SET var=value expansion
  const vars = new Map<string, string>();
  const setRe = /^\s*(?:set|SET)\s+([A-Za-z0-9_]+)=([^\r\n]+)$/gm;
  let m: RegExpExecArray | null;
  while ((m = setRe.exec(text)) !== null) {
    vars.set(m[1].toLowerCase(), m[2].trim());
  }
  if (vars.size > 0) {
    let expanded = text;
    let count = 0;
    // Substring slicing %var:~start,len%
    expanded = expanded.replace(
      /%([A-Za-z0-9_]+):~(\d+),(\d+)%/g,
      (full, name: string, start: string, len: string) => {
        const val = vars.get(name.toLowerCase());
        if (val === undefined) return full;
        count++;
        return val.slice(Number(start), Number(start) + Number(len));
      }
    );
    // Direct %var% or !var!
    expanded = expanded.replace(
      /(?:%|!)([A-Za-z0-9_]+)(?:%|!)/g,
      (full, name: string) => {
        const val = vars.get(name.toLowerCase());
        if (val === undefined) return full;
        count++;
        return val;
      }
    );
    if (count > 0 && expanded !== text) {
      return {
        output: expanded,
        technique: "Batch Environment Variable Expansion",
        summary: `Expanded ${count} obfuscated %var% / substring references.`,
      };
    }
  }

  return { output: text };
}

function deobfuscateJsPass(text: string): {
  output: string;
  technique?: string;
  summary?: string;
} {
  // 1. atob('...') or Buffer.from('...', 'base64')
  const atobRe =
    /(?:atob\s*\(\s*["']([A-Za-z0-9+/=]{8,})["']\s*\)|Buffer\.from\s*\(\s*["']([A-Za-z0-9+/=]{8,})["']\s*,\s*["']base64["']\s*\)(?:\.toString\([^)]*\))?)/;
  const b64Match = atobRe.exec(text);
  if (b64Match) {
    const raw = b64Match[1] ?? b64Match[2];
    const decoded = tryDecodeBase64(raw);
    if (decoded) {
      return {
        output: text.replace(b64Match[0], JSON.stringify(decoded)),
        technique: "JavaScript Base64 Decode (atob / Buffer.from)",
        summary: `Decoded ${raw.length}-char Base64 string.`,
      };
    }
  }

  // 2. String.fromCharCode(...) (supports decimal and 0x hex char codes)
  const fromCharRe =
    /String\.fromCharCode\s*\(\s*((?:0x[0-9a-fA-F]+|\d+)(?:\s*,\s*(?:0x[0-9a-fA-F]+|\d+))*)\s*\)/;
  const charMatch = fromCharRe.exec(text);
  if (charMatch) {
    const decoded = charMatch[1]
      .split(",")
      .map((n) => Number(n.trim()))
      .filter((n) => Number.isFinite(n) && n >= 0 && n <= 0x10ffff)
      .map((n) => String.fromCharCode(n))
      .join("");
    return {
      output: text.replace(charMatch[0], JSON.stringify(decoded)),
      technique: "JavaScript String.fromCharCode Reconstruction",
      summary: `Reconstructed ${decoded.length}-char string from char codes.`,
    };
  }

  // 3. \xHH / \uHHHH escape sequences
  if (/\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}/.test(text)) {
    const unescaped = text
      .replace(/\\x([0-9a-fA-F]{2})/g, (_, h: string) =>
        String.fromCharCode(parseInt(h, 16))
      )
      .replace(/\\u([0-9a-fA-F]{4})/g, (_, h: string) =>
        String.fromCharCode(parseInt(h, 16))
      );
    if (unescaped !== text) {
      return {
        output: unescaped,
        technique: "JavaScript Hex/Unicode Escape Decoding",
        summary: "Decoded \\xHH and \\uHHHH character escapes.",
      };
    }
  }

  // 4. String concatenation collapse
  const concatRe = /(["'])([^"'\\]{1,120})\1\s*\+\s*\1([^"'\\]{1,120})\1/g;
  if (concatRe.test(text)) {
    const collapsed = text.replace(concatRe, "$1$2$3$1");
    if (collapsed !== text) {
      return {
        output: collapsed,
        technique: "JavaScript String Concatenation Collapse",
        summary: "Collapsed concatenated string literals.",
      };
    }
  }

  return { output: text };
}

function deobfuscateVbaPass(text: string): {
  output: string;
  technique?: string;
  summary?: string;
} {
  // 1. Chr(N) / ChrW(N)
  const chrRe = /\bChrW?\(\s*(\d{1,3})\s*\)/gi;
  if (chrRe.test(text)) {
    const replaced = text.replace(chrRe, (_, num: string) => {
      const code = Number(num);
      return code >= 9 && code <= 126 ? `"${String.fromCharCode(code)}"` : _;
    });
    if (replaced !== text) {
      return {
        output: replaced,
        technique: "VBA Chr() Reconstruction",
        summary: "Resolved Chr()/ChrW() character code calls.",
      };
    }
  }

  // 2. StrReverse("...")
  const revRe = /\bStrReverse\(\s*"([^"]+)"\s*\)/i;
  const revMatch = revRe.exec(text);
  if (revMatch) {
    const reversed = revMatch[1].split("").reverse().join("");
    return {
      output: text.replace(revMatch[0], `"${reversed}"`),
      technique: "VBA StrReverse Resolution",
      summary: `Reversed obfuscated string "${reversed.slice(0, 40)}".`,
    };
  }

  // 3. & concatenation
  const concatRe = /"([^"]{1,120})"\s*&\s*"([^"]{1,120})"/g;
  if (concatRe.test(text)) {
    const collapsed = text.replace(concatRe, '"$1$2"');
    if (collapsed !== text) {
      return {
        output: collapsed,
        technique: "VBA String Concatenation Collapse",
        summary: "Collapsed & string concatenations.",
      };
    }
  }

  return { output: text };
}

/**
 * Multi-layer deobfuscator for PowerShell, Batch, JavaScript/Node.js, and VBA.
 */
export function deobfuscateScript(
  code: string,
  hintLanguage?: ScriptLanguage
): DeobfuscationResult {
  const language = detectLanguage(code, hintLanguage);
  const steps: DeobfuscationStep[] = [];
  let current = code;

  for (let layer = 1; layer <= 8; layer++) {
    let result: { output: string; technique?: string; summary?: string } = {
      output: current,
    };

    if (language === "powershell") {
      result = deobfuscatePowerShellPass(current);
    } else if (language === "batch") {
      result = deobfuscateBatchPass(current);
    } else if (language === "javascript") {
      result = deobfuscateJsPass(current);
    } else if (language === "vba") {
      result = deobfuscateVbaPass(current);
    } else {
      // Generic: try PS base64 then JS
      result = deobfuscatePowerShellPass(current);
      if (result.output === current) {
        result = deobfuscateJsPass(current);
      }
    }

    if (result.output === current || !result.technique) {
      break;
    }

    current = result.output;
    steps.push({
      layer,
      technique: result.technique,
      summary: result.summary ?? result.technique,
      outputPreview: current.slice(0, 240),
    });
  }

  const urlRe = /\b(?:https?|ftp|wss?):\/\/[^\s"'<>\]\)}]+/gi;
  const extractedUrls = Array.from(new Set(current.match(urlRe) ?? []));

  const cmdRe =
    /\b(?:powershell|cmd\.exe|wscript|cscript|mshta|curl|wget|certutil|bitsadmin|rundll32|regsvr32|schtasks|bash|sh)\b[^\r\n;|&]*/gi;
  const extractedCommands = Array.from(
    new Set((current.match(cmdRe) ?? []).map((c) => c.trim().slice(0, 180)))
  );

  const remainingObfuscation =
    /(?:-EncodedCommand|FromBase64String|String\.fromCharCode|eval\(|`[a-zA-Z]|\^[a-zA-Z])/.test(
      current
    );

  return {
    language,
    layersDecoded: steps.length,
    originalLength: code.length,
    deobfuscatedText: current,
    steps,
    extractedUrls,
    extractedCommands,
    remainingObfuscation,
  };
}
