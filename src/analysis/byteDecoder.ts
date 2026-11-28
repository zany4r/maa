import { gunzipSync, inflateRawSync, inflateSync } from "node:zlib";

export type ByteDecodeOperation =
  | "xor"
  | "xor-single"
  | "xor-bruteforce"
  | "rc4"
  | "base64"
  | "hex"
  | "zlib"
  | "gzip"
  | "deflate";

export type InputEncoding = "hex" | "base64" | "utf8";
export type KeyEncoding = "auto" | "hex" | "utf8";

export interface DecodeBytesOptions {
  /** Raw input string (hex, base64, or utf8) or Buffer. */
  input: string | Buffer;
  /** Encoding of `input` when `input` is a string (default: "hex" for binary ops, "utf8" for hex/base64). */
  inputEncoding?: InputEncoding;
  /** Decoding operation(s) to apply in sequence. */
  operation: ByteDecodeOperation | ByteDecodeOperation[];
  /** Key for XOR / RC4 (hex like "0x41" / "deadbeef" or ASCII/UTF-8 string). */
  key?: string;
  /** How to interpret `key` (default: "auto"). */
  keyEncoding?: KeyEncoding;
  /** Number of top candidates to return for `xor-bruteforce` (default: 5). */
  topN?: number;
}

export interface XorBruteforceCandidate {
  key: number;
  keyHex: string;
  printableRatio: number;
  preview: string;
  hex: string;
  utf8: string;
}

export interface DecodeBytesResult {
  operations: ByteDecodeOperation[];
  inputBytes: number;
  outputBytes: number;
  outputHex: string;
  outputBase64: string;
  outputUtf8: string;
  printableRatio: number;
  bruteforceCandidates?: XorBruteforceCandidate[];
  notes: string[];
}

/**
 * Calculate the ratio of printable ASCII + common whitespace characters in a buffer.
 */
export function printableAsciiRatio(buf: Uint8Array): number {
  if (buf.length === 0) return 0;
  let printable = 0;
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i];
    if ((b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d) {
      printable++;
    }
  }
  return Math.round((printable / buf.length) * 10000) / 10000;
}

/**
 * Decode a hex string (accepts spaces, `0x`, `\x`, commas, colons, newlines).
 */
export function decodeHex(input: string | Buffer): Buffer {
  const raw = Buffer.isBuffer(input) ? input.toString("utf8") : input;
  const cleaned = raw
    .replace(/0x/gi, "")
    .replace(/\\x/gi, "")
    .replace(/[\s,:;-]+/g, "");
  if (cleaned.length === 0) {
    return Buffer.alloc(0);
  }
  if (cleaned.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(cleaned)) {
    throw new Error("Invalid hex input: must contain an even number of hexadecimal characters.");
  }
  return Buffer.from(cleaned, "hex");
}

/**
 * Decode a Base64 or URL-safe Base64 string into a Buffer.
 */
export function decodeBase64(input: string | Buffer): Buffer {
  const raw = (Buffer.isBuffer(input) ? input.toString("utf8") : input).replace(/\s+/g, "");
  if (raw.length === 0) {
    return Buffer.alloc(0);
  }
  const normalized = raw.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + "=".repeat(padLen);
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(padded)) {
    throw new Error("Invalid Base64 input.");
  }
  return Buffer.from(padded, "base64");
}

/**
 * Parse string or Buffer input into raw bytes.
 */
export function parseBytesInput(
  input: string | Buffer,
  encoding: InputEncoding = "hex"
): Buffer {
  if (Buffer.isBuffer(input)) return input;
  switch (encoding) {
    case "hex":
      return decodeHex(input);
    case "base64":
      return decodeBase64(input);
    case "utf8":
      return Buffer.from(input, "utf8");
  }
}

/**
 * Parse an XOR or RC4 key from a string into a Buffer.
 * In "auto" mode: `0x...` or `hex:...` or spaced hex bytes are parsed as hex; otherwise UTF-8.
 */
export function parseKeyInput(key: string, keyEncoding: KeyEncoding = "auto"): Buffer {
  if (!key || key.length === 0) {
    throw new Error("Key cannot be empty.");
  }
  if (keyEncoding === "hex") {
    return decodeHex(key);
  }
  if (keyEncoding === "utf8") {
    return Buffer.from(key, "utf8");
  }
  // auto
  const trimmed = key.trim();
  if (/^hex:/i.test(trimmed)) {
    return decodeHex(trimmed.slice(4));
  }
  if (/^0x[0-9a-fA-F]+$/i.test(trimmed)) {
    const hexPart = trimmed.slice(2);
    return decodeHex(hexPart.length % 2 === 1 ? `0${hexPart}` : hexPart);
  }
  if (/^(?:[0-9a-fA-F]{2}[\s,:;-]+)+[0-9a-fA-F]{2}$/.test(trimmed)) {
    return decodeHex(trimmed);
  }
  return Buffer.from(key, "utf8");
}

/**
 * Single-byte XOR decode/encode.
 */
export function decodeSingleByteXor(buf: Uint8Array, keyByte: number): Buffer {
  const k = keyByte & 0xff;
  const out = Buffer.allocUnsafe(buf.length);
  for (let i = 0; i < buf.length; i++) {
    out[i] = buf[i] ^ k;
  }
  return out;
}

/**
 * Multi-byte repeating XOR decode/encode.
 */
export function decodeRepeatingXor(buf: Uint8Array, key: Uint8Array): Buffer {
  if (key.length === 0) {
    throw new Error("XOR key must be at least 1 byte.");
  }
  const out = Buffer.allocUnsafe(buf.length);
  for (let i = 0; i < buf.length; i++) {
    out[i] = buf[i] ^ key[i % key.length];
  }
  return out;
}

/**
 * Brute-force all 256 single-byte XOR keys and rank by printable ASCII ratio.
 */
export function bruteforceSingleByteXor(
  buf: Uint8Array,
  topN = 5
): Array<{
  key: number;
  keyHex: string;
  printableRatio: number;
  preview: string;
  buffer: Buffer;
}> {
  const candidates: Array<{
    key: number;
    keyHex: string;
    printableRatio: number;
    preview: string;
    buffer: Buffer;
  }> = [];

  for (let k = 0; k < 256; k++) {
    const decoded = decodeSingleByteXor(buf, k);
    const ratio = printableAsciiRatio(decoded);
    candidates.push({
      key: k,
      keyHex: `0x${k.toString(16).padStart(2, "0")}`,
      printableRatio: ratio,
      preview: decoded.subarray(0, 120).toString("utf8").replace(/[^\x20-\x7e]/g, "."),
      buffer: decoded,
    });
  }

  candidates.sort((a, b) => b.printableRatio - a.printableRatio);
  return candidates.slice(0, Math.max(1, Math.min(topN, 256)));
}

/**
 * Standard RC4 stream cipher (KSA + PRGA).
 */
export function decodeRc4(buf: Uint8Array, key: Uint8Array): Buffer {
  if (key.length === 0) {
    throw new Error("RC4 key must be at least 1 byte.");
  }
  const s = new Uint8Array(256);
  for (let i = 0; i < 256; i++) {
    s[i] = i;
  }
  let j = 0;
  for (let i = 0; i < 256; i++) {
    j = (j + s[i] + key[i % key.length]) & 0xff;
    const tmp = s[i];
    s[i] = s[j];
    s[j] = tmp;
  }

  const out = Buffer.allocUnsafe(buf.length);
  let i = 0;
  j = 0;
  for (let n = 0; n < buf.length; n++) {
    i = (i + 1) & 0xff;
    j = (j + s[i]) & 0xff;
    const tmp = s[i];
    s[i] = s[j];
    s[j] = tmp;
    const k = s[(s[i] + s[j]) & 0xff];
    out[n] = buf[n] ^ k;
  }
  return out;
}

/**
 * Decompress gzip, zlib, or raw deflate buffers.
 */
export function decompressBuffer(
  buf: Buffer,
  mode: "auto" | "gzip" | "zlib" | "deflate-raw" = "auto"
): { buffer: Buffer; format: string } {
  if (mode === "gzip") {
    return { buffer: gunzipSync(buf), format: "gzip" };
  }
  if (mode === "zlib") {
    return { buffer: inflateSync(buf), format: "zlib" };
  }
  if (mode === "deflate-raw") {
    return { buffer: inflateRawSync(buf), format: "deflate-raw" };
  }

  // auto-detect: gzip magic 1f 8b, then zlib, then raw deflate
  if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) {
    try {
      return { buffer: gunzipSync(buf), format: "gzip" };
    } catch {
      // fall through
    }
  }
  try {
    return { buffer: inflateSync(buf), format: "zlib" };
  } catch {
    // fall through
  }
  try {
    return { buffer: inflateRawSync(buf), format: "deflate-raw" };
  } catch (err) {
    throw new Error(
      `Failed to decompress buffer as gzip, zlib, or raw deflate: ${
        err instanceof Error ? err.message : String(err)
      }`
    );
  }
}

function toSafeUtf8(buf: Buffer): string {
  return buf.toString("utf8").replace(/\0/g, "\\0");
}

/**
 * Unified byte decoder supporting chained operations for `helper_decode_bytes` and `maa decode`.
 */
export function decodeBytes(options: DecodeBytesOptions): DecodeBytesResult {
  const ops = Array.isArray(options.operation) ? options.operation : [options.operation];
  if (ops.length === 0) {
    throw new Error("At least one decode operation is required.");
  }

  const defaultEncoding: InputEncoding =
    ops[0] === "hex" || ops[0] === "base64" ? "utf8" : "hex";
  let current = parseBytesInput(options.input, options.inputEncoding ?? defaultEncoding);
  const inputBytes = current.length;
  const notes: string[] = [];
  let bruteforceCandidates: XorBruteforceCandidate[] | undefined;

  for (const op of ops) {
    switch (op) {
      case "hex":
        current = decodeHex(current);
        notes.push(`hex -> ${current.length} bytes`);
        break;
      case "base64":
        current = decodeBase64(current);
        notes.push(`base64 -> ${current.length} bytes`);
        break;
      case "xor-single": {
        if (!options.key) {
          throw new Error("xor-single requires a `key` (e.g. '0x41' or 'A').");
        }
        const keyBuf = parseKeyInput(options.key, options.keyEncoding ?? "auto");
        current = decodeSingleByteXor(current, keyBuf[0]);
        notes.push(`xor-single(0x${keyBuf[0].toString(16).padStart(2, "0")}) -> ${current.length} bytes`);
        break;
      }
      case "xor": {
        if (!options.key) {
          throw new Error("xor requires a `key`.");
        }
        const keyBuf = parseKeyInput(options.key, options.keyEncoding ?? "auto");
        current = decodeRepeatingXor(current, keyBuf);
        notes.push(`xor(${keyBuf.length}B key) -> ${current.length} bytes`);
        break;
      }
      case "xor-bruteforce": {
        const top = bruteforceSingleByteXor(current, options.topN ?? 5);
        bruteforceCandidates = top.map((c) => ({
          key: c.key,
          keyHex: c.keyHex,
          printableRatio: c.printableRatio,
          preview: c.preview,
          hex: c.buffer.toString("hex"),
          utf8: toSafeUtf8(c.buffer),
        }));
        if (top.length > 0) {
          current = top[0].buffer;
          notes.push(
            `xor-bruteforce top key=${top[0].keyHex} (printable=${(top[0].printableRatio * 100).toFixed(1)}%)`
          );
        }
        break;
      }
      case "rc4": {
        if (!options.key) {
          throw new Error("rc4 requires a `key`.");
        }
        const keyBuf = parseKeyInput(options.key, options.keyEncoding ?? "auto");
        current = decodeRc4(current, keyBuf);
        notes.push(`rc4(${keyBuf.length}B key) -> ${current.length} bytes`);
        break;
      }
      case "gzip": {
        const res = decompressBuffer(current, "gzip");
        current = res.buffer;
        notes.push(`gzip -> ${current.length} bytes`);
        break;
      }
      case "zlib":
      case "deflate": {
        const res = decompressBuffer(current, "auto");
        current = res.buffer;
        notes.push(`${res.format} -> ${current.length} bytes`);
        break;
      }
    }
  }

  return {
    operations: ops,
    inputBytes,
    outputBytes: current.length,
    outputHex: current.toString("hex"),
    outputBase64: current.toString("base64"),
    outputUtf8: toSafeUtf8(current),
    printableRatio: printableAsciiRatio(current),
    ...(bruteforceCandidates ? { bruteforceCandidates } : {}),
    notes,
  };
}
