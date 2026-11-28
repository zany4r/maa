export type Severity = "info" | "low" | "medium" | "high" | "critical";

export type EpistemicTier = "observed" | "inferred" | "unknown";

export type SampleFormat =
  | "pe32"
  | "pe32+"
  | "elf32"
  | "elf64"
  | "macho32"
  | "macho64"
  | "macho_fat"
  | "zip"
  | "apk"
  | "jar"
  | "asar"
  | "ole2"
  | "pyinstaller"
  | "pyc"
  | "powershell"
  | "batch"
  | "javascript"
  | "vba"
  | "python"
  | "c_cpp"
  | "csharp"
  | "go"
  | "rust"
  | "shellcode"
  | "unknown";

export type EvidenceKind =
  | "file"
  | "pe_header"
  | "elf_macho"
  | "strings"
  | "entropy"
  | "archive"
  | "shellcode"
  | "ioc"
  | "anti_analysis"
  | "mitre"
  | "deobfuscation"
  | "code_analysis"
  | "yara"
  | "sigma"
  | "verdict"
  | "external_tool"
  | "note";

export interface FileHashes {
  sha256: string;
  sha1: string;
  md5: string;
  sizeBytes: number;
  entropy: number;
}

export interface EvidenceRecord<T = unknown> {
  evidence_id: string;
  parent_evidence_id: string | null;
  sample_id: string;
  kind: EvidenceKind;
  epistemic_tier: EpistemicTier;
  source: string;
  timestamp: string;
  summary: string;
  confidence: number;
  observed: Record<string, unknown>;
  inferred: Record<string, unknown>;
  unknown: string[];
  data?: T;
  hashes?: FileHashes;
}

export interface SampleSession {
  session_id: string;
  sample_path: string;
  sample_name: string;
  format: SampleFormat;
  hashes: FileHashes;
  created_at: string;
  updated_at: string;
  root_evidence_id: string;
  evidence_ids: string[];
  metadata?: Record<string, unknown>;
}

export interface PeSection {
  name: string;
  virtualAddress: number;
  virtualSize: number;
  rawAddress: number;
  rawSize: number;
  characteristics: number;
  entropy: number;
  isExecutable: boolean;
  isWritable: boolean;
  isReadable: boolean;
  isRwx: boolean;
  isPackedAnomaly: boolean;
}

export interface PeImportFunction {
  name: string;
  ordinal?: number;
  hint?: number;
}

export interface PeImportDll {
  dll: string;
  functions: PeImportFunction[];
}

export interface SuspiciousApiCluster {
  category: string;
  apis: string[];
  risk: Severity;
}

export interface PeExport {
  name: string;
  ordinal: number;
  rva: number;
}

export interface PeResourceSummary {
  count: number;
  types: string[];
  totalBytes: number;
  highEntropyResources: number;
}

export interface PeOverlayInfo {
  present: boolean;
  offset: number;
  size: number;
  entropy: number;
}

export interface PeSecurityDirectory {
  hasAuthenticode: boolean;
  virtualAddress: number;
  size: number;
}

export interface PeInfo {
  isPe: boolean;
  architecture: "x86" | "x64" | "arm" | "arm64" | "unknown";
  is64Bit: boolean;
  isDll: boolean;
  isDriver: boolean;
  subsystem: string;
  timestamp: number;
  timestampIso: string;
  entryPointRva: number;
  imageBase: string;
  numberOfSections: number;
  sections: PeSection[];
  imports: PeImportDll[];
  imphash: string;
  suspiciousApiClusters: SuspiciousApiCluster[];
  exports: PeExport[];
  tlsCallbacks: string[];
  resources: PeResourceSummary;
  overlay: PeOverlayInfo;
  securityDirectory: PeSecurityDirectory;
  anomalies: string[];
}

export interface ElfMachoSection {
  name: string;
  offset: number;
  size: number;
  entropy: number;
  flags: string[];
  isExecutable: boolean;
  isWritable: boolean;
}

export interface ElfMachoSegment {
  type: string;
  offset: number;
  fileSize: number;
  memSize: number;
  flags: string[];
}

export interface BinaryHardeningInfo {
  nx: boolean | null;
  pie: boolean | null;
  canary: boolean | null;
  relro: "full" | "partial" | "none" | null;
  stripped: boolean | null;
}

export interface ElfMachoInfo {
  format: "elf32" | "elf64" | "macho32" | "macho64" | "macho_fat" | "unknown";
  architecture: string;
  endianness: "little" | "big";
  entryPoint: string;
  fileType: string;
  sections: ElfMachoSection[];
  segments: ElfMachoSegment[];
  suspiciousSymbols: string[];
  initializers: string[];
  hardening: BinaryHardeningInfo;
  anomalies: string[];
}

export interface ExtractedString {
  value: string;
  encoding: "ascii" | "utf16le";
  offset: number;
  category?: string;
}

export interface EntropyWindow {
  offset: number;
  size: number;
  entropy: number;
}

export interface PackerSignature {
  name: string;
  confidence: number;
  evidence: string;
}

export interface Base64Blob {
  offset: number;
  encoded: string;
  decodedPreview: string;
  entropy: number;
}

export interface StringExtractionResult {
  totalCount: number;
  asciiCount: number;
  utf16leCount: number;
  strings: ExtractedString[];
  overallEntropy: number;
  entropyWindows: EntropyWindow[];
  highEntropyRegions: EntropyWindow[];
  packerSignatures: PackerSignature[];
  stackStrings: string[];
  base64Blobs: Base64Blob[];
}

export interface ArchiveEntry {
  path: string;
  size: number;
  compressedSize?: number;
  offset?: number;
  isEncrypted?: boolean;
  isExecutable?: boolean;
  suspiciousReason?: string;
}

export interface PycHeaderInfo {
  magic: string;
  pythonVersion: string;
  timestamp?: number;
  flags?: number;
}

export interface ShellcodeFinding {
  offset: number;
  kind: string;
  description: string;
  confidence: number;
  snippetHex: string;
}

export interface ArchiveInventory {
  format:
    | "zip"
    | "apk"
    | "jar"
    | "asar"
    | "pyinstaller"
    | "ole2"
    | "pyc"
    | "unknown";
  entryCount: number;
  entries: ArchiveEntry[];
  pycHeader?: PycHeaderInfo;
  shellcodeFindings: ShellcodeFinding[];
  anomalies: string[];
}

export interface NetworkIocs {
  ipv4: string[];
  ipv6: string[];
  urls: string[];
  domains: string[];
  onionUrls: string[];
  webhooks: string[];
  suspiciousUserAgents: string[];
}

export interface HostIocs {
  registryKeys: string[];
  mutexes: string[];
  suspiciousPaths: string[];
  scheduledTasks: string[];
  services: string[];
}

export interface CryptoIocs {
  btc: string[];
  eth: string[];
  xmr: string[];
  sol: string[];
  embeddedKeys: string[];
  xorKeys: string[];
}

export interface IocBundle {
  network: NetworkIocs;
  host: HostIocs;
  crypto: CryptoIocs;
  totalCount: number;
}

export type AntiAnalysisCategory =
  | "antiDebug"
  | "antiVm"
  | "antiSandbox"
  | "timingEvasion"
  | "directSyscall"
  | "amsiEtwBypass"
  | "geofencing"
  | "processInjection";

export interface AntiAnalysisHit {
  id: string;
  name: string;
  category: AntiAnalysisCategory;
  pattern: string;
  location: string;
  severity: Severity;
  description: string;
  mitreId?: string;
}

export interface AntiAnalysisReport {
  totalDetected: number;
  categories: Record<AntiAnalysisCategory, AntiAnalysisHit[]>;
  hits: AntiAnalysisHit[];
  evasionScore: number;
}

export type MalwareFamily =
  | "Ransomware"
  | "Infostealer"
  | "RAT"
  | "Loader/Dropper"
  | "Wiper"
  | "Cryptominer"
  | "Rootkit"
  | "Backdoor"
  | "Webshell"
  | "Supply-Chain"
  | "Benign/Unknown";

export interface MitreTechniqueHit {
  id: string;
  name: string;
  tactic: string;
  confidence: number;
  evidence: string[];
}

export interface MitreMapping {
  techniques: MitreTechniqueHit[];
  tactics: string[];
  primaryFamily: MalwareFamily;
  familyConfidence: number;
  familyScores: Record<string, number>;
}

export interface DeobfuscationStep {
  layer: number;
  technique: string;
  summary: string;
  outputPreview: string;
}

export interface DeobfuscationResult {
  language: "powershell" | "batch" | "javascript" | "vba" | "generic" | "unknown";
  layersDecoded: number;
  originalLength: number;
  deobfuscatedText: string;
  steps: DeobfuscationStep[];
  extractedUrls: string[];
  extractedCommands: string[];
  remainingObfuscation: boolean;
}

export interface CodeFinding {
  id: string;
  category: string;
  title: string;
  severity: Severity;
  line?: number;
  snippet: string;
  description: string;
  mitreId?: string;
  provider?: string;
  functionName?: string;
  module?: string;
  address?: string;
}

export type CodeChainType =
  | "process_injection"
  | "ransomware_encryption"
  | "infostealer_exfil"
  | "c2_beacon_dispatch"
  | "persistence_evasion"
  | (string & {});

export interface CodeChainStep {
  role: string;
  apiOrPattern: string;
  line?: number;
  address?: string;
  snippet: string;
  functionName?: string;
  module?: string;
  provider?: string;
}

export interface CodeChainFinding {
  id: string;
  chainType: CodeChainType;
  title: string;
  severity: Severity;
  mitreId: string;
  description: string;
  steps: CodeChainStep[];
  provider?: string;
  functionName?: string;
  module?: string;
  address?: string;
  line?: number;
  snippet: string;
}

export interface CodeAnalysisResult {
  language: string;
  findings: CodeFinding[];
  capabilities: string[];
  suspiciousCalls: string[];
  riskScore: number;
  chains?: CodeChainFinding[];
  sourceProvider?: string;
  inspectedUnits?: number;
}

export interface YaraMatchedString {
  identifier: string;
  offset: number;
  matchedData: string;
}

export interface YaraMatch {
  ruleName: string;
  namespace?: string;
  tags: string[];
  meta: Record<string, string | number | boolean>;
  matchedStrings: YaraMatchedString[];
  severity: Severity;
}

export interface SigmaRule {
  title: string;
  id: string;
  status: "experimental" | "test" | "stable";
  description: string;
  level: "low" | "medium" | "high" | "critical";
  tags: string[];
  logsource: {
    category?: string;
    product?: string;
    service?: string;
  };
  detection: Record<string, unknown>;
  yaml: string;
}

export type VerdictVerificationMode = "CODE_VERIFIED" | "SURFACE_TRIAGE_ONLY";

export interface MalwareVerdict {
  threatScore: number;
  severity: Severity;
  verdict: "benign" | "suspicious" | "likely_malicious" | "malicious";
  classification: MalwareFamily;
  summary: string;
  observedFacts: string[];
  inferredAssessments: string[];
  unknownGaps: string[];
  topIndicators: string[];
  mitreTechniques: string[];
  yaraMatches: string[];
  recommendedActions: string[];
  markdownReport: string;
  verificationMode?: VerdictVerificationMode;
  verificationReason?: string;
  codeChains?: CodeChainFinding[];
}

export interface ReaProviderStatus {
  id: string;
  name?: string;
  available: boolean;
  ready?: boolean;
  version?: string;
  capabilities?: string[];
  notes?: string;
}

export interface ReaEvidenceV2<T = Record<string, unknown>> {
  evidence_id: string;
  normalized_result: T;
  raw_result: unknown | null;
  analysis_profile: unknown | null;
}

export interface ReaInvokeOptions {
  provider?: string;
  timeoutMs?: number;
  binPath?: string;
}

export interface ReaStatusResult {
  available: boolean;
  command?: string;
  viaNpx?: boolean;
  nodeVersion?: string;
  nodeSupported?: boolean;
  providers: ReaProviderStatus[];
  capabilities?: unknown;
  doctor?: unknown;
  error?: string;
  hint?: string;
}

export interface ReaBridgeResult<T = Record<string, unknown>> {
  available: boolean;
  command: string;
  args: string[];
  provider?: string;
  evidence?: ReaEvidenceV2<T>;
  rawStdout?: string;
  rawStderr?: string;
  exitCode?: number | null;
  error?: string;
  hint?: string;
}

export interface EngineStatus {
  name: string;
  available: boolean;
  kind: "builtin" | "external";
  path?: string;
  version?: string;
  capabilities: string[];
  notes?: string;
  hint?: string;
  providers?: ReaProviderStatus[];
}

// ============================================================================
// MAA v2.0 Interactive Multi-Engine Reverse Engineering Types
// ============================================================================

export type ReBackendId =
  | "ida-live"
  | "ida-headless"
  | "ghidra"
  | "rizin"
  | "rea"
  | "jadx";

export interface ReFunctionInfo {
  address: string;
  name: string;
  size: number;
  signature?: string;
  callingConvention?: string;
  referencedApis?: string[];
  callers?: string[];
  callees?: string[];
  decompilable?: boolean;
}

export interface ReListFunctionsOptions {
  filter?: string;
  limit?: number;
  offset?: number;
  backend?: ReBackendId;
}

export interface ReListFunctionsResult {
  backend: ReBackendId;
  target: string;
  total: number;
  offset: number;
  limit: number;
  functions: ReFunctionInfo[];
  durationMs?: number;
}

export interface ReDecompileResult {
  backend: ReBackendId;
  target: string;
  functionName: string;
  address: string;
  code: string;
  language: "c" | "java" | "pseudocode" | "asm";
  isFallbackDisasm: boolean;
  disassembly?: string;
  warning?: string;
  durationMs?: number;
}

export interface ReDisasmInstruction {
  address: string;
  bytes?: string;
  mnemonic: string;
  operands: string;
  opstr?: string;
  comment?: string;
}

export interface ReDisasmResult {
  backend: ReBackendId;
  target: string;
  address: string;
  functionName?: string;
  instructions: ReDisasmInstruction[];
  text: string;
  durationMs?: number;
}

export interface ReXref {
  direction: "to" | "from";
  fromAddress: string;
  toAddress: string;
  fromFunction?: string;
  toFunction?: string;
  type?: string;
  context?: string;
}

export interface ReXrefsResult {
  backend: ReBackendId;
  target: string;
  query: string;
  address?: string;
  xrefs: ReXref[];
  durationMs?: number;
}

export interface ReBytesResult {
  backend: ReBackendId;
  target: string;
  address: string;
  offset?: number;
  size: number;
  hex: string;
  ascii: string;
  bytes: number[];
  base64: string;
}

export interface ReAnnotateOptions {
  newName?: string;
  comment?: string;
  repeatable?: boolean;
}

export interface ReAnnotateResult {
  backend: ReBackendId;
  target: string;
  address: string;
  action: "rename" | "comment" | "both";
  success: boolean;
  newName?: string;
  comment?: string;
  message?: string;
}

export interface ReOverviewSection {
  name: string;
  virtualAddress: string;
  virtualSize: number;
  rawAddress?: number;
  rawSize?: number;
  entropy?: number;
  permissions?: string;
  isExecutable?: boolean;
  isWritable?: boolean;
}

export interface ReOverviewImport {
  library: string;
  name: string;
  address?: string;
  ordinal?: number;
}

export interface ReOverviewExport {
  name: string;
  address: string;
  ordinal?: number;
}

export interface ReOverviewString {
  value: string;
  address?: string;
  offset?: number;
  encoding?: string;
  xrefFunctions?: string[];
}

export interface ReOverviewResult {
  target: string;
  fileName: string;
  format: SampleFormat | string;
  architecture: string;
  bitness: number;
  imageBase?: string;
  entryPoints: string[];
  tlsCallbacks: string[];
  hashes: FileHashes;
  sections: ReOverviewSection[];
  imports: ReOverviewImport[];
  exports: ReOverviewExport[];
  strings: ReOverviewString[];
  functionCount?: number;
  availableBackends: ReBackendId[];
  recommendedBackend: ReBackendId | null;
  notes: string[];
}

export interface ReBackendStatus {
  id: ReBackendId;
  name: string;
  available: boolean;
  ready: boolean;
  priority: number;
  path?: string;
  version?: string;
  capabilities: string[];
  notes?: string;
  installHint?: string;
}

export interface EnginesDiscoveryResult {
  backends: ReBackendStatus[];
  primaryBackend: ReBackendId | null;
  availableBackends: ReBackendId[];
  idaPluginInstalled: boolean;
  idaLiveConnected: boolean;
  summary: {
    total: number;
    availableCount: number;
    readyCount: number;
  };
}

export interface ReSessionOptions {
  backend?: ReBackendId;
  timeoutMs?: number;
  idaHost?: string;
  idaPort?: number;
}
