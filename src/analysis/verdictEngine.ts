import type { MalwareVerdict } from "../types/index.js";

/**
 * @deprecated Blind heuristic verdict scoring was retired in MAA v2.0.
 * Use interactive RE tools (`re_binary_overview`, `re_decompile_function`, `re_get_xrefs`)
 * to inspect actual code, then format code-verified findings with `helper_format_report`.
 */
export interface VerdictInput {
  sampleName?: string;
}

/**
 * @deprecated Blind heuristic malware point-scoring is retired in MAA v2.0.
 * Returns a non-scoring deprecation notice; never guesses MALICIOUS from strings/imports/entropy.
 */
export function generateVerdict(input: VerdictInput = {}): MalwareVerdict {
  const name = input.sampleName ?? "sample";
  return {
    threatScore: 0,
    severity: "info",
    verdict: "benign",
    classification: "Benign/Unknown",
    summary: `Automated heuristic verdict scoring is retired in MAA v2.0. Inspect ${name} interactively via re_binary_overview, re_get_xrefs, and re_decompile_function.`,
    observedFacts: [],
    inferredAssessments: [],
    unknownGaps: [
      "No automated verdict computed: MAA v2.0 requires interactive code inspection before forming conclusions.",
    ],
    topIndicators: [],
    mitreTechniques: [],
    yaraMatches: [],
    recommendedActions: [
      "Run re_binary_overview to inspect entry points, imports, and strings with addresses.",
      "Run re_get_xrefs and re_decompile_function to read actual code before drawing conclusions.",
    ],
    markdownReport:
      `# ${name}\n\n` +
      `Automated heuristic verdict scoring is retired in MAA v2.0.\n` +
      `Use interactive RE tools (\`re_binary_overview\`, \`re_get_xrefs\`, \`re_decompile_function\`) and \`helper_format_report\`.`,
    verificationMode: "SURFACE_TRIAGE_ONLY",
    verificationReason:
      "Automated heuristic scoring retired in MAA v2.0; interactive code verification required.",
  };
}

/** @deprecated Alias for generateVerdict. */
export const computeVerdict = generateVerdict;
