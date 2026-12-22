// What Keelson keeps of zizmor's audit of a repository's workflow and action
// files: which audit reported, how severe and how sure zizmor says it is, the
// file and the line. Never the snippet zizmor prints, its annotations, or any
// other text of the file. Made by src/core/zizmor.ts, cached with the
// repository's SBOM, judged by src/core/zizmor-checks.ts. Portable: no node:
// imports.

/** zizmor's own severity and confidence, lowercase ("informational" is "info"); "unknown" for a word Keelson doesn't know. */
export type ZizmorLevel = "high" | "medium" | "low" | "info" | "unknown";

/**
 * The audits Keelson reads: the ones its checks report, and the three that only confirm its own workflow checks
 * (`ZIZMOR_CONFIRMS`). Every other audit's results are dropped as zizmor's output is read: they need GitHub's API
 * (never asked: zizmor runs offline), repeat what a check of Keelson's already says, or judge style.
 */
export const ZIZMOR_AUDITS = [
  "github-env",
  "insecure-commands",
  "bot-conditions",
  "unsound-contains",
  "unsound-condition",
  "cache-poisoning",
  "artipacked",
  "hardcoded-container-credentials",
  "unredacted-secrets",
  "typosquat-uses",
  "archived-uses",
  "dangerous-triggers",
  "unsafe-checkout",
  "template-injection",
] as const;
export type ZizmorAudit = (typeof ZIZMOR_AUDITS)[number];

/**
 * Audits that say what one of Keelson's own workflow checks says: on a workflow file that check fails, the finding
 * shows that zizmor reports it too, and they are never findings of their own. zizmor flags every workflow with one
 * of these triggers; Keelson judges what the job runs and holds.
 */
export const ZIZMOR_CONFIRMS = {
  /** A workflow an outsider starts runs their code (GAC-006, TEA-001). */
  untrusted: ["dangerous-triggers", "unsafe-checkout"],
  /** A workflow puts an outsider's text into a script (GAC-007, TEA-002). */
  injection: ["template-injection"],
} as const satisfies Record<string, readonly ZizmorAudit[]>;

/** One thing zizmor reported, reduced. */
export interface ZizmorFinding {
  audit: ZizmorAudit;
  severity: ZizmorLevel;
  confidence: ZizmorLevel;
  /** The file, from the repository's root. */
  path: string;
  /** The line zizmor points at first, counted from 1. */
  line: number;
}

/** zizmor's audit of one repository's workflow and action files. */
export interface ZizmorScan {
  /** The zizmor that ran; a repository is audited again by another version. */
  version: string | null;
  /** The files zizmor audited. One it couldn't read as a workflow or an action isn't here, and nothing is concluded from it. */
  files: string[];
  findings: ZizmorFinding[];
  /** The files zizmor failed on, each with why, in Keelson's words. They aren't among `files`, and the coverage names them. */
  refused?: { path: string; why: string }[];
}

/** A composite action's definition, which zizmor audits beside the workflows. */
export const ACTION_FILE = /(^|\/)action\.ya?ml$/;
