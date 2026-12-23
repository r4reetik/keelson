// Compliance frameworks as the API and the web see them: which frameworks there
// are, how a control's status reads, and the shapes of the Compliance page. The
// frameworks' controls and their mapping to checks live in src/compliance/.

import type { ProviderId } from "./providers.ts";
import type { ScanMeta } from "./api.ts";
import type { Severity } from "./severity.ts";

export const FRAMEWORK_IDS = ["iso27001", "pci-dss", "soc2", "iso42001", "nist-csf", "cis", "hipaa"] as const;
export type FrameworkId = (typeof FRAMEWORK_IDS)[number];

export const TOPIC_IDS = [
  "mfa",
  "sso",
  "authentication",
  "passwords",
  "privileged-access",
  "least-privilege",
  "access-lifecycle",
  "credentials",
  "secrets",
  "encryption-in-transit",
  "encryption-at-rest",
  "key-management",
  "certificates",
  "network-exposure",
  "segmentation",
  "data-exposure",
  "web-protection",
  "availability",
  "backups",
  "page-scripts",
  "logging",
  "monitoring",
  "active-threats",
  "malware",
  "vulnerabilities",
  "secure-config",
  "cloud-governance",
  "change-control",
  "secure-development",
  "environment-separation",
  "source-code",
  "supply-chain",
  "third-party-access",
  "dns",
  "email",
  "inventory",
  "remote-access",
  "endpoints",
  "web-filtering",
  "resilience",
  "log-retention",
  "security-contacts",
  "ai-systems",
] as const;
export type TopicId = (typeof TOPIC_IDS)[number];

/**
 * What Keelson can say about a control from what it reads in the accounts in view. It's an indication, not an
 * assessment: Keelson never asks for evidence, and says plainly where it can't tell. Each status has a reason
 * (CONTROL_REASONS), which is what tells someone what to do next.
 * - not_compliant: a check behind the control has an open critical or high finding, or no check behind it holds.
 * - partial: some checks behind it hold and what is open is medium or low, or the only thing left is accepted risk.
 * - compliant: every check behind it that applies ran, nothing is open, and the checks speak to all of it, or to its main
 *   point. Then the reason and `evidence` say what is still to show.
 * - undetermined: Keelson can't tell; the reason says why.
 */
export const CONTROL_STATUSES = ["not_compliant", "partial", "compliant", "undetermined"] as const;
export type ControlStatus = (typeof CONTROL_STATUSES)[number];

export const CONTROL_STATUS_LABEL: Record<ControlStatus, string> = {
  not_compliant: "Not compliant",
  partial: "Partially compliant",
  compliant: "Compliant",
  undetermined: "Can't be determined",
};

export const CONTROL_STATUS_HINT: Record<ControlStatus, string> = {
  not_compliant: "A check behind this requirement has an open critical or high finding, or none of its checks hold.",
  partial: "Some checks behind this requirement hold, and what is left is medium or low findings, or risk you accepted.",
  compliant:
    "Every check behind this requirement that applies ran, nothing is open, and the checks cover its main point. Where there is more to show outside Keelson, the requirement says what.",
  undetermined: "What Keelson reads isn't enough to decide. The reason says what is missing.",
};

export const CONTROL_REASONS = [
  "serious",
  "none_hold",
  "minor",
  "accepted",
  "met",
  "met_by_configuration",
  "partly_checked",
  "needs_evidence",
  "no_permission",
  "turned_off",
  "nothing_to_check",
  "out_of_scope",
] as const;
export type ControlReason = (typeof CONTROL_REASONS)[number];

/** Each reason's status, its words beside the status, and what it means. */
export const CONTROL_REASON_INFO: Record<ControlReason, { status: ControlStatus; label: string; hint: string }> = {
  serious: { status: "not_compliant", label: "Critical or high findings open", hint: "Fix the open critical and high findings behind it." },
  none_hold: { status: "not_compliant", label: "No check holds", hint: "Every check behind it that found something to judge has open findings." },
  minor: { status: "partial", label: "Medium or low findings open", hint: "Other checks behind it hold. Fix what is left to meet it." },
  accepted: {
    status: "partial",
    label: "Risk accepted",
    hint: "Nothing is open, but findings behind it were accepted as a risk. An assessor will ask for the reasons.",
  },
  met: { status: "compliant", label: "Every check holds", hint: "Every check behind it that applies to these accounts ran, and nothing is open." },
  met_by_configuration: {
    status: "compliant",
    label: "Checks hold, evidence to keep",
    hint: "This requirement is mainly about configuration, and every check behind it that applies to these accounts holds. An assessor will still ask for the rest, so have it ready.",
  },
  partly_checked: {
    status: "undetermined",
    label: "Only part checked",
    hint: "What was checked holds, but the accounts in view had nothing Keelson could judge for part of what it asks.",
  },
  needs_evidence: {
    status: "undetermined",
    label: "Checks hold, evidence needed",
    hint: "Every check behind it holds, but the requirement is mainly about something else, such as a policy, a review or a test. Show that yourself.",
  },
  no_permission: {
    status: "undetermined",
    label: "Missing permission",
    hint: "Nothing is open, but a check behind it couldn't read what it needs. Grant the permission and scan again.",
  },
  turned_off: { status: "undetermined", label: "Check turned off", hint: "Nothing is open, but a check behind it is turned off on the Checks page." },
  nothing_to_check: { status: "undetermined", label: "Nothing to check", hint: "None of the checks behind it apply to what is in the accounts in view." },
  out_of_scope: {
    status: "undetermined",
    label: "Not in configuration",
    hint: "About policies, people or premises, which no configuration Keelson reads can show.",
  },
};

export interface FrameworkInfo {
  id: FrameworkId;
  /** "ISO/IEC 27001:2022" */
  name: string;
  /** "ISO 27001", for tabs and file names. */
  short: string;
  version: string;
  /** Who publishes it, and where to get the standard itself. */
  publisher: string;
  url: string;
  /** One or two sentences: what it is and who needs it. */
  about: string;
  /** What Keelson's indication can and can't say for this framework. */
  scopeNote: string;
  /** What the standard calls its groups, for the filter: "theme", "function". */
  groupWord: string;
}

/** A check mapped to a control, with its results in the accounts in view. */
export interface ControlCheck {
  id: string;
  provider: ProviderId;
  spans: ProviderId[];
  title: string;
  severity: Severity;
  /** Resources the check evaluated in the latest scans. */
  evaluated: number;
  /** Open findings (not accepted risk or false positive). */
  open: number;
  /** The worst severity among its open findings. */
  worst: Severity | null;
  /** When the oldest of its open findings was first seen. */
  since: string | null;
  /** Findings accepted as a risk. */
  accepted: number;
  /** The check couldn't run in at least one account in view (a source it reads was unreadable). */
  skipped: boolean;
  /** Turned off on the Checks page. */
  disabled: boolean;
}

export interface ControlResult {
  id: string;
  title: string;
  /** The part of the standard it belongs to. */
  group: string;
  status: ControlStatus;
  reason: ControlReason;
  /** The parts of the control Keelson's checks speak to, e.g. "8.4.1, 8.4.2, 8.4.3". */
  refs: string | null;
  /** What part of the requirement Keelson's checks can't see, or how to read them. */
  note: string | null;
  /** What has to be shown outside Keelson before the whole requirement is met. Null when the checks cover all of it. */
  evidence: string | null;
  /** `unanswered`: it is only partly checked because nothing in the accounts in view answers this topic. */
  topics: { id: TopicId; label: string; about: string; unanswered: boolean }[];
  /** Mapped checks of the platforms in view. */
  checks: ControlCheck[];
  open: number;
  accepted: number;
  /** The worst severity among open findings. */
  worst: Severity | null;
  /** When the oldest open finding behind it was first seen: how long it hasn't been met, as far as Keelson knows. */
  since: string | null;
}

export type StatusCounts = Record<ControlStatus, number>;

/** One check with open findings, and what fixing it does for the framework. */
export interface ComplianceFix {
  check: ControlCheck;
  /** Requirements it keeps from being met. */
  controls: string[];
  /** Of those, the ones where no other check has an open finding. */
  alone: string[];
}

/** A data source that couldn't be read, and the requirements nobody can decide until it is. */
export interface ComplianceGap {
  key: string;
  label: string;
  provider: ProviderId;
  permission: string | null;
  accounts: { id: string; name: string }[];
  controls: string[];
}

export interface ComplianceAccount {
  id: string;
  name: string;
  provider: ProviderId;
  entity: string | null;
  counts: StatusCounts;
  /** Requirements not met in this account, in the standard's order. */
  failing: string[];
}

export interface ComplianceResponse {
  scan: ScanMeta | null;
  framework: FrameworkInfo;
  /** Every framework with how it stands in this view. */
  frameworks: (FrameworkInfo & { counts: StatusCounts })[];
  /** The groups in the standard's order. */
  groups: string[];
  controls: ControlResult[];
  counts: StatusCounts;
  reasons: Record<ControlReason, number>;
  /** What to fix, the fix that does most first. */
  fixes: ComplianceFix[];
  gaps: ComplianceGap[];
  accounts: ComplianceAccount[];
}
