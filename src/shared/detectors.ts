// The platforms' own detectors whose findings Keelson reads beside its checks: who reported a finding. A finding from
// one of them is listed like any other and triaged like any other, but it isn't scored (a detector reports only
// problems, never what is fine), and where it reports the same problem as one of Keelson's checks it is shown on that
// finding instead of twice. Keyed by ID, so a new detector is one entry and nothing compares a platform's name.
//
// zizmor is here too, though it is a scanner Keelson runs and not a platform's (`tool`, where the others have
// `provider`): three of its audits say what Keelson's own workflow checks say, and are shown on those findings the
// same way ("zizmor reports this too"). It is never a finding's source: its other audits are checks of Keelson's.

import type { ProviderId } from "./providers.ts";
import type { ScannerToolKey } from "./tools.ts";

export const DETECTORS = {
  security_center: { label: "Cloudflare Security Center", provider: "cloudflare" },
  guardduty: { label: "Amazon GuardDuty", provider: "aws" },
  access_analyzer: { label: "IAM Access Analyzer", provider: "aws" },
  security_command_center: { label: "Security Command Center", provider: "gcp" },
  alibaba_security_center: { label: "Alibaba Cloud Security Center", provider: "alibaba" },
  zizmor: { label: "zizmor", tool: "zizmor" },
} as const satisfies Record<string, { label: string } & ({ provider: ProviderId } | { tool: ScannerToolKey })>;

export type DetectorId = keyof typeof DETECTORS;

/** One of the platforms' own detectors, not a scanner Keelson runs: only those count as a platform confirming a finding. */
export const isPlatformDetector = (id: string): boolean => "provider" in (DETECTORS[id as DetectorId] ?? {});

/** Who reported a finding: Keelson's own checks, or one of the platforms' detectors. */
export type FindingSource = "custom" | DetectorId;

/** "Keelson checks" or the detector's name, for filters and badges. */
export const sourceLabel = (source: string): string => (source === "custom" ? "Keelson checks" : (DETECTORS[source as DetectorId]?.label ?? source));

/** A detector that reports the same problem as one of Keelson's findings, as the finding shows it. */
export interface AlsoReported {
  by: DetectorId;
  /** What the detector calls it: a finding type, a category, an analyzer's finding. */
  what: string;
}

/** A detector that is on where the finding is and doesn't report it: said beside the finding, never a reason to pass it. */
export interface NotReported {
  by: DetectorId;
  /** Where the detector looked: an analyzer's name and region. */
  where: string;
}
