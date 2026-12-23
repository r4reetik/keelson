// How a framework is written: its controls, in the standard's order, each naming
// the topics (src/compliance/topics.ts) and single checks that give evidence for
// it. A control with neither is out of scope for Keelson, and is still listed so
// the checklist is complete. Titles are the standards' short control names; the
// notes are Keelson's own words, never the standards' text.

import type { FrameworkInfo, TopicId } from "../shared/compliance.ts";

export interface ControlDef {
  id: string;
  title: string;
  group: string;
  topics?: TopicId[];
  /**
   * Topics that also bear on it: what is open in them counts, but it can be met where they had nothing to judge, such as
   * a platform without the service. `topics` are what the requirement asks, and each must have been answered.
   */
  supporting?: TopicId[];
  /** Single checks, where a whole topic would be too broad. */
  checks?: string[];
  /** The parts of the control Keelson's checks speak to. */
  refs?: string;
  /** How to read the checks here, or, for a control with no checks, what it's about. */
  note?: string;
  /**
   * Configuration is the main point of the requirement: what it asks for is a state of the systems (encrypted, MFA
   * required, not reachable), the checks judge that state itself, and `evidence` is only the same on systems Keelson
   * doesn't read, or the paperwork around it. It reads as compliant when its checks hold, with the evidence still
   * listed. Never for a requirement whose point is a document, a review, an approval, a plan or a test, nor for one with
   * a technical part of its own that no check judges.
   */
  configuration?: true;
  /** Of its checks, the ones that answer what it asks: at least one must have judged something (beside each topic's own `settles`). */
  settles?: string[];
  /**
   * What someone has to show outside Keelson before the whole requirement is met: a policy, a review, a plan, a part of
   * the systems no check reads. With it, a control whose checks all hold is "Can't be determined: evidence needed",
   * unless `configuration` says its main point is what they judge. Left out only when the checks speak to all of the
   * requirement in the connected accounts.
   */
  evidence?: string;
}

export interface Framework {
  info: FrameworkInfo;
  groups: string[];
  controls: ControlDef[];
}
