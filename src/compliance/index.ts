// Assesses a framework's controls against the latest scans in a view. A control
// takes every check its topics and single checks name, keeps those of the
// platforms in view, and reads their results (judge): what is open decides
// first, then what couldn't run, then whether the checks answer what the
// control asks. It's an indication from what Keelson reads, never an assessment, and
// nothing is recorded by hand. Statuses aren't stored: they follow the latest
// scans and current triage, like the score. Fixes, gaps and accounts are the same
// results turned around: which check to fix, which permission to grant, and
// which account to start with.

import { CHECK_BY_ID, providerOfCheck, SC_CLASSES } from "../providers/catalog.ts";
import { SEVERITY_WEIGHT, type Severity } from "../shared/severity.ts";
import {
  CONTROL_REASON_INFO,
  CONTROL_REASONS,
  CONTROL_STATUSES,
  FRAMEWORK_IDS,
  type ComplianceAccount,
  type ComplianceFix,
  type ComplianceGap,
  type ControlCheck,
  type ControlReason,
  type ControlResult,
  type FrameworkId,
  type StatusCounts,
  type TopicId,
} from "../shared/compliance.ts";
import type { Coverage, Finding } from "../shared/api.ts";
import type { ProviderId } from "../shared/providers.ts";
import { CIS_CONTROLS } from "./cis.ts";
import { HIPAA } from "./hipaa.ts";
import { ISO27001 } from "./iso27001.ts";
import { ISO42001 } from "./iso42001.ts";
import { NIST_CSF } from "./nist-csf.ts";
import { PCI_DSS } from "./pci-dss.ts";
import { SOC2 } from "./soc2.ts";
import { TOPICS } from "./topics.ts";
import type { ControlDef, Framework } from "./types.ts";

export type { Framework, ControlDef };
export { TOPICS };

export const FRAMEWORKS: Record<FrameworkId, Framework> = {
  iso27001: ISO27001,
  "pci-dss": PCI_DSS,
  soc2: SOC2,
  iso42001: ISO42001,
  "nist-csf": NIST_CSF,
  cis: CIS_CONTROLS,
  hipaa: HIPAA,
};

/** Every check a control names, directly or through its topics, in a stable order. */
export function checksOf(control: ControlDef): string[] {
  return [...new Set([...topicsOf(control).flatMap((t) => TOPICS[t].checks), ...(control.checks ?? [])])];
}

/** Every topic a control names, the ones it has to have answered first. */
export const topicsOf = (control: ControlDef): TopicId[] => [...(control.topics ?? []), ...(control.supporting ?? [])];

/** The controls of every framework that a check gives evidence for, e.g. { iso27001: ["8.5"], "pci-dss": ["8.4"] }. */
export function controlsOfCheck(checkId: string): Partial<Record<FrameworkId, string[]>> {
  const out: Partial<Record<FrameworkId, string[]>> = {};
  for (const [id, fw] of Object.entries(FRAMEWORKS) as [FrameworkId, Framework][]) {
    const hits = fw.controls.filter((c) => checksOf(c).includes(checkId)).map((c) => c.id);
    if (hits.length) out[id] = hits;
  }
  return out;
}

/** One scanned account in the view. */
export interface AssessAccount {
  id: string;
  name: string;
  provider: ProviderId;
  entity: string | null;
  /** Per-check counts of its latest scan. */
  stats: Record<string, { evaluated: number; failed: number }>;
  /** Its scan's coverage; checks named in a failed source's skippedChecks couldn't run. */
  coverage: Coverage[];
}

export interface AssessInput {
  accounts: AssessAccount[];
  /** Findings in view with current triage. */
  findings: Finding[];
  disabled: Set<string>;
}

const checkTitle = (id: string) => CHECK_BY_ID[id]?.title ?? SC_CLASSES[id.slice(3)]?.title ?? id;
const worse = (a: Severity | null, b: Severity | null) => (!a || (b && SEVERITY_WEIGHT[b] > SEVERITY_WEIGHT[a]) ? b : a);
const older = (a: string | null, b: string | null) => (!a || (b && b < a) ? b : a);
const serious = (s: Severity | null) => s === "critical" || s === "high";

/** Every mapped check's results in the accounts given, worked out once however many frameworks and controls name it. */
function results(input: AssessInput): (id: string) => ControlCheck | null {
  const providers = new Set(input.accounts.map((a) => a.provider));
  const skipped = new Set(input.accounts.flatMap((a) => a.coverage.filter((c) => !c.ok).flatMap((c) => c.skippedChecks ?? [])));
  const byCheck = Map.groupBy(input.findings, (f) => f.checkId);
  const made = new Map<string, ControlCheck | null>();
  const make = (id: string): ControlCheck | null => {
    const provider = providerOfCheck(id);
    if (!providers.has(provider)) return null;
    const def = CHECK_BY_ID[id];
    const found = byCheck.get(id) ?? [];
    const open = found.filter((f) => !f.settled);
    return {
      id,
      provider,
      spans: def?.spans ?? [],
      title: checkTitle(id),
      severity: def?.severity ?? found[0]?.severity ?? "medium",
      evaluated: input.accounts.reduce((n, a) => n + (a.stats[id]?.evaluated ?? 0), 0),
      open: open.length,
      worst: open.reduce<Severity | null>((w, f) => worse(w, f.severity), null),
      since: open.reduce<string | null>((s, f) => older(s, f.firstSeen), null),
      accepted: found.filter((f) => f.status === "accepted").length,
      skipped: skipped.has(id),
      disabled: input.disabled.has(id),
    };
  };
  return (id) => {
    if (!made.has(id)) made.set(id, make(id));
    return made.get(id)!;
  };
}

/** Whether one of these checks judged something in the accounts in view. */
const answered = (ids: string[], checks: ControlCheck[]) => checks.some((c) => (c.evaluated > 0 || c.open > 0) && ids.includes(c.id));
/** The topics a control asks about that nothing in the accounts in view answered. */
const unanswered = (def: ControlDef, checks: ControlCheck[]) => (def.topics ?? []).filter((t) => !answered(TOPICS[t].settles ?? TOPICS[t].checks, checks));

/** Why a control stands where it does. An open finding decides whatever else couldn't run; "met" needs every check that applies to have run. */
function judge(def: ControlDef, checks: ControlCheck[]): ControlReason {
  if (!checksOf(def).length) return "out_of_scope";
  const ran = checks.filter((c) => c.evaluated > 0 || c.open > 0);
  if (ran.some((c) => c.open)) return ran.some((c) => serious(c.worst)) ? "serious" : ran.every((c) => c.open) ? "none_hold" : "minor";
  if (checks.some((c) => c.skipped)) return "no_permission";
  if (checks.some((c) => c.disabled)) return "turned_off";
  if (!ran.length) return "nothing_to_check";
  if (checks.some((c) => c.accepted)) return "accepted";
  if (def.evidence && !def.configuration) return "needs_evidence";
  // "Met" is a claim about the requirement, so what it asks must have been answered: for each of its topics, and among
  // its own checks, one that settles it judged something. One beside the point (bot protection) proves nothing by holding.
  if (unanswered(def, checks).length || (def.settles && !answered(def.settles, checks))) return "partly_checked";
  return def.evidence ? "met_by_configuration" : "met";
}

function controlsWith(fw: Framework, result: (id: string) => ControlCheck | null): ControlResult[] {
  return fw.controls.map((def) => {
    const checks = checksOf(def)
      .map(result)
      .filter((c) => c !== null);
    const reason = judge(def, checks);
    const missing = reason === "partly_checked" ? unanswered(def, checks) : [];
    return {
      id: def.id,
      title: def.title,
      group: def.group,
      status: CONTROL_REASON_INFO[reason].status,
      reason,
      refs: def.refs ?? null,
      note: def.note ?? null,
      evidence: def.evidence ?? null,
      topics: topicsOf(def).map((t) => ({ id: t, label: TOPICS[t].label, about: TOPICS[t].about, unanswered: missing.includes(t) })),
      checks,
      open: checks.reduce((n, c) => n + c.open, 0),
      accepted: checks.reduce((n, c) => n + c.accepted, 0),
      worst: checks.reduce<Severity | null>((w, c) => worse(w, c.worst), null),
      since: checks.reduce<string | null>((s, c) => older(s, c.since), null),
    };
  });
}

const count = <K extends string>(keys: readonly K[], of: (c: ControlResult) => K, controls: ControlResult[]) => {
  const out = Object.fromEntries(keys.map((k) => [k, 0])) as Record<K, number>;
  for (const c of controls) out[of(c)]++;
  return out;
};
const statusCounts = (controls: ControlResult[]): StatusCounts => count(CONTROL_STATUSES, (c) => c.status, controls);

export interface Assessment {
  controls: ControlResult[];
  counts: StatusCounts;
  reasons: Record<ControlReason, number>;
}

export function assess(fw: Framework, input: AssessInput): Assessment {
  const controls = controlsWith(fw, results(input));
  return { controls, counts: statusCounts(controls), reasons: count(CONTROL_REASONS, (c) => c.reason, controls) };
}

/** How every framework stands in the view, for choosing one. */
export function standings(input: AssessInput): Record<FrameworkId, StatusCounts> {
  const result = results(input);
  return Object.fromEntries(FRAMEWORK_IDS.map((id) => [id, statusCounts(controlsWith(FRAMEWORKS[id], result))])) as Record<FrameworkId, StatusCounts>;
}

/**
 * The checks with open findings, the one that does most first: how many requirements it makes not compliant, then how
 * many it is the last thing in the way of, then its severity.
 */
export function fixesFor(controls: ControlResult[]): ComplianceFix[] {
  const fixes = new Map<string, ComplianceFix & { blocks: number }>();
  for (const c of controls) {
    const open = c.checks.filter((k) => k.open);
    for (const k of open) {
      const fix = fixes.get(k.id) ?? { check: k, controls: [], alone: [], blocks: 0 };
      fixes.set(k.id, fix);
      fix.controls.push(c.id);
      if (open.length === 1) fix.alone.push(c.id);
      if (serious(k.worst)) fix.blocks++;
    }
  }
  const weight = (f: ComplianceFix) => (f.check.worst ? SEVERITY_WEIGHT[f.check.worst] : 0);
  return [...fixes.values()]
    .sort(
      (a, b) =>
        b.blocks - a.blocks ||
        b.alone.length - a.alone.length ||
        weight(b) - weight(a) ||
        b.controls.length - a.controls.length ||
        a.check.id.localeCompare(b.check.id),
    )
    .map(({ blocks: _, ...fix }) => fix);
}

/** The sources that couldn't be read and leave requirements undecided, the one that settles most first. */
export function gapsFor(controls: ControlResult[], accounts: AssessAccount[]): ComplianceGap[] {
  const waiting = controls.filter((c) => c.reason === "no_permission");
  const gaps = new Map<string, ComplianceGap>();
  for (const a of accounts)
    for (const c of a.coverage) {
      if (c.ok || !c.skippedChecks?.length) continue;
      const blocked = new Set(c.skippedChecks);
      const hit = waiting.filter((w) => w.checks.some((k) => blocked.has(k.id))).map((w) => w.id);
      if (!hit.length) continue;
      const key = `${a.provider}:${c.key ?? c.label}`;
      const gap = gaps.get(key) ?? { key, label: c.label, provider: a.provider, permission: c.permission ?? null, accounts: [], controls: [] };
      gaps.set(key, gap);
      gap.accounts.push({ id: a.id, name: a.name });
      gap.controls = waiting.map((w) => w.id).filter((id) => gap.controls.includes(id) || hit.includes(id));
    }
  return [...gaps.values()].sort((a, b) => b.controls.length - a.controls.length || a.label.localeCompare(b.label));
}

/** How each account stands on its own, the one with most requirements not met first. */
export function accountsFor(fw: Framework, input: AssessInput): ComplianceAccount[] {
  const findings = Map.groupBy(input.findings, (f) => f.accountId);
  return input.accounts
    .map((a) => {
      const { controls, counts } = assess(fw, { accounts: [a], findings: findings.get(a.id) ?? [], disabled: input.disabled });
      const failing = controls.filter((c) => c.status === "not_compliant").map((c) => c.id);
      return { id: a.id, name: a.name, provider: a.provider, entity: a.entity, counts, failing };
    })
    .sort((a, b) => b.counts.not_compliant - a.counts.not_compliant || b.counts.partial - a.counts.partial || a.name.localeCompare(b.name));
}
