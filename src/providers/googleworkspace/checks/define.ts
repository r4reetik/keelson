// How Google Workspace check modules are written: the same shape as the other
// providers' (see src/core/checks/define.ts), over a Workspace inventory.
//
// A finding's `zone` is the organizational unit a setting or user is in ("/" for
// the whole organization), or the group a setting is overridden for. Settings are
// judged where they take effect: once for the organization, and again for every
// organizational unit or group that sets them differently, so an exception made for
// one team is a finding of its own. Check IDs start with GW (G… alone is GitHub's,
// GC… Google Cloud's).

import { checksFor, type Report } from "../../../core/checks/define.ts";
import type { EngineOptions, Related, Severity } from "../../../core/types.ts";
import type { WorkspaceSourceKey } from "../sources.ts";
import { ROOT, type WorkspaceInventory, type WorkspaceSetting } from "../types.ts";

export interface WorkspaceContext {
  inv: WorkspaceInventory;
  opts: EngineOptions;
  d: typeof dash;
  related: Related;
}

export const defineChecks = checksFor<WorkspaceContext, WorkspaceSourceKey>();

const AC = "https://admin.google.com/ac";
export const dash = {
  users: `${AC}/users`,
  user: (id: string) => `${AC}/users/${encodeURIComponent(id)}`,
  roles: `${AC}/roles`,
  twoSv: `${AC}/security/2sv`,
  passwords: `${AC}/security/passwordmanagement`,
  lessSecureApps: `${AC}/security/lsa`,
  recovery: `${AC}/security/recovery`,
  security: `${AC}/security`,
  advancedProtection: `${AC}/security/advanced-protection`,
  apiControls: `${AC}/owl`,
  apps: `${AC}/owl/list?tab=apps`,
  groups: `${AC}/groups`,
  groupSettings: `${AC}/appsettings/33`,
  gmailSafety: `${AC}/apps/gmail/safety`,
  gmailAccess: `${AC}/apps/gmail/enduseraccess`,
  gmailRouting: `${AC}/apps/gmail/routing`,
  drive: `${AC}/appsettings/55656082996/sharing`,
  calendar: `${AC}/managedsettings/435070579839/sharing`,
  chat: `${AC}/managedsettings/865071571863`,
  marketplace: `${AC}/marketplace/settings`,
  rules: `${AC}/rules`,
};

/** What a setting is where it takes effect: for the organization ("/"), and for every unit or group that sets it differently. */
export interface Effective {
  target: string;
  group: boolean;
  value: Record<string, unknown>;
}

/**
 * Resolves one setting the way the Policy API's reducer does: for each target, the policy with the greatest
 * sortOrder wins. Targets that end up with the organization's own value are left out: they change nothing.
 */
export function effective(inv: WorkspaceInventory, type: string): Effective[] {
  const byTarget = new Map<string, WorkspaceSetting>();
  for (const s of inv.settings ?? []) {
    if (s.type !== type) continue;
    const key = `${s.group ? "g" : "o"}:${s.target}`;
    const prev = byTarget.get(key);
    if (!prev || s.sortOrder >= prev.sortOrder) byTarget.set(key, s);
  }
  const root = byTarget.get(`o:${ROOT}`);
  const same = (v: Record<string, unknown>) => !!root && JSON.stringify(v) === JSON.stringify(root.value);
  const out: Effective[] = root ? [{ target: ROOT, group: false, value: root.value }] : [];
  for (const [key, s] of byTarget) if (key !== `o:${ROOT}` && !same(s.value)) out.push({ target: s.target, group: s.group, value: s.value });
  return out;
}

/** Every policy of a setting that lists items rather than holding one value (rule.*), wherever it applies. */
export const listSetting = (inv: WorkspaceInventory, type: string): WorkspaceSetting[] => (inv.settings ?? []).filter((s) => s.type === type);

export interface Verdict {
  pass: boolean;
  detail?: string;
  severity?: Severity;
}

/**
 * Judges a setting where it takes effect and reports each place: the organization, then each unit or group that sets it
 * differently. A setting no policy mentions isn't judged: the Policy API returns Google's defaults as SYSTEM policies,
 * so silence means it doesn't apply to this edition.
 */
export function judgeSetting<Id extends string>(
  report: Report<Id>,
  id: Id,
  inv: WorkspaceInventory,
  type: string,
  resource: string,
  link: string,
  judge: (v: Record<string, unknown>) => Verdict | null,
): void {
  for (const e of effective(inv, type)) {
    const v = judge(e.value);
    if (!v) continue;
    report(id, {
      zone: e.target,
      resource: e.group ? `${resource} (group ${e.target})` : resource,
      pass: v.pass,
      severity: v.pass ? undefined : v.severity,
      detail: v.pass ? "" : `${v.detail ?? ""}${e.target === ROOT ? "" : e.group ? `, for members of ${e.target}` : `, in ${e.target}`}`.replace(/^, /, ""),
      link,
    });
  }
}

/** A Google duration ("43200s") in seconds; null when it isn't one. */
export const seconds = (v: unknown): number | null => {
  const m = /^(\d+(?:\.\d+)?)s$/.exec(String(v ?? ""));
  return m ? Number(m[1]) : null;
};

export const days = (from: number | null, now: number): number | null => (from == null ? null : Math.floor((now - from) / 86_400_000));
export const date = (t: number | null): string => (t ? new Date(t).toISOString().slice(0, 10) : "never");
export const list = (items: string[]) => `${items.slice(0, 3).join(", ")}${items.length > 3 ? ` and ${items.length - 3} more` : ""}`;
