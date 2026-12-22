// What Add accounts says about each data source once the credential has been tried
// on the chosen accounts: one row per source, which accounts can't read it, and why.
// The reason is the platform's own answer. Without it a credential that was given and
// refused reads as one that is missing, and people add it again.

import type { PermissionProbe } from "./api.ts";

/** Why some of the accounts can't read a source: what it takes there, and what the platform answered. */
export interface ProbeReason {
  permission: string;
  /** The first of these accounts' answers; the others need the same. */
  message: string | null;
  accounts: string[];
}

export interface MergedProbe extends PermissionProbe {
  /** The accounts that can't read it, by name. */
  missing: string[];
  /** One per thing that is needed: accounts can be refused for different reasons. */
  reasons: ProbeReason[];
}

/** One row per data source, from each account's probes. `name` gives an account's name from its ID. */
export function mergeProbes(byAccount: Record<string, PermissionProbe[]>, name: (id: string) => string): MergedProbe[] {
  const out = new Map<string, MergedProbe>();
  for (const [id, list] of Object.entries(byAccount))
    for (const p of list) {
      let cur = out.get(p.source);
      if (!cur) out.set(p.source, (cur = { ...p, ok: true, missing: [], reasons: [] }));
      // Tested in any account, it is known: only what no account could test stays untested.
      if (!p.untested) cur.untested = undefined;
      if (p.ok || p.untested) continue;
      cur.missing.push(name(id));
      const same = cur.reasons.find((r) => r.permission === p.permission);
      if (same) same.accounts.push(name(id));
      else cur.reasons.push({ permission: p.permission, message: p.message?.trim() || null, accounts: [name(id)] });
    }
  return [...out.values()].map((p) => ({ ...p, ok: !p.missing.length && !p.untested }));
}
