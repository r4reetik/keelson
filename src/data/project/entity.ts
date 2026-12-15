// What an entity projector needs to read an entity the way the pages do: the entity's own scope over the
// accounts the writer gives the pass, the control store with each account's latest scan pinned to the one
// the pass was given, and a view's rows sorted back to the accounts they belong to. Shared by the entity
// projectors, so each reads the entity through the pages' own functions and none rewrites their rules.

import { scopeKey } from "../../shared/scope.ts";
import type { Account, Entity, Repo, Scope } from "../../store/repo.ts";
import type { DoneScan, ScanRepo } from "../../store/scans.ts";

/** Rows of a view by the account they belong to. */
export function byAccount<T extends { accountId: string }>(rows: readonly T[]): Map<string, T[]> {
  const out = new Map<string, T[]>();
  for (const r of rows) {
    const list = out.get(r.accountId);
    if (list) list.push(r);
    else out.set(r.accountId, [r]);
  }
  return out;
}

/** The entity's own scope (`e:<id>`) over the accounts the writer gives the pass. */
export function entityScope(entity: Entity, accounts: readonly Account[]): Scope {
  return {
    key: scopeKey.entity(entity.id),
    kind: "entity",
    label: entity.name,
    accounts: [...accounts],
    entity,
    provider: null,
    providers: [...new Set(accounts.map((a) => a.provider))],
  };
}

/**
 * The control store as the entity pass must see it: each account's latest scan is the one the writer gave the pass, the
 * scan its own tables were projected from, never one that finished since. Everything else is the store's own.
 */
export function withScans(repo: Repo, scans: ReadonlyMap<string, DoneScan>): Repo {
  const latest = (accountId: string): DoneScan | null => scans.get(accountId) ?? null;
  const view = Object.create(repo.scans, { latest: { value: latest }, latestSummary: { value: latest } }) as ScanRepo;
  return Object.create(repo, { scans: { value: view } }) as Repo;
}
