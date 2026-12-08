// Who last changed a finding's resource, joined onto findings when they are read:
// the account's latest scan looked it up in the platform's activity log
// (src/providers/aws/changes.ts) and kept the answer in its snapshot, keyed by the
// findings it answers. Nothing is asked of anyone here, and the answer is the
// finding's own account's: it never crosses accounts, so never entities.

import { changeKey, personOf, type ChangesView, type LastChange } from "../shared/changes.ts";
import type { Finding, ScanSnapshot } from "../shared/api.ts";
import type { Account, Repo } from "../store/repo.ts";

type Index = Map<string, LastChange>;

const KEPT = 32;
const kept = new WeakMap<Repo, Map<number, Index>>();

/** A scan's answers by the findings they answer. */
export function changeIndex(view: ChangesView | undefined): Index {
  const out: Index = new Map();
  for (const r of view?.resources ?? []) {
    const { for: keys, ...rest } = r;
    const change: LastChange = { ...rest, days: view!.days, log: view!.log ?? "the platform's activity log", person: r.last ? personOf(r.last) : null };
    for (const k of keys) out.set(k, change);
  }
  return out;
}

/**
 * The join for one account's findings in its latest scan: null when the scan has no answers. `scan` is the latest scan
 * when the caller has it; otherwise it is read (and kept) by its ID.
 */
export function changesFor(
  repo: Repo,
  account: Pick<Account, "id">,
  scan?: { id: number | bigint; snap: Partial<ScanSnapshot> } | null,
): ((f: Pick<Finding, "zone" | "resource">) => LastChange | undefined) | null {
  const id = scan ? Number(scan.id) : Number(repo.scans.latestSummary(account.id)?.id ?? 0);
  if (!id) return null;
  let cache = kept.get(repo);
  if (!cache) kept.set(repo, (cache = new Map()));
  let idx = cache.get(id);
  if (!idx) {
    idx = changeIndex((scan?.snap ?? repo.scans.latest(account.id)?.snap)?.changes);
    cache.set(id, idx);
    while (cache.size > KEPT) cache.delete(cache.keys().next().value!);
  }
  if (!idx.size) return null;
  const index = idx;
  return (f) => index.get(changeKey(f.zone, f.resource));
}

/** A finding with who last changed its resource, when the scan has an answer for it. */
export function withLastChange<F extends Pick<Finding, "zone" | "resource">>(
  f: F,
  join: ((f: Pick<Finding, "zone" | "resource">) => LastChange | undefined) | null,
): F & { lastChange?: LastChange } {
  const lastChange = join?.(f);
  return lastChange ? { ...f, lastChange } : f;
}
