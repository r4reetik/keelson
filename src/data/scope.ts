// What a query may read: the view a request resolved, turned into the closure of
// entities whose physical tables the query opens, with every account each holds, the
// scope's own accounts and whether the view narrows the closure. Account IDs are checked
// here because the SQLite views write them into trusted SQL, and the placement check
// refuses a query while a move or a removal that touches its closure is being applied.

import { createHash } from "node:crypto";
import { MSG } from "../shared/data/messages.ts";
import type { Account, Entity, Scope } from "../store/repo.ts";
import type { PlacementRow } from "./child/ipc.ts";
import { DataUnavailable } from "./errors.ts";
import type { QueryScope } from "./types.ts";

/** Every provider's account IDs match this today; anything else can't be written into a view's SQL (src/data/sqlite/views.ts). */
export const ACCOUNT_ID = /^[A-Za-z0-9_.:@/-]{1,128}$/;

/** The SQLite store queries at most this many entities at once. */
export const SQLITE_CLOSURE_LIMIT = 500;

/**
 * A closure that holds an account ID outside ACCOUNT_ID: 503 code `data`, MSG.unreadable. The log names the account by
 * its position in the closure (1-based, entities in order, then their accounts), never by its ID.
 */
export class UnreadableScope extends DataUnavailable {
  readonly position: number;
  constructor(position: number) {
    super(MSG.unreadable);
    this.position = position;
  }
}

const byNumber = (a: number, b: number): number => a - b;
const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/**
 * The closure without the checks: the entities of the scope's accounts plus the entity of an `e:` key, each with every
 * account the control store says it holds, all sorted; the scope's accounts, sorted; and whether the scope has fewer
 * accounts than its closure. Entities come only from what the scope resolved for its user, so nothing outside the view
 * can enter; the control store's list only says which accounts those entities hold.
 */
export function closureOf(resolved: Scope, accounts: readonly Account[]): Omit<QueryScope, "signature"> {
  const own = [...new Set(resolved.accounts.map((a) => a.id))].sort(byText);
  const ids = new Set(resolved.accounts.map((a) => a.entityId));
  if (resolved.kind === "entity" && resolved.entity) ids.add(resolved.entity.id);
  const entities = [...ids].sort(byNumber).map((entityId) => ({
    entityId,
    accounts: [...new Set(accounts.filter((a) => a.entityId === entityId).map((a) => a.id))].sort(byText),
  }));
  const held = new Set(entities.flatMap((e) => e.accounts));
  for (const id of own) held.add(id);
  return { key: resolved.key, entities, accounts: own, narrowed: own.length < held.size };
}

/**
 * The QueryScope a query runs with, from the control store's full lists (repo.entities.list(),
 * repo.accounts.list()). Throws UnreadableScope when an account of the closure has an ID the SQLite views couldn't
 * write. `entities` keeps an entity that has gone since the scope was resolved out of the closure.
 */
export function queryScope(resolved: Scope, entities: readonly Entity[], accounts: readonly Account[]): QueryScope {
  const closure = closureOf(resolved, accounts);
  const known = new Set(entities.map((e) => e.id));
  // An entity removed between resolving the scope and now has nothing left to read.
  const kept = closure.entities.filter((e) => known.has(e.entityId));
  const flat = [...kept.flatMap((e) => e.accounts), ...closure.accounts.filter((id) => !kept.some((e) => e.accounts.includes(id)))];
  const bad = flat.findIndex((id) => !ACCOUNT_ID.test(id));
  if (bad >= 0) throw new UnreadableScope(bad + 1);
  const scope = { key: closure.key, entities: kept, accounts: closure.accounts, narrowed: closure.narrowed };
  const signature = createHash("sha256")
    .update(JSON.stringify([scope.entities, scope.accounts, scope.narrowed]))
    .digest("hex");
  return { ...scope, signature };
}

/**
 * Whether a query over this closure must wait for a move or a removal to be applied. True when any account whose
 * placement in the data store differs from the control store (moved, or removed), or whose move is under way
 * (`movingFrom`), has its stored, old or new entity in the closure. Accounts the data store hasn't placed yet aren't
 * refused: they have no rows, and count as behind.
 */
export function isMoving(scope: Pick<QueryScope, "entities">, placement: Iterable<PlacementRow>, accounts: readonly Account[]): boolean {
  const closure = new Set(scope.entities.map((e) => e.entityId));
  if (!closure.size) return false;
  const now = new Map(accounts.map((a) => [a.id, a.entityId]));
  for (const row of placement) {
    const current = now.get(row.accountId);
    if (current === row.entityId && row.movingFrom === null) continue;
    if (closure.has(row.entityId)) return true;
    if (row.movingFrom !== null && closure.has(row.movingFrom)) return true;
    if (current !== undefined && closure.has(current)) return true;
  }
  return false;
}
