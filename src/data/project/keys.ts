// The keys the projectors give rows that have no key of their own: a thing's parts joined, a later duplicate
// numbered, so each stays unique in its account. The resources table's key is made here once, and every
// table that names a resource row (in this module's projectors or a later one's) finds it with the same
// rule, so a join on resource_key always lands on the row the resources table wrote.

import type { ResourceRow } from "../../shared/api.ts";

/** Keys made from a thing's parts, a later duplicate numbered "#2", "#3", so each stays unique in the account. */
export class KeyMaker {
  readonly #issued = new Set<string>();
  readonly #next = new Map<string, number>();
  key(base: string): string {
    if (!this.#issued.has(base)) {
      this.#issued.add(base);
      return base;
    }
    for (let n = this.#next.get(base) ?? 2; ; n++) {
      const key = `${base}#${n}`;
      if (this.#issued.has(key)) continue;
      this.#issued.add(key);
      this.#next.set(base, n + 1);
      return key;
    }
  }
}

/** The parts of a resource row its key is made of: its location, kind and ID. */
export type ResourceKeyParts = Pick<ResourceRow, "region" | "kind" | "id">;

/** A resource row's key before a duplicate is numbered: `<location>|<kind>|<id>`. */
export const resourceKeyBase = (row: ResourceKeyParts): string => `${row.region}|${row.kind}|${row.id}`;

/** Every row's resource_key, in the rows' order, exactly as the resources table writes it: a later duplicate numbered by KeyMaker. */
export function resourceKeys(rows: readonly ResourceKeyParts[]): string[] {
  const keys = new KeyMaker();
  return rows.map((r) => keys.key(resourceKeyBase(r)));
}

/** Finds a resource row's key by what another table knows of it. */
export interface ResourceKeyFinder {
  /**
   * The key of the row at `location` of `kind` with `id`; without a kind, of the one row at `location` with `id`. Null
   * when there is none, or when more than one row answers (two rows of one ID in one place): never a guess.
   */
  find(location: string, id: string, kind?: string): string | null;
}

/** A finder over one account's resource rows, with the keys resourceKeys gives them. */
export function resourceKeyFinder(rows: readonly ResourceKeyParts[]): ResourceKeyFinder {
  const keys = resourceKeys(rows);
  // undefined: not seen; null: seen more than once.
  const byKind = new Map<string, string | null>();
  const byId = new Map<string, string | null>();
  const note = (map: Map<string, string | null>, at: string, key: string) => map.set(at, map.has(at) ? null : key);
  rows.forEach((r, i) => {
    note(byKind, JSON.stringify([r.region, r.kind, r.id]), keys[i]);
    note(byId, JSON.stringify([r.region, r.id]), keys[i]);
  });
  return {
    find(location, id, kind) {
      const found = kind === undefined ? byId.get(JSON.stringify([location, id])) : byKind.get(JSON.stringify([location, kind, id]));
      return found ?? null;
    },
  };
}
