// What the parity suites share: the app and the views a suite compares in, a page read to its last row, and the
// small comparisons every suite makes. test/data-parity.test.ts makes one full mock app per backend and hands it to
// every suite in its SUITES list; a suite registers its tests with the getters below, since the app is made in a
// `before` hook, after the tests are registered. Each suite lives in test/parity/<area>.ts and runs only through
// that runner, so every suite shares one seeded world per backend.

import type { QueryValue } from "../../src/shared/data/api.ts";
import { type DataApp, scoped } from "./data.ts";

/** A boolean as either backend gives it (1 and 0 on SQLite). */
export const truth = (v: QueryValue): boolean => v === true || v === 1;

/** Sorted, for comparing lists of keys as multisets. */
export const sorted = (list: string[]): string[] => [...list].sort();

/** Every row of a page the server pages, 200 at a time. */
export async function allPages<T>(app: DataApp, path: string, scope: string): Promise<T[]> {
  const out: T[] = [];
  for (let offset = 0; ; offset += 200) {
    const page = await app.json(scoped(`${path}?offset=${offset}&limit=200`, scope));
    out.push(...page.rows);
    if (!page.rows.length || out.length >= page.total) return out;
  }
}

/** The app of the backend being compared, and the views compared on it: every account, one entity, and one account. */
export interface ParityContext {
  app: () => DataApp;
  scopes: () => string[];
}

/** A suite of parity tests: registers them inside the runner's describe for one backend. */
export type ParitySuite = (ctx: ParityContext) => void;
