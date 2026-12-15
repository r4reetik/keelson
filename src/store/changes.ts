// What changed in the control store, for the data store's writer. The repositories
// emit a Change after their write commits, so no route can forget to say what it changed,
// and a write that rolls back says nothing. The data plane listens and passes each one to
// the writer, which brings its tables up to date without a rescan.

import { log } from "../log.ts";
import type { PublishedList } from "../shared/public-ranges.ts";

/** What changed in the control store, for the data store's writer. Emitted after the change commits. */
export type Change =
  /** A scan finished (done or failed), scans were pruned, or closed at startup. */
  | { kind: "scan"; accountId: string }
  /** Triage rows changed. */
  | { kind: "triage"; fingerprints: string[] }
  /** Any entity or account row: create, rename, alias, move, order, schedule, include in All accounts, alert settings, remove. */
  | { kind: "accounts" }
  /** Known addresses of these entities changed; null: an entry for every entity changed. */
  | { kind: "addresses"; entityIds: number[] | null }
  /**
   * The vendors' lists changed: their ranges, not only when they were read. Only the main process reads them, so the
   * writer is given them whole: it labels ranges with them as the pages do (AddressRepo.setPublished).
   */
  | { kind: "published"; lists: PublishedList[] }
  /** Check overrides. */
  | { kind: "checks" }
  /** slaDays, retentionDays, schedule, probes, baseUrl or updates. */
  | { kind: "settings" };

export class Changes {
  // An entry per subscription, so the same function subscribed twice is two subscriptions, each removed on its own.
  #listeners = new Set<{ fn: (c: Change) => void }>();

  /** Returns the unsubscribe function. */
  on(fn: (c: Change) => void): () => void {
    const entry = { fn };
    this.#listeners.add(entry);
    return () => {
      this.#listeners.delete(entry);
    };
  }

  /** A listener that throws is logged and doesn't stop the others. */
  emit(c: Change): void {
    for (const { fn } of [...this.#listeners]) {
      try {
        fn(c);
      } catch (e) {
        // The error's class only: a listener's message could hold what it was given.
        log.error(`A listener of control store changes failed (${e instanceof Error ? e.name : typeof e}).`);
      }
    }
  }
}
