// Known addresses: address ranges people name with tags, for every entity or for
// one (src/shared/known-addresses.ts). The list is small (a vendor's ranges, a
// bank's, an office's), so it is read whole and labelled in memory. Beside it,
// the lists vendors publish about themselves (src/core/public-ranges.ts reads
// them), which every book labels with and nothing stores in the database.

import type { Store } from "./db.ts";
import { AddressBook, publishedEntries, type KnownAddressRow, type PublishedEntries } from "../shared/known-addresses.ts";
import { listStatus, PUBLIC_LISTS, type PublicListId, type PublicListStatus, type PublishedList } from "../shared/public-ranges.ts";

interface AddressRecord {
  id: number;
  cidr: string;
  entity_id: number | null;
  tags: string;
  note: string | null;
  updated_at: string;
  updated_by: string | null;
}

/** An entry to store: its range canonical, its tags clean (the route checks both). */
export interface NewKnownAddress {
  cidr: string;
  entityId: number | null;
  tags: string[];
  note: string | null;
}

const toRow = (r: AddressRecord): KnownAddressRow => {
  let tags: string[] = [];
  try {
    const parsed = JSON.parse(r.tags) as unknown;
    if (Array.isArray(parsed)) tags = parsed.filter((t): t is string => typeof t === "string");
  } catch {
    // A row this version can't read labels nothing, rather than failing the page.
  }
  return { id: r.id, cidr: r.cidr, tags, note: r.note, entityId: r.entity_id, updatedAt: r.updated_at, updatedBy: r.updated_by };
};

export class AddressRepo {
  readonly #s: Store;
  /**
   * The list changes rarely and is read for every page of findings, so it and its books are kept until it changes:
   * here, or by an entity's removal, which takes its entries with it (told by the count and the latest change).
   */
  #books = new Map<number | null, AddressBook>();
  #rows: KnownAddressRow[] | null = null;
  #version = "";
  #published: PublishedList[] = [];
  #publishedEntries: PublishedEntries = [];
  #status: PublicListStatus[] | null = null;

  constructor(store: Store) {
    this.#s = store;
  }

  /** Every entry, for every entity and each entity's own. */
  list(): KnownAddressRow[] {
    const v = this.#s.get<{ v: string }>("SELECT COUNT(*) || '|' || IFNULL(MAX(id), 0) || '|' || IFNULL(MAX(updated_at), '') AS v FROM known_addresses")!.v;
    if (v !== this.#version) {
      this.#version = v;
      this.#changed();
    }
    this.#rows ??= this.#s.all<AddressRecord>("SELECT * FROM known_addresses ORDER BY cidr").map(toRow);
    return this.#rows;
  }

  get(id: number): KnownAddressRow | null {
    return this.list().find((r) => r.id === id) ?? null;
  }

  /** The entry for this range and entity (null: every entity). */
  find(cidr: string, entityId: number | null): KnownAddressRow | null {
    return this.list().find((r) => r.cidr === cidr && r.entityId === entityId) ?? null;
  }

  count(): number {
    return this.list().length;
  }

  /** The tags in use, in the spelling used, for suggestions. */
  tags(): string[] {
    const seen = new Map<string, string>();
    for (const r of this.list()) for (const t of r.tags) if (!seen.has(t.toLowerCase())) seen.set(t.toLowerCase(), t);
    return [...seen.values()].sort((a, b) => a.localeCompare(b, undefined, { sensitivity: "base" }));
  }

  /**
   * The book an entity's evaluations are labelled with: the entries for every entity and its own, never another
   * entity's. With no entity, the entries for every entity alone.
   */
  book(entityId: number | null): AddressBook {
    let b = this.#books.get(entityId);
    if (!b) {
      b = new AddressBook(
        this.list().filter((r) => r.entityId === null || r.entityId === entityId),
        this.#publishedEntries,
      );
      this.#books.set(entityId, b);
    }
    return b;
  }

  #changed() {
    this.#rows = null;
    this.#books.clear();
  }

  /** The vendors' lists as last read, and how each stands: every book labels with them from now on. */
  setPublished(lists: PublishedList[], status: PublicListStatus[]): void {
    this.#status = status;
    // The same lists again (only a date or an error changed): the books stay as they are.
    if (lists === this.#published) return;
    this.#published = lists;
    this.#publishedEntries = publishedEntries(lists);
    this.#books.clear();
  }

  /** How each vendor's list stands; before any has been read, every one as never read. */
  publishedStatus(): PublicListStatus[] {
    // A list nobody has read yet: before the first download, or where Keelson doesn't read them (tests).
    return this.#status ?? PUBLIC_LISTS.map((l) => listStatus(l.id, { count: 0, updatedAt: null, error: null }));
  }

  /** One vendor's list as last read: empty before it has been. */
  publishedRanges(id: PublicListId): string[] {
    return this.#published.find((l) => l.id === id)?.ranges ?? [];
  }

  /** Adds an entry, or replaces the tags and note of the one for the same range and entity. Returns its ID. */
  put(e: NewKnownAddress, by: string | null): number {
    const now = new Date().toISOString();
    const existing = this.find(e.cidr, e.entityId);
    if (existing)
      this.#s.run(
        "UPDATE known_addresses SET tags = ?, note = ?, updated_at = ?, updated_by = ? WHERE id = ?",
        JSON.stringify(e.tags),
        e.note,
        now,
        by,
        existing.id,
      );
    const id = existing
      ? existing.id
      : Number(
          this.#s.run(
            "INSERT INTO known_addresses (cidr, entity_id, tags, note, created_at, updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?, ?)",
            e.cidr,
            e.entityId,
            JSON.stringify(e.tags),
            e.note,
            now,
            now,
            by,
          ).lastInsertRowid,
        );
    this.#changed();
    return id;
  }

  /** Changes one entry, its range and entity included. */
  update(id: number, e: NewKnownAddress, by: string | null): void {
    this.#s.run(
      "UPDATE known_addresses SET cidr = ?, entity_id = ?, tags = ?, note = ?, updated_at = ?, updated_by = ? WHERE id = ?",
      e.cidr,
      e.entityId,
      JSON.stringify(e.tags),
      e.note,
      new Date().toISOString(),
      by,
      id,
    );
    this.#changed();
  }

  remove(ids: number[]): void {
    this.#s.tx(() => {
      for (const id of ids) this.#s.run("DELETE FROM known_addresses WHERE id = ?", id);
    });
    this.#changed();
  }

  /** Runs several changes as one, so a failed import leaves the list as it was. */
  batch<T>(fn: () => T): T {
    try {
      return this.#s.tx(fn);
    } finally {
      this.#changed();
    }
  }
}
