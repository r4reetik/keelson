// Known addresses: address ranges people name with tags, for every entity or for
// one (src/shared/known-addresses.ts). The list is small (a vendor's ranges, a
// bank's, an office's), so it is read whole and labelled in memory. Beside it,
// the lists vendors publish about themselves (src/core/public-ranges.ts reads
// them), which every book labels with and nothing stores in the database. Only the
// main process reads them: the SQL data's writer is given them (src/data/writer/control.ts),
// so a change of their ranges is a Change of its own. And the entity's own public
// addresses, from its accounts' latest scans (own-addresses.ts).

import { createHash } from "node:crypto";
import type { Store } from "./db.ts";
import type { Change } from "./changes.ts";
import { ownAddresses, ownAddressesVersion } from "./own-addresses.ts";
import { AddressBook, publishedEntries, type HeldAddress, type KnownAddressRow, type PublishedEntries } from "../shared/known-addresses.ts";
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

/** A set of lists' version and their entries, worked out once per array, whichever Repo is given it first. */
interface PublishedMemo {
  version: string;
  entries: PublishedEntries | null;
}
const PUBLISHED = new WeakMap<readonly PublishedList[], PublishedMemo>();

function memoOf(lists: readonly PublishedList[]): PublishedMemo {
  let m = PUBLISHED.get(lists);
  if (!m) {
    m = { version: lists.length ? createHash("sha256").update(JSON.stringify(lists)).digest("hex").slice(0, 32) : "", entries: null };
    PUBLISHED.set(lists, m);
  }
  return m;
}

/** The version of a set of the vendors' lists: a hash of their content, "" for none. The same array is hashed once. */
export const publishedVersionOf = (lists: readonly PublishedList[]): string => memoOf(lists).version;

/** Their entries, ready for every book: parsed once per array. */
function entriesOf(lists: readonly PublishedList[]): PublishedEntries {
  const m = memoOf(lists);
  m.entries ??= publishedEntries(lists as PublishedList[]);
  return m.entries;
}

/** An entity's book, with the own addresses it was made with and whether they are known to be current. */
interface KeptBook {
  book: AddressBook;
  own: string;
  current: boolean;
}

export class AddressRepo {
  readonly #s: Store;
  /**
   * The list changes rarely and is read for every page of findings, so it and its books are kept until it changes:
   * here, or by an entity's removal, which takes its entries with it (told by the count and the latest change).
   */
  #books = new Map<number | null, KeptBook>();
  #rows: KnownAddressRow[] | null = null;
  #version = "";
  readonly #emit: (c: Change) => void;
  /** The entities a running batch has changed entries of (null: an entry for every entity), told once it commits. */
  #batch: (number | null)[] | null = null;
  #published: readonly PublishedList[] = [];
  #status: PublicListStatus[] | null = null;

  constructor(store: Store, emit: (c: Change) => void = () => {}) {
    this.#s = store;
    this.#emit = emit;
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
   * entity's, and the public addresses its own accounts hold. With no entity, the entries for every entity alone.
   */
  book(entityId: number | null): AddressBook {
    const kept = this.#books.get(entityId);
    if (kept?.current) return kept.book;
    const held = this.ownAddresses(entityId);
    // Their names too, which a page shows: a renamed account is a new book.
    const own = JSON.stringify(held);
    if (kept && kept.own === own) {
      kept.current = true;
      return kept.book;
    }
    const book = new AddressBook(
      this.list().filter((r) => r.entityId === null || r.entityId === entityId),
      entriesOf(this.#published),
      held,
    );
    this.#books.set(entityId, { book, own, current: true });
    return book;
  }

  /** The public addresses the entity's accounts hold, as their latest scans saw them. */
  ownAddresses(entityId: number | null): HeldAddress[] {
    return entityId === null ? [] : ownAddresses(this.#s, entityId);
  }

  /** A hash that changes exactly when the labels the entity's own addresses give do: "" for none. */
  ownVersion(entityId: number): string {
    return ownAddressesVersion(this.ownAddresses(entityId));
  }

  /** A scan finished or went, or an account was added, renamed, moved or removed: each book checks its own addresses again before it is used. */
  accountsChanged(): void {
    for (const b of this.#books.values()) b.current = false;
  }

  #changed() {
    this.#rows = null;
    this.#books.clear();
  }

  /** Tells which entities' entries were written (null: an entry for every entity), or adds them to the running batch. */
  #touched(entityIds: (number | null)[]): void {
    if (!entityIds.length) return;
    if (this.#batch) this.#batch.push(...entityIds);
    else this.#emit({ kind: "addresses", entityIds: entityIdsOf(entityIds) });
  }

  /**
   * The vendors' lists as last read, and how each stands: every book labels with them from now on. Lists whose content
   * is the one already held (the same array, or the same ranges read again) change nothing and tell nothing; others are
   * told as a `published` change, for the SQL data's writer, which can't read them itself.
   */
  setPublished(lists: readonly PublishedList[], status: PublicListStatus[]): void {
    this.#status = status;
    if (lists === this.#published || publishedVersionOf(lists) === publishedVersionOf(this.#published)) return;
    this.#published = lists;
    this.#books.clear();
    this.#emit({ kind: "published", lists: [...lists] });
  }

  /** The vendors' lists as last read: empty before any has been, or where they aren't read. */
  publishedLists(): PublishedList[] {
    return [...this.#published];
  }

  /** A hash of the lists' content, "" before any: it changes exactly when their ranges do. */
  publishedVersion(): string {
    return publishedVersionOf(this.#published);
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
    this.#touched([e.entityId]);
    return id;
  }

  /** Changes one entry, its range and entity included. */
  update(id: number, e: NewKnownAddress, by: string | null): void {
    const old = this.#s.get<{ entity_id: number | null }>("SELECT entity_id FROM known_addresses WHERE id = ?", id);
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
    if (old) this.#touched([old.entity_id, e.entityId]);
  }

  remove(ids: number[]): void {
    const gone: (number | null)[] = [];
    this.#s.tx(() => {
      for (const id of ids) {
        const old = this.#s.get<{ entity_id: number | null }>("DELETE FROM known_addresses WHERE id = ? RETURNING entity_id", id);
        if (old) gone.push(old.entity_id);
      }
    });
    this.#changed();
    this.#touched(gone);
  }

  /** Runs several changes as one, so a failed import leaves the list as it was. Tells what changed once, when it commits. */
  batch<T>(fn: () => T): T {
    // A batch inside a batch is part of it.
    if (this.#batch) return this.#s.tx(fn);
    const touched: (number | null)[] = [];
    this.#batch = touched;
    try {
      const out = this.#s.tx(fn);
      this.#batch = null;
      this.#touched(touched);
      return out;
    } finally {
      this.#batch = null;
      this.#changed();
    }
  }
}

/** The entities a change of known addresses is for: null when any entry is for every entity. */
function entityIdsOf(ids: (number | null)[]): number[] | null {
  if (ids.includes(null)) return null;
  return [...new Set(ids as number[])].sort((a, b) => a - b);
}
