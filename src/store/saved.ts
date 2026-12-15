// Saved SQL queries and dashboards: their definitions only, never results and
// never a scope, since each run uses the viewer's own access. Every read and write of
// the saved_queries and dashboards tables (migration 12) goes through here, and so do
// the rules of who sees and who changes an item, so no route can word them
// differently. Saved items aren't in the SQL data store, so they never emit a Change.

import type { Store } from "./db.ts";
import type { SessionUser } from "../shared/api.ts";
import type { ParamDef, Visibility } from "../shared/data/api.ts";
import type { DashboardDefinition } from "../shared/data/dashboard.ts";
import { NAMES, type CatalogNames } from "../shared/data/catalog.ts";
import { allowed } from "../shared/roles.ts";

/** How long a deleted item can be restored before a write purges it. */
export const KEEP_DELETED_DAYS = 30;
const DAY_MS = 86_400_000;

/** What a saved query holds besides its title and description. */
export interface QueryBody {
  sql: string;
  params: ParamDef[];
}

/** A row of either table, read. `body` is the query's SQL and parameters, or the dashboard's definition. */
export interface SavedItem<B> {
  id: number;
  ownerId: number | null;
  title: string;
  description: string;
  body: B;
  visibility: Visibility;
  entityId: number | null;
  /** The definition before the last save, for Undo; null when there is none (or it can't be read). */
  previous: { title: string; description: string; body: B } | null;
  createdAt: string;
  updatedAt: string;
  updatedBy: string | null;
  deletedAt: string | null;
}
export type SavedQuery = SavedItem<QueryBody>;
/**
 * What a list shows of an item: everything but its body and the version before it. A body can be 100,000 characters of
 * SQL or a 256 KB dashboard, and a list of hundreds of them must not read or parse every one on every request.
 */
export type SavedItemHead = Omit<SavedItem<unknown>, "body" | "previous"> & {
  /** A version before the last save is kept, for Undo. */
  hasPrevious: boolean;
};
export type SavedDashboard = SavedItem<DashboardDefinition>;

/** A definition to store: what a save writes and Undo puts back. */
export interface ItemDraft<B> {
  title: string;
  description: string;
  body: B;
}

/** Whether a user may change an item they see: "role" when only the share permission is missing. */
export type ChangeRight = "yes" | "role";

interface Row {
  id: number;
  owner_id: number | null;
  title: string;
  description: string;
  visibility: Visibility;
  entity_id: number | null;
  previous: string | null;
  created_at: string;
  updated_at: string;
  updated_by: string | null;
  deleted_at: string | null;
  // saved_queries
  sql?: string;
  params?: string;
  // dashboards
  definition?: string;
}

/** How one table stores an item's body. */
interface BodyColumns<B> {
  /** The body's columns, in the order `write` gives their values. */
  columns: readonly string[];
  read(row: Row): B;
  write(body: B): string[];
  /** A body as kept in `previous`, or null when it can't be read. */
  fromJson(value: unknown): B | null;
}

const parse = (json: string | null | undefined): unknown => {
  if (json == null) return null;
  try {
    return JSON.parse(json) as unknown;
  } catch {
    // A row this version can't read reads as empty rather than failing the page.
    return null;
  }
};

const QUERY: BodyColumns<QueryBody> = {
  columns: ["sql", "params"],
  read: (row) => {
    const params = parse(row.params);
    return { sql: row.sql ?? "", params: Array.isArray(params) ? (params as ParamDef[]) : [] };
  },
  write: (body) => [body.sql, JSON.stringify(body.params)],
  fromJson: (value) => {
    const v = value as Partial<QueryBody> | null;
    return v && typeof v.sql === "string" ? { sql: v.sql, params: Array.isArray(v.params) ? v.params : [] } : null;
  },
};

const EMPTY_DEFINITION: DashboardDefinition = { format: 1, params: [], widgets: [] };
// Where its SQL came from stays with it: dropped, a copy of an entity's dashboard would read every entity in view.
const asDefinition = (value: unknown): DashboardDefinition | null => {
  const v = value as Partial<DashboardDefinition> | null;
  if (!v || typeof v !== "object" || !Array.isArray(v.widgets)) return null;
  const from = v.sqlFrom;
  return {
    format: 1,
    params: Array.isArray(v.params) ? v.params : [],
    widgets: v.widgets,
    ...(from && typeof from === "object" ? { sqlFrom: { entityId: typeof from.entityId === "number" ? from.entityId : null } } : {}),
  };
};
const DASHBOARD: BodyColumns<DashboardDefinition> = {
  columns: ["definition"],
  read: (row) => asDefinition(parse(row.definition)) ?? EMPTY_DEFINITION,
  write: (body) => [JSON.stringify(body)],
  fromJson: asDefinition,
};

/**
 * How many saved queries, and how many dashboards, one owner keeps. Far more than anyone uses, and a bound on what one
 * user can make every list (and the search palette, which asks for both on every open) read.
 */
export const MAX_ITEMS_PER_OWNER = 500;

/** Whether a user may see an entity, as src/server/access.ts's reaches() says (the store doesn't import the server). */
const reachesEntity = (user: { entities: number[] | null }, entityId: number): boolean => !user.entities || user.entities.includes(entityId);

/** One table's reads and writes. */
export class SavedItems<B> {
  readonly #s: Store;
  readonly #table: "saved_queries" | "dashboards";
  readonly #body: BodyColumns<B>;

  constructor(store: Store, table: "saved_queries" | "dashboards", body: BodyColumns<B>) {
    this.#s = store;
    this.#table = table;
    this.#body = body;
  }

  #item(r: Row): SavedItem<B> {
    const prev = parse(r.previous) as { title?: unknown; description?: unknown; body?: unknown } | null;
    const prevBody = prev && typeof prev === "object" ? this.#body.fromJson(prev.body) : null;
    return {
      id: r.id,
      ownerId: r.owner_id,
      title: r.title,
      description: r.description,
      body: this.#body.read(r),
      visibility: r.visibility,
      entityId: r.entity_id,
      previous:
        prev && prevBody !== null && typeof prev.title === "string"
          ? { title: prev.title, description: typeof prev.description === "string" ? prev.description : "", body: prevBody }
          : null,
      createdAt: r.created_at,
      updatedAt: r.updated_at,
      updatedBy: r.updated_by,
      deletedAt: r.deleted_at,
    };
  }

  /** An item by ID; a deleted one only with `deleted`. */
  get(id: number, o: { deleted?: boolean } = {}): SavedItem<B> | null {
    const r = this.#s.get<Row>(`SELECT * FROM ${this.#table} WHERE id = ?${o.deleted ? "" : " AND deleted_at IS NULL"}`, id);
    return r ? this.#item(r) : null;
  }

  /**
   * The rows a user sees, newest first: SavedRepo.visible's rule, said in SQL so a list reads only those rows and never
   * parses other people's private items.
   */
  #visibleRows<R>(columns: string, user: { id: number; entities: number[] | null }): R[] {
    const entity = user.entities === null ? "entity_id IS NOT NULL" : "entity_id IN (SELECT value FROM json_each(?))";
    const params: (number | string)[] = [user.id];
    if (user.entities !== null) params.push(JSON.stringify(user.entities));
    return this.#s.all<R>(
      `SELECT ${columns} FROM ${this.#table}
       WHERE deleted_at IS NULL
         AND ((visibility = 'private' AND owner_id = ?)
           OR (visibility = 'entity' AND ${entity})
           OR (visibility = 'instance' AND ${user.entities === null ? "1" : "0"}))
       ORDER BY updated_at DESC, id DESC`,
      ...params,
    );
  }

  /** The items a user sees, newest first, bodies and all. */
  list(user: { id: number; entities: number[] | null }): SavedItem<B>[] {
    return this.#visibleRows<Row>("*", user).map((r) => this.#item(r));
  }

  /** The items a user sees, newest first, without reading a body or the version before it: what a list shows. */
  heads(user: { id: number; entities: number[] | null }): SavedItemHead[] {
    return this.#visibleRows<Row & { has_previous: number }>(
      "id, owner_id, title, description, visibility, entity_id, created_at, updated_at, updated_by, deleted_at, " +
        "(previous IS NOT NULL AND json_valid(previous)) AS has_previous",
      user,
    ).map((r) => ({
      id: r.id,
      ownerId: r.owner_id,
      title: r.title,
      description: r.description,
      visibility: r.visibility,
      entityId: r.entity_id,
      createdAt: r.created_at,
      updatedAt: r.updated_at,
      updatedBy: r.updated_by,
      deletedAt: r.deleted_at,
      hasPrevious: Boolean(r.has_previous),
    }));
  }

  /** Whether an owner (null: the items without one, as without sign-in) holds as many items as one may keep. */
  #full(ownerId: number | null): boolean {
    const n = this.#s.get<{ n: number }>(
      `SELECT COUNT(*) AS n FROM ${this.#table} WHERE deleted_at IS NULL AND ${ownerId === null ? "owner_id IS NULL" : "owner_id = ?"}`,
      ...(ownerId === null ? [] : [ownerId]),
    )!.n;
    return n >= MAX_ITEMS_PER_OWNER;
  }

  /** Purges what was deleted more than 30 days ago; run by every write. */
  #purge(now: number): void {
    this.#s.run(`DELETE FROM ${this.#table} WHERE deleted_at IS NOT NULL AND deleted_at < ?`, new Date(now - KEEP_DELETED_DAYS * DAY_MS).toISOString());
  }

  /** A new version stamp: never the same as the one before, so a change made in the same millisecond still answers 409. */
  static #stamp(after: string | null): string {
    const before = after ? Date.parse(after) : Number.NaN;
    return new Date(Number.isNaN(before) ? Date.now() : Math.max(Date.now(), before + 1)).toISOString();
  }

  /** A new item; "full" when its owner already keeps MAX_ITEMS_PER_OWNER of this kind. */
  create(o: ItemDraft<B> & { ownerId: number | null; visibility: Visibility; entityId: number | null; by: string | null }): SavedItem<B> | "full" {
    return this.#s.tx(() => {
      const now = Date.now();
      this.#purge(now);
      if (this.#full(o.ownerId)) return "full";
      const at = new Date(now).toISOString();
      const cols = this.#body.columns;
      const r = this.#s.get<{ id: number }>(
        `INSERT INTO ${this.#table} (owner_id, title, description, ${cols.join(", ")}, visibility, entity_id, created_at, updated_at, updated_by)
         VALUES (?, ?, ?, ${cols.map(() => "?").join(", ")}, ?, ?, ?, ?, ?) RETURNING id`,
        o.ownerId,
        o.title,
        o.description,
        ...this.#body.write(o.body),
        o.visibility,
        o.entityId,
        at,
        at,
        o.by,
      )!;
      return this.get(r.id)!;
    });
  }

  #write(id: number, draft: ItemDraft<B>, previous: ItemDraft<B>, after: string, by: string | null): SavedItem<B> {
    const sets = ["title = ?", "description = ?", ...this.#body.columns.map((c) => `${c} = ?`), "previous = ?", "updated_at = ?", "updated_by = ?"];
    this.#s.run(
      `UPDATE ${this.#table} SET ${sets.join(", ")} WHERE id = ?`,
      draft.title,
      draft.description,
      ...this.#body.write(draft.body),
      JSON.stringify({ title: previous.title, description: previous.description, body: previous.body }),
      SavedItems.#stamp(after),
      by,
      id,
    );
    return this.get(id)!;
  }

  /** Saves a new definition, keeping the current one for Undo. "conflict" when `expected` isn't the item's version. */
  update(id: number, draft: ItemDraft<B>, expected: string, by: string | null): SavedItem<B> | "conflict" | null {
    return this.#s.tx(() => {
      this.#purge(Date.now());
      const cur = this.get(id);
      if (!cur) return null;
      if (cur.updatedAt !== expected) return "conflict";
      return this.#write(id, draft, { title: cur.title, description: cur.description, body: cur.body }, cur.updatedAt, by);
    });
  }

  /** Puts back the version before the last save; the current one becomes the version Undo puts back next. */
  undo(id: number, expected: string, by: string | null): SavedItem<B> | "conflict" | "nothing" | null {
    return this.#s.tx(() => {
      this.#purge(Date.now());
      const cur = this.get(id);
      if (!cur) return null;
      if (cur.updatedAt !== expected) return "conflict";
      if (!cur.previous) return "nothing";
      return this.#write(id, cur.previous, { title: cur.title, description: cur.description, body: cur.body }, cur.updatedAt, by);
    });
  }

  /** Deletes for everyone at once; restore() brings it back for 30 days. */
  remove(id: number): boolean {
    return this.#s.tx(() => {
      const now = Date.now();
      this.#purge(now);
      return Number(this.#s.run(`UPDATE ${this.#table} SET deleted_at = ? WHERE id = ? AND deleted_at IS NULL`, new Date(now).toISOString(), id).changes) > 0;
    });
  }

  /** A deleted item back, while it is kept; "full" when its owner already keeps as many as one may. */
  restore(id: number): SavedItem<B> | "full" | null {
    return this.#s.tx(() => {
      this.#purge(Date.now());
      const r = this.#s.get<{ owner_id: number | null }>(`SELECT owner_id FROM ${this.#table} WHERE id = ? AND deleted_at IS NOT NULL`, id);
      if (r && this.#full(r.owner_id)) return "full";
      this.#s.run(`UPDATE ${this.#table} SET deleted_at = NULL WHERE id = ?`, id);
      return this.get(id);
    });
  }

  /**
   * Who the item is for, and who owns it. Not a change of its definition, so its version stamp stays. The version Undo
   * would put back is dropped whenever who the item is for or who owns it changes: it was saved for the audience before,
   * and a draft saved while the item was private must never reach the people it is shared with, admins included.
   * "full" when it would go to an owner who already keeps MAX_ITEMS_PER_OWNER of this kind: an item without an owner
   * made private is the changer's, and counts as theirs like one they made.
   *
   * `body` says, from the item as it is in this transaction, the body it keeps with its new audience, or null to keep its
   * own (a dashboard keeps the entity its SQL may only read: resharedDefinition). A new body is a new version, so a save
   * made from the one before answers 409 rather than putting back what the sharing took away, and Undo has nothing
   * to put back.
   */
  share(
    id: number,
    o: { visibility: Visibility; entityId: number | null; ownerId: number | null; body?: (cur: SavedItem<B>) => B | null },
    by: string | null = null,
  ): SavedItem<B> | "full" | null {
    return this.#s.tx(() => {
      this.#purge(Date.now());
      const cur = this.#s.get<{ owner_id: number | null }>(`SELECT owner_id FROM ${this.#table} WHERE id = ? AND deleted_at IS NULL`, id);
      if (cur && o.ownerId !== null && cur.owner_id !== o.ownerId && this.#full(o.ownerId)) return "full";
      const item = cur && o.body ? this.get(id) : null;
      const body = item && o.body ? o.body(item) : null;
      if (item && body !== null) {
        const cols = this.#body.columns;
        this.#s.run(
          `UPDATE ${this.#table} SET ${cols.map((c) => `${c} = ?`).join(", ")}, previous = NULL, updated_at = ?, updated_by = ? WHERE id = ?`,
          ...this.#body.write(body),
          SavedItems.#stamp(item.updatedAt),
          by,
          id,
        );
      }
      this.#s.run(
        `UPDATE ${this.#table}
         SET previous = CASE WHEN visibility IS ? AND entity_id IS ? AND owner_id IS ? THEN previous ELSE NULL END,
             visibility = ?, entity_id = ?, owner_id = ?
         WHERE id = ? AND deleted_at IS NULL`,
        o.visibility,
        o.entityId,
        o.ownerId,
        o.visibility,
        o.entityId,
        o.ownerId,
        id,
      );
      return this.get(id);
    });
  }
}

export class SavedRepo {
  readonly queries: SavedItems<QueryBody>;
  readonly dashboards: SavedItems<DashboardDefinition>;
  /** The catalog names `problems` are worked out against: the catalog's own. Tests give one with renames. */
  names: CatalogNames = NAMES;

  constructor(store: Store) {
    this.queries = new SavedItems(store, "saved_queries", QUERY);
    this.dashboards = new SavedItems(store, "dashboards", DASHBOARD);
  }

  /** Who sees an item: a private one its owner alone, an entity's those who may see the entity, every entity's those not limited. */
  visible(user: SessionUser, item: { visibility: Visibility; ownerId: number | null; entityId: number | null; deletedAt?: string | null }): boolean {
    if (item.deletedAt) return false;
    if (item.visibility === "private") return item.ownerId !== null && item.ownerId === user.id;
    if (item.visibility === "entity") return item.entityId !== null && reachesEntity(user, item.entityId);
    return user.entities === null;
  }

  /**
   * Whether a user who sees an item may change it (save, undo, delete, restore, share): its owner, an admin, or, for a
   * shared item, anyone with the share permission. "role" for someone who sees a shared item without it.
   */
  changeRight(user: SessionUser, item: { visibility: Visibility; ownerId: number | null }): ChangeRight {
    if (user.role === "admin") return "yes";
    if (item.ownerId !== null && item.ownerId === user.id) return "yes";
    if (item.visibility === "private") return "role";
    return allowed(user, "share") ? "yes" : "role";
  }

  /** Whether the item is the user's own; without sign-in (user 0) the items without an owner are. */
  mine(user: SessionUser, item: { ownerId: number | null }): boolean {
    return user.id === 0 ? item.ownerId === null : item.ownerId === user.id;
  }

  /**
   * The owner of an item made private again: its owner while they exist and still reach what it was shared with,
   * else the user making the change.
   */
  privateOwner(
    item: { visibility: Visibility; ownerId: number | null; entityId: number | null },
    owner: { id: number; entities: number[] | null } | null,
    changer: SessionUser,
  ): number {
    if (owner && item.ownerId === owner.id) {
      if (item.visibility === "private") return owner.id;
      if (item.visibility === "entity" && item.entityId !== null && reachesEntity(owner, item.entityId)) return owner.id;
      if (item.visibility === "instance" && owner.entities === null) return owner.id;
    }
    return changer.id;
  }
}
