// A job's TEMP views: one per logical table the text names, under its own name,
// over exactly the closure's physical tables, so a statement can read no other entity's
// rows however it is written. Each view has the generation's columns
// in catalog order, never `*`, which is also what the authorizer lets the job read. An
// account table is narrowed to the scope's accounts inside each entity; a table no entity
// of the closure has is its empty template, so every catalog table exists in every scope.
//
// The text is trusted SQL written from the generation's own names and Keelson's account
// IDs, which are checked again here: the query process doesn't trust its parent.

import { TABLE_BY_NAME } from "../../shared/data/catalog.ts";
import type { Shape } from "../../shared/data/types.ts";
import type { QueryScope } from "../types.ts";

/** Every provider's account IDs fit it; anything else is never written into SQL. */
export const ACCOUNT_ID = /^[A-Za-z0-9_.:@/-]{1,128}$/;
/** The most entities one view joins. */
export const MAX_CLOSURE = 500;
/** The most terms one compound SELECT may have: SQLite's own ceiling (SQLITE_MAX_COMPOUND_SELECT), which no limit set at
 *  run time can raise. A view has an arm per entity and an alsoGlobal table's one more, so `compound` nests what is over it. */
export const VIEW_COMPOUND = 500;

const PHYSICAL = /^__kd_[a-z0-9_]{1,64}$/;
const NAME = /^[a-z_][a-z0-9_]{0,62}$/;

/** One logical table's physical table in one entity (0: a global table, a template, or an alsoGlobal table's entries for
 *  every entity). */
export interface Mapped {
  physical: string;
  hash: string;
}

/** What the generation maps, as read in the job's snapshot: logical table → entity → physical table, and each
 *  `logical\nhash` → its shape. */
export interface GenerationTables {
  tables: ReadonlyMap<string, ReadonlyMap<number, Mapped>>;
  shapes: ReadonlyMap<string, Shape>;
}

/** The scope names an account or entity that can't be written into SQL (MSG.unreadable). */
export class Unwritable extends Error {
  constructor() {
    super("An account or entity ID of the scope can't be written into a view.");
    this.name = "Unwritable";
  }
}

export interface JobViews {
  /** CREATE TEMP VIEW statements, to run in trusted mode. */
  statements: string[];
  /** For the authorizer: each view's columns, and the columns each physical table is read for. */
  views: Map<string, ReadonlySet<string>>;
  bases: Map<string, ReadonlySet<string>>;
  /** A view or physical table → its logical table. */
  logical: Map<string, string>;
  /** Each logical table's shape in this generation, for column types and the messages about removed, renamed and arriving names. */
  shapes: Map<string, Shape>;
}

const quote = (name: string): string => `"${name}"`;

/** The arms joined by UNION ALL, with no compound over VIEW_COMPOUND terms: past it, each run of VIEW_COMPOUND arms
 *  becomes one subquery (500 entities and an alsoGlobal table's entries for every entity are 501 arms). */
export function compound(arms: readonly string[]): string {
  if (arms.length <= VIEW_COMPOUND) return arms.join(" UNION ALL ");
  const groups: string[] = [];
  for (let i = 0; i < arms.length; i += VIEW_COMPOUND) {
    const group = arms.slice(i, i + VIEW_COMPOUND);
    groups.push(group.length === 1 ? group[0] : `SELECT * FROM (${group.join(" UNION ALL ")})`);
  }
  return compound(groups);
}
const literal = (text: string): string => `'${text.replaceAll("'", "''")}'`;

/** The shape a generation keeps under a mapping's hash. */
export function shapeOf(gen: GenerationTables, logical: string, hash: string): Shape | null {
  return gen.shapes.get(`${logical}\n${hash}`) ?? null;
}

/** The logical table a name the text uses reads in this generation: itself, or what the catalog says an old name
 *  became (TableDef.renamedFrom); null when the generation has neither. */
export function resolveName(name: string, gen: GenerationTables): string | null {
  if (gen.tables.has(name)) return name;
  const now = TABLE_BY_NAME.get(name)?.name;
  return now && gen.tables.has(now) ? now : null;
}

/** Every logical table a job may need from the generation for these names: each name, and the table it became. */
export function candidates(names: readonly string[]): string[] {
  const all = new Set<string>();
  for (const name of names) {
    all.add(name);
    const now = TABLE_BY_NAME.get(name)?.name;
    if (now) all.add(now);
  }
  return [...all].filter((n) => NAME.test(n));
}

/** Checks what the views will write: entity IDs, account IDs, and the closure's size (the caller refuses above it). */
export function checkScope(scope: QueryScope): void {
  for (const e of scope.entities) {
    if (!Number.isSafeInteger(e.entityId) || e.entityId < 0) throw new Unwritable();
    for (const a of e.accounts) if (!ACCOUNT_ID.test(a)) throw new Unwritable();
  }
  for (const a of scope.accounts) if (!ACCOUNT_ID.test(a)) throw new Unwritable();
}

/**
 * The views for the names the text uses (namedTables), over the closure's physical tables. A name the generation
 * doesn't have gets no view, so SQLite answers "no such table" and the runner's message says whether the name was removed or renamed.
 */
export function jobViews(names: readonly string[], scope: QueryScope, gen: GenerationTables): JobViews {
  checkScope(scope);
  const inScope = new Set(scope.accounts);
  const out: JobViews = { statements: [], views: new Map(), bases: new Map(), logical: new Map(), shapes: new Map() };
  for (const name of new Set(names)) {
    if (!NAME.test(name) || out.views.has(name)) continue;
    const logical = resolveName(name, gen);
    const byEntity = logical ? gen.tables.get(logical) : undefined;
    if (!logical || !byEntity) continue;
    // Entity 0 is mapped for every logical table: the global table, the template, or the entries for every entity.
    const zero = byEntity.get(0);
    const shape = zero ? shapeOf(gen, logical, zero.hash) : null;
    if (!zero || !shape?.columns.every((c) => NAME.test(c.name))) continue;
    const columns = shape.columns.map((c) => c.name);

    /** One arm: every view column, read from the physical table when its shape has it, NULL when it doesn't (a table
     *  made before a column arrived), with entity_id written as the entity's number. */
    const arm = (mapped: Mapped, entity: number | null, where: string): string | null => {
      if (!PHYSICAL.test(mapped.physical)) return null;
      const own = shapeOf(gen, logical, mapped.hash) ?? shape;
      const stored = new Set(own.columns.map((c) => c.name));
      const read = new Set<string>();
      const exprs = columns.map((c) => {
        if (c === "entity_id" && shape.scope !== "global") return `${entity === null ? "NULL" : String(entity)} AS ${quote(c)}`;
        if (!stored.has(c)) return `NULL AS ${quote(c)}`;
        read.add(c);
        return quote(c);
      });
      const before = out.bases.get(mapped.physical);
      out.bases.set(mapped.physical, new Set([...(before ?? []), ...read]));
      out.logical.set(mapped.physical, logical);
      return `SELECT ${exprs.join(", ")} FROM main.${quote(mapped.physical)}${where}`;
    };

    const arms: string[] = [];
    if (shape.scope === "global") {
      const one = arm(zero, null, "");
      if (one) arms.push(one);
    } else {
      for (const e of scope.entities) {
        const mapped = byEntity.get(e.entityId);
        if (!mapped || e.entityId === 0) continue;
        let where = "";
        if (shape.scope === "account" && scope.narrowed) {
          const accounts = e.accounts.filter((a) => inScope.has(a));
          if (!accounts.length) continue;
          where = ` WHERE "account_id" IN (${accounts.map(literal).join(", ")})`;
        }
        const one = arm(mapped, e.entityId, where);
        if (one) arms.push(one);
      }
      // An alsoGlobal table's entries for every entity, whose entity_id is NULL (known addresses).
      if (shape.scope === "entity" && shape.alsoGlobal) {
        const one = arm(zero, null, "");
        if (one) arms.push(one);
      }
      if (!arms.length) {
        const empty = arm(zero, null, " WHERE 0");
        if (empty) arms.push(empty);
      }
    }
    if (!arms.length) continue;
    out.statements.push(`CREATE TEMP VIEW ${quote(name)} (${columns.map(quote).join(", ")}) AS ${compound(arms)}`);
    out.views.set(name, new Set(columns));
    out.logical.set(name, logical);
    out.shapes.set(logical, shape);
  }
  return out;
}
