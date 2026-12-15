// The authorizer every SQLite query process installs on its connection: between jobs it
// refuses everything; while Keelson runs its own statements it allows everything; while a
// user statement lives it allows only SELECT, the function allowlist, and reads of the
// job's own views and the physical tables behind them. Reads are judged by the real table
// SQLite names, never by the CTE or view a read goes through, and every refusal is
// recorded, so the first one decides the message, and a name that was refused reads the
// same as one that doesn't exist.

import { constants } from "node:sqlite";
import { HELPERS } from "../../shared/data/helpers.ts";

/** SQLite's built-in functions users may call: scalar, date, math, aggregate, window and JSON. The portable helpers
 *  (src/shared/data/helpers.ts) are added below. */
const ALLOWED = `
abs char coalesce concat concat_ws format glob hex ifnull iif if instr length like likelihood likely lower ltrim max min nullif
octet_length printf quote random randomblob replace round rtrim sign substr substring trim typeof unhex unicode unistr unlikely upper zeroblob
date time datetime julianday unixepoch strftime timediff current_date current_time current_timestamp
acos acosh asin asinh atan atan2 atanh ceil ceiling cos cosh degrees exp floor ln log log10 log2 mod pi pow power radians sin sinh sqrt tan tanh trunc
avg count group_concat string_agg sum total median percentile percentile_cont percentile_disc
row_number rank dense_rank percent_rank cume_dist ntile lag lead first_value last_value nth_value
json jsonb json_array jsonb_array json_array_length json_error_position json_extract jsonb_extract -> ->> json_insert jsonb_insert json_object
jsonb_object json_patch jsonb_patch json_pretty json_remove jsonb_remove json_replace jsonb_replace json_set jsonb_set json_type json_valid json_quote
json_group_array jsonb_group_array json_group_object jsonb_group_object`;

/** What user SQL may call: the list above and the portable helpers. Anything else is MSG.noFunction. */
export const FUNCTIONS: ReadonlySet<string> = new Set([...ALLOWED.trim().split(/\s+/), ...HELPERS.map((h) => h.name)]);

/** The rest of pragma_function_list in Node.js's SQLite (3.54.1), reviewed and refused: extension loading, the build's
 *  own details, full-text and R-tree internals, write counters, and functions newer than the list above.
 *  test/data-sqlite.test.ts fails when SQLite offers a function in neither set, so a newer SQLite opens nothing new. */
export const DENIED_FUNCTIONS: ReadonlySet<string> = new Set(
  `bm25 changes fts3_tokenizer fts5 fts5_get_locale fts5_insttoken fts5_locale fts5_source_id geopoly_area geopoly_bbox geopoly_blob
geopoly_ccw geopoly_contains_point geopoly_debug geopoly_group_bbox geopoly_json geopoly_overlap geopoly_regular geopoly_svg
geopoly_within geopoly_xform highlight json_array_insert jsonb_array_insert last_insert_rowid load_extension match matchinfo
offsets optimize rtreecheck rtreedepth rtreenode snippet sqlite_compileoption_get sqlite_compileoption_used sqlite_log
sqlite_source_id sqlite_version subtype total_changes unistr_quote`
    .trim()
    .split(/\s+/),
);

/** The two table-valued functions user SQL may read. Every other module is refused. */
export const TABLE_FUNCTIONS: ReadonlySet<string> = new Set(["json_each", "json_tree"]);

/** closed between jobs, trusted while Keelson's own statements run, user while a user statement lives. */
export type AuthorizerMode = "closed" | "trusted" | "user";

export type Denial = { kind: "closed"; code: number } | { kind: "function"; name: string } | { kind: "read"; table: string } | { kind: "action"; code: number };

export interface AuthorizerState {
  mode: AuthorizerMode;
  /** The job's TEMP views, by name, with their columns (entity_id included). */
  views: Map<string, ReadonlySet<string>>;
  /** The physical tables behind them, with the columns a view reads. */
  bases: Map<string, ReadonlySet<string>>;
  /** Every module this build has but json_each and json_tree, read once at open. */
  modules: Set<string>;
  /** A view or physical table of the job, by name → its logical table, for `read`. */
  logical: Map<string, string>;
  /** Every refusal while a user statement lived or the mode was closed, in order. */
  denied: Denial[];
  /** The logical tables the job read. */
  read: Set<string>;
  /** Tests only: every call, with the mode it was judged in. */
  trace: { mode: AuthorizerMode; code: number; table: string | null; column: string | null }[] | null;
}

export function authorizerState(): AuthorizerState {
  return { mode: "closed", views: new Map(), bases: new Map(), modules: new Set(), logical: new Map(), denied: [], read: new Set(), trace: null };
}

const { SQLITE_OK, SQLITE_DENY, SQLITE_SELECT, SQLITE_RECURSIVE, SQLITE_FUNCTION, SQLITE_READ } = constants;

/**
 * The callback for db.setAuthorizer(), reading and recording into `state`.
 *
 * Two conditions keep reads to the job's own. A physical table is read as a closure table only with the schema the
 * views write (`main`), and a column of it only for a view of the job (the callback's last argument names the innermost
 * view a column is read for). And a view is read only from the temporary schema, where the job made it: a read without a
 * column of a CTE that has a view's name (its schema is none) is allowed as any CTE's is, but isn't counted as reading
 * the table.
 *
 * What these can't do, and what only the text check stops (checkText in src/shared/data/sql-text.ts, which every query
 * process runs): a closure entity's own physical table named directly. Alone it is refused like every other `__kd_`
 * name. But SQLite passes the same arguments for a read without a column (count(*), SELECT 1) whether it goes through
 * the job's view or names `main."__kd_t_…"`, and the last argument of a column read can be faked by a CTE with a view's
 * name. So with the text check skipped, a statement that also names the view can read every account of its own entity,
 * past a narrowed scope's filter. Another entity's tables are never in `bases`, so entities stay apart whatever the text says;
 * test/data-sqlite.test.ts pins both.
 */
export function makeAuthorizer(
  state: AuthorizerState,
): (code: number, a1: string | null, a2: string | null, db: string | null, inner: string | null) => number {
  const deny = (d: Denial): number => {
    state.denied.push(d);
    return SQLITE_DENY;
  };
  const seen = (name: string): void => {
    const logical = state.logical.get(name);
    if (logical) state.read.add(logical);
  };
  return (code, a1, a2, dbName, inner) => {
    state.trace?.push({ mode: state.mode, code, table: a1, column: a2 });
    if (state.mode === "trusted") return SQLITE_OK;
    if (state.mode !== "user") return deny({ kind: "closed", code });
    switch (code) {
      case SQLITE_SELECT:
      case SQLITE_RECURSIVE:
        return SQLITE_OK;
      case SQLITE_FUNCTION:
        if (a2 !== null && FUNCTIONS.has(a2)) return SQLITE_OK;
        return deny({ kind: "function", name: a2 ?? "" });
      case SQLITE_READ: {
        // For a column, a1 is the real table: a CTE can rename what it reads, never which table it reads. With no column
        // (count(*), SELECT 1 FROM x), a1 can be a CTE's name; that CTE's own reads were checked.
        // Names are compared without case: SQLite passes a name as the statement wrote it when no column is read
        // (count(*) FROM "__KD_X_TABLES"), and the view a column is read for as it was written (FROM FINDINGS).
        const table = (a1 ?? "").toLowerCase();
        const col = a2 ?? "";
        const view = inner === null ? null : inner.toLowerCase();
        if (table.startsWith("__kd_")) {
          // The views name their tables as main."…": a column is read for one of them (the last argument), and a read
          // without a column (count(*) over a view) carries the schema the view wrote, which a bare name doesn't.
          const viaView = dbName === "main" && (col === "" || (view !== null && state.views.has(view)));
          const columns = viaView ? state.bases.get(table) : undefined;
          if (columns && (col === "" || col === "ROWID" || columns.has(col))) {
            seen(table);
            return SQLITE_OK;
          }
        } else if (dbName === "temp" && state.views.has(table)) {
          if (col === "" || state.views.get(table)?.has(col)) {
            seen(table);
            return SQLITE_OK;
          }
        } else if (dbName !== "temp" && TABLE_FUNCTIONS.has(table)) {
          return SQLITE_OK;
        } else if (col === "" && !table.startsWith("sqlite_") && !table.startsWith("pragma_") && !state.modules.has(table)) {
          return SQLITE_OK;
        }
        return deny({ kind: "read", table });
      }
      default:
        // PRAGMA, ATTACH, writes, DDL, transactions, ANALYZE, REINDEX.
        return deny({ kind: "action", code });
    }
  };
}
