// Running Keelson's SQL from the web: a query or a CSV export in the current
// view, the queue dashboard widgets wait in, parameters kept in the address, the
// quiet retries for a busy or moving data store, how long to wait before asking a
// store that refused again, and the sentences a result's freshness and coverage are
// shown with. Plain functions with nothing touching the DOM until called, so the
// tests run them in Node.

import type {
  DataAdminStatus,
  DataStatus,
  ExportRequest,
  Freshness,
  ParamDef,
  QueryNote,
  QueryParamValue,
  QueryRequest,
  QueryResult,
  QueryValue,
  SavedItemMeta,
  SavedQueryDto,
} from "../../../src/shared/data/api.ts";
import { columnTypes, dashboardEntity, widgetShape, type SqlFrom, type Widget, type WidgetKind, type WidgetShape } from "../../../src/shared/data/dashboard.ts";
// The narrowing rule is shared with the server, which keeps it when a dashboard's sharing changes (resharedDefinition).
export { copiedDefinition, dashboardEntity, draftSqlFrom } from "../../../src/shared/data/dashboard.ts";
import type { LogicalType } from "../../../src/shared/data/types.ts";
import { MSG } from "../../../src/shared/data/messages.ts";
import { keyForAccounts, type ScopeAccount, type ScopeEntity } from "../../../src/shared/scope.ts";
import { FRAMEWORK_IDS } from "../../../src/shared/compliance.ts";
import { isProvider, PROVIDER_INFO, PROVIDERS } from "../../../src/shared/providers.ts";
import { SEVERITIES, SEVERITY_LABEL } from "../../../src/shared/severity.ts";
import { STATUS_LABEL, TRIAGE_STATUSES } from "../../../src/shared/triage.ts";
import { errorOf, HttpError } from "./api.ts";
import { num, pct, plural } from "./format.ts";

// ── Requests ──────────────────────────────────────────────────────────────────

async function post(path: string, body: unknown, signal?: AbortSignal): Promise<Response> {
  const res = await fetch(path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    credentials: "same-origin",
    signal,
  });
  if (!res.ok) throw await errorOf(res);
  return res;
}

/** Runs a query in a view. Throws HttpError for a refusal, and a plain Error when the answer was cut off on its way. */
export async function runQuery(req: Omit<QueryRequest, "scope">, scope: string, signal: AbortSignal): Promise<QueryResult> {
  const res = await post("/api/data/query", { ...req, scope }, signal);
  // The server writes the result as it reads it: a connection that drops mid-way leaves JSON that doesn't parse.
  const body = (await res.json().catch(() => null)) as QueryResult | null;
  if (!body || !Array.isArray(body.columns) || !Array.isArray(body.rows) || !body.freshness)
    throw new Error("Keelson's answer was cut off on its way to the browser. Run the query again.");
  return body;
}

/** The file name a Content-Disposition header gives, without any folder: RFC 6266's filename* first, then filename. */
export function fileNameOf(disposition: string | null): string | null {
  if (!disposition) return null;
  let name: string | null = null;
  const star = /filename\*\s*=\s*([^']*)'[^']*'([^;]+)/i.exec(disposition);
  if (star) {
    try {
      name = decodeURIComponent(star[2].trim());
    } catch {
      name = null;
    }
  }
  if (name == null) {
    const quoted = /filename\s*=\s*"((?:[^"\\]|\\.)*)"/i.exec(disposition);
    const bare = /filename\s*=\s*([^";\s][^;]*)/i.exec(disposition);
    name = quoted ? quoted[1].replace(/\\(.)/g, "$1") : bare ? bare[1].trim() : null;
  }
  if (name == null) return null;
  // A name is never a path: what follows the last folder separator, without control characters.
  const clean = name
    .split(/[/\\]/)
    .pop()!
    .replace(/[\u0000-\u001f\u007f]/g, "")
    .trim();
  return clean && clean !== "." && clean !== ".." ? clean : null;
}

/** POSTs a body and saves the answer as a file, named by the server (Content-Disposition) or `fallbackName`. */
export async function downloadPost(path: string, body: unknown, fallbackName: string): Promise<{ headers: Headers }> {
  const res = await post(path, body);
  const blob = await res.blob();
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = fileNameOf(res.headers.get("content-disposition")) ?? fallbackName;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  return { headers: res.headers };
}

/**
 * Downloads a query's whole result as CSV, and says whether the file was cut short (X-Keelson-Truncated) and how many
 * rows it holds (X-Keelson-Rows): the most an export holds is the operator's KEELSON_QUERY_EXPORT_ROWS, which the web
 * can't know beforehand.
 */
export async function exportCsv(req: Omit<ExportRequest, "scope">, scope: string): Promise<{ truncated: false | "rows" | "bytes"; rows: number | null }> {
  const { headers } = await downloadPost("/api/data/export", { ...req, scope }, `${req.filename || "keelson-query"}.csv`);
  return exportOutcome(headers);
}

/** What an export's headers say about its file. */
export function exportOutcome(headers: Pick<Headers, "get">): { truncated: false | "rows" | "bytes"; rows: number | null } {
  const cut = headers.get("x-keelson-truncated");
  const rows = Number(headers.get("x-keelson-rows") ?? Number.NaN);
  return { truncated: cut === "rows" || cut === "bytes" ? cut : false, rows: Number.isSafeInteger(rows) && rows >= 0 ? rows : null };
}

/** The toast's sentence for a CSV that was cut short: the rows it holds when the server said, never a number it didn't. */
export function cutFileText(truncated: "rows" | "bytes", rows: number | null): string {
  if (truncated === "bytes") return "It holds as much as Keelson sends in one file.";
  return rows == null ? "It holds as many rows as Keelson puts in one file." : `It holds the first ${plural(rows, "row")}.`;
}

// ── How many rows ───────────────────────────────────────────────────────────────

/** The rows a query gets when it doesn't ask for a number: the server's default (DEFAULT_QUERY_ROWS in src/server/validate.ts). */
export const DEFAULT_LIMIT = 1000;
/** How many more rows "Show 1,000 more" asks for each time. */
export const MORE_ROWS = 1000;
/** A chart draws at most this many points. */
export const CHART_ROWS = 500;

/**
 * A query as the SQL page ran it: the SQL, its bound values, the rows asked for and the view it ran in. Show more, the
 * truncated line's CSV, sending it again and triaging its rows use that view, never whichever is picked by then.
 */
export interface ShownQuery {
  sql: string;
  params: Record<string, QueryParamValue>;
  limit: number;
  scope: string;
}

/**
 * The request for a query. The default limit isn't sent: the web can't learn KEELSON_QUERY_ROWS, which may be below
 * 1,000, and the server answers a request without a limit with the rows it allows rather than refusing it.
 */
export function requestOf(q: ShownQuery, plan = false): Omit<QueryRequest, "scope"> {
  return { sql: q.sql, params: q.params, ...(q.limit !== DEFAULT_LIMIT ? { limit: q.limit } : {}), ...(plan ? { plan: true } : {}) };
}

/**
 * Whether "Show 1,000 more" is offered under a result: its rows were cut at the limit asked for. Fewer rows than that
 * means the server held it to KEELSON_QUERY_ROWS, and a refused "more" isn't offered again for the same result.
 */
export function canShowMore(result: Pick<QueryResult, "truncated" | "rows">, limit: number, refused: boolean): boolean {
  return result.truncated === "rows" && result.rows.length >= limit && !refused;
}

/** What the SQL page shows under the editor. */
export interface Shown {
  result: QueryResult | null;
  /** The query the result answers: "Show 1,000 more" and the truncated line's CSV ask for the same SQL and values. */
  query: ShownQuery | null;
  /** The error above the result, if any. */
  error: { message: string; position: number | null } | null;
  /** The SQL the error's position is in. */
  errorSql: string;
  /** Asking this result for more rows was refused: it stays on screen, without the offer. */
  noMore: boolean;
}

export const NOTHING_SHOWN: Shown = { result: null, query: null, error: null, errorSql: "", noMore: false };

/**
 * What shows after a run: its result, or its error alone. A run for more rows that fails keeps the rows already shown
 * and says why above them, so a refusal the person didn't cause never takes away what they were reading.
 */
export function shownAfter(
  prev: Shown,
  ran: ShownQuery,
  more: boolean,
  outcome: { result: QueryResult } | { error: { message: string; position: number | null } },
): Shown {
  if ("result" in outcome) return { result: outcome.result, query: ran, error: null, errorSql: ran.sql, noMore: false };
  if (more && prev.result) return { ...prev, error: outcome.error, errorSql: ran.sql, noMore: true };
  return { result: null, query: null, error: outcome.error, errorSql: ran.sql, noMore: false };
}

// ── Waiting ───────────────────────────────────────────────────────────────────

export const abortError = (): DOMException => new DOMException("The request was stopped.", "AbortError");
export const isAbort = (e: unknown): boolean => (e as { name?: string } | null)?.name === "AbortError";

/**
 * A queue that runs at most `concurrency` jobs at a time, first come first served, so a dashboard of twenty widgets
 * doesn't take every query slot the server has. A job whose signal is aborted while it waits leaves the queue at once.
 */
export function widgetQueue(concurrency: number): <T>(work: (signal: AbortSignal) => Promise<T>, signal: AbortSignal) => Promise<T> {
  let running = 0;
  const waiting: { start: () => void }[] = [];
  const next = () => {
    while (running < concurrency && waiting.length) waiting.shift()!.start();
  };
  return <T>(work: (signal: AbortSignal) => Promise<T>, signal: AbortSignal) =>
    new Promise<T>((resolve, reject) => {
      if (signal.aborted) {
        reject(abortError());
        return;
      }
      const job = {
        start: () => {
          signal.removeEventListener("abort", leave);
          running++;
          Promise.resolve()
            .then(() => work(signal))
            .then(resolve, reject)
            .finally(() => {
              running--;
              next();
            });
        },
      };
      const leave = () => {
        const at = waiting.indexOf(job);
        if (at < 0) return;
        waiting.splice(at, 1);
        reject(abortError());
      };
      signal.addEventListener("abort", leave, { once: true });
      waiting.push(job);
      next();
    });
}

/** The gate's queue is full (429): try again after Retry-After. */
export const isBusy = (e: unknown): e is HttpError => e instanceof HttpError && e.status === 429;
/** The data store is applying a change or its query processes are restarting (503): a moment, not a failure. */
export const isMove = (e: unknown): e is HttpError =>
  e instanceof HttpError && e.status === 503 && e.code === "data" && (e.message === MSG.moving || e.message === MSG.restarting);
/** The data store can't answer at all (503, not a move): the page shows that once and waits on the store's status. */
export const isUnavailable = (e: unknown): e is HttpError => e instanceof HttpError && e.status === 503 && !isMove(e);

/** Waits `ms`, or rejects at once with an AbortError when `signal` is aborted. */
export function sleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) {
      reject(abortError());
      return;
    }
    const done = () => {
      clearTimeout(timer);
      reject(abortError());
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", done);
      resolve();
    }, ms);
    signal.addEventListener("abort", done, { once: true });
  });
}

export interface RetryOptions {
  signal: AbortSignal;
  /** How many times a 429 is asked again. */
  busyTries: number;
  /** How many times a 503 for a move is asked again. */
  moveTries: number;
  /** Adds 0 to 2 s to each wait, so widgets that were refused together don't come back together. */
  jitter: boolean;
  /** For tests. */
  wait?: (ms: number, signal: AbortSignal) => Promise<void>;
  random?: () => number;
}

/** Runs `run`, asking again quietly after a 429 or a move, after the server's Retry-After (5 s busy, 2 s moving when it doesn't say). */
export async function retrying<T>(run: () => Promise<T>, o: RetryOptions): Promise<T> {
  let busy = 0;
  let moves = 0;
  for (;;) {
    try {
      return await run();
    } catch (e) {
      if (o.signal.aborted) throw e;
      const again = isBusy(e) ? busy++ < o.busyTries : isMove(e) ? moves++ < o.moveTries : false;
      if (!again) throw e;
      const seconds = (e as HttpError).retryAfter ?? (isBusy(e) ? 5 : 2);
      const extra = o.jitter ? Math.floor((o.random ?? Math.random)() * 2000) : 0;
      await (o.wait ?? sleep)(seconds * 1000 + extra, o.signal);
    }
  }
}

// ── Parameters ──────────────────────────────────────────────────────────────────

/** A parameter's key in the address: /sql?query=12&p.severity=high&p.severity=critical. */
export const paramKey = (name: string): string => `p.${name}`;
const TEXT_MAX = 10_000;
const DATE = /^(\d{4})-(\d{2})-(\d{2})$/;

/** A date as YYYY-MM-DD that names a real day. */
export function isDate(s: string): boolean {
  const m = DATE.exec(s);
  if (!m) return false;
  const d = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3])));
  return d.getUTCFullYear() === Number(m[1]) && d.getUTCMonth() === Number(m[2]) - 1 && d.getUTCDate() === Number(m[3]);
}

/** One value of a parameter as it is bound, or undefined when it isn't one this parameter takes. */
function one(def: ParamDef, raw: unknown): string | number | undefined {
  if (raw == null) return undefined;
  const s = String(raw);
  switch (def.type) {
    case "number": {
      const n = typeof raw === "number" ? raw : s.trim() === "" ? Number.NaN : Number(s);
      return Number.isFinite(n) ? n : undefined;
    }
    case "entity": {
      const n = typeof raw === "number" ? raw : /^\d+$/.test(s) ? Number(s) : Number.NaN;
      return Number.isSafeInteger(n) && n > 0 ? n : undefined;
    }
    case "date":
      return isDate(s) ? s : undefined;
    case "choice":
      return def.choices?.includes(s) ? s : undefined;
    case "severity":
      return (SEVERITIES as readonly string[]).includes(s) ? s : undefined;
    case "status":
      return (TRIAGE_STATUSES as readonly string[]).includes(s) ? s : undefined;
    case "platform":
      return (PROVIDERS as readonly string[]).includes(s) ? s : undefined;
    case "framework":
      return (FRAMEWORK_IDS as readonly string[]).includes(s) ? s : undefined;
    default:
      // text, account, check, category, owner: any text the tables could hold.
      return s === "" || s.includes("\u0000") ? undefined : s.slice(0, TEXT_MAX);
  }
}

/** A multiple parameter's values, from what it is bound as (a JSON array of strings), or none. */
export function listValue(v: QueryParamValue | undefined): string[] {
  if (typeof v !== "string" || !v.startsWith("[")) return [];
  try {
    const list: unknown = JSON.parse(v);
    return Array.isArray(list) ? list.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

/** What a parameter is bound as, from values given (the address, a default): a multiple one as a JSON array, an empty one as NULL. */
export function bindValue(def: ParamDef, given: readonly unknown[]): QueryParamValue {
  if (def.multiple) {
    const list = [
      ...new Set(
        given
          .map((g) => one(def, g))
          .filter((v): v is string | number => v !== undefined)
          .map(String),
      ),
    ];
    return list.length ? JSON.stringify(list) : null;
  }
  for (const g of given) {
    const v = one(def, g);
    if (v !== undefined) return v;
  }
  return null;
}

const defaultOf = (def: ParamDef): QueryParamValue => bindValue(def, Array.isArray(def.default) ? def.default : [def.default]);

/**
 * Each parameter's value from the address. A key that isn't there takes the parameter's default; a key given empty
 * (p.since=) is an explicit "none", bound as NULL; a value the parameter can't take is left for the default.
 */
export function paramsFromUrl(defs: readonly ParamDef[], search: URLSearchParams): Record<string, QueryParamValue> {
  const out: Record<string, QueryParamValue> = {};
  for (const def of defs) {
    const given = search.getAll(paramKey(def.name));
    if (!given.length) {
      out[def.name] = defaultOf(def);
      continue;
    }
    if (given.every((g) => g === "")) {
      out[def.name] = null;
      continue;
    }
    const v = bindValue(def, given);
    out[def.name] = v === null ? defaultOf(def) : v;
  }
  return out;
}

/**
 * The address with these parameter values: every p.* key replaced, other keys kept. A value equal to the default is
 * left out, so a link stays short and takes the default; "none" where the default is something is written empty.
 */
export function paramsToUrl(defs: readonly ParamDef[], values: Record<string, QueryParamValue>, search: URLSearchParams): URLSearchParams {
  const out = new URLSearchParams(search);
  for (const key of [...new Set(out.keys())]) if (key.startsWith("p.")) out.delete(key);
  for (const def of defs) {
    if (!(def.name in values)) continue;
    const v = def.multiple ? bindValue(def, listValue(values[def.name])) : bindValue(def, [values[def.name]]);
    if (v === defaultOf(def)) continue;
    const key = paramKey(def.name);
    if (v === null) out.append(key, "");
    else if (def.multiple) for (const item of listValue(v)) out.append(key, item);
    else out.append(key, String(v));
  }
  return out;
}

/**
 * The values a query is sent with: exactly the names its SQL uses (`used`, from paramNames), each bound or NULL, and
 * the required parameters that have no value, which stop the run ("Fill in <label> to run this.").
 */
export function bindParams(
  defs: readonly ParamDef[],
  values: Record<string, QueryParamValue>,
  used: readonly string[],
): { params: Record<string, QueryParamValue>; missing: ParamDef[] } {
  const byName = new Map(defs.map((d) => [d.name, d]));
  const params: Record<string, QueryParamValue> = {};
  const missing: ParamDef[] = [];
  for (const name of used) {
    const v = values[name] ?? null;
    params[name] = v === "" ? null : v;
    const def = byName.get(name);
    if (def?.required && params[name] === null) missing.push(def);
  }
  return { params, missing };
}

export const missingText = (missing: readonly ParamDef[]): string => (missing.length ? `Fill in ${missing.map((d) => d.label).join(", ")} to run this.` : "");

// ── What a result says about itself ─────────────────────────────────────────────

/** Where a position in the SQL is, 1-based, with columns counted in characters as people see them. */
export function lineColumn(sql: string, position: number): { line: number; column: number } {
  const before = sql.slice(0, Math.max(0, Math.min(position, sql.length)));
  const start = before.lastIndexOf("\n") + 1;
  return { line: before.split("\n").length, column: [...before.slice(start)].length + 1 };
}

/** "at line 3, column 14", for an error's position. */
export const atText = (sql: string, position: number): string => {
  const { line, column } = lineColumn(sql, position);
  return `at line ${num(line)}, column ${num(column)}`;
};

/** The line under a result whose data isn't current, or null when it is. */
export function freshnessText(f: Freshness, time: (iso: string) => string): string | null {
  if (f.state === "rebuilding" && f.frozenAt) return `Results are from before ${time(f.frozenAt)}. Keelson is rebuilding its SQL data.`;
  const n = f.behind.length;
  if (!n) return null;
  return n === 1 ? "1 account's latest scan isn't in the SQL data yet." : `${num(n)} accounts' latest scans aren't in the SQL data yet.`;
}

/** States in which queries run: a store that is being rebuilt or caught up still answers from what it has. */
export const runnable = (state: DataStatus["state"]): boolean => state === "ready" || state === "updating" || state === "rebuilding";

/** What the page says while the data store can't answer, from its status (polled) or the 503's own message. */
export function statusText(status: DataStatus | null, fallback: string): string {
  if (status?.progress && status.progress.total > 0)
    return `Keelson is building its SQL data (${num(status.progress.done)} of ${plural(status.progress.total, "account")}).`;
  switch (status?.state) {
    case "building":
      return MSG.preparing;
    case "failed":
      return MSG.unreachable;
    case "off":
      return MSG.off;
    case "stopping":
      return MSG.stopping;
    default:
      return fallback;
  }
}

// ── Waiting for a store that refused ────────────────────────────────────────────

/** How often the status is asked while the store can't answer. */
export const STATUS_POLL_MS = 5000;
/** What a dashboard asks to learn whether the store answers again, before running every widget into the same 503. */
export const STORE_PROBE: Omit<QueryRequest, "scope"> = { sql: "SELECT 1", limit: 1 };
/** The longest wait between two tries while the status says the store answers but queries are still refused. */
export const WAIT_MAX_MS = 300_000;

/** A page waiting for the data store after a 503. */
export interface StoreWait {
  /** The 503's own message, shown until the status says more. */
  message: string;
  /** When it was refused, or last sent again (ms). */
  at: number;
  /** Refusals in a row, counted on from the last wait until a query answers. */
  tries: number;
  /** The 503's Retry-After, in seconds. */
  retryAfter: number | null;
  /** The status was seen in a state queries don't run in since this wait began. */
  sawDown: boolean;
  /** It is being sent again: no other try starts until it answers. */
  retrying: boolean;
}

/**
 * The wait after a 503. A page already waiting keeps its wait (several widgets refused together count once); a refusal
 * of the try sent again counts one more, from `carried` when the last wait ended without a query answering.
 */
export function refusedWait(prev: StoreWait | null, e: { message: string; retryAfter: number | null }, now: number, carried = 0): StoreWait {
  if (prev && !prev.retrying) return prev;
  return { message: e.message, at: now, tries: (prev?.tries ?? carried) + 1, retryAfter: e.retryAfter, sawDown: false, retrying: false };
}

/** How long after a refusal to try again while the status says the store answers: 5 s, then twice as long each time, at most 5 minutes, never sooner than Retry-After. */
export function retryDelay(w: Pick<StoreWait, "tries" | "retryAfter">): number {
  return Math.max((w.retryAfter ?? 0) * 1000, Math.min(WAIT_MAX_MS, STATUS_POLL_MS * 2 ** Math.max(0, w.tries - 1)));
}

/**
 * The wait after a status answer: sent again (`retrying`) once the store, having been seen not running queries, runs
 * them again, or once retryDelay has passed. A store whose status stays runnable while it refuses (the disk below its
 * floor, an account it can't read, a PostgreSQL slot backing off) is asked again less and less often, never in a loop.
 */
export function afterStatus(w: StoreWait, status: Pick<DataStatus, "state">, now: number): StoreWait {
  if (w.retrying) return w;
  if (!runnable(status.state)) return w.sawDown ? w : { ...w, sawDown: true };
  if (w.sawDown || now - w.at >= retryDelay(w)) return { ...w, retrying: true, at: now };
  return w;
}

/** How coverage limits a widget, from its result's tables and notes. */
export interface WidgetCoverage {
  /** No account in view applies to any account table it read. */
  notApplicable: boolean;
  /** Every account those tables apply to wasn't read (or is an entity Sonar doesn't watch). */
  notRead: boolean;
  /** Some accounts weren't fully read: the table read least, as "Partial: 3 of 5 accounts". */
  partial: { read: number; of: number } | null;
  /** Entities Sonar doesn't watch, which a surface_* table was read for. */
  sonarOff: { id: number; name: string }[];
}

export function coverageOf(result: Pick<QueryResult, "tables" | "notes">): WidgetCoverage {
  const sonar = new Map<string, Map<number, string>>();
  for (const n of result.notes)
    if (n.kind === "sonar_off") {
      const byEntity = sonar.get(n.table) ?? new Map<number, string>();
      for (const e of n.entities) byEntity.set(e.id, e.name);
      sonar.set(n.table, byEntity);
    }
  // A sonar_off note's entities count as accounts that weren't read.
  const tables = result.tables
    .filter((t) => t.scope === "account")
    .map((t) => {
      const off = sonar.get(t.table)?.size ?? 0;
      return { applies: (t.applies ?? 0) + off, read: t.read, unknown: t.unknown + off };
    });
  const applying = tables.filter((t) => t.applies > 0);
  let worst: { read: number; of: number } | null = null;
  for (const t of applying) if (t.read < t.applies && (!worst || t.read / t.applies < worst.read / worst.of)) worst = { read: t.read, of: t.applies };
  const sonarOff = new Map<number, string>();
  for (const byEntity of sonar.values()) for (const [id, name] of byEntity) sonarOff.set(id, name);
  return {
    notApplicable: tables.length > 0 && applying.length === 0,
    notRead: applying.length > 0 && applying.every((t) => t.unknown >= t.applies),
    partial: worst,
    sonarOff: [...sonarOff].map(([id, name]) => ({ id, name })),
  };
}

/** One note, the same way wherever it shows, so a dashboard can tell notes its widgets share. */
export const noteKey = (n: QueryNote): string =>
  JSON.stringify([n.kind, n.table, n.text, n.accounts.map((a) => a.id).sort(), n.entities.map((e) => e.id).sort((a, b) => a - b)]);

/** The notes of several results, each once, in the order they first appear. */
export function distinctNotes(results: readonly Pick<QueryResult, "notes">[]): QueryNote[] {
  const seen = new Map<string, QueryNote>();
  for (const r of results) for (const n of r.notes) if (!seen.has(noteKey(n))) seen.set(noteKey(n), n);
  return [...seen.values()];
}

/** One account or entity a dashboard's results leave something out for, why, and the SQL tables that lack it. */
export interface Limit {
  name: string;
  kind: "Account" | "Entity" | "View";
  why: string;
  tables: string[];
  /** The entity Sonar doesn't watch, which adding Sonar fixes. */
  watch: number | null;
}

/** What limits a dashboard's results, one row per account or entity and reason, however many tables lack it. */
export function limitsOf(notes: readonly QueryNote[]): Limit[] {
  const seen = new Map<string, Limit>();
  const put = (l: Omit<Limit, "tables">, table: string) => {
    const key = JSON.stringify([l.kind, l.name, l.why]);
    const known = seen.get(key);
    if (!known) seen.set(key, { ...l, tables: [table] });
    else if (!known.tables.includes(table)) known.tables.push(table);
  };
  for (const n of notes) {
    for (const a of n.accounts) put({ name: a.name, kind: "Account", why: n.text, watch: null }, n.table);
    for (const e of n.entities) put({ name: e.name, kind: "Entity", why: n.text, watch: n.kind === "sonar_off" ? e.id : null }, n.table);
    if (!n.accounts.length && !n.entities.length) put({ name: "Every account in view", kind: "View", why: n.text, watch: null }, n.table);
  }
  return [...seen.values()];
}

/** The limits in one sentence: the one there is, else how many accounts and entities weren't read in full. */
export function limitsText(limits: readonly Limit[]): string {
  if (limits.length === 1 && limits[0].kind !== "View") return `${limits[0].name}: ${limits[0].why.replace(/\.$/, "")}.`;
  const count = (kind: Limit["kind"]) => new Set(limits.filter((l) => l.kind === kind).map((l) => l.name)).size;
  const [accounts, entities] = [count("Account"), count("Entity")];
  if (!accounts && !entities) return "Some of what this dashboard asks about doesn't apply to the accounts in view.";
  const who = [accounts && plural(accounts, "account"), entities && plural(entities, "entity", "entities")].filter(Boolean).join(" and ");
  return `${who} ${accounts + entities === 1 ? "wasn't" : "weren't"} read in full, so some widgets leave something out.`;
}

// ── Numbers and names ───────────────────────────────────────────────────────────

const UNITS = ["bytes", "KB", "MB", "GB", "TB", "PB"];
/** A size for people: "512 bytes", "1.5 GB" (binary units, one decimal below 10). */
export function formatBytes(n: number | null | undefined): string {
  if (n == null || !Number.isFinite(n)) return "—";
  let v = Math.max(0, n);
  let u = 0;
  while (v >= 1024 && u < UNITS.length - 1) {
    v /= 1024;
    u++;
  }
  if (u === 0) return `${num(Math.round(v))} ${v === 1 ? "byte" : "bytes"}`;
  return `${v < 10 ? (Math.round(v * 10) / 10).toFixed(1).replace(/\.0$/, "") : num(Math.round(v))} ${UNITS[u]}`;
}

/**
 * The Size row of Settings' SQL data card. The free space and the floor Keelson stops writing at are only SQLite's:
 * they are measured on the store's own disk, and PostgreSQL has no local floor.
 */
export function storeSizeText(
  backend: DataStatus["backend"],
  a: Pick<DataAdminStatus, "dataBytes" | "walBytes" | "freeBytes" | "floorBytes">,
): { value: string; description: string | undefined } {
  const size = `${a.dataBytes == null ? "Size unknown" : formatBytes(a.dataBytes)}${a.walBytes ? `, and ${formatBytes(a.walBytes)} of changes not yet folded in` : ""}.`;
  if (backend !== "sqlite") return { value: size, description: undefined };
  return {
    value: a.freeBytes == null ? size : `${size} ${formatBytes(a.freeBytes)} free on its disk.`,
    description: `Keelson stops writing to it when the disk has less than ${formatBytes(a.floorBytes)} free.`,
  };
}

/** Where a user's draft SQL is kept in this browser: per user, so the next person to sign in here never sees it. */
export const draftKey = (userId: number): string => `keelson-sql-draft:${userId}`;

/**
 * What the SQL page's editor holds, kept in this browser per user: the SQL, what was last saved or opened, the saved
 * query it is, and that query's version when it was opened or saved (its `updatedAt`). The version is what saving over
 * the query sends, so a draft kept across visits never saves over a version someone else saved meanwhile.
 */
export interface SqlDraft {
  sql: string;
  base: string;
  query: number | null;
  version: string | null;
}

/** The draft for SQL just opened or saved: unedited, and of `query`'s version when it is a saved query. */
export const freshDraft = (sql: string, query: Pick<SavedQueryDto, "id" | "updatedAt"> | null): SqlDraft => ({
  sql,
  base: sql,
  query: query?.id ?? null,
  version: query?.updatedAt ?? null,
});

/** A kept draft read back; `null` when there is none this page can read. One kept before drafts had versions has none. */
export function parseSqlDraft(raw: string | null): SqlDraft | null {
  if (raw == null) return null;
  try {
    const d = JSON.parse(raw) as Partial<SqlDraft> | null;
    if (typeof d?.sql !== "string") return null;
    const query = typeof d.query === "number" ? d.query : null;
    return {
      sql: d.sql,
      base: typeof d.base === "string" ? d.base : "",
      query,
      version: query != null && typeof d.version === "string" ? d.version : null,
    };
  } catch {
    return null;
  }
}

/** The version sent for edits whose version isn't known: never an item's (those are ISO times), so it always conflicts. */
export const UNKNOWN_VERSION = "unknown";

/**
 * What to do when the saved query a draft belongs to arrives from the server (the page opened again, or the query asked
 * for again):
 * - `offer`: the draft is another query's, or SQL of its own; the page asks before replacing edits, as for any opening.
 * - `keep`: the draft is of this very version; keep what is typed, and know which query it is.
 * - `stale`: an answer older than the version the draft already holds (the page's own save came after it); ignore it.
 * - `load`: the query was saved again since, and nothing was typed: show the version saved now.
 * - `edited`: the query was saved again since, and the draft has edits: keep them, with the query open as of the
 *   version they were made on, so saving over it answers that it changed meanwhile and offers to reload, rather than
 *   putting older SQL over someone else's save.
 */
export type DraftReopen =
  | { kind: "offer" }
  | { kind: "keep"; open: SavedQueryDto }
  | { kind: "stale" }
  | { kind: "load" }
  | { kind: "edited"; open: SavedQueryDto };

export function reopenDraft(d: SqlDraft, saved: SavedQueryDto): DraftReopen {
  if (d.query !== saved.id) return { kind: "offer" };
  if (d.version === saved.updatedAt) return { kind: "keep", open: saved };
  // Versions are ISO times the store only moves forward, so an earlier one is an answer from before the draft's.
  if (d.version != null && saved.updatedAt < d.version) return { kind: "stale" };
  if (d.sql === d.base) return { kind: "load" };
  // A draft kept before drafts had versions saves as of a version no item has, so the store answers that it changed.
  return { kind: "edited", open: { ...saved, updatedAt: d.version ?? UNKNOWN_VERSION } };
}

/**
 * The open query after an answer that isn't about its SQL (sharing it): the answer, as of the version the editor's edits
 * were made on. That answer carries the version saved now, and taking it would let edits made on an older version save
 * over a newer one someone else saved meanwhile, which reopenDraft's `edited` exists to refuse.
 */
export function sharedOpen(open: SavedQueryDto | null, answer: SavedQueryDto): SavedQueryDto {
  return open && open.id === answer.id ? { ...answer, updatedAt: open.updatedAt } : answer;
}

/**
 * The draft and open query when a delete is undone: SQL unedited since is the version restored; edits are as of the
 * version the query was open at when it was deleted (`before`), so saving them over a version saved meanwhile still
 * answers that it changed. Restoring doesn't change an item's version.
 */
export function restoredQuery(d: SqlDraft, q: SavedQueryDto, before: string): { draft: SqlDraft; open: SavedQueryDto } {
  const version = d.sql === q.sql ? q.updatedAt : before;
  return {
    draft: { ...d, base: q.sql, query: q.id, version: version === UNKNOWN_VERSION ? null : version },
    open: { ...q, updatedAt: version },
  };
}

/** "Open in SQL" from a widget or a starter hands its SQL to the SQL page through this tab's session storage, never the address. */
export const HANDOFF_KEY = "keelson-sql-handoff";

export interface SqlHandoff {
  sql: string;
  title: string;
  params: ParamDef[];
}

/** Opens SQL in the SQL page: the page asks before replacing what is being edited. */
export function handOff(h: SqlHandoff): void {
  try {
    sessionStorage.setItem(HANDOFF_KEY, JSON.stringify(h));
  } catch {
    // Storage refused (a private window's quota): the page opens with its own draft.
  }
}

/** Takes what was handed to the SQL page, once. */
export function takeHandoff(): SqlHandoff | null {
  try {
    const raw = sessionStorage.getItem(HANDOFF_KEY);
    if (raw == null) return null;
    sessionStorage.removeItem(HANDOFF_KEY);
    const h = JSON.parse(raw) as Partial<SqlHandoff>;
    return typeof h?.sql === "string"
      ? { sql: h.sql, title: typeof h.title === "string" ? h.title : "", params: Array.isArray(h.params) ? h.params : [] }
      : null;
  } catch {
    return null;
  }
}

/** Where a dashboard's changes not yet saved are kept in this tab, so leaving the page and coming back keeps them. */
export const DASHBOARD_DRAFT_PREFIX = "keelson-dashboard-draft:";
export const dashboardDraftKey = (userId: number, dashboardId: string): string => `${DASHBOARD_DRAFT_PREFIX}${userId}:${dashboardId}`;

/** Keeps a dashboard's draft, with the version it was made from; `null` forgets it. */
export function keepDashboardDraft<T>(userId: number, dashboardId: string, updatedAt: string, draft: T | null): void {
  try {
    const key = dashboardDraftKey(userId, dashboardId);
    if (draft == null) sessionStorage.removeItem(key);
    else sessionStorage.setItem(key, JSON.stringify({ updatedAt, draft }));
  } catch {
    // Storage refused: the draft lives on the page only, as before.
  }
}

/**
 * What the dashboard page keeps as it is drawn. While editing, its changes (or nothing, when it has none). Not editing,
 * it leaves what was kept alone: opening a dashboard by a link without edit mode (the Dashboards list, the search, the
 * SQL page's Add to dashboard) must never drop changes kept from before. They go only when they are saved, cancelled,
 * replaced by the saved version or saved as a copy, each of which forgets them itself.
 */
export function followDashboardDraft<T>(userId: number, dashboardId: string, updatedAt: string, draft: T | null, dirty: boolean): void {
  if (draft == null) return;
  keepDashboardDraft(userId, dashboardId, updatedAt, dirty ? draft : null);
}

/** A dashboard's draft kept in this tab, with the version it was made from. */
export interface KeptDashboardDraft<T> {
  draft: T;
  /** The version the draft was made from. */
  updatedAt: string;
  /** The dashboard was saved again since (by this person elsewhere, or by someone else): the draft is still theirs to keep, never dropped without a word. */
  stale: boolean;
}

/** A dashboard's kept draft. One made from an older version comes back marked `stale`, so the page can ask what to do with it. */
export function keptDashboardDraft<T>(userId: number, dashboardId: string, updatedAt: string): KeptDashboardDraft<T> | null {
  try {
    const key = dashboardDraftKey(userId, dashboardId);
    const raw = sessionStorage.getItem(key);
    if (raw == null) return null;
    const kept = JSON.parse(raw) as { updatedAt?: unknown; draft?: T };
    if (typeof kept?.updatedAt === "string" && kept.draft != null) return { draft: kept.draft, updatedAt: kept.updatedAt, stale: kept.updatedAt !== updatedAt };
    // Not a draft this page wrote: nothing in it can be given back.
    sessionStorage.removeItem(key);
    return null;
  } catch {
    return null;
  }
}

/** Forgets a user's draft and anything handed over: signing out, so the next person on this browser starts clean. */
export function forgetDrafts(userId: number | null | undefined): void {
  try {
    if (userId != null) localStorage.removeItem(draftKey(userId));
  } catch {
    // Storage isn't available: nothing was kept.
  }
  try {
    sessionStorage.removeItem(HANDOFF_KEY);
  } catch {
    // As above.
  }
  try {
    const kept: string[] = [];
    for (let i = 0; i < sessionStorage.length; i++) {
      const k = sessionStorage.key(i);
      if (k?.startsWith(DASHBOARD_DRAFT_PREFIX)) kept.push(k);
    }
    for (const k of kept) sessionStorage.removeItem(k);
  } catch {
    // As above.
  }
}

/**
 * Where a dashboard's widgets run: the view at the top, narrowed to the one entity it may read (dashboardEntity).
 * Null when none of the view is in that entity, or it may read none: nothing runs.
 */
export function dashboardScope(
  dash: { visibility: string; entityId: number | null; sqlFrom?: SqlFrom },
  view: { key: string; accounts: readonly { id: string; entityId: number }[] },
  accounts: ScopeAccount[],
  entities: ScopeEntity[],
): string | null {
  const only = dashboardEntity(dash);
  if (only === undefined) return view.key;
  if (only === null) return null;
  const ids = view.accounts.filter((a) => a.entityId === only).map((a) => a.id);
  if (!ids.length) return null;
  if (ids.length === view.accounts.length) return view.key;
  return keyForAccounts(accounts, entities, ids);
}

/**
 * The choices a picker offers, with each value it holds that the view doesn't offer added (an account or entity
 * outside the view, from a default or a link): the field names every value the query is bound to, never "Any" or a
 * bare ID, and a multiple picker lists each so it can be unticked.
 */
export function pickItems(items: Record<string, string>, current: readonly string[], label: (value: string) => string): Record<string, string> {
  const outside = current.filter((v) => !(v in items));
  return outside.length ? { ...items, ...Object.fromEntries(outside.map((v) => [v, label(v)])) } : items;
}

/** The accounts and entities a table's notes name, one row each with why: what a coverage badge opens in full. */
export function noteRows(notes: readonly QueryNote[]): { name: string; kind: "Account" | "Entity"; why: string }[] {
  return notes.flatMap((n) => [
    ...n.accounts.map((a) => ({ name: a.name, kind: "Account" as const, why: n.text })),
    ...n.entities.map((e) => ({ name: e.name, kind: "Entity" as const, why: n.text })),
  ]);
}

/** The SQL page's own route. */
export const SQL_PATH = "/sql";

/**
 * The address that names saved query `id` (none when null), or null when `href` isn't the SQL page: a toast's Undo can
 * outlive the page, and must never write ?query= into another page's address. Without `keepValues` the p.* values go.
 */
export function queryAddress(href: string, id: number | null, keepValues: boolean): string | null {
  const url = new URL(href);
  if (url.pathname !== SQL_PATH) return null;
  if (!keepValues) for (const key of [...new Set(url.searchParams.keys())]) if (key.startsWith("p.")) url.searchParams.delete(key);
  if (id == null) url.searchParams.delete("query");
  else url.searchParams.set("query", String(id));
  return url.pathname + url.search + url.hash;
}

/** A message for a failed request, as people read it. */
export const messageOf = (e: unknown): string => (e instanceof Error ? e.message : String(e));

// ── Sharing ─────────────────────────────────────────────────────────────────────

/**
 * What choosing Private does, in the share dialog. Someone else's item goes back to its owner when the owner still
 * sees its entity, and only otherwise becomes the private item of whoever made the change.
 */
export function privateText(item: Pick<SavedItemMeta, "mine" | "owner">, what: string): string {
  if (item.mine) return `Only you see this ${what}.`;
  if (item.owner == null) return `Its owner's account was removed, so it becomes your own private ${what}.`;
  return `It goes back to ${item.owner}, and only they will see it. If ${item.owner} can no longer see it, it becomes yours instead.`;
}

/**
 * Whether the user still sees an item the server answered with after a change to its sharing. Someone else's item made
 * private goes back to its owner, and only they see it (an admin included): the page then lets it go.
 */
export function stillSeen(next: Pick<SavedItemMeta, "visibility" | "mine">): boolean {
  return next.visibility !== "private" || next.mine;
}

/** The toast once an item is private, from the item the server answered with: whose it is now. */
export function privateToast(title: string, next: Pick<SavedItemMeta, "mine" | "owner">): string {
  return next.mine ? `${title} is private` : `${title} went back to ${next.owner ?? "its owner"}, and only they see it`;
}

// ── Widgets ─────────────────────────────────────────────────────────────────────

/** A new widget's size: a table across the grid, a chart half of it, a number a quarter; rows of 80 px. */
export const WIDGET_SIZE: Record<WidgetKind, { w: number; h: number }> = {
  table: { w: 12, h: 4 },
  bar: { w: 6, h: 4 },
  line: { w: 6, h: 4 },
  donut: { w: 6, h: 4 },
  number: { w: 3, h: 2 },
  text: { w: 6, h: 2 },
};

/** A new widget below the last row of `widgets`, as wide as its kind needs, with an ID none of them has. */
export function newWidget(widgets: readonly Widget[], fields: Pick<Widget, "kind" | "title"> & Pick<Partial<Widget>, "sql" | "text" | "options">): Widget {
  const bottom = widgets.reduce((b, w) => Math.max(b, w.y + w.h), 0);
  const ids = new Set(widgets.map((w) => w.id));
  let n = widgets.length + 1;
  while (ids.has(`w${n}`)) n++;
  return { id: `w${n}`, x: 0, y: bottom, ...WIDGET_SIZE[fields.kind], ...fields };
}

/** A dashboard's parameters with those a new widget needs added: one a dashboard already has keeps its own setup. */
export function mergeParams(into: readonly ParamDef[], add: readonly ParamDef[]): ParamDef[] {
  const names = new Set(into.map((d) => d.name));
  return [...into, ...add.filter((d) => !names.has(d.name))];
}

/**
 * The parameters a dashboard saves with: those its widgets' SQL uses (`names`), each set up as it was, in the order it
 * had, and plain text for a new one. A parameter no widget uses any more is dropped, since saving refuses it.
 */
export function paramsInUse(names: Iterable<string>, known: readonly ParamDef[]): ParamDef[] {
  const used = new Set(names);
  const kept = known.filter((d) => used.has(d.name));
  const have = new Set(kept.map((d) => d.name));
  const added = [...used].filter((n) => !have.has(n)).map((n): ParamDef => ({ name: n, label: labelOf(n), type: "text", default: null }));
  return [...kept, ...added];
}

/** "since_days" → "Since days": what a new parameter is called until someone names it. */
export function labelOf(name: string): string {
  const words = name.replace(/_+/g, " ").trim();
  return (words ? words[0].toUpperCase() + words.slice(1) : name).slice(0, 60);
}

const ACRONYMS = new Set("api arn cidr cve cvss dns ecs eks epss http https iam id ip kev mfa os rds sla sql ssh tls url vpc waf".split(" "));

/** "http_status" → "HTTP status": a result's column as a dashboard heads it. A name someone wrote as words stays as it is. */
export function columnLabel(name: string): string {
  if (!/^[a-z][a-z0-9_]*$/.test(name)) return name;
  return labelOf(name)
    .split(" ")
    .map((w) => (ACRONYMS.has(w.toLowerCase()) ? w.toUpperCase() : w))
    .join(" ");
}

/** One step of a widget's Layout menu. */
export type LayoutStep = "left" | "right" | "up" | "down" | "wider" | "narrower" | "taller" | "shorter";
export const LAYOUT_STEPS: Record<LayoutStep, string> = {
  left: "Move left",
  right: "Move right",
  up: "Move up",
  down: "Move down",
  wider: "Wider",
  narrower: "Narrower",
  taller: "Taller",
  shorter: "Shorter",
};

/**
 * The widget one step on, kept on the grid (12 columns, x + w ≤ 12, 1 ≤ h ≤ 12, y ≤ 200), or null when it can't go
 * that way. A widget against the right edge grows to the left. placeWidget then moves the others out of its way.
 */
export function nudge(w: Widget, step: LayoutStep): Widget | null {
  switch (step) {
    case "left":
      return w.x > 0 ? { ...w, x: w.x - 1 } : null;
    case "right":
      return w.x + w.w < 12 ? { ...w, x: w.x + 1 } : null;
    case "up":
      return w.y > 0 ? { ...w, y: w.y - 1 } : null;
    case "down":
      return w.y < 200 ? { ...w, y: w.y + 1 } : null;
    case "wider":
      if (w.w >= 12) return null;
      return w.x + w.w < 12 ? { ...w, w: w.w + 1 } : { ...w, x: w.x - 1, w: w.w + 1 };
    case "narrower":
      return w.w > 1 ? { ...w, w: w.w - 1 } : null;
    case "taller":
      return w.h < 12 ? { ...w, h: w.h + 1 } : null;
    case "shorter":
      return w.h > 1 ? { ...w, h: w.h - 1 } : null;
  }
}

/** The step a key takes while a widget being edited has focus: the arrows move it, Shift and the arrows resize it. */
export function keyStep(key: string, shift: boolean): LayoutStep | null {
  switch (key) {
    case "ArrowLeft":
      return shift ? "narrower" : "left";
    case "ArrowRight":
      return shift ? "wider" : "right";
    case "ArrowUp":
      return shift ? "shorter" : "up";
    case "ArrowDown":
      return shift ? "taller" : "down";
    default:
      return null;
  }
}

/** The order widgets are read in, and stacked in on a phone: by row, then by column. */
export const readingOrder = (widgets: readonly Widget[]): Widget[] => [...widgets].sort((a, b) => a.y - b.y || a.x - b.x);

/** The grid: 80 px rows with 16 px between them. */
export const ROW_PX = 80;
export const GAP_PX = 16;
export const widgetHeight = (h: number): number => h * ROW_PX + (h - 1) * GAP_PX;

/** Whether a widget is as tall as what it holds: a number, a table, text, or bars that run across. A chart fills its height. */
export const flows = (w: Pick<Widget, "kind" | "options">): boolean =>
  w.kind === "number" || w.kind === "table" || w.kind === "text" || (w.kind === "bar" && !!w.options?.horizontal);

export interface PlacedWidget {
  /** Its first line on the drawn grid, from 1, and how many rows it takes. */
  row: number;
  span: number;
  /** It takes the height of what it holds, and at most the height it was given. */
  fits: boolean;
}

/** A widget with only a sentence to show: nothing matched, or a line over time has one point, as every new installation's has. */
export function nothingToDraw(w: Widget, result: QueryResult): boolean {
  if (!result.rows.length) return true;
  if (w.kind !== "line") return false;
  const shape = widgetShape(w.kind, result.columns, columnTypes(result.columns, result.rows, w.options?.types), w.options);
  if ("problem" in shape || shape.kind !== "line" || !shape.time) return false;
  return result.rows.every((row) => row[shape.x] === result.rows[0][shape.x]);
}

/**
 * Where widgets are drawn. A dashboard is kept on fixed rows, but a table of two rows in a space for ten, or a number in
 * a space for a chart, leaves a hole in the page. So widgets that share a row exactly and are all as tall as what they
 * hold get one row that fits them, and rows nothing sits in take no space. A chart with nothing to draw (`empty`) has
 * only that to say, so it is as tall as the sentence. While the dashboard is edited every widget has the size it was
 * given (`fixed`), so what Taller and Move down do shows.
 */
export function viewLayout(
  widgets: readonly Widget[],
  fixed: boolean,
  empty: ReadonlySet<string> = new Set(),
): { rows: string[]; at: Map<string, PlacedWidget> } {
  const rows: string[] = [];
  const at = new Map<string, PlacedWidget>();
  const px = `${ROW_PX}px`;
  if (fixed) {
    for (const w of widgets) {
      at.set(w.id, { row: w.y + 1, span: w.h, fits: false });
      while (rows.length < w.y + w.h) rows.push(px);
    }
    return { rows, at };
  }
  const draw = (band: Widget[], from: number, to: number) => {
    const one = band.every((w) => w.y === from && w.y + w.h === to && (flows(w) || empty.has(w.id)));
    const first = rows.length + 1;
    for (const w of band) at.set(w.id, one ? { row: first, span: 1, fits: true } : { row: first + w.y - from, span: w.h, fits: false });
    if (one) rows.push("auto");
    else for (let i = from; i < to; i++) rows.push(px);
  };
  let band: Widget[] = [];
  let end = 0;
  for (const w of readingOrder(widgets)) {
    if (band.length && w.y >= end) {
      draw(band, band[0].y, end);
      band = [];
    }
    end = band.length ? Math.max(end, w.y + w.h) : w.y + w.h;
    band.push(w);
  }
  if (band.length) draw(band, band[0].y, end);
  return { rows, at };
}

/** How much room the grid has: for its twelve columns, for two widgets side by side, or for one. */
export type GridRoom = "wide" | "pair" | "one";
/** From the grid's own width, not the window's: the open sidebar takes a quarter of a tablet's. */
export const gridRoom = (width: number): GridRoom => (width >= 760 ? "wide" : width >= 480 ? "pair" : "one");

/**
 * The widgets that take a whole row where only two fit side by side, in reading order: the ones wider than half the
 * grid, and one that would otherwise sit alone beside a hole.
 */
export function wholeRows(widgets: readonly Widget[]): Set<string> {
  const whole = new Set<string>();
  let waiting: string | null = null;
  for (const w of readingOrder(widgets)) {
    if (w.w > 6) {
      whole.add(w.id);
      if (waiting) whole.add(waiting);
      waiting = null;
    } else waiting = waiting ? null : w.id;
  }
  if (waiting) whole.add(waiting);
  return whole;
}

/** A copy's title, within the 120 characters a title may have. */
export const copyTitle = (title: string): string => `Copy of ${title}`.slice(0, 120);

/** When the data store moved on: widgets run again at most this often. */
export const MOVE_GAP_MS = 120_000;

/**
 * How many rows a widget asks for: a number needs its first row; a table, and a chart that draws the first CHART_ROWS,
 * ask for nothing and get the server's default, which KEELSON_QUERY_ROWS may hold below 1,000 (the web can't learn it).
 */
export const widgetLimit = (kind: string): number | undefined => (kind === "number" ? 1 : undefined);

/** What a widget says when the store was busy or moving through every quiet retry. */
export const BUSY_TEXT = "Keelson's SQL is busy. Refresh in a moment.";

/**
 * What a widget does with a failed run. A store that can't answer is the page's to say once, when the page waits for
 * it (`pageWaits`); otherwise, as in the Edit widget preview, the widget says the 503's message itself.
 */
export function widgetFailure(e: unknown, pageWaits: boolean): { unavailable: HttpError } | { error: { message: string; position: number | null } } {
  if (pageWaits && isUnavailable(e)) return { unavailable: e };
  if (isBusy(e) || isMove(e)) return { error: { message: BUSY_TEXT, position: null } };
  return { error: { message: messageOf(e), position: e instanceof HttpError ? e.position : null } };
}

/** The most characters of a file name the server keeps (cleanFilename in src/server/routes/data.ts). */
const FILE_NAME_MAX = 80;
const chars = (s: string) => Array.from(s);

/** A widget's CSV name, "<dashboard> - <widget>", within what the server keeps: the dashboard's part is shortened first. */
export function widgetFileName(dashboard: string, widget: string): string {
  const w = chars(widget.trim() || "widget").slice(0, FILE_NAME_MAX);
  const d = chars(dashboard.trim());
  const room = FILE_NAME_MAX - w.length - 3;
  if (!d.length || room < 1) return w.join("");
  return `${d.slice(0, room).join("").trimEnd()} - ${w.join("")}`;
}

/** A value as a number, when it is one: PostgreSQL's large integers and numerics arrive as text. */
export function numberOf(v: QueryValue): number | null {
  if (typeof v === "number") return Number.isFinite(v) ? v : null;
  if (typeof v === "string" && /^\s*-?(\d+\.?\d*|\.\d+)(e[-+]?\d+)?\s*$/i.test(v)) return Number(v);
  return null;
}

/** A number widget's value as its format says: a fraction as a percentage (0.42 → 42%, as the app shows rates), a size in bytes, or a plain number. */
export function formatValue(v: QueryValue, format?: "number" | "percent" | "bytes"): string {
  const n = numberOf(v);
  if (n == null) return v == null ? "Unknown" : String(v);
  if (format === "percent") return pct(n);
  if (format === "bytes") return formatBytes(n);
  // A mean of 49.26667 reads as 49.3; below 1 the decimals are what the number says.
  return num(Math.abs(n) >= 1 ? Math.round(n * 10) / 10 : n);
}

/** A time axis value in milliseconds: a date at local midnight (so it is drawn on its own day), a timestamp as the instant it is. */
export function timeOf(v: QueryValue, type: LogicalType | "unknown"): number | null {
  if (typeof v === "number") return Number.isFinite(v) ? v : null;
  if (typeof v !== "string") return null;
  const d = /^(\d{4})-(\d{2})-(\d{2})$/.exec(v);
  if (d && type !== "timestamp") return new Date(Number(d[1]), Number(d[2]) - 1, Number(d[3])).getTime();
  const t = Date.parse(v);
  return Number.isFinite(t) ? t : null;
}

/** The colours a chart takes from the theme, passed in so this file stays free of the DOM. */
export interface ChartPalettes {
  /** Kumo's categorical colours, in their fixed order. */
  categorical: (i: number) => string;
  /** The grey of "Other". */
  other: string;
  /** Keelson's severity colours, by severity, with info and unknown. */
  severity: Record<string, string>;
}

/** At most this many series or slices get a colour; the rest fold into one grey Other. */
export const MAX_COLOURED = 6;
const SEVERITY_KEYS: readonly string[] = [...SEVERITIES, "unknown"];
export const OTHER_KEY = "\u0000other";

/** The fields a triage change can be of (triage_events.field), as the Triaged page names them. */
const TRIAGE_FIELDS: Record<string, string> = { status: "Status", owner: "Owner", note: "Note", due_date: "Due date", accept_until: "Accepted until" };

/** What a series, slice or bar is called: a severity's, status's, platform's or triage field's own label, else its key. */
export function seriesName(key: string): string {
  if (key === OTHER_KEY) return "Other";
  if (key === "unknown") return "Unknown";
  if ((TRIAGE_STATUSES as readonly string[]).includes(key)) return STATUS_LABEL[key as keyof typeof STATUS_LABEL];
  if (Object.hasOwn(TRIAGE_FIELDS, key)) return TRIAGE_FIELDS[key];
  if ((SEVERITIES as readonly string[]).includes(key)) return SEVERITY_LABEL[key as keyof typeof SEVERITY_LABEL];
  if (isProvider(key)) return PROVIDER_INFO[key].label;
  return key;
}

/**
 * The order series are coloured in, by a key that is the same whatever order the rows came in: severities in
 * severity order with their own colours, platforms in the pickers' order, anything else by its total, largest first.
 * The first six keep a colour; the others are returned in `folded`.
 */
export function colourOrder(
  items: readonly { key: string; total: number }[],
  palette: ChartPalettes,
): { coloured: { key: string; color: string }[]; folded: string[] } {
  const keys = items.map((i) => i.key);
  let order: string[];
  let color: (key: string, i: number) => string = (_k, i) => palette.categorical(i);
  if (keys.length && keys.every((k) => SEVERITY_KEYS.includes(k))) {
    order = SEVERITY_KEYS.filter((k) => keys.includes(k));
    color = (k) => palette.severity[k] ?? palette.other;
  } else if (keys.length && keys.every((k) => isProvider(k))) {
    order = PROVIDERS.filter((p) => keys.includes(p));
  } else {
    const totals = new Map(items.map((i) => [i.key, i.total]));
    order = [...keys].sort((a, b) => (totals.get(b) ?? 0) - (totals.get(a) ?? 0) || (a < b ? -1 : a > b ? 1 : 0));
  }
  return { coloured: order.slice(0, MAX_COLOURED).map((k, i) => ({ key: k, color: color(k, i) })), folded: order.slice(MAX_COLOURED) };
}

export interface ChartSeries {
  key: string;
  name: string;
  color: string;
  /** One value per x, null where the series has none. */
  values: (number | null)[];
}
export interface ChartData {
  /** The x values: labels on a category axis, milliseconds on a time axis, in drawing order. */
  xs: (string | number)[];
  series: ChartSeries[];
  time: boolean;
}

const add = (a: number | null, b: number | null) => (a == null ? b : b == null ? a : a + b);
const keyOf = (v: QueryValue) => (v == null ? "unknown" : String(v));

/** A bar or line chart's series from a result's first CHART_ROWS rows and its shape: a long result pivoted, a wide one read across. */
export function chartData(
  rows: readonly QueryValue[][],
  shape: Extract<WidgetShape, { kind: "bar" | "line" }>,
  types: readonly (LogicalType | "unknown")[],
  palette: ChartPalettes,
): ChartData {
  const time = shape.time;
  const xOf = (v: QueryValue): string | number | null => (time ? timeOf(v, types[shape.x] ?? "unknown") : v == null ? "Unknown" : String(v));
  const xs: (string | number)[] = [];
  const at = new Map<string | number, number>();
  const slot = (x: string | number) => {
    let i = at.get(x);
    if (i == null) {
      i = xs.length;
      at.set(x, i);
      xs.push(x);
    }
    return i;
  };
  const raw = new Map<string, Map<number, number | null>>();
  const put = (key: string, i: number, v: number | null) => {
    const m = raw.get(key) ?? new Map<number, number | null>();
    m.set(i, add(m.get(i) ?? null, v));
    raw.set(key, m);
  };
  const wideKeys = new Map<string, string>();
  for (const row of rows.slice(0, CHART_ROWS)) {
    const x = xOf(row[shape.x]);
    if (x == null) continue;
    const i = slot(x);
    if (shape.long) put(keyOf(row[shape.long.seriesColumn]), i, numberOf(row[shape.long.valueColumn]));
    else
      for (const s of shape.series) {
        const key = s.key ?? s.name;
        wideKeys.set(key, s.name);
        put(key, i, numberOf(row[s.column]));
      }
  }
  // A time axis runs from the earliest point; a category axis keeps the order the query gave.
  let order = xs.map((_, i) => i);
  if (time) order = order.sort((a, b) => (xs[a] as number) - (xs[b] as number));
  const totals = [...raw].map(([key, m]) => ({ key, total: [...m.values()].reduce<number>((t, v) => t + Math.abs(v ?? 0), 0) }));
  const { coloured, folded } = colourOrder(totals, palette);
  const line = (key: string) => order.map((i) => raw.get(key)?.get(i) ?? null);
  const series: ChartSeries[] = coloured.map(({ key, color }) => ({
    key,
    name: wideKeys.has(key) ? columnLabel(wideKeys.get(key)!) : seriesName(key),
    color,
    values: line(key),
  }));
  if (folded.length)
    series.push({
      key: OTHER_KEY,
      name: "Other",
      color: palette.other,
      values: order.map((i) => folded.reduce<number | null>((t, k) => add(t, raw.get(k)?.get(i) ?? null), null)),
    });
  return { xs: order.map((i) => xs[i]), series, time };
}

export interface Slice {
  key: string;
  name: string;
  value: number;
  color: string;
}

/** A donut's slices from a result's first CHART_ROWS rows: values added up by label, coloured like series, with what is past the sixth folded into Other. */
export function donutData(rows: readonly QueryValue[][], shape: Extract<WidgetShape, { kind: "donut" }>, palette: ChartPalettes): Slice[] {
  const sums = new Map<string, number>();
  for (const row of rows.slice(0, CHART_ROWS)) {
    const v = numberOf(row[shape.value]);
    if (v == null || v <= 0) continue;
    const k = keyOf(row[shape.label]);
    sums.set(k, (sums.get(k) ?? 0) + v);
  }
  const { coloured, folded } = colourOrder(
    [...sums].map(([key, total]) => ({ key, total })),
    palette,
  );
  const slices = coloured.map(({ key, color }) => ({ key, name: seriesName(key), value: sums.get(key) ?? 0, color }));
  const rest = folded.reduce((t, k) => t + (sums.get(k) ?? 0), 0);
  if (folded.length) slices.push({ key: OTHER_KEY, name: "Other", value: rest, color: palette.other });
  return slices;
}

// ── A text widget's markup ──────────────────────────────────────────────────────

export type Inline =
  | { kind: "text"; text: string }
  | { kind: "bold"; children: Inline[] }
  | { kind: "code"; text: string }
  | { kind: "link"; label: string; href: string }
  | { kind: "break" };

const INLINE = /`([^`\n]+)`|\[([^\]\n]+)\]\(([^()\s]+)\)|\*\*([^*\n](?:[^\n]*?[^*\n])?)\*\*/g;

function inline(text: string, bold: boolean): Inline[] {
  const out: Inline[] = [];
  const push = (t: string) => {
    const lines = t.split("\n");
    lines.forEach((l, i) => {
      if (i > 0) out.push({ kind: "break" });
      if (l) out.push({ kind: "text", text: l });
    });
  };
  let last = 0;
  for (const m of text.matchAll(INLINE)) {
    const at = m.index ?? 0;
    if (m[4] !== undefined && bold) continue;
    push(text.slice(last, at));
    if (m[1] !== undefined) out.push({ kind: "code", text: m[1] });
    else if (m[2] !== undefined) out.push({ kind: "link", label: m[2], href: m[3] });
    else out.push({ kind: "bold", children: inline(m[4], true) });
    last = at + m[0].length;
  }
  push(text.slice(last));
  return out;
}

/**
 * A text widget's paragraphs: blank lines between paragraphs, **bold**, `code` and [links](…), and a line break where
 * the text has one. Anything else is text as written: the widget draws these with React elements, never as HTML, and
 * checks each link with safeHref when it draws it.
 */
export function parseMarkup(text: string): Inline[][] {
  return text
    .replace(/\r\n?/g, "\n")
    .split(/\n[ \t]*\n/)
    .map((p) => p.replace(/^\n+|\n+$/g, ""))
    .filter((p) => p.trim() !== "")
    .map((p) => inline(p, false));
}
