// A query's result, shared by the SQL page and table widgets: what the result
// says about itself above it (an error and where it points, rows cut off, data that
// isn't current, coverage notes), and the rows, drawn as the app's pages draw the
// same values. A value is drawn by the catalog column it comes from (its role),
// never by its column's name alone, and any link in it goes through safeHref.
// Copy and CSV keep the raw values.

import { memo, useCallback, useDeferredValue, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Banner, Button, Dialog, Link, Table, cn, useKumoToastManager } from "@cloudflare/kumo";
import { ArrowsClockwiseIcon, ClockIcon, WarningCircleIcon, WarningIcon } from "@phosphor-icons/react";
import type { DataStatus, FindingsTriageResponse, QueryColumn, QueryNote, QueryResult, QueryValue } from "../../../src/shared/data/api.ts";
import type { ColumnRole, LogicalType } from "../../../src/shared/data/types.ts";
import { TABLE_BY_NAME } from "../../../src/shared/data/catalog.ts";
import { columnTypes, widgetRoles } from "../../../src/shared/data/dashboard.ts";
import { FINGERPRINT_RE, safeHref } from "../../../src/shared/data/links.ts";
import {
  api,
  dashboardName,
  dateOnly,
  dateTime,
  isProvider,
  num,
  plural,
  PROVIDER_INFO,
  SEVERITIES,
  TRIAGE_STATUSES,
  useApi,
  withScope,
  type Finding,
  type HttpError,
  type ProviderId,
  type Severity,
  type TriageStatus,
} from "../lib.ts";
import { useShell } from "../shell.tsx";
import {
  afterStatus,
  atText,
  columnLabel,
  formatValue,
  freshnessText,
  messageOf,
  refusedWait,
  STATUS_POLL_MS,
  statusText,
  type StoreWait,
} from "../lib/query.ts";
import { AccountName, DialogHeader, NoRows, PlatformMark, ProviderIcon, SeverityBadge, StatusBadge } from "./ui.tsx";
import { MoreNames } from "./full-list.tsx";
import { usePaged } from "./paging.tsx";
import { CopyMenu, DownloadCsvButton, SelectPage, SelectRow, SelectionBar, downloadCsv, useSelection, type CopyItem } from "./selection.tsx";
import { BulkTriageDialog } from "./triage.tsx";

// ── What a result says about itself ─────────────────────────────────────────────

/** An error to show above a result: the request's own, or one that stopped the rows part way (QueryResult.error). */
export interface ShownError {
  message: string;
  position: number | null;
}

const accountsText = (names: string[], noun: [string, string]) => (
  <>
    {names.slice(0, 3).join(", ")}
    <MoreNames names={names} shown={3} title={noun[1][0].toUpperCase() + noun[1].slice(1)} noun={noun} />
  </>
);

/** One coverage note, the same under a result and on a dashboard's coverage line. */
export function NoteLine({ note }: { note: QueryNote }) {
  const { can } = useShell();
  const accounts = note.accounts.map((a) => a.name);
  const table = <code className="font-mono text-[0.95em]">{note.table}</code>;
  if (note.kind === "sonar_off")
    return (
      <span>
        {table}:{" "}
        {note.entities.length ? (
          <>
            {accountsText(
              note.entities.map((e) => e.name),
              ["entity", "entities"],
            )}
            .{" "}
          </>
        ) : null}
        {note.text}
        {can("accounts") &&
          note.entities.map((e) => (
            <span key={e.id}>
              {" "}
              <Link href={`/accounts/add/internet?entity=${e.id}`}>
                {note.entities.length > 1 ? `Watch ${e.name} from the internet` : "Watch from the internet"}
              </Link>
            </span>
          ))}
      </span>
    );
  if (note.kind === "not_applicable")
    return (
      <span>
        {table}: {note.text}
      </span>
    );
  return (
    <span>
      {table} {note.kind === "unknown" ? "isn't read" : "is only partly read"}
      {accounts.length ? <> for {accountsText(accounts, ["account", "accounts"])}</> : null}. {note.text}
    </span>
  );
}

/**
 * Above a result, in this order: the error and where it points; rows cut off, with a way to more; data that
 * isn't current; one line per coverage note; how long it took and how many rows came back.
 */
export function ResultNotices({
  sql,
  error,
  result,
  onMore,
  moreBusy,
  onExport,
  triageChanged,
}: {
  /** The SQL the error's position is in. */
  sql: string;
  error: ShownError | null;
  result: QueryResult | null;
  /** Runs again with 1,000 more rows; absent where that isn't offered (a widget). */
  onMore?: () => void;
  moreBusy?: boolean;
  /** Downloads the whole result as CSV. */
  onExport?: () => void;
  triageChanged?: boolean;
}) {
  const shown = error ?? result?.error ?? null;
  const fresh = result ? freshnessText(result.freshness, dateTime) : null;
  return (
    <div className="flex flex-col gap-2">
      {shown && (
        <Banner
          variant="error"
          icon={<WarningCircleIcon weight="fill" />}
          title={shown.message}
          description={
            shown.position != null ? `The query stopped ${atText(sql, shown.position)}.` : result?.error ? "The rows below are what came before it." : undefined
          }
        />
      )}
      {result && (
        <ul className="m-0 flex list-none flex-col gap-1 p-0 text-sm text-kumo-subtle">
          {result.truncated && (
            <li className="flex flex-wrap items-center gap-x-2">
              <WarningIcon className="shrink-0 text-kumo-warning" aria-hidden />
              <span>
                Showing the first {plural(result.rows.length, "row")}
                {result.truncated === "bytes" ? ", as much as Keelson sends at once." : "."}
              </span>
              {onMore && result.truncated === "rows" && <Link render={<button type="button" disabled={moreBusy} onClick={onMore} />}>Show 1,000 more</Link>}
              {onExport && <Link render={<button type="button" onClick={onExport} />}>Download CSV for more rows.</Link>}
            </li>
          )}
          {fresh && (
            <li className="flex items-center gap-2">
              <ClockIcon className="shrink-0 text-kumo-warning" aria-hidden />
              <span>{fresh}</span>
            </li>
          )}
          {result.notes.map((n, i) => (
            <li key={i} className="flex items-start gap-2">
              <WarningIcon className="mt-0.5 shrink-0 text-kumo-warning" aria-hidden />
              <NoteLine note={n} />
            </li>
          ))}
          {triageChanged && (
            <li className="flex items-center gap-2">
              <ArrowsClockwiseIcon className="shrink-0" aria-hidden />
              <span>Triage changed: run again to see it.</span>
            </li>
          )}
          <li className="tabular-nums">
            {plural(result.rows.length, "row")} in {num(Math.round(result.elapsedMs))} ms
          </li>
        </ul>
      )}
    </div>
  );
}

// ── Waiting for the data store ──────────────────────────────────────────────────

/**
 * The data store's status for the view, asked again every 5 s while `polling`. Null until the first answer of
 * this poll, so an earlier poll's last answer is never read as today's. A status that says the store runs queries
 * isn't a reason to run one again by itself: useDataWait decides when.
 */
export function useDataStatus(polling: boolean): DataStatus | null {
  const { view } = useShell();
  const { data, reload, setData } = useApi<DataStatus>(polling ? withScope("/api/data/status", view.key) : null);
  useEffect(() => {
    if (!polling) return;
    const timer = setInterval(() => void reload(), STATUS_POLL_MS);
    return () => {
      clearInterval(timer);
      setData(null);
    };
  }, [polling, reload, setData]);
  return polling ? data : null;
}

export interface DataWaitState {
  /** Set while the store refused (503) and hasn't answered since. */
  wait: StoreWait | null;
  /** The store's status, asked every 5 s while waiting, or while `poll`. */
  status: DataStatus | null;
  /** A 503 that isn't a move: start waiting, or count one more refusal of the try sent again. */
  refused: (e: HttpError) => void;
  /** Stop waiting. The refusals counted so far carry over to the next wait until `answered`. */
  clear: () => void;
  /** A query came back: the next wait starts from a 5 s delay again. */
  answered: () => void;
}

/**
 * Waiting for a data store that refused. The status is asked every 5 s, and `onRetry` is called when it is
 * time to ask the store again: as soon as it runs queries after being seen not running them (building, restarting,
 * failed), else after retryDelay (5 s, doubling to 5 minutes, or Retry-After). The page sends one request then and
 * reports what came back with refused, clear and answered. A store whose status says ready while it refuses (its disk
 * below the floor, an account it can't read) is so never asked in a loop.
 */
export function useDataWait(onRetry: () => void, poll = false): DataWaitState {
  const [wait, setWait] = useState<StoreWait | null>(null);
  const status = useDataStatus(wait != null || poll);
  const retry = useRef(onRetry);
  retry.current = onRetry;
  const current = useRef(wait);
  current.current = wait;
  const carried = useRef(0);
  useEffect(() => {
    if (!wait || !status) return;
    const next = afterStatus(wait, status, Date.now());
    if (next === wait) return;
    setWait(next);
    if (next.retrying) retry.current();
  }, [wait, status]);
  const refused = useCallback((e: HttpError) => setWait((w) => refusedWait(w, e, Date.now(), carried.current)), []);
  const clear = useCallback(() => {
    carried.current = current.current?.tries ?? carried.current;
    setWait(null);
  }, []);
  const answered = useCallback(() => {
    carried.current = 0;
  }, []);
  return { wait, status, refused, clear, answered };
}

/** What shows while the data store can't answer: its status in words, which changes as it gets there. */
export function DataWait({ status, message }: { status: DataStatus | null; message: string }) {
  return (
    <p role="status" className="flex items-center justify-center gap-2 px-4 py-10 text-center text-sm text-kumo-subtle">
      <ClockIcon className="shrink-0" aria-hidden />
      {statusText(status, message)}
    </p>
  );
}

// ── Values ────────────────────────────────────────────────────────────────────

interface Col {
  name: string;
  type: LogicalType | "unknown";
  role: ColumnRole | null;
  /** A catalog column: values are shown as stored (an ID isn't 1,234). A computed one gets thousands separators. */
  stored: boolean;
  nullMeans: "unknown" | "none";
}

/** How to read each column: its role and what NULL means come from the catalog column its origin names. */
export function resultColumns(columns: readonly QueryColumn[]): Col[] {
  const roles = widgetRoles(columns);
  return columns.map((c, i) => {
    const def = c.origin ? TABLE_BY_NAME.get(c.origin.table)?.columns.find((d) => d.name === c.origin?.column) : undefined;
    return { name: c.name, type: c.type, role: roles[i] ?? null, stored: !!c.origin, nullMeans: def?.nullMeans ?? "unknown" };
  });
}

/** A value as Copy and CSV keep it. */
export const rawText = (v: QueryValue): string => (v == null ? "" : String(v));

const isTrue = (v: QueryValue) => v === true || v === 1 || v === "true";
const asList = (v: QueryValue): unknown[] | null => {
  if (typeof v !== "string" || !v.startsWith("[")) return null;
  try {
    const parsed: unknown = JSON.parse(v);
    return Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
};
const itemText = (x: unknown) => (typeof x === "string" ? x : JSON.stringify(x));

/** What the row's other columns say, for values that depend on them (overdue, an account, a platform). */
interface RowContext {
  overdue: number;
  account: number;
  platform: number;
  hasEntity: boolean;
  /** Long text goes on to a second line, so a dashboard's card shows its columns side by side; the SQL page keeps one line a row. */
  wrap: boolean;
  accounts: Map<string, { display: string; provider: ProviderId; entityId: number }>;
  entities: Map<number, string>;
  showJson: (text: string) => void;
}

function Linked({ value }: { value: string }) {
  const href = safeHref(value);
  if (!href) return <>{value}</>;
  if (href.kind === "app") return <Link href={href.path}>{value}</Link>;
  return (
    <Link href={href.url} target="_blank" rel="noopener noreferrer">
      {href.host}
    </Link>
  );
}

function ShortList({ items, title }: { items: string[]; title: string }) {
  if (!items.length) return <span className="text-kumo-inactive">None</span>;
  return (
    <span>
      {items.slice(0, 3).join(", ")}
      <MoreNames names={items} shown={3} title={title} noun={["value", "values"]} />
    </span>
  );
}

/** One value, drawn as the app's own pages draw it when its column has a role, else by its type. */
function Value({ v, col, row, ctx }: { v: QueryValue; col: Col; row: QueryValue[]; ctx: RowContext }): ReactNode {
  if (v == null) return <span className="text-kumo-inactive">{col.nullMeans === "none" ? "None" : "Unknown"}</span>;
  const s = String(v);
  switch (col.role) {
    case "severity":
      if ((SEVERITIES as readonly string[]).includes(s)) return <SeverityBadge severity={s as Severity} />;
      break;
    case "status":
    case "triage_status":
      if ((TRIAGE_STATUSES as readonly string[]).includes(s))
        return <StatusBadge status={s as TriageStatus} overdue={ctx.overdue >= 0 && isTrue(row[ctx.overdue])} />;
      break;
    case "platform":
      if (isProvider(s))
        return (
          <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
            <ProviderIcon provider={s} className="h-3.5 w-3.5" />
            {PROVIDER_INFO[s].label}
          </span>
        );
      break;
    case "account": {
      const a = ctx.accounts.get(s);
      if (!a) break;
      const entity = ctx.hasEntity ? null : ctx.entities.get(a.entityId);
      return (
        <span className="inline-flex min-w-0 items-center gap-1.5 whitespace-nowrap" title={s}>
          {entity && <span className="text-kumo-subtle">{entity} /</span>}
          <AccountName name={a.display} provider={a.provider} />
        </span>
      );
    }
    case "entity": {
      const name = ctx.entities.get(Number(v));
      if (name) return <span title={`Entity ${s}`}>{name}</span>;
      break;
    }
    case "check":
      return <Link href={`/checks?q=${encodeURIComponent(s)}`}>{s}</Link>;
    case "fingerprint":
      if (FINGERPRINT_RE.test(s))
        return (
          <Link href={`/findings/${s}`} className="font-mono">
            {s}
          </Link>
        );
      break;
    case "repository": {
      const account = ctx.account >= 0 ? row[ctx.account] : null;
      const href =
        account != null ? `/repositories/${encodeURIComponent(String(account))}/${encodeURIComponent(s)}` : `/repositories?q=${encodeURIComponent(s)}`;
      return <Link href={href}>{s}</Link>;
    }
    case "image":
      return <Link href={`/images?q=${encodeURIComponent(s)}`}>{s}</Link>;
    case "console_link": {
      const href = safeHref(s);
      if (href?.kind === "external")
        return (
          <Link href={href.url} target="_blank" rel="noopener noreferrer">
            Open in the {dashboardName(href.url)}
          </Link>
        );
      if (href?.kind === "app") return <Link href={href.path}>Open</Link>;
      break;
    }
    case "labels": {
      const list = asList(v);
      if (list) return <ShortList items={list.map(itemText)} title={col.name} />;
      break;
    }
    case "spans": {
      const list = (asList(v) ?? []).filter(isProvider);
      const from = ctx.platform >= 0 ? row[ctx.platform] : null;
      if (list.length) return isProvider(from) ? <PlatformMark provider={from} spans={list} always /> : <PlatformMark provider={list} always label />;
      break;
    }
  }
  if (typeof v === "boolean" || (col.type === "boolean" && (v === 0 || v === 1))) return isTrue(v) ? "Yes" : "No";
  if (col.name === "href" && typeof v === "string") return <Linked value={v} />;
  if (typeof v === "number") {
    const text = col.stored ? s : ctx.wrap ? formatValue(v) : num(v);
    return (
      <span className="tabular-nums" title={text === s ? undefined : s}>
        {text}
      </span>
    );
  }
  if (col.type === "timestamp" && !Number.isNaN(Date.parse(s)))
    return (
      <span className="whitespace-nowrap" title={s}>
        {dateTime(s)}
      </span>
    );
  if (col.type === "date" && /^\d{4}-\d{2}-\d{2}$/.test(s)) return <span className="whitespace-nowrap">{dateOnly(s)}</span>;
  if (col.type === "json" || ((col.type === "text" || col.type === "unknown") && /^[[{]/.test(s))) {
    const list = asList(v);
    if (list) return <ShortList items={list.map(itemText)} title={col.name} />;
    if (col.type === "json" || s.length > 80)
      return (
        <Link render={<button type="button" title="Show all of it" onClick={() => ctx.showJson(s)} />} className="font-mono text-xs">
          {s.length > 60 ? `${s.slice(0, 60)}…` : s}
        </Link>
      );
  }
  return (
    <span
      // A short name (a region, a hostname) stays whole; the room goes to the text that needs it.
      className={!ctx.wrap ? "block max-w-md truncate" : s.length <= 28 ? "whitespace-nowrap" : "line-clamp-2 max-w-md break-words"}
      title={s.length > 40 ? s : undefined}
    >
      {s}
    </span>
  );
}

// ── The rows ──────────────────────────────────────────────────────────────────

const EMPTY: QueryValue[][] = [];

function JsonDialog({ text, onClose }: { text: string; onClose: () => void }) {
  const pretty = useMemo(() => {
    try {
      return JSON.stringify(JSON.parse(text), null, 2);
    } catch {
      return text;
    }
  }, [text]);
  return (
    <Dialog.Root open onOpenChange={(o) => !o && onClose()}>
      <Dialog size="lg" className="p-6">
        <DialogHeader title="Value" />
        <pre className="m-0 max-h-[60vh] overflow-auto rounded-lg bg-kumo-recessed p-3 font-mono text-xs whitespace-pre-wrap text-kumo-default">{pretty}</pre>
        <div className="mt-4 flex justify-end">
          <Dialog.Close
            render={(p) => (
              <Button {...p} variant="secondary">
                Close
              </Button>
            )}
          />
        </div>
      </Dialog>
    </Dialog.Root>
  );
}

/**
 * A result's rows: fifty a page, picked rows copied a column at a time or downloaded as CSV, and findings among them
 * triaged in bulk. `runKey` changes with each run, so the selection and the page start over with new rows.
 *
 * On the SQL page its columns are headed by the names people type. In a dashboard's card (`embedded`) it reads like the
 * app's other lists: headings in words, rows that scroll under them, and a footer that counts the rows and holds what
 * can be done with the picked ones.
 */
export const ResultTable = memo(function ResultTable({
  result,
  runKey,
  name,
  onTriaged,
  scope,
  embedded = false,
  columns,
  className,
}: {
  result: QueryResult;
  runKey: string | number;
  /** The CSV's file name. */
  name: string;
  /** The view the result is from: its findings are looked up there, not in whichever view is picked by then. */
  scope?: string;
  /** Picked findings were triaged: the result no longer shows their current state. */
  onTriaged?: () => void;
  /** In a dashboard's card, whose height it keeps to. */
  embedded?: boolean;
  /** The columns drawn, by position; every one of them without it. The CSV keeps them all. */
  columns?: readonly number[];
  className?: string;
}) {
  const { session, view, can } = useShell();
  const toasts = useKumoToastManager();
  const toast = useRef(toasts);
  toast.current = toasts;
  // New rows are drawn at low priority, so the page stays responsive while a large result goes in.
  const shown = useDeferredValue(result);
  const cols = useMemo(() => resultColumns(shown.columns), [shown.columns]);
  const rows = shown.rows ?? EMPTY;
  const keys = useMemo(() => rows.map((_, i) => String(i)), [rows]);
  const selection = useSelection(runKey);
  const { shown: page, pager } = usePaged(keys, runKey);
  const [json, setJson] = useState<string | null>(null);
  const [triage, setTriage] = useState<Finding[] | null>(null);
  const [loadingTriage, setLoadingTriage] = useState(false);

  const ctx = useMemo<RowContext>(() => {
    const index = (role: ColumnRole) => cols.findIndex((c) => c.role === role);
    return {
      overdue: cols.findIndex((c) => c.name === "overdue"),
      account: index("account"),
      platform: index("platform"),
      hasEntity: cols.some((c) => c.name === "entity_id"),
      wrap: embedded,
      accounts: new Map((session.accounts ?? []).map((a) => [a.id, { display: a.display, provider: a.provider, entityId: a.entityId }])),
      entities: new Map((session.entities ?? []).map((e) => [e.id, e.name])),
      showJson: setJson,
    };
  }, [cols, embedded, session.accounts, session.entities]);

  const fingerprint = cols.findIndex((c) => c.role === "fingerprint");
  const picked = useCallback(() => rows.filter((_, i) => selection.has(String(i))), [rows, selection]);
  // In a card, numbers line up on their last digit, as in the app's other lists. Names that are numbers (an entity's ID) don't.
  const numeric = useMemo(() => {
    if (!embedded) return new Set<number>();
    const types = columnTypes(result.columns, rows);
    return new Set(result.columns.flatMap((c, i) => ((types[i] === "integer" || types[i] === "real") && !c.name.endsWith("_id") ? [i] : [])));
  }, [embedded, result.columns, rows]);
  const drawn = useMemo(() => (columns ?? cols.map((_, i) => i)).filter((i) => i < cols.length), [columns, cols]);
  const heading = (c: Col) => (embedded ? columnLabel(c.name) : c.name);
  const copyItems = (from: () => QueryValue[][]): CopyItem[] =>
    drawn.map((i) => ({
      label: heading(cols[i]),
      run: () => ({ lines: from().map((r) => rawText(r[i])), what: ["value", "values"] as [string, string] }),
    }));
  const csv = (from: QueryValue[][]) => downloadCsv(name, [cols.map((c) => c.name), ...from.map((r) => r.map(rawText))]);

  const openTriage = async () => {
    const fps = [
      ...new Set(
        picked()
          .map((r) => r[fingerprint])
          .filter((v): v is string => typeof v === "string" && FINGERPRINT_RE.test(v)),
      ),
    ];
    if (!fps.length) return;
    setLoadingTriage(true);
    try {
      const found: Finding[] = [];
      // The current fields of each finding, from the control store: the SQL data can lag behind a triage change.
      for (let i = 0; i < fps.length; i += 200) {
        const query = fps
          .slice(i, i + 200)
          .map((fp) => `fp=${fp}`)
          .join("&");
        const res = await api<FindingsTriageResponse>(withScope(`/api/findings/triage?${query}`, scope ?? view.key));
        found.push(...res.findings);
      }
      if (!found.length) toast.current.add({ title: "None of these findings are in the latest scans", variant: "info" });
      else setTriage(found);
    } catch (e) {
      toast.current.add({ title: "Couldn't read the findings", description: messageOf(e), variant: "error" });
    } finally {
      setLoadingTriage(false);
    }
  };

  if (!cols.length) return <NoRows>The query returned no columns.</NoRows>;
  const pageKeys = page;
  const triageable = fingerprint >= 0 && can("triage");
  const bar = (selection.keys.size > 0 || selection.all) && (
    <SelectionBar selection={selection} noun={["row", "rows"]} total={rows.length} pageKeys={pageKeys}>
      <CopyMenu items={copyItems(picked)} />
      <DownloadCsvButton onClick={() => csv(picked())} />
      {triageable && (
        <Button variant="secondary" loading={loadingTriage} onClick={() => void openTriage()}>
          Triage {plural(new Set(picked().map((r) => r[fingerprint])).size, "finding")}
        </Button>
      )}
    </SelectionBar>
  );
  return (
    <div className={cn("flex min-w-0 flex-col", embedded && "min-h-0 flex-1", className)}>
      {!embedded && (
        <div className="flex flex-wrap items-center gap-2 border-b border-kumo-hairline bg-kumo-base p-3">
          {bar || (rows.length > 0 && <CopyMenu label="Copy shown" items={copyItems(() => rows)} />)}
        </div>
      )}
      <div className={cn("bg-kumo-base", embedded ? "min-h-0 flex-1 overflow-auto" : "overflow-x-auto")}>
        {!rows.length ? (
          <NoRows>No rows.</NoRows>
        ) : (
          <Table layout="auto">
            <Table.Header variant="compact" sticky={embedded}>
              <Table.Row>
                <Table.Head className="w-10">
                  <SelectPage selection={selection} keys={pageKeys} />
                </Table.Head>
                {drawn.map((i) => (
                  <Table.Head
                    key={i}
                    className={cn("whitespace-nowrap", numeric.has(i) && "text-right")}
                    title={embedded ? `The column ${cols[i].name} in this widget's SQL` : cols[i].type === "unknown" ? undefined : cols[i].type}
                  >
                    {heading(cols[i])}
                  </Table.Head>
                ))}
              </Table.Row>
            </Table.Header>
            <Table.Body>
              {page.map((k) => {
                const row = rows[Number(k)];
                return (
                  <Table.Row key={k}>
                    <Table.Cell>
                      <SelectRow selection={selection} id={k} label={`Select row ${Number(k) + 1}`} />
                    </Table.Cell>
                    {drawn.map((i) => (
                      <Table.Cell key={i} className={cn("text-sm", !embedded && "align-top", numeric.has(i) && "text-right")}>
                        <Value v={row[i]} col={cols[i]} row={row} ctx={ctx} />
                      </Table.Cell>
                    ))}
                  </Table.Row>
                );
              })}
            </Table.Body>
          </Table>
        )}
      </div>
      {(pager || embedded) && (
        <div
          className={cn(
            "flex shrink-0 flex-wrap items-center gap-3 border-t border-kumo-hairline bg-kumo-base px-3 py-2.5 text-sm text-kumo-subtle",
            !(embedded && bar) && "justify-between",
          )}
        >
          {embedded && bar}
          {/* A card's pager counts the rows itself, and has little room beside it. */}
          {!(embedded && (bar || (pager && !result.truncated))) && (
            <span>{result.truncated && embedded ? `The first ${plural(rows.length, "row")}: Download CSV has more` : plural(rows.length, "row")}</span>
          )}
          {pager}
        </div>
      )}
      {json != null && <JsonDialog text={json} onClose={() => setJson(null)} />}
      {triage && (
        <BulkTriageDialog
          findings={triage}
          onClose={() => setTriage(null)}
          onSaved={() => {
            setTriage(null);
            selection.clear();
            onTriaged?.();
          }}
        />
      )}
    </div>
  );
});
