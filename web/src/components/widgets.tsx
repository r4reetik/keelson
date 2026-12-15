// A dashboard's widgets: each runs its query in the current view through a
// queue of two, shows a skeleton until its first result and then keeps its last one,
// dimmed, while it runs again. A busy or moving data store is asked again quietly, and
// only then does the widget say so. Number (ui.tsx's Stat), table and text widgets are
// drawn here; charts come from widget-charts.tsx, loaded only when a dashboard has one.
// A widget says what limits its result: an account table that doesn't apply to the
// view, one that couldn't be read, a parameter to fill in, or a result that fits no chart.

import { lazy, memo, Suspense, useEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { Button, Dialog, DropdownMenu, Link, SkeletonLine, cn, useKumoToastManager } from "@cloudflare/kumo";
import { ArrowSquareOutIcon, CodeIcon, CopyIcon, DotsThreeIcon, DownloadSimpleIcon, WarningIcon } from "@phosphor-icons/react";
import type { ParamDef, QueryParamValue, QueryResult } from "../../../src/shared/data/api.ts";
import { columnTypes, widgetShape, type Widget, type WidgetShape } from "../../../src/shared/data/dashboard.ts";
import { safeHref } from "../../../src/shared/data/links.ts";
import { type HttpError, navigate, num } from "../lib.ts";
import {
  atText,
  bindParams,
  coverageOf,
  cutFileText,
  exportCsv,
  formatValue,
  handOff,
  isAbort,
  messageOf,
  missingText,
  noteKey,
  numberOf,
  paramsToUrl,
  parseMarkup,
  retrying,
  runQuery,
  widgetFailure,
  widgetFileName,
  widgetLimit,
  type Inline,
  type widgetQueue,
} from "../lib/query.ts";
import { Card, DialogHeader, Stat } from "./ui.tsx";
import { NoteLine, ResultTable, type ShownError } from "./query-results.tsx";
import { ProblemsBanner, usedParams } from "./saved-dialogs.tsx";
import { copyText } from "./selection.tsx";
import { SqlEditor } from "./sql-editor.tsx";

const WidgetChart = lazy(() => import("./widget-charts.tsx").then((m) => ({ default: m.WidgetChart })));

/** The grid: 80 px rows with 16 px between them. */
export const ROW_PX = 80;
export const GAP_PX = 16;
export const widgetHeight = (h: number): number => h * ROW_PX + (h - 1) * GAP_PX;
/** A card's title strip, and the padding around a card's body. */
const STRIP_PX = 48;
const PAD_PX = 32;

export type Queue = ReturnType<typeof widgetQueue>;

/** What every widget of a dashboard runs with. The page keeps it one object until something in it changes. */
export interface WidgetEnv {
  queue: Queue;
  /**
   * Where widgets run: the current view's scope key, narrowed to the entity a dashboard is shared with
   * (dashboardScope). Null when none of the view is in that entity: no widget runs.
   */
  scope: string | null;
  defs: readonly ParamDef[];
  values: Record<string, QueryParamValue>;
  /** Changes on Refresh and when the data store moves on: every widget runs again. */
  runKey: number;
  /** The notes the dashboard shows once, under its parameters. */
  shared: ReadonlySet<string>;
  /** The dashboard's title, for file names. */
  dashboard: string;
  onResult: (id: string, result: QueryResult | null) => void;
  /** The data store can't answer at all (503): the page shows that once, for every widget. Without it (the Edit widget preview) the widget shows the 503 itself. */
  onUnavailable?: (e: HttpError) => void;
}

export interface WidgetRun {
  result: QueryResult | null;
  error: ShownError | null;
  running: boolean;
  /** Required parameters without a value: the widget doesn't run until they have one. */
  missing: ParamDef[];
  /** The values it ran with, for Download CSV and Open in SQL. */
  params: Record<string, QueryParamValue>;
  /** The view its result is from, for triaging its rows. */
  scope: string | null;
  /** Nothing runs: none of the view is in the entity the dashboard is shared with. */
  away: boolean;
}

/** Runs a widget's query whenever its SQL, the view, a parameter it uses or the run key changes. */
export function useWidgetRun(id: string, kind: Widget["kind"], sql: string | null, env: WidgetEnv): WidgetRun {
  const used = useMemo(() => (sql ? usedParams(sql) : []), [sql]);
  const bound = useMemo(() => bindParams(env.defs, env.values, used), [env.defs, env.values, used]);
  const paramsKey = JSON.stringify(bound.params);
  const missingKey = bound.missing.map((d) => d.name).join(",");
  const [state, setState] = useState<Omit<WidgetRun, "params" | "away">>({
    result: null,
    error: null,
    running: false,
    missing: [],
    scope: null,
  });
  const report = useRef(env.onResult);
  report.current = env.onResult;
  const unavailable = useRef(env.onUnavailable);
  unavailable.current = env.onUnavailable;

  // biome-ignore lint/correctness/useExhaustiveDependencies: paramsKey and missingKey stand for bound, which is a new object each time
  useEffect(() => {
    if (!sql || kind === "text") return;
    const scope = env.scope;
    if (scope == null) {
      setState({ result: null, error: null, running: false, missing: [], scope });
      report.current(id, null);
      return;
    }
    if (bound.missing.length) {
      setState({ result: null, error: null, running: false, missing: bound.missing, scope });
      report.current(id, null);
      return;
    }
    const ctrl = new AbortController();
    // Another view's result never stays on screen under this one; within a view, the last result stays, dimmed.
    setState((s) => (s.scope === scope ? { ...s, running: true, missing: [] } : { result: null, error: null, running: true, missing: [], scope }));
    retrying(() => env.queue((signal) => runQuery({ sql, params: bound.params, limit: widgetLimit(kind) }, scope, signal), ctrl.signal), {
      signal: ctrl.signal,
      busyTries: 3,
      moveTries: 3,
      jitter: true,
    })
      .then((result) => {
        if (ctrl.signal.aborted) return;
        setState({ result, error: null, running: false, missing: [], scope });
        report.current(id, result);
      })
      .catch((e: unknown) => {
        if (ctrl.signal.aborted || isAbort(e)) return;
        const failed = widgetFailure(e, unavailable.current != null);
        if ("unavailable" in failed) {
          setState((s) => ({ ...s, running: false }));
          unavailable.current?.(failed.unavailable);
          return;
        }
        setState({ result: null, error: failed.error, running: false, missing: [], scope });
        report.current(id, null);
      });
    return () => ctrl.abort();
  }, [id, kind, sql, env.scope, env.queue, env.runKey, paramsKey, missingKey]);

  return {
    result: state.result,
    error: state.error,
    running: state.running,
    missing: state.missing,
    params: bound.params,
    scope: state.scope,
    away: env.scope == null,
  };
}

// ── Text ────────────────────────────────────────────────────────────────────────

function InlineNodes({ nodes }: { nodes: Inline[] }): ReactNode {
  return nodes.map((n, i) => {
    switch (n.kind) {
      case "text":
        return n.text;
      case "break":
        return <br key={i} />;
      case "code":
        return (
          <code key={i} className="rounded bg-kumo-tint px-1 py-0.5 font-mono text-[0.9em]">
            {n.text}
          </code>
        );
      case "bold":
        return (
          <strong key={i} className="font-semibold text-kumo-default">
            <InlineNodes nodes={n.children} />
          </strong>
        );
      case "link": {
        const href = safeHref(n.href);
        // A link Keelson can't vouch for is shown as its words, never as a link.
        if (!href) return n.label;
        if (href.kind === "app")
          return (
            <Link key={i} href={href.path}>
              {n.label}
            </Link>
          );
        return (
          <span key={i}>
            <Link href={href.url} target="_blank" rel="noopener noreferrer">
              {n.label}
            </Link>
            {n.label !== href.host && <span className="text-kumo-subtle"> ({href.host})</span>}
          </span>
        );
      }
    }
  });
}

/** A text widget: its small markup drawn with React elements, never as HTML. */
export function TextBody({ text }: { text: string }) {
  const paragraphs = useMemo(() => parseMarkup(text), [text]);
  if (!paragraphs.length) return <p className="m-0 text-sm text-kumo-subtle">No text yet.</p>;
  return (
    <div className="flex flex-col gap-3 text-sm leading-6 text-kumo-default">
      {paragraphs.map((p, i) => (
        <p key={i} className="m-0">
          <InlineNodes nodes={p} />
        </p>
      ))}
    </div>
  );
}

// ── What limits a result ────────────────────────────────────────────────────────

function Quiet({ children, tone = "subtle" }: { children: ReactNode; tone?: "subtle" | "danger" }) {
  return (
    <div
      className={cn("flex h-full min-h-12 items-center justify-center px-3 text-center text-sm", tone === "danger" ? "text-kumo-danger" : "text-kumo-subtle")}
    >
      <div className="max-w-md">{children}</div>
    </div>
  );
}

function ErrorText({ error, sql }: { error: ShownError; sql: string }) {
  return (
    <Quiet tone="danger">
      {error.message}
      {error.position != null && ` The query stopped ${atText(sql, error.position)}.`}
    </Quiet>
  );
}

/** The result's state before its rows: why there is nothing to draw, or null when there is something. */
function blocker(run: WidgetRun, sql: string): ReactNode {
  if (run.away) return <Quiet>Not run: this dashboard reads only one entity's accounts, and none of them are in view, as the note above it says.</Quiet>;
  if (run.missing.length) return <Quiet>{missingText(run.missing)}</Quiet>;
  if (run.error && !run.result) return <ErrorText error={run.error} sql={sql} />;
  if (!run.result) return null;
  const cov = coverageOf(run.result);
  if (cov.notApplicable) return <Quiet>Doesn't apply to the accounts in view.</Quiet>;
  if (cov.notRead) return <Quiet>Not read: Keelson couldn't read what this widget asks about for the accounts in view.</Quiet>;
  if (!run.result.rows.length) return <Quiet>Nothing matches</Quiet>;
  return null;
}

function Skeleton() {
  return (
    <div className="flex flex-col gap-2 p-1" aria-hidden>
      <SkeletonLine />
      <SkeletonLine />
      <SkeletonLine />
    </div>
  );
}

/** "Partial: 3 of 5 accounts", when some of the accounts a widget reads weren't fully read. */
function partialText(result: QueryResult | null): string | null {
  if (!result) return null;
  const cov = coverageOf(result);
  return cov.partial && !cov.notRead && !cov.notApplicable ? `Partial: ${num(cov.partial.read)} of ${num(cov.partial.of)} accounts` : null;
}

// ── The widget's body ───────────────────────────────────────────────────────────

/** A table widget's rows start over with each new result. */
const runKeyOf = (widget: Widget, result: QueryResult) => `${widget.id}:${result.freshness.version}:${result.elapsedMs}`;

/** A widget's result, drawn as its kind and shape say; shared by the dashboard and the Edit widget preview. */
export function WidgetBody({ widget, run, height }: { widget: Widget; run: WidgetRun; height: number }) {
  const sql = widget.sql ?? "";
  const result = run.result;
  const types = useMemo(() => (result ? columnTypes(result.columns, result.rows, widget.options?.types) : []), [result, widget.options?.types]);
  const shape = useMemo<WidgetShape | { problem: string } | null>(
    () => (result && widget.kind !== "text" ? widgetShape(widget.kind, result.columns, types, widget.options) : null),
    [result, types, widget.kind, widget.options],
  );
  if (widget.kind === "text") return <TextBody text={widget.text ?? ""} />;
  const stop = blocker(run, sql);
  if (stop) return stop;
  if (!result) return <Skeleton />;
  if (!shape) return null;
  if ("problem" in shape) return <Quiet>{shape.problem}</Quiet>;
  const dim = run.running ? "opacity-60 transition-opacity" : "transition-opacity";
  if (shape.kind === "table")
    return (
      <div className={cn("h-full overflow-auto", dim)}>
        <ResultTable result={result} runKey={runKeyOf(widget, result)} name={widget.title || "widget"} scope={run.scope ?? undefined} />
      </div>
    );
  // A number is a Stat of its own, with its title and menu in it: NumberStat.
  if (shape.kind === "number") return null;
  return (
    <div className={dim}>
      <Suspense fallback={<div style={{ height }} />}>
        <WidgetChart title={widget.title} result={result} shape={shape} types={types} options={widget.options} height={height} />
      </Suspense>
    </div>
  );
}

/** A number's value as its format says, linked when its row says where it leads, and its caption and note for under it. */
function numberParts(
  result: QueryResult,
  shape: Extract<WidgetShape, { kind: "number" }>,
  format: "number" | "percent" | "bytes" | undefined,
  running: boolean,
): { value: ReactNode; note: ReactNode } {
  const row = result.rows[0];
  const text = formatValue(row[shape.value], format);
  const caption = shape.label != null && row[shape.label] != null ? String(row[shape.label]) : null;
  const note = shape.note != null && row[shape.note] != null ? String(row[shape.note]) : null;
  const href = shape.href != null ? safeHref(row[shape.href]) : null;
  const linked =
    href?.kind === "app" ? (
      <Link href={href.path}>{text}</Link>
    ) : href?.kind === "external" ? (
      <Link href={href.url} target="_blank" rel="noopener noreferrer">
        {text}
      </Link>
    ) : (
      text
    );
  // A number that leads outside Keelson says where, as a table's cell and a text widget's link do: its address is
  // built from what the query read, and the dashboard's author may not be the one who clicks it.
  const away = href?.kind === "external" ? href.host : null;
  return {
    value: (
      <span className={cn("transition-opacity", running && "opacity-60")} title={numberOf(row[shape.value]) == null ? undefined : String(row[shape.value])}>
        {linked}
      </span>
    ),
    note:
      caption || note || away ? (
        <>
          {caption && <span className="block text-kumo-default">{caption}</span>}
          {note && <span className="block">{note}</span>}
          {away && (
            <span className="inline-flex items-center gap-1">
              <ArrowSquareOutIcon aria-hidden />
              Opens {away}
            </span>
          )}
        </>
      ) : undefined,
  };
}

/**
 * A number widget is ui.tsx's Stat: its title and menu on top, its value drawn as every Stat draws one, and
 * under it what limits the result. Shared by the dashboard and the Edit widget preview.
 */
export function NumberStat({ widget, run, actions, markers }: { widget: Widget; run: WidgetRun; actions?: ReactNode; markers?: ReactNode }) {
  const result = run.result;
  const shape = useMemo(
    () => (result ? widgetShape("number", result.columns, columnTypes(result.columns, result.rows, widget.options?.types), widget.options) : null),
    [result, widget.options],
  );
  const cov = result ? coverageOf(result) : null;
  let value: ReactNode;
  let note: ReactNode;
  let body: ReactNode = null;
  if (cov?.notRead && !cov.notApplicable)
    value = (
      <span className="text-kumo-subtle" title="Keelson couldn't read what this number counts for the accounts in view.">
        Not read
      </span>
    );
  else {
    const stop = blocker(run, widget.sql ?? "");
    if (stop) body = stop;
    else if (!result || !shape) body = <Skeleton />;
    else if ("problem" in shape) body = <Quiet>{shape.problem}</Quiet>;
    else if (shape.kind === "number") ({ value, note } = numberParts(result, shape, widget.options?.format, run.running));
  }
  return (
    <Stat label={widget.title} value={value} note={note} actions={actions} className="overflow-hidden">
      <div className="min-h-0 flex-1">{body}</div>
      {markers}
    </Stat>
  );
}

// ── The card ────────────────────────────────────────────────────────────────────

function ViewSqlDialog({
  widget,
  problems,
  onOpenInSql,
  onClose,
}: {
  widget: Widget;
  problems: string[];
  /** Absent when the dashboard reads none of the view: its SQL isn't handed to the SQL page to run there. */
  onOpenInSql?: () => void;
  onClose: () => void;
}) {
  const toasts = useKumoToastManager();
  const toast = useRef(toasts);
  toast.current = toasts;
  const sql = widget.sql ?? "";
  return (
    <Dialog.Root open onOpenChange={(o) => !o && onClose()}>
      <Dialog size="xl" className="flex max-h-[85vh] flex-col p-6">
        <DialogHeader
          title={widget.title || "Widget"}
          description="The query behind this widget. It runs in the view you pick, with the dashboard's parameters."
        />
        <div className="flex min-h-0 flex-col gap-3 overflow-y-auto">
          <ProblemsBanner problems={problems} what="widget" />
          <SqlEditor
            value={sql}
            onChange={() => {}}
            readOnly
            label={`SQL of ${widget.title || "the widget"}`}
            rows={Math.min(18, sql.split("\n").length + 1)}
          />
        </div>
        <div className="mt-6 flex flex-wrap justify-end gap-2">
          <Button
            variant="secondary"
            icon={<CopyIcon />}
            onClick={() =>
              void copyText(sql).then(
                () => toast.current.add({ title: "Copied the SQL", variant: "success" }),
                (e: unknown) => toast.current.add({ title: "Couldn't copy", description: messageOf(e), variant: "error" }),
              )
            }
          >
            Copy
          </Button>
          <Button
            variant="primary"
            icon={<ArrowSquareOutIcon />}
            disabled={!onOpenInSql}
            title={onOpenInSql ? undefined : "Its widgets don't run in this view, so its SQL isn't opened here either"}
            onClick={onOpenInSql}
          >
            Open in SQL
          </Button>
        </div>
      </Dialog>
    </Dialog.Root>
  );
}

/** The widget's menu: View SQL, Open in SQL, Download CSV. */
function WidgetMenu({ widget, env, run, problems }: { widget: Widget; env: WidgetEnv; run: WidgetRun; problems: string[] }) {
  const toasts = useKumoToastManager();
  const toast = useRef(toasts);
  toast.current = toasts;
  const [viewing, setViewing] = useState(false);
  const sql = widget.sql ?? "";
  // The SQL page opens with the widget's SQL and the dashboard's values for its parameters, so it answers the same, in
  // the view the widget ran in. A dashboard that reads none of the view (shared with another entity, or SQL that came
  // from one) hands nothing over: without a scope the SQL page would take the view at the top, which the widget may not read.
  const away = env.scope == null;
  const openInSql = () => {
    if (env.scope == null) return;
    const names = new Set(usedParams(sql));
    const defs = env.defs.filter((d) => names.has(d.name));
    handOff({ sql, title: widget.title, params: defs });
    // In the view the widget ran in, which a dashboard shared with an entity narrows to that entity.
    const search = paramsToUrl(defs, env.values, new URLSearchParams({ scope: env.scope })).toString();
    navigate(`/sql?${search}`);
  };
  const download = async () => {
    try {
      if (env.scope == null) return;
      const { truncated, rows } = await exportCsv({ sql, params: run.params, filename: widgetFileName(env.dashboard, widget.title) }, env.scope);
      if (truncated) toast.current.add({ title: "The file was cut short", description: cutFileText(truncated, rows), variant: "info" });
    } catch (e) {
      toast.current.add({ title: "Couldn't download the CSV", description: messageOf(e), variant: "error" });
    }
  };
  return (
    <>
      <DropdownMenu>
        <DropdownMenu.Trigger
          render={
            <Button variant="ghost" size="sm" shape="square" aria-label={`More for ${widget.title || "this widget"}`} icon={<DotsThreeIcon weight="bold" />} />
          }
        />
        <DropdownMenu.Content>
          <DropdownMenu.Item icon={CodeIcon} onClick={() => setViewing(true)}>
            View SQL
          </DropdownMenu.Item>
          <DropdownMenu.Item icon={ArrowSquareOutIcon} disabled={away} onClick={openInSql}>
            Open in SQL
          </DropdownMenu.Item>
          <DropdownMenu.Item icon={DownloadSimpleIcon} disabled={run.missing.length > 0 || run.away} onClick={() => void download()}>
            Download CSV
          </DropdownMenu.Item>
        </DropdownMenu.Content>
      </DropdownMenu>
      {viewing && <ViewSqlDialog widget={widget} problems={problems} onOpenInSql={away ? undefined : openInSql} onClose={() => setViewing(false)} />}
    </>
  );
}

/** Notes a widget's result has that the dashboard's line doesn't already say, and its stale names, as one marker. */
function Markers({
  result,
  shared,
  problems,
  partial,
}: {
  result: QueryResult | null;
  shared: ReadonlySet<string>;
  problems: string[];
  partial: string | null;
}) {
  const own = (result?.notes ?? []).filter((n) => !shared.has(noteKey(n)));
  if (!own.length && !problems.length && !partial) return null;
  return (
    <div className="flex flex-col gap-1 text-xs text-kumo-subtle">
      {partial && (
        <span className="inline-flex items-center gap-1.5">
          <WarningIcon className="shrink-0 text-kumo-warning" aria-hidden />
          {partial}
        </span>
      )}
      {problems.length > 0 && (
        <span className="inline-flex items-center gap-1.5" title={problems.join("\n")}>
          <WarningIcon className="shrink-0 text-kumo-warning" aria-hidden />
          Uses names this Keelson no longer has: see View SQL.
        </span>
      )}
      {own.map((n) => (
        <span key={noteKey(n)} className="inline-flex items-start gap-1.5">
          <WarningIcon className="mt-0.5 shrink-0 text-kumo-warning" aria-hidden />
          <NoteLine note={n} />
        </span>
      ))}
    </div>
  );
}

/**
 * One widget on the grid, `h` rows tall. A number is a Stat; the rest a Card with the widget's menu in its title strip.
 * `actions` holds the edit controls while the dashboard is being edited.
 */
export const WidgetCard = memo(function WidgetCard({
  widget,
  env,
  problems,
  actions,
  onKeyDown,
  className,
}: {
  widget: Widget;
  env: WidgetEnv;
  problems: string[];
  actions?: ReactNode;
  /** Arrow keys move the widget and Shift+arrows resize it, while editing. */
  onKeyDown?: (e: KeyboardEvent<HTMLDivElement>) => void;
  className?: string;
}) {
  const sql = widget.kind === "text" ? null : (widget.sql ?? null);
  const run = useWidgetRun(widget.id, widget.kind, sql, env);
  const total = widgetHeight(widget.h);
  const partial = partialText(run.result);
  // While the dashboard is edited, a widget has its edit controls and no menu: Open in SQL would leave the page and its changes.
  const menu = sql && !actions ? <WidgetMenu widget={widget} env={env} run={run} problems={problems} /> : null;
  const frame = cn("h-full min-w-0", onKeyDown && "rounded-lg outline-none focus-visible:ring-2 focus-visible:ring-kumo-focus", className);

  if (widget.kind === "number")
    return (
      <Frame className={frame} onKeyDown={onKeyDown} name={widget.title || "Number"}>
        <NumberStat
          widget={widget}
          run={run}
          actions={
            actions || menu ? (
              <>
                {actions}
                {menu}
              </>
            ) : undefined
          }
          markers={<Markers result={run.result} shared={env.shared} problems={problems} partial={partial} />}
        />
      </Frame>
    );

  const flush = widget.kind === "table" && !!run.result && !blocker(run, widget.sql ?? "");
  const hasStrip = !!(widget.title || menu || actions);
  const markers = <Markers result={run.result} shared={env.shared} problems={problems} partial={partial} />;
  const marked = !!partial || problems.length > 0 || (run.result?.notes ?? []).some((n) => !env.shared.has(noteKey(n)));
  // The body fills what the strip and the card's padding leave; a chart needs its height in pixels.
  const bodyHeight = Math.max(48, total - (hasStrip ? STRIP_PX : 0) - (flush ? 0 : PAD_PX));
  const chartHeight = Math.max(60, bodyHeight - (marked ? 28 : 0));
  return (
    <Frame className={frame} onKeyDown={onKeyDown} name={widget.title || "Widget"}>
      <Card
        className="h-full"
        flush={flush}
        title={hasStrip ? widget.title || " " : undefined}
        actions={
          hasStrip ? (
            <>
              {actions}
              {menu}
            </>
          ) : undefined
        }
      >
        <div className="flex flex-col overflow-hidden" style={{ height: bodyHeight }}>
          <div className={cn("min-h-0 flex-1", widget.kind === "text" || flush ? "overflow-auto" : "overflow-hidden")}>
            <WidgetBody widget={widget} run={run} height={chartHeight} />
          </div>
          {marked && <div className={flush ? "border-t border-kumo-hairline px-3 py-2" : "pt-2"}>{markers}</div>}
        </div>
      </Card>
    </Frame>
  );
});

/**
 * A widget's outer box. While the dashboard is edited it is a group that takes the focus and the arrow keys that move
 * and resize it, and its name says so to a screen reader; otherwise it is only a box.
 */
function Frame({
  className,
  onKeyDown,
  name,
  children,
}: {
  className: string;
  onKeyDown?: (e: KeyboardEvent<HTMLDivElement>) => void;
  name: string;
  children: ReactNode;
}) {
  if (!onKeyDown) return <div className={className}>{children}</div>;
  return (
    // biome-ignore lint/a11y/useSemanticElements: a fieldset groups form controls and is laid out at its content's width; this is one widget's box
    <div
      role="group"
      aria-roledescription="widget"
      aria-label={`${name}: arrow keys move it, Shift and arrow keys resize it`}
      aria-keyshortcuts="ArrowLeft ArrowRight ArrowUp ArrowDown Shift+ArrowLeft Shift+ArrowRight Shift+ArrowUp Shift+ArrowDown"
      // biome-ignore lint/a11y/noNoninteractiveTabindex: while editing, a widget takes the arrow keys that move it
      tabIndex={0}
      onKeyDown={onKeyDown}
      className={className}
    >
      {children}
    </div>
  );
}
