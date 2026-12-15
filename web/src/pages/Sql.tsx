// The SQL page: the schema of the accounts in view beside an editor, and the
// result of a query run in the current view. Queries only read; each runs with the
// viewer's own access in the view picked at the top, so the same SQL answers for an
// account, an entity or every account. The draft is kept in this browser per user and
// forgotten at sign-out; a saved query is opened from the address (?query=<id>), with
// its parameters there too (p.<name>), so a link keeps both.

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Banner, Button, Dialog, DropdownMenu, Input, LayerCard, Select, useKumoToastManager } from "@cloudflare/kumo";
import {
  DotsThreeIcon,
  DownloadSimpleIcon,
  FloppyDiskIcon,
  FolderOpenIcon,
  LinkIcon,
  PlayIcon,
  ShareNetworkIcon,
  SlidersHorizontalIcon,
  SquaresFourIcon,
  StopIcon,
  TableIcon,
  TrashIcon,
  TreeStructureIcon,
} from "@phosphor-icons/react";
import type {
  CoverageResponse,
  DashboardDto,
  DashboardSummary,
  ParamDef,
  QueryParamValue,
  QueryResult,
  SavedQueryDto,
  SchemaResponse,
} from "../../../src/shared/data/api.ts";
import { columnTypes, widgetShape, type WidgetKind } from "../../../src/shared/data/dashboard.ts";
import { MSG } from "../../../src/shared/data/messages.ts";
import { api, emitRoute, HttpError, navigate, plural, setParams, useApi, useLocation, useNarrow } from "../lib.ts";
import {
  bindParams,
  canShowMore,
  cutFileText,
  DEFAULT_LIMIT,
  draftKey,
  exportCsv,
  freshDraft,
  isAbort,
  isBusy,
  mergeParams,
  messageOf,
  missingText,
  MORE_ROWS,
  newWidget,
  NOTHING_SHOWN,
  paramsFromUrl,
  paramsToUrl,
  parseSqlDraft,
  queryAddress,
  reopenDraft,
  requestOf,
  restoredQuery,
  retrying,
  runQuery,
  sharedOpen,
  shownAfter,
  takeHandoff,
  type Shown,
  type ShownQuery,
  type SqlDraft,
} from "../lib/query.ts";
import { useScopedApi, useShell } from "../shell.tsx";
import { defsFor, ParamFields } from "../components/params.tsx";
import { DataWait, ResultNotices, ResultTable, useDataWait } from "../components/query-results.tsx";
import { DeleteSavedDialog, OpenQueryDialog, ProblemsBanner, SaveQueryDialog, usedParams, type OpenedQuery } from "../components/saved-dialogs.tsx";
import { SchemaBrowser } from "../components/schema-browser.tsx";
import { copyText } from "../components/selection.tsx";
import { ShareDialog } from "../components/share-dialog.tsx";
import { SqlEditor, type SqlEditorHandle } from "../components/sql-editor.tsx";
import { DialogHeader, Page } from "../components/ui.tsx";

const STARTER = `-- Open findings in the view, by severity. Ctrl+Enter runs it (⌘+Enter on a Mac).
SELECT severity, count(*) AS findings
FROM findings
WHERE is_open
GROUP BY severity
ORDER BY findings DESC
`;

function readDraft(userId: number): SqlDraft {
  try {
    const d = parseSqlDraft(localStorage.getItem(draftKey(userId)));
    if (d) return d;
  } catch {
    // Storage refused: start from the example.
  }
  return freshDraft(STARTER, null);
}

function writeDraft(userId: number, d: SqlDraft): void {
  try {
    localStorage.setItem(draftKey(userId), JSON.stringify(d));
  } catch {
    // Storage is full or refused: the draft lives as long as the page.
  }
}

/**
 * Names the saved query in the address, while the SQL page is the page shown. Opening another query from the page
 * starts from its parameters' defaults, so the last query's values are dropped; a link's own values, or a dashboard's
 * handed over with its SQL, are kept.
 */
function showQuery(id: number | null, keepValues: boolean): void {
  const to = queryAddress(location.href, id, keepValues);
  if (to != null && to !== location.pathname + location.search + location.hash) {
    history.replaceState(null, "", to);
    emitRoute();
  }
}

/** What replaces the editor's SQL: a saved query, an example, or a widget's SQL handed over from a dashboard. */
interface Opening {
  sql: string;
  title: string;
  params: ParamDef[];
  query: SavedQueryDto | null;
  keepValues: boolean;
}

const KIND_LABEL: Record<Exclude<WidgetKind, "text">, string> = { table: "Table", number: "Number", bar: "Bar chart", line: "Line chart", donut: "Donut" };

export default function SqlPage() {
  const { session } = useShell();
  // Someone else signing in on this page (from another tab) starts from their own draft, with nothing of the last person's.
  return <SqlWorkspace key={session.user?.id ?? 0} userId={session.user?.id ?? 0} />;
}

function SqlWorkspace({ userId }: { userId: number }) {
  const { session, view, can } = useShell();
  const loc = useLocation();
  const narrow = useNarrow();
  const toasts = useKumoToastManager();
  const toast = useRef(toasts);
  toast.current = toasts;
  const editor = useRef<SqlEditorHandle>(null);

  const schema = useScopedApi<SchemaResponse>("/api/data/schema");
  const coverage = useScopedApi<CoverageResponse>("/api/data/coverage");

  // ── The editor and what is open in it ──
  const [draft, setDraft] = useState<SqlDraft>(() => readDraft(userId));
  const sql = draft.sql;
  const setSql = useCallback((next: string) => setDraft((d) => ({ ...d, sql: next })), []);
  // Written as it changes, never later: a write after signing out would bring the draft back for the next person.
  useEffect(() => writeDraft(userId, draft), [draft, userId]);
  const draftRef = useRef(draft);
  draftRef.current = draft;
  const [open, setOpen] = useState<SavedQueryDto | null>(null);
  const [setup, setSetup] = useState<ParamDef[]>([]);
  const [title, setTitle] = useState("");
  const [asking, setAsking] = useState<Opening | null>(null);
  const [dialog, setDialog] = useState<"open" | "save" | "share" | "delete" | "dashboard" | "schema" | null>(null);
  // "See all saved queries" in the search across the app lands here with ?find=: the Open dialog, searching for it.
  const [finding, setFinding] = useState("");
  const find = loc.params.get("find");
  useEffect(() => {
    if (find == null) return;
    setFinding(find);
    setDialog("open");
    setParams({ find: null });
  }, [find]);

  // ── The result ──
  const [shown, setShown] = useState<Shown>(NOTHING_SHOWN);
  const { result, error } = shown;
  const [running, setRunning] = useState(false);
  const [busy, setBusy] = useState(false);
  const [runId, setRunId] = useState(0);
  const [triageChanged, setTriageChanged] = useState(false);
  const running$ = useRef<AbortController | null>(null);
  // A toast's Undo can outlive the page: what it calls back then changes nothing here.
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      running$.current?.abort();
    };
  }, []);
  // The request last sent: a store that refused it is asked the same again, never whatever the editor holds by then.
  const lastSent = useRef<{ q: ShownQuery; plan: boolean; more: boolean } | null>(null);
  const resend = useRef(() => {});
  // While the store can't answer, its status is asked every 5 s, and the refused request is sent again when it is time.
  const { wait, status, refused, clear: clearWait, answered } = useDataWait(() => resend.current());

  // Counts what the editor was given to hold, so a toast's Undo can tell whether it still holds what the toast is about.
  const opened = useRef(0);
  const deleted = useRef<{ id: number; opened: number; version: string } | null>(null);
  const replaceWith = useCallback(
    (o: Opening) => {
      opened.current++;
      setDraft(freshDraft(o.sql, o.query));
      setOpen(o.query);
      setSetup(o.params);
      setTitle(o.title);
      // What ran, or waits to be sent again, was for the SQL being replaced.
      running$.current?.abort();
      running$.current = null;
      setRunning(false);
      clearWait();
      setShown(NOTHING_SHOWN);
      showQuery(o.query?.id ?? null, o.keepValues);
    },
    [clearWait],
  );
  // Asks first when the editor holds SQL that wasn't saved or opened as it is.
  const offer = useCallback(
    (o: Opening) => {
      const d = draftRef.current;
      if (d.sql.trim() && d.sql !== d.base && d.sql !== o.sql) setAsking(o);
      else replaceWith(o);
    },
    [replaceWith],
  );

  // Once: SQL handed over from a dashboard, else the saved query the draft belongs to, back in the address.
  const started = useRef(false);
  useEffect(() => {
    if (started.current) return;
    started.current = true;
    const h = takeHandoff();
    if (h) offer({ sql: h.sql, title: h.title, params: h.params, query: null, keepValues: true });
    else if (!new URLSearchParams(location.search).has("query") && draftRef.current.query != null) showQuery(draftRef.current.query, true);
  }, [offer]);

  // A saved query named in the address.
  const queryId = loc.params.get("query");
  const saved = useApi<SavedQueryDto>(queryId && /^\d+$/.test(queryId) ? `/api/queries/${queryId}` : null);
  const savedData = saved.data;
  const warned = useRef<string | null>(null);
  useEffect(() => {
    if (!savedData || String(savedData.id) !== queryId) return;
    const opening: Opening = { sql: savedData.sql, title: savedData.title, params: savedData.params, query: savedData, keepValues: true };
    const next = reopenDraft(draftRef.current, savedData);
    switch (next.kind) {
      case "offer":
        offer(opening);
        return;
      case "load":
        replaceWith(opening);
        return;
      case "stale":
        return;
      case "keep":
      case "edited":
        // The draft is this query, perhaps edited: keep the edits, and know which saved query, and which version of it,
        // they belong to. Edits made on an older version save as of that version, so saving over the query says it changed.
        setOpen(next.open);
        setSetup(savedData.params);
        setTitle(savedData.title);
        // Said once per version, however often the query is asked for again.
        if (next.kind === "edited" && warned.current !== `${savedData.id}@${savedData.updatedAt}`) {
          warned.current = `${savedData.id}@${savedData.updatedAt}`;
          toast.current.add({
            title: `${savedData.title} was changed since you edited it`,
            description: "Your edits are kept. Saving over it offers the saved version first; Save as new keeps yours as a copy.",
            variant: "info",
          });
        }
    }
  }, [savedData, queryId, offer, replaceWith]);
  // A query that no longer exists (or was never shared with this user) leaves the SQL in the editor as SQL of its own.
  const gone = saved.error instanceof HttpError && saved.error.status === 404;
  useEffect(() => {
    if (!gone) return;
    setOpen(null);
    setDraft((d) => (String(d.query) === queryId ? { ...d, base: "", query: null, version: null } : d));
  }, [gone, queryId]);

  // ── Parameters, in the address ──
  const used = useMemo(() => usedParams(sql), [sql]);
  const defs = useMemo(() => defsFor(used, setup), [used, setup]);
  const values = useMemo(() => paramsFromUrl(defs, new URL(loc.href, location.origin).searchParams), [defs, loc.href]);
  // Shown while the SQL has parameters, unless closed; opened on its own when a run needs a value.
  const [paramsPick, setParamsPick] = useState<boolean | null>(null);
  const paramsShown = paramsPick ?? used.length > 0;
  const setValue = useCallback(
    (name: string, v: QueryParamValue) => {
      const url = new URL(location.href);
      url.search = paramsToUrl(defs, { ...values, [name]: v }, url.searchParams).toString();
      history.replaceState(null, "", url.pathname + url.search + url.hash);
      emitRoute();
    },
    [defs, values],
  );

  // ── Running ──
  /** Sends a query; `more` asks the result shown for more rows, `again` sends a request the store refused once more. */
  const send = useCallback(
    async (q: ShownQuery, plan: boolean, more: boolean, again = false) => {
      running$.current?.abort();
      const ctrl = new AbortController();
      running$.current = ctrl;
      lastSent.current = { q, plan, more };
      setRunning(true);
      setBusy(false);
      // A run asked for starts afresh; one sent again keeps the wait on screen until the store answers it.
      if (!again) clearWait();
      try {
        // A busy store is asked once more after Retry-After; a move is waited out quietly up to three times.
        // In the view it was sent in: Show more and sending it again keep the shown result's view.
        const r = await retrying(() => runQuery(requestOf(q, plan), q.scope, ctrl.signal), {
          signal: ctrl.signal,
          busyTries: 1,
          moveTries: 3,
          jitter: false,
        });
        answered();
        clearWait();
        setShown((s) => shownAfter(s, q, more, { result: r }));
        setRunId((i) => i + 1);
        setTriageChanged(false);
      } catch (e) {
        if (ctrl.signal.aborted || isAbort(e)) return;
        if (e instanceof HttpError && e.status === 503) refused(e);
        else {
          clearWait();
          if (isBusy(e)) setBusy(true);
          else setShown((s) => shownAfter(s, q, more, { error: { message: messageOf(e), position: e instanceof HttpError ? e.position : null } }));
        }
      } finally {
        if (running$.current === ctrl) {
          running$.current = null;
          setRunning(false);
        }
      }
    },
    [refused, clearWait, answered],
  );
  resend.current = () => {
    const last = lastSent.current;
    if (last) void send(last.q, last.plan, last.more, true);
  };
  const run = useCallback(
    (opts: { plan?: boolean } = {}) => {
      const { params, missing } = bindParams(defs, values, used);
      if (missing.length) {
        setParamsPick(true);
        clearWait();
        setShown({ ...NOTHING_SHOWN, error: { message: missingText(missing), position: null }, errorSql: sql });
        return;
      }
      void send({ sql, params, limit: DEFAULT_LIMIT, scope: view.key }, !!opts.plan, false);
    },
    [defs, values, used, sql, send, clearWait, view.key],
  );
  // "Show 1,000 more" asks the result's own query again, whatever the editor holds now.
  const showMore = useCallback(() => {
    if (shown.query) void send({ ...shown.query, limit: shown.query.limit + MORE_ROWS }, false, true);
  }, [shown.query, send]);
  // Another view's result never stays on screen under this one, and a run still on its way for it is stopped.
  const viewKey = useRef(view.key);
  useEffect(() => {
    if (viewKey.current === view.key) return;
    viewKey.current = view.key;
    running$.current?.abort();
    running$.current = null;
    lastSent.current = null;
    setRunning(false);
    setBusy(false);
    clearWait();
    setShown(NOTHING_SHOWN);
    setTriageChanged(false);
  }, [view.key, clearWait]);
  const stop = () => {
    running$.current?.abort();
    running$.current = null;
    setRunning(false);
    clearWait();
  };

  const filename = open?.title || title || undefined;
  /** Downloads `q` as CSV: the result shown, from the truncated line, or else what the editor holds with its values. */
  const download = useCallback(
    async (q?: ShownQuery) => {
      let sent = q;
      if (!sent) {
        const { params, missing } = bindParams(defs, values, used);
        if (missing.length) {
          setParamsPick(true);
          toast.current.add({ title: missingText(missing), variant: "error" });
          return;
        }
        sent = { sql, params, limit: DEFAULT_LIMIT, scope: view.key };
      }
      try {
        const { truncated, rows } = await exportCsv({ sql: sent.sql, params: sent.params, ...(filename ? { filename } : {}) }, sent.scope);
        if (truncated) toast.current.add({ title: "The file was cut short", description: cutFileText(truncated, rows), variant: "info" });
      } catch (e) {
        toast.current.add({ title: "Couldn't download the CSV", description: messageOf(e), variant: "error" });
      }
    },
    [defs, values, used, sql, filename, view.key],
  );

  const onTriaged = useCallback(() => setTriageChanged(true), []);
  const insert = useCallback(
    (text: string) => {
      editor.current?.insert(text);
      if (narrow) setDialog(null);
    },
    [narrow],
  );

  const pick = (o: OpenedQuery) =>
    o.kind === "saved"
      ? offer({ sql: o.query.sql, title: o.query.title, params: o.query.params, query: o.query, keepValues: false })
      : offer({ sql: o.sql, title: o.title, params: o.params, query: null, keepValues: false });
  const onSaved = useCallback((q: SavedQueryDto) => {
    if (!mounted.current) return;
    setDraft(freshDraft(q.sql, q));
    setOpen(q);
    setSetup(q.params);
    setTitle(q.title);
    showQuery(q.id, true);
  }, []);
  // Undoing a save puts back the version before it, only while that query is still the one open: nothing typed since
  // is lost, and another query opened since stays as it is.
  const onSaveUndone = useCallback((q: SavedQueryDto) => {
    if (!mounted.current) return;
    const d = draftRef.current;
    if (d.query !== q.id) return;
    setDraft(d.sql === d.base ? freshDraft(q.sql, q) : { ...d, base: q.sql, version: q.updatedAt });
    setOpen(q);
    setSetup(q.params);
    setTitle(q.title);
  }, []);
  // Undoing a delete brings the query back as it was; what was typed since stays in the editor. Once something else was
  // opened, the editor's SQL is that, and the query comes back without taking it over.
  const onRestored = useCallback((q: SavedQueryDto) => {
    if (!mounted.current) return;
    const at = deleted.current;
    if (!at || at.id !== q.id || at.opened !== opened.current || draftRef.current.query != null) return;
    deleted.current = null;
    // Edits made on an older version stay as of it, so saving them over someone else's save still says it changed.
    const back = restoredQuery(draftRef.current, q, at.version);
    setDraft(back.draft);
    setOpen(back.open);
    setSetup(q.params);
    setTitle(q.title);
    showQuery(q.id, true);
  }, []);
  const reload = async () => {
    if (!open) return;
    try {
      const q = await api<SavedQueryDto>(`/api/queries/${open.id}`);
      replaceWith({ sql: q.sql, title: q.title, params: q.params, query: q, keepValues: true });
    } catch (e) {
      toast.current.add({ title: "Couldn't reload the query", description: messageOf(e), variant: "error" });
    }
  };
  const copyLink = async () => {
    try {
      await copyText(location.href);
      toast.current.add({ title: "Copied the link", description: "It opens this query in the same view, with these parameters.", variant: "success" });
    } catch (e) {
      toast.current.add({ title: "Couldn't copy", description: messageOf(e), variant: "error" });
    }
  };

  const sqlite = (schema.data?.backend ?? result?.backend) === "sqlite";
  const canShare = !!open?.canShare && session.authRequired && can("share");
  const errorAt = error?.position != null && shown.errorSql === sql ? error.position : null;
  const more = result && shown.query && canShowMore(result, shown.query.limit, shown.noMore) ? showMore : undefined;

  const schemaPane = <SchemaBrowser schema={schema.data} coverage={coverage.data} error={schema.error} onInsert={insert} />;
  return (
    <Page title="SQL" description="Ask about the accounts in view in SQL. Keelson's SQL only reads, and runs with your access in the view you pick.">
      <div className="grid grid-cols-1 gap-6 sm:grid-cols-[16rem_minmax(0,1fr)] lg:grid-cols-[20rem_minmax(0,1fr)]">
        {!narrow && (
          <aside aria-label="Schema" className="flex min-w-0 flex-col sm:sticky sm:top-4 sm:max-h-[calc(100svh-6rem)] sm:self-start sm:overflow-y-auto sm:pr-1">
            {schemaPane}
          </aside>
        )}
        <div className="flex min-w-0 flex-col gap-4">
          <div className="flex flex-wrap items-center gap-2">
            {running ? (
              <Button variant="secondary" icon={<StopIcon />} onClick={stop}>
                Stop
              </Button>
            ) : (
              <Button variant="primary" icon={<PlayIcon />} onClick={() => void run()} title="Runs the SQL in the view at the top (Ctrl+Enter or ⌘+Enter)">
                Run
              </Button>
            )}
            {busy && (
              <span role="status" className="text-sm text-kumo-subtle">
                {MSG.busy}
              </span>
            )}
            {narrow && (
              <Button variant="secondary" icon={<TableIcon />} onClick={() => setDialog("schema")}>
                Schema
              </Button>
            )}
            <Button variant="secondary" icon={<SlidersHorizontalIcon />} aria-expanded={paramsShown} onClick={() => setParamsPick(!paramsShown)}>
              Parameters{used.length ? ` (${used.length})` : ""}
            </Button>
            <Button variant="secondary" icon={<FolderOpenIcon />} onClick={() => setDialog("open")}>
              Open
            </Button>
            <Button variant="secondary" icon={<FloppyDiskIcon />} onClick={() => setDialog("save")}>
              Save
            </Button>
            {canShare && (
              <Button variant="secondary" icon={<ShareNetworkIcon />} onClick={() => setDialog("share")}>
                Share
              </Button>
            )}
            <DropdownMenu>
              <DropdownMenu.Trigger
                render={<Button variant="secondary" shape="square" aria-label="More for this query" icon={<DotsThreeIcon weight="bold" />} />}
              />
              <DropdownMenu.Content>
                {sqlite && (
                  <DropdownMenu.Item icon={TreeStructureIcon} disabled={running} onClick={() => void run({ plan: true })}>
                    Show plan
                  </DropdownMenu.Item>
                )}
                <DropdownMenu.Item icon={DownloadSimpleIcon} onClick={() => void download()}>
                  Download CSV
                </DropdownMenu.Item>
                <DropdownMenu.Item icon={SquaresFourIcon} onClick={() => setDialog("dashboard")}>
                  Add to dashboard
                </DropdownMenu.Item>
                <DropdownMenu.Item icon={LinkIcon} disabled={!open} onClick={() => void copyLink()}>
                  {open ? "Copy link" : "Copy link (save the query first)"}
                </DropdownMenu.Item>
                {open?.canEdit && (
                  <DropdownMenu.Item icon={TrashIcon} variant="danger" onClick={() => setDialog("delete")}>
                    Delete query
                  </DropdownMenu.Item>
                )}
              </DropdownMenu.Content>
            </DropdownMenu>
          </div>
          <div className="flex flex-col gap-1 text-sm text-kumo-subtle">
            <span>
              Runs in: {view.label}, {plural(view.accounts.length, "account")}
              {open && (
                <>
                  {" · "}
                  <span className="text-kumo-default">{open.title}</span>
                  {draft.sql !== draft.base && " (edited)"}
                </>
              )}
            </span>
            {!session.authRequired && <span>{MSG.sharedWithoutSignIn}</span>}
          </div>
          {saved.error && <Banner variant="error" title={saved.error.message} />}
          {open && <ProblemsBanner problems={open.problems} what="query" />}
          {paramsShown && (
            <LayerCard className="p-4">
              {used.length ? (
                <ParamFields defs={defs} values={values} onChange={setValue} />
              ) : (
                <p className="m-0 text-sm text-kumo-subtle">
                  Write <code className="font-mono">:name</code> in the SQL, such as <code className="font-mono">WHERE severity = :severity</code>, and a field
                  for it shows here. Its value is in the address, so a link keeps it.
                </p>
              )}
            </LayerCard>
          )}
          <SqlEditor
            ref={editor}
            value={sql}
            onChange={setSql}
            onRun={() => void run()}
            errorAt={errorAt}
            label="SQL"
            describedBy={error ? "sql-error" : undefined}
            rows={14}
          />
          <div id="sql-error" className="flex min-w-0 flex-col gap-3">
            {wait ? (
              <LayerCard className="p-0">
                <DataWait status={status} message={wait.message} />
              </LayerCard>
            ) : (
              (error || result) && (
                <>
                  <ResultNotices
                    sql={shown.errorSql}
                    error={error}
                    result={result}
                    onMore={more}
                    moreBusy={running}
                    onExport={() => void download(shown.query ?? undefined)}
                    triageChanged={triageChanged}
                  />
                  {result?.plan && (
                    <LayerCard className="p-4">
                      <h2 className="m-0 mb-2 text-base font-medium text-kumo-default">Query plan</h2>
                      <pre className="m-0 overflow-x-auto font-mono text-sm leading-6 whitespace-pre text-kumo-default">{result.plan.join("\n")}</pre>
                    </LayerCard>
                  )}
                  {result && result.columns.length > 0 && (
                    <LayerCard className="min-w-0 overflow-hidden p-0">
                      <ResultTable result={result} runKey={runId} name={filename ?? "keelson-query"} onTriaged={onTriaged} scope={shown.query?.scope} />
                    </LayerCard>
                  )}
                </>
              )
            )}
          </div>
        </div>
      </div>

      {dialog === "schema" && (
        <Dialog.Root open onOpenChange={(o) => !o && setDialog(null)}>
          <Dialog size="lg" className="flex max-h-[85vh] flex-col p-6">
            <DialogHeader title="Schema" description="Pick a name to put it in the SQL." />
            <div className="min-h-0 overflow-y-auto">{schemaPane}</div>
          </Dialog>
        </Dialog.Root>
      )}
      {dialog === "open" && (
        <OpenQueryDialog
          search={finding}
          onClose={() => {
            setDialog(null);
            setFinding("");
          }}
          onPick={pick}
        />
      )}
      {dialog === "save" && (
        <SaveQueryDialog
          sql={sql}
          current={open}
          params={setup}
          onClose={() => setDialog(null)}
          onSaved={onSaved}
          onUndone={onSaveUndone}
          onReload={() => void reload()}
        />
      )}
      {dialog === "share" && open && (
        <ShareDialog
          base="/api/queries"
          item={open}
          onClose={() => setDialog(null)}
          onShared={(q) => setOpen((o) => sharedOpen(o, q))}
          onGone={() => {
            // Back with its owner: the SQL stays in the editor as SQL of its own, as when a query is deleted.
            setOpen(null);
            setDraft((d) => ({ ...d, base: "", query: null, version: null }));
            showQuery(null, true);
          }}
        />
      )}
      {dialog === "delete" && open && (
        <DeleteSavedDialog
          base="/api/queries"
          item={open}
          what="query"
          onClose={() => setDialog(null)}
          onDeleted={() => {
            deleted.current = { id: open.id, opened: opened.current, version: open.updatedAt };
            setOpen(null);
            setDraft((d) => ({ ...d, base: "", query: null, version: null }));
            showQuery(null, true);
          }}
          onRestored={onRestored}
        />
      )}
      {dialog === "dashboard" && (
        <AddToDashboardDialog
          sql={sql}
          defs={defs}
          result={shown.query?.sql === sql ? result : null}
          title={open?.title || title}
          onClose={() => setDialog(null)}
        />
      )}
      {asking && (
        <Dialog.Root open onOpenChange={(o) => !o && setAsking(null)}>
          <Dialog size="base" className="p-6">
            <DialogHeader
              title="Replace the SQL you're editing?"
              description={`${asking.title ? `${asking.title} replaces` : "This replaces"} the SQL in the editor, which isn't saved as it is.`}
            />
            <div className="mt-6 flex justify-end gap-2">
              <Button
                variant="secondary"
                onClick={() => {
                  // Keeping one's own SQL: the address no longer names a query the editor doesn't hold.
                  if (asking.query) showQuery(open?.id ?? null, true);
                  setAsking(null);
                }}
              >
                Keep mine
              </Button>
              <Button
                variant="primary"
                onClick={() => {
                  replaceWith(asking);
                  setAsking(null);
                }}
              >
                Replace
              </Button>
            </div>
          </Dialog>
        </Dialog.Root>
      )}
    </Page>
  );
}

/** Adds the query as a widget below the last row of a dashboard the user may change, or of a new one. */
function AddToDashboardDialog({
  sql,
  defs,
  result,
  title,
  onClose,
}: {
  sql: string;
  defs: ParamDef[];
  result: QueryResult | null;
  title: string;
  onClose: () => void;
}) {
  const toasts = useKumoToastManager();
  const toast = useRef(toasts);
  toast.current = toasts;
  const list = useApi<{ dashboards: DashboardSummary[] }>("/api/dashboards");
  const editable = useMemo(() => (list.data?.dashboards ?? []).filter((d) => d.canEdit && !d.builtin), [list.data]);
  // The kinds this result fits, by the rules dashboards draw with; every kind before the query has run.
  const fits = useMemo(() => {
    const kinds = Object.keys(KIND_LABEL) as (keyof typeof KIND_LABEL)[];
    if (!result) return kinds;
    const types = columnTypes(result.columns, result.rows);
    return kinds.filter((k) => !("problem" in widgetShape(k, result.columns, types)));
  }, [result]);
  const [target, setTarget] = useState("new");
  const [name, setName] = useState("");
  const [widgetTitle, setWidgetTitle] = useState(title);
  const [kind, setKind] = useState<keyof typeof KIND_LABEL>("table");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const shownKind = fits.includes(kind) ? kind : (fits[0] ?? "table");

  const add = async () => {
    const wTitle = widgetTitle.trim();
    if (!wTitle) return setError("Give the widget a title.");
    if (target === "new" && !name.trim()) return setError("Give the new dashboard a title.");
    setSaving(true);
    setError(null);
    const fields = { kind: shownKind, title: wTitle.slice(0, 120), sql };
    try {
      let saved: DashboardDto;
      if (target === "new") {
        saved = await api<DashboardDto>("/api/dashboards", {
          method: "POST",
          body: { title: name.trim(), description: "", definition: { format: 1, params: defs, widgets: [newWidget([], fields)] } },
        });
      } else {
        const d = await api<DashboardDto>(`/api/dashboards/${encodeURIComponent(target)}`);
        saved = await api<DashboardDto>(`/api/dashboards/${encodeURIComponent(target)}`, {
          method: "PUT",
          body: {
            title: d.title,
            description: d.description,
            updatedAt: d.updatedAt,
            definition: {
              ...d.definition,
              params: mergeParams(d.definition.params, defs),
              widgets: [...d.definition.widgets, newWidget(d.definition.widgets, fields)],
            },
          },
        });
      }
      toast.current.add({
        title: `Added to ${saved.title}`,
        variant: "success",
        actions: [{ children: "Open", onClick: () => navigate(`/dashboards/${encodeURIComponent(String(saved.id))}`) }],
      });
      onClose();
    } catch (e) {
      setError(messageOf(e));
    } finally {
      setSaving(false);
    }
  };

  const targets: Record<string, string> = { new: "A new dashboard", ...Object.fromEntries(editable.map((d) => [String(d.id), d.title])) };
  return (
    <Dialog.Root open onOpenChange={(o) => !o && onClose()}>
      <Dialog size="base" className="p-6">
        <DialogHeader title="Add to dashboard" description="The query becomes a widget below the dashboard's last row. It runs in each viewer's own view." />
        <div className="flex flex-col gap-4">
          {error && <Banner variant="error" title={error} />}
          {list.error && <Banner variant="error" title={list.error.message} />}
          <Select label="Dashboard" items={targets} value={target} onValueChange={(v) => v && setTarget(String(v))} />
          {target === "new" && <Input label="New dashboard's title" value={name} maxLength={120} onChange={(e) => setName(e.target.value)} />}
          <Input label="Widget title" value={widgetTitle} maxLength={120} onChange={(e) => setWidgetTitle(e.target.value)} />
          <Select
            label="Show it as"
            items={Object.fromEntries(fits.map((k) => [k, KIND_LABEL[k]]))}
            value={shownKind}
            onValueChange={(v) => v && setKind(v as keyof typeof KIND_LABEL)}
            description={result ? "Only the kinds this result fits are offered." : "Run the query to see which kinds its result fits."}
          />
        </div>
        <div className="mt-6 flex justify-end gap-2">
          <Dialog.Close
            render={(p) => (
              <Button {...p} variant="secondary">
                Cancel
              </Button>
            )}
          />
          <Button variant="primary" loading={saving} onClick={() => void add()}>
            Add widget
          </Button>
        </div>
      </Dialog>
    </Dialog.Root>
  );
}
