// One dashboard: its widgets on a grid of 12 columns and 80 px rows, each a
// query run in the current view with the user's own access and the dashboard's
// parameters, which live in the address (p.<name>) so a link keeps them. Widgets run two
// at a time, again when the view, a parameter or the data changes, and on Refresh. To read,
// numbers and tables are as tall as what they hold (viewLayout); to edit, every widget has
// the size it was given. What limits the results is one line under the parameters, which
// opens every account it is about; a data store that can't answer is said once, for the
// whole dashboard. Edit mode moves and resizes widgets
// from a menu or the keyboard, edits each one with a preview, and saves the dashboard
// with the version it was read at, so a change made meanwhile isn't overwritten.

import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type CSSProperties, type KeyboardEvent, type ReactNode } from "react";
import { Banner, Button, Dialog, DropdownMenu, Empty, Input, InputArea, LayerCard, Select, Switch, cn, useKumoToastManager } from "@cloudflare/kumo";
import {
  ArrowClockwiseIcon,
  ArrowsOutCardinalIcon,
  CopyIcon,
  DotsThreeIcon,
  DownloadSimpleIcon,
  FloppyDiskIcon,
  PencilSimpleIcon,
  PlayIcon,
  PlusIcon,
  ShareNetworkIcon,
  SlidersHorizontalIcon,
  SquaresFourIcon,
  TrashIcon,
  WarningIcon,
} from "@phosphor-icons/react";
import type { DashboardDto, DashboardInput, QueryParamValue, QueryResult } from "../../../src/shared/data/api.ts";
import {
  placeWidget,
  validateDashboard,
  type DashboardDefinition,
  type Widget,
  type WidgetKind,
  type WidgetOptions,
} from "../../../src/shared/data/dashboard.ts";
import { api, dateTime, downloadFile, emitRoute, HttpError, navigate, setParams, useApi, useLocation } from "../lib.ts";
import {
  copiedDefinition,
  draftSqlFrom,
  copyTitle,
  dashboardEntity,
  dashboardScope,
  distinctNotes,
  flows,
  freshnessText,
  GAP_PX,
  gridRoom,
  type GridRoom,
  isAbort,
  isUnavailable,
  followDashboardDraft,
  keepDashboardDraft,
  keptDashboardDraft,
  keyStep,
  type KeptDashboardDraft,
  LAYOUT_STEPS,
  limitsOf,
  limitsText,
  messageOf,
  MOVE_GAP_MS,
  newWidget,
  nudge,
  paramsFromUrl,
  paramsInUse,
  paramsToUrl,
  readingOrder,
  runQuery,
  STORE_PROBE,
  nothingToDraw,
  viewLayout,
  wholeRows,
  widgetHeight,
  widgetQueue,
  type LayoutStep,
} from "../lib/query.ts";
import { useScanStatusPart, useShell } from "../shell.tsx";
import { ParamEditor, ParamFields } from "../components/params.tsx";
import { DataWait, useDataWait } from "../components/query-results.tsx";
import { DeleteSavedDialog, ProblemsBanner, usedParams, useSavedToast } from "../components/saved-dialogs.tsx";
import { ShareDialog } from "../components/share-dialog.tsx";
import { SqlEditor } from "../components/sql-editor.tsx";
import { DialogHeader, Page, PageState, usePageName } from "../components/ui.tsx";
import { LimitsLink, NumberStat, useWidgetRun, WidgetBody, WidgetCard, type WidgetEnv } from "../components/widgets.tsx";

const pathOf = (id: string) => `/api/dashboards/${encodeURIComponent(id)}`;
const pageOf = (id: string) => `/dashboards/${encodeURIComponent(id)}`;

export default function DashboardPage({ params }: { params: Record<string, string> }) {
  const id = params.id ?? "";
  const { path } = useLocation();
  const dash = useApi<DashboardDto>(pathOf(id));
  usePageName(path, dash.data?.title);
  if (dash.error || !dash.data)
    return (
      <PageState
        title="Dashboard"
        error={dash.error}
        loading={!dash.error}
        empty={false}
        retry={dash.error instanceof HttpError && dash.error.status === 404 ? undefined : dash.reload}
        actions={
          <Button variant="secondary" onClick={() => navigate("/dashboards")}>
            All dashboards
          </Button>
        }
      />
    );
  return <DashboardView key={dash.data.id} dash={dash.data} setDash={dash.setData} reload={dash.reload} />;
}

/** What edit mode changes until it is saved. */
interface Draft {
  title: string;
  description: string;
  definition: DashboardDefinition;
  /** Someone who may edit it read every widget's SQL in this draft and chose "Run it in the whole view". */
  everywhere?: boolean;
}
const draftOf = (d: DashboardDto): Draft => ({ title: d.title, description: d.description, definition: d.definition });

/** The names a widget's SQL uses as parameters. */
const namesOf = (widgets: readonly Widget[]): string[] => [...new Set(widgets.flatMap((w) => (w.kind === "text" || !w.sql ? [] : usedParams(w.sql))))];

const NO_PROBLEMS: string[] = [];

/**
 * Where a widget is drawn, at the height it was given or, when it has less to show, at its own: in its place on the
 * twelve columns, else after the one before it.
 */
function placeOf(w: Widget, columns: number, layout: ReturnType<typeof viewLayout>, whole: boolean, fits: boolean): CSSProperties {
  const most = w.kind === "number" ? undefined : { maxHeight: widgetHeight(w.h) };
  if (columns < 12) return { ...(whole ? { gridColumn: "1 / -1" } : null), ...(fits ? most : { height: widgetHeight(w.h) }) };
  const at = layout.at.get(w.id) ?? { row: w.y + 1, span: w.h, fits: false };
  return { gridColumn: `${w.x + 1} / span ${w.w}`, gridRow: `${at.row} / span ${at.span}`, ...(at.fits ? most : null) };
}

function DashboardView({ dash, setDash, reload }: { dash: DashboardDto; setDash: (d: DashboardDto) => void; reload: () => Promise<void> }) {
  const { session, view, can, setScope } = useShell();
  const loc = useLocation();
  const toasts = useKumoToastManager();
  const toast = useRef(toasts);
  toast.current = toasts;

  // ── Edit mode ──
  const editable = dash.canEdit && !dash.builtin;
  const userId = session.user?.id ?? 0;
  // Changes not yet saved are kept in this tab, so leaving the page (a link, Back, a reload) and coming back keeps them,
  // whichever way the page is opened again: only saving, Cancel, Use the saved version and Save a copy forget them.
  // A draft made from a version saved over since (Add to dashboard from the SQL page, or a colleague's save) comes back
  // too, with the conflict choice a save would give; one that matches what is saved now is nothing to give back.
  const keptDraft = (): KeptDashboardDraft<Draft> | null => {
    const kept = keptDashboardDraft<Draft>(userId, dash.id, dash.updatedAt);
    return kept && !(kept.stale && JSON.stringify(kept.draft) === JSON.stringify(draftOf(dash))) ? kept : null;
  };
  const restored = useRef<KeptDashboardDraft<Draft> | null>(null);
  const [draft, setDraft] = useState<Draft | null>(() => {
    if (!editable || loc.params.get("edit") !== "1") return null;
    const kept = keptDraft();
    restored.current = kept;
    return kept?.draft ?? draftOf(dash);
  });
  // The version the draft was made from when it is older than the one on screen: saving it in place sends that version,
  // so the server refuses it as a conflict instead of writing over the newer one.
  const [base, setBase] = useState<string | null>(() => (restored.current?.stale ? restored.current.updatedAt : null));
  const version = base ?? dash.updatedAt;
  const editing = draft != null;
  const dirty = useMemo(() => draft != null && JSON.stringify(draft) !== JSON.stringify(draftOf(dash)), [draft, dash]);
  useEffect(() => {
    if (editable) followDashboardDraft(userId, dash.id, version, draft, dirty);
  }, [editable, userId, dash.id, version, dirty, draft]);
  // Closing the tab would lose them: the browser asks first.
  useEffect(() => {
    if (!dirty) return;
    const ask = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener("beforeunload", ask);
    return () => window.removeEventListener("beforeunload", ask);
  }, [dirty]);
  const sayRestored = useCallback(() => {
    toast.current.add({
      title: "Your changes that weren't saved are back",
      description: "Keelson kept them in this tab while you were away from the dashboard.",
      variant: "info",
      actions: [
        {
          children: "Start over",
          onClick: () => {
            keepDashboardDraft(userId, dash.id, dash.updatedAt, null);
            setBase(null);
            setDraft((d) => (d ? draftOf(dash) : d));
          },
        },
      ],
    });
  }, [userId, dash]);
  // A draft runs, saves and is copied no wider than the saved version may read: one kept from before someone re-shared
  // the dashboard lacks the entity the server kept then, and only "Run it in the whole view" in this draft takes it off.
  const definition = useMemo((): DashboardDefinition => {
    if (!draft) return dash.definition;
    const { sqlFrom: own, ...rest } = draft.definition;
    const sqlFrom = draftSqlFrom(dash.definition.sqlFrom, own, editable && draft.everywhere);
    return sqlFrom ? { ...rest, sqlFrom } : rest;
  }, [draft, dash.definition, editable]);
  const widgets = definition.widgets;
  const title = draft ? draft.title : dash.title;
  const [modal, setModal] = useState<
    | { kind: "widget"; widget: Widget | null }
    | { kind: "params" }
    | { kind: "share" }
    | { kind: "delete" }
    | { kind: "conflict"; message: string; stale?: boolean }
    | { kind: "review" }
    | null
  >(null);
  const announce = useCallback(
    (kept: KeptDashboardDraft<Draft>) => {
      if (kept.stale)
        setModal({
          kind: "conflict",
          stale: true,
          message: `It was saved again on ${dateTime(dash.updatedAt)}, after you made the changes kept in this tab, by you from another page or by someone else.`,
        });
      else sayRestored();
    },
    [dash.updatedAt, sayRestored],
  );
  // Opened without edit mode (the Dashboards list, the search, Open after Add to dashboard), changes kept from before
  // stay kept and are said, with Edit to pick them up: nothing is dropped without a word.
  const edit = useRef(() => {});
  // biome-ignore lint/correctness/useExhaustiveDependencies: said once, when the page opens with a kept draft
  useEffect(() => {
    if (restored.current) announce(restored.current);
    else if (editable && keptDraft())
      toast.current.add({
        title: "You have changes to this dashboard that weren't saved",
        description: "Keelson kept them in this tab. Edit picks them up.",
        variant: "info",
        actions: [{ children: "Edit", onClick: () => edit.current() }],
      });
  }, []);
  const [saving, setSaving] = useState(false);

  // ── Parameters, in the address ──
  // Editing, they follow the widgets: a name a widget's SQL starts using is asked for, one none uses goes.
  const defs = useMemo(() => (draft ? paramsInUse(namesOf(widgets), draft.definition.params) : definition.params), [draft, widgets, definition.params]);
  // The p.* part of the address, as text: the values are worked out again only when it or the parameters change.
  const pKey = new URLSearchParams([...loc.params].filter(([k]) => k.startsWith("p."))).toString();
  const values = useMemo(() => paramsFromUrl(defs, new URLSearchParams(pKey)), [defs, pKey]);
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
  // In the view at the top, narrowed to the entity the dashboard is shared with, or the one its SQL came from; null when
  // none of the view is in it, or it may read none until its SQL is read.
  const sqlFrom = definition.sqlFrom;
  const only = dashboardEntity({ visibility: dash.visibility, entityId: dash.entityId, sqlFrom });
  const scope = useMemo(
    () => dashboardScope({ visibility: dash.visibility, entityId: dash.entityId, sqlFrom }, view, session.accounts ?? [], session.entities ?? []),
    [dash.visibility, dash.entityId, sqlFrom, view, session.accounts, session.entities],
  );
  const queue = useMemo(() => widgetQueue(2), []);
  const [runKey, setRunKey] = useState(0);
  const lastRun = useRef(Date.now());
  const runAgain = useCallback(() => {
    lastRun.current = Date.now();
    setRunKey((k) => k + 1);
  }, []);
  const [results, setResults] = useState<ReadonlyMap<string, QueryResult>>(new Map());

  const ids = useMemo(() => new Set(widgets.map((w) => w.id)), [widgets]);
  const shown = useMemo(() => [...results].filter(([wid]) => ids.has(wid)).map(([, r]) => r), [results, ids]);
  // What limits the widgets' results, said once under the parameters; a widget marks only how many of its accounts were read.
  const notes = useMemo(() => distinctNotes(shown), [shown]);
  const limits = useMemo(() => limitsOf(notes), [notes]);
  const fresh = shown.map((r) => freshnessText(r.freshness, dateTime)).find((t) => t != null) ?? null;
  const behind = shown.some((r) => r.freshness.behind.length > 0);

  // A data store that can't answer (503) is said once, for the whole dashboard. Its status is asked every 5 s,
  // and when useDataWait says it is time, one small query asks whether the store answers again: the widgets run only
  // once it does, so a store that keeps refusing is asked neither once per widget nor in a loop.
  const probe = useRef(() => {});
  const { wait, status, refused, clear: clearWait, answered } = useDataWait(() => probe.current(), behind);
  const probing = useRef<AbortController | null>(null);
  probe.current = () => {
    probing.current?.abort();
    const ctrl = new AbortController();
    probing.current = ctrl;
    queue((signal) => runQuery(STORE_PROBE, view.key, signal), ctrl.signal).then(
      () => {
        if (!ctrl.signal.aborted) clearWait();
      },
      (e: unknown) => {
        if (ctrl.signal.aborted || isAbort(e)) return;
        if (isUnavailable(e)) refused(e);
        else clearWait();
      },
    );
  };
  useEffect(() => () => probing.current?.abort(), []);
  const onResult = useCallback(
    (wid: string, r: QueryResult | null) => {
      if (r) answered();
      setResults((m) => {
        if (r ? m.get(wid) === r : !m.has(wid)) return m;
        const next = new Map(m);
        if (r) next.set(wid, r);
        else next.delete(wid);
        return next;
      });
    },
    [answered],
  );
  const onUnavailable = useCallback(
    (e: HttpError) => {
      refused(e);
      setResults(new Map());
    },
    [refused],
  );
  // Another view's notes never stay under this one's widgets. A refusal can be the view's own (an account it can't
  // read), so another view runs its widgets afresh.
  // biome-ignore lint/correctness/useExhaustiveDependencies: runs when the view changes
  useEffect(() => {
    setResults(new Map());
    probing.current?.abort();
    clearWait();
    answered();
  }, [view.key, scope]);
  // Refresh runs every widget again, and is how to try at once while the store refuses.
  const refresh = useCallback(() => {
    probing.current?.abort();
    clearWait();
    runAgain();
  }, [clearWait, runAgain]);

  const env = useMemo<WidgetEnv>(
    () => ({ queue, scope, defs, values, runKey, dashboard: title, onResult, onUnavailable }),
    [queue, scope, defs, values, runKey, title, onResult, onUnavailable],
  );

  // When the data store moves on (ScanStatus.data.updatedAt), at most every 2 minutes, and not while the page is hidden.
  useDataMoves(runAgain, lastRun);
  // While a result says accounts are behind, the status is asked every 5 s; once none is, the widgets run once more.
  const armed = useRef(false);
  useEffect(() => {
    armed.current = behind;
  }, [behind]);
  useEffect(() => {
    if (!status || wait) return;
    if (armed.current && status.behind.length === 0) {
      armed.current = false;
      runAgain();
    }
  }, [status, wait, runAgain]);

  // ── Editing ──
  const problemsOf = useCallback(
    (w: Widget): string[] => {
      const before = dash.definition.widgets.find((x) => x.id === w.id);
      // A widget whose SQL was changed here isn't held to what the server found in the old SQL.
      return before && before.sql === w.sql ? (dash.widgetProblems[w.id] ?? NO_PROBLEMS) : NO_PROBLEMS;
    },
    [dash],
  );
  const setWidgets = useCallback(
    (next: (ws: Widget[]) => Widget[]) => setDraft((d) => (d ? { ...d, definition: { ...d.definition, widgets: next(d.definition.widgets) } } : d)),
    [],
  );
  const refocus = useRef<string | null>(null);
  const gridRef = useRef<HTMLDivElement>(null);
  const [room, setRoom] = useState<GridRoom>("wide");
  const measured = useCallback((el: HTMLDivElement | null) => {
    gridRef.current = el;
    if (!el) return;
    const read = () => setRoom(gridRoom(el.clientWidth));
    read();
    const observer = new ResizeObserver(read);
    observer.observe(el);
    return () => {
      observer.disconnect();
      gridRef.current = null;
    };
  }, []);
  const step = useCallback(
    (wid: string, s: LayoutStep, focus: boolean) => {
      setWidgets((ws) => {
        const w = ws.find((x) => x.id === wid);
        const moved = w && nudge(w, s);
        return moved ? placeWidget(ws, moved) : ws;
      });
      if (focus) refocus.current = wid;
    },
    [setWidgets],
  );
  // A widget moved from the keyboard keeps the focus, wherever it went in the page's order.
  useLayoutEffect(() => {
    const wid = refocus.current;
    if (!wid) return;
    refocus.current = null;
    gridRef.current?.querySelector<HTMLElement>(`[data-widget="${CSS.escape(wid)}"] [tabindex="0"]`)?.focus();
  });
  const remove = (w: Widget) => {
    setWidgets((ws) => ws.filter((x) => x.id !== w.id));
    toast.current.add({
      title: `Removed ${w.title || "the widget"}`,
      description: "It goes when you save the dashboard.",
      variant: "success",
      actions: [{ children: "Undo", onClick: () => setWidgets((ws) => (ws.some((x) => x.id === w.id) ? ws : placeWidget(ws, w))) }],
    });
  };
  const apply = (w: Widget | null, fields: WidgetFields) => {
    // Its place stays; what it shows is all new, so a table that was text keeps no text.
    const placed = ({ id, x, y, w: width, h }: Widget): Widget => ({ id, x, y, w: width, h, ...fields });
    setWidgets((ws) => (w ? ws.map((x) => (x.id === w.id ? placed(x) : x)) : [...ws, newWidget(ws, fields)]));
    setModal(null);
  };
  const startEditing = () => {
    const kept = keptDraft();
    setDraft(kept?.draft ?? draftOf(dash));
    setBase(kept?.stale ? kept.updatedAt : null);
    setParams({ edit: "1" });
    if (kept) announce(kept);
  };
  edit.current = () => {
    if (!draft) startEditing();
  };
  // Saved, cancelled or replaced by the saved version: the changes kept in this tab go with edit mode.
  const stopEditing = () => {
    keepDashboardDraft(userId, dash.id, version, null);
    setDraft(null);
    setBase(null);
    setParams({ edit: null });
  };
  // The toast's Undo can come after the page moved on to another dashboard: setDash then belongs to a page that is gone.
  const live = useRef(true);
  useEffect(() => {
    live.current = true;
    return () => {
      live.current = false;
    };
  }, []);
  const undone = useCallback(
    (d: DashboardDto) => {
      if (live.current) setDash(d);
    },
    [setDash],
  );
  const saved = useSavedToast<DashboardDto>("/api/dashboards", undone);
  const invalid = useMemo(() => {
    if (!draft) return null;
    if (!draft.title.trim()) return "Give the dashboard a title.";
    try {
      const v = validateDashboard({ ...draft.definition, params: defs });
      return v.ok ? null : v.message;
    } catch {
      // The server checks it again when it is saved.
      return null;
    }
  }, [draft, defs]);
  const save = async () => {
    if (!draft || invalid) return;
    setSaving(true);
    try {
      const next = await api<DashboardDto>(pathOf(dash.id), {
        method: "PUT",
        body: {
          title: draft.title.trim(),
          description: draft.description.trim(),
          definition: { ...definition, params: defs },
          updatedAt: version,
        } satisfies DashboardInput & { updatedAt: string },
      });
      setDash(next);
      stopEditing();
      saved(next, true);
    } catch (e) {
      if (e instanceof HttpError && e.status === 409) setModal({ kind: "conflict", message: e.message });
      else toast.current.add({ title: "Couldn't save the dashboard", description: messageOf(e), variant: "error" });
    } finally {
      setSaving(false);
    }
  };

  // ── Elsewhere ──
  const saveCopy = async () => {
    try {
      const made = await api<DashboardDto>("/api/dashboards", {
        method: "POST",
        body: {
          title: copyTitle(title),
          description: draft ? draft.description : dash.description,
          // A copy of a dashboard shared with an entity keeps reading only that entity, though it is shared with nobody.
          definition: copiedDefinition(dash, { ...definition, params: defs }, editable && draft?.everywhere),
        } satisfies DashboardInput,
      });
      toast.current.add({ title: `Saved ${made.title}`, description: "It is private until you share it.", variant: "success" });
      // The changes being edited live on in the copy: this dashboard's draft is forgotten, or it would come back here.
      if (draft) keepDashboardDraft(userId, dash.id, version, null);
      navigate(`${pageOf(made.id)}?edit=1`);
    } catch (e) {
      toast.current.add({ title: "Couldn't save a copy", description: messageOf(e), variant: "error" });
    }
  };
  const exportIt = async () => {
    try {
      await downloadFile(`${pathOf(dash.id)}/export`, "keelson-dashboard.json");
    } catch (e) {
      toast.current.add({ title: "Couldn't export the dashboard", description: messageOf(e), variant: "error" });
    }
  };
  const canShare = dash.canShare && !dash.builtin && session.authRequired && can("share");
  // A dashboard shared with an entity that isn't in the view offers to show that entity; one whose view holds more says
  // it runs on that entity's accounts only.
  const away = scope == null;
  const nameOf = (eid: number | null | undefined) => (eid == null ? null : ((session.entities ?? []).find((e) => e.id === eid)?.name ?? null));
  const sharedWith = dash.visibility === "entity" && dash.entityId != null;
  // The entity its widgets read: the one it is shared with, or the one its SQL came from.
  const entityName =
    (sharedWith && only === dash.entityId ? dash.entityName : null) ??
    nameOf(only) ??
    (sharedWith ? "the entity it is shared with" : "the entity its SQL came from");
  const narrowedTo = scope != null && scope !== view.key ? entityName : null;
  // Where its SQL came from, said while it limits the dashboard, with what its owner can do about it.
  const sqlFromName = sqlFrom ? (nameOf(sqlFrom.entityId) ?? "an entity") : null;
  const reviewSql = () => {
    if (!draft) startEditing();
    // A conflict that opening edit mode has to say comes first.
    setModal((m) => m ?? { kind: "review" });
  };
  const runEverywhere = () => {
    setDraft((d) => {
      const base = d ?? draftOf(dash);
      const { sqlFrom: _, ...rest } = base.definition;
      return { ...base, definition: rest, everywhere: true };
    });
    setModal(null);
    toast.current.add({
      title: "Its widgets run in the whole view now",
      description: "Save the dashboard to keep it that way. Cancel puts the limit back.",
      variant: "info",
    });
  };

  const actions = editing ? (
    <>
      <Button variant="secondary" icon={<PlusIcon />} onClick={() => setModal({ kind: "widget", widget: null })}>
        Add widget
      </Button>
      <Button variant="secondary" icon={<SlidersHorizontalIcon />} onClick={() => setModal({ kind: "params" })}>
        Parameters
      </Button>
      <Button variant="secondary" onClick={stopEditing}>
        Cancel
      </Button>
      <Button variant="primary" icon={<FloppyDiskIcon />} loading={saving} disabled={!!invalid} onClick={() => void save()}>
        Save
      </Button>
    </>
  ) : (
    <>
      <Button variant="secondary" icon={<ArrowClockwiseIcon />} onClick={refresh} title="Runs every widget again in the view at the top">
        Refresh
      </Button>
      {editable ? (
        <Button variant="secondary" icon={<PencilSimpleIcon />} onClick={startEditing}>
          Edit
        </Button>
      ) : (
        <Button variant="secondary" icon={<CopyIcon />} onClick={() => void saveCopy()} title="A private copy of your own, to change as you like">
          Save a copy
        </Button>
      )}
      <DropdownMenu>
        <DropdownMenu.Trigger
          render={<Button variant="secondary" shape="square" aria-label="More for this dashboard" icon={<DotsThreeIcon weight="bold" />} />}
        />
        <DropdownMenu.Content align="end">
          {editable && (
            <DropdownMenu.Item icon={CopyIcon} onClick={() => void saveCopy()}>
              Save a copy
            </DropdownMenu.Item>
          )}
          <DropdownMenu.Item icon={DownloadSimpleIcon} onClick={() => void exportIt()}>
            Export
          </DropdownMenu.Item>
          {canShare && (
            <DropdownMenu.Item icon={ShareNetworkIcon} onClick={() => setModal({ kind: "share" })}>
              Share
            </DropdownMenu.Item>
          )}
          {editable && (
            <>
              <DropdownMenu.Separator />
              <DropdownMenu.Item icon={TrashIcon} variant="danger" onClick={() => setModal({ kind: "delete" })}>
                Delete dashboard
              </DropdownMenu.Item>
            </>
          )}
        </DropdownMenu.Content>
      </DropdownMenu>
    </>
  );

  const ordered = readingOrder(widgets);
  const empty = new Set(
    widgets
      .filter((w) => {
        const result = results.get(w.id);
        return result != null && nothingToDraw(w, result);
      })
      .map((w) => w.id),
  );
  const layout = viewLayout(widgets, editing, empty);
  // Moving a widget shows only on the grid it is moved on, so two side by side is for reading.
  const pairs = room === "pair" && !editing ? wholeRows(widgets) : null;
  const columns = room === "one" ? 1 : pairs ? 2 : 12;
  return (
    <Page title={title || "Untitled dashboard"} description={editing ? undefined : dash.description || undefined} actions={actions}>
      {editing && draft && (
        <LayerCard className="flex flex-col gap-4 p-4">
          <Input label="Title" required value={draft.title} maxLength={120} onChange={(e) => setDraft({ ...draft, title: e.target.value })} />
          <InputArea label="Description" value={draft.description} minRows={1} maxLength={2000} onValueChange={(v) => setDraft({ ...draft, description: v })} />
          {invalid && (
            <p role="alert" className="m-0 inline-flex items-start gap-1.5 text-sm text-kumo-danger">
              <WarningIcon className="mt-0.5 shrink-0" aria-hidden />
              {invalid}
            </p>
          )}
          <p className="m-0 text-sm text-kumo-subtle">
            Each widget's Layout menu moves and resizes it. A widget with focus moves with the arrow keys, and Shift with the arrow keys resizes it.
          </p>
        </LayerCard>
      )}
      {sqlFrom && (
        <Banner
          title={
            sqlFrom.entityId == null
              ? "Its SQL came from a file exported from a dashboard shared with an entity"
              : `Its SQL came from a dashboard shared with ${sqlFromName}`
          }
          description={
            (only === null
              ? "Whoever wrote it may see only that entity, and a widget can carry what it reads off in a link, so its widgets don't run until its SQL is read."
              : `Whoever wrote it may see only ${sqlFromName}, and a widget can carry what it reads off in a link, so its widgets run only on that entity's accounts.`) +
            (editable ? " Read every widget's SQL to run it in the whole view." : "")
          }
          action={editable ? <Banner.Action onClick={reviewSql}>Read the SQL</Banner.Action> : undefined}
        />
      )}
      {away && only != null && (
        <Banner
          title={`${sharedWith && only === dash.entityId ? "Shared with" : "Its SQL came from"} ${entityName}, which isn't in the view`}
          description="Its widgets run only on that entity's accounts, so they don't run in this view."
          action={<Banner.Action onClick={() => setScope(`e:${only}`)}>Show {entityName}</Banner.Action>}
        />
      )}
      {!editing && <ProblemsBanner problems={dash.problems} what="dashboard" />}
      {defs.length > 0 && <ParamFields defs={defs} values={values} onChange={setValue} />}
      {(limits.length > 0 || fresh || narrowedTo) && (
        <ul className="m-0 flex list-none flex-col gap-1 p-0 text-sm text-kumo-subtle" aria-label="What limits these results">
          {narrowedTo && (
            <li>
              Runs on the accounts in view that belong to {narrowedTo}, which the dashboard{" "}
              {sharedWith && only === dash.entityId ? "is shared with" : "took its SQL from"}.
            </li>
          )}
          {fresh && <li>{fresh}</li>}
          {limits.length > 0 && (
            <li className="flex items-start gap-1.5">
              <WarningIcon className="mt-0.5 shrink-0 text-kumo-warning" aria-hidden />
              <span>
                {limitsText(limits)}{" "}
                <LimitsLink notes={notes} title={`What limits ${title || "this dashboard"}`}>
                  See what's missing
                </LimitsLink>
              </span>
            </li>
          )}
        </ul>
      )}

      {wait ? (
        <LayerCard className="p-0">
          <DataWait status={status} message={wait.message} />
        </LayerCard>
      ) : !widgets.length ? (
        <LayerCard>
          <Empty
            className="py-12"
            icon={<SquaresFourIcon size={40} className="text-kumo-subtle" />}
            title="This dashboard has no widgets yet"
            description={
              editing
                ? "Add a widget here, or use Add to dashboard on the SQL page."
                : editable
                  ? "Edit it to add some, or use Add to dashboard on the SQL page."
                  : "Save a copy to add some of your own."
            }
            contents={
              editing ? (
                <Button variant="primary" icon={<PlusIcon />} onClick={() => setModal({ kind: "widget", widget: null })}>
                  Add widget
                </Button>
              ) : undefined
            }
          />
        </LayerCard>
      ) : (
        <div
          ref={measured}
          className="grid"
          style={{
            gridTemplateColumns: `repeat(${columns}, minmax(0, 1fr))`,
            gridTemplateRows: columns === 12 ? layout.rows.join(" ") : undefined,
            gap: GAP_PX,
          }}
        >
          {ordered.map((w) => (
            <div
              key={w.id}
              data-widget={w.id}
              className="flex min-w-0 flex-col"
              style={placeOf(w, columns, layout, pairs?.has(w.id) ?? false, !editing && (flows(w) || empty.has(w.id)))}
            >
              <WidgetCard
                widget={w}
                env={env}
                problems={problemsOf(w)}
                actions={
                  editing ? (
                    <EditControls
                      widget={w}
                      onStep={(s) => step(w.id, s, false)}
                      onEdit={() => setModal({ kind: "widget", widget: w })}
                      onRemove={() => remove(w)}
                    />
                  ) : undefined
                }
                onKeyDown={
                  editing
                    ? (e: KeyboardEvent<HTMLDivElement>) => {
                        if (e.target !== e.currentTarget || e.altKey || e.ctrlKey || e.metaKey) return;
                        const s = keyStep(e.key, e.shiftKey);
                        if (!s) return;
                        e.preventDefault();
                        step(w.id, s, true);
                      }
                    : undefined
                }
              />
            </div>
          ))}
        </div>
      )}

      {modal?.kind === "widget" && (
        <EditWidgetDialog widget={modal.widget} env={env} onApply={(fields) => apply(modal.widget, fields)} onClose={() => setModal(null)} />
      )}
      {modal?.kind === "params" && draft && (
        <Dialog.Root open onOpenChange={(o) => !o && setModal(null)}>
          <Dialog size="lg" className="flex max-h-[85vh] flex-col p-6">
            <DialogHeader
              title="Parameters"
              description="Every widget that uses :name gets the same value, from the fields above the dashboard. Their values are in the address, so a link keeps them."
            />
            <div className="-mx-1 min-h-0 overflow-y-auto px-1 pb-1">
              <ParamEditor
                defs={defs}
                onChange={(next) => setDraft((d) => (d ? { ...d, definition: { ...d.definition, params: next } } : d))}
                empty="No widget uses a parameter. Write :name in a widget's SQL to ask for a value above the dashboard."
              />
            </div>
            <div className="mt-6 flex justify-end">
              <Dialog.Close
                render={(p) => (
                  <Button {...p} variant="primary">
                    Done
                  </Button>
                )}
              />
            </div>
          </Dialog>
        </Dialog.Root>
      )}
      {modal?.kind === "conflict" && (
        <Dialog.Root open onOpenChange={(o) => !o && setModal(null)}>
          <Dialog size="base" className="p-6">
            <DialogHeader
              title={modal.stale ? "This dashboard was saved again since your changes" : "Someone else saved this dashboard"}
              description={modal.message}
            />
            <p className="m-0 text-sm text-kumo-subtle">
              {modal.stale
                ? "Use the saved version drops your changes and shows the dashboard as it is saved now. Save a copy keeps your changes as a dashboard of your own. Closing this keeps you editing them; saving them here asks again."
                : "Reload shows their version and leaves edit mode. Save a copy keeps your changes as a dashboard of your own."}
            </p>
            <div className="mt-6 flex justify-end gap-2">
              <Button variant="secondary" onClick={() => void saveCopy()}>
                Save a copy
              </Button>
              <Button
                variant="primary"
                onClick={() => {
                  setModal(null);
                  stopEditing();
                  if (!modal.stale) void reload();
                }}
              >
                {modal.stale ? "Use the saved version" : "Reload"}
              </Button>
            </div>
          </Dialog>
        </Dialog.Root>
      )}
      {modal?.kind === "review" && (
        <Dialog.Root open onOpenChange={(o) => !o && setModal(null)}>
          <Dialog size="xl" className="flex max-h-[85vh] flex-col p-6">
            <DialogHeader
              title="Read the SQL before it runs in the whole view"
              description={`${
                sqlFrom?.entityId == null
                  ? "It came from a file exported from a dashboard shared with an entity"
                  : `It came from a dashboard shared with ${sqlFromName}`
              }, so whoever wrote it may see only that entity. Look for anything a widget sends elsewhere, such as a link to another site built from what it reads.`}
            />
            <div className="-mx-1 flex min-h-0 flex-col gap-4 overflow-y-auto px-1 pb-1">
              {ordered.some((w) => w.sql) ? (
                ordered.flatMap((w) =>
                  w.sql
                    ? [
                        <SqlEditor
                          key={w.id}
                          value={w.sql}
                          onChange={() => {}}
                          readOnly
                          label={`SQL of ${w.title || "the widget"}`}
                          rows={Math.min(18, w.sql.split("\n").length + 1)}
                        />,
                      ]
                    : [],
                )
              ) : (
                <p className="m-0 text-sm text-kumo-subtle">No widget has SQL.</p>
              )}
            </div>
            <div className="mt-6 flex justify-end gap-2">
              <Button variant="secondary" onClick={() => setModal(null)}>
                Keep the limit
              </Button>
              <Button variant="primary" icon={<PlayIcon />} onClick={runEverywhere}>
                Run it in the whole view
              </Button>
            </div>
          </Dialog>
        </Dialog.Root>
      )}
      {modal?.kind === "share" && (
        <ShareDialog base="/api/dashboards" item={dash} onClose={() => setModal(null)} onShared={setDash} onGone={() => navigate("/dashboards")} />
      )}
      {modal?.kind === "delete" && (
        <DeleteSavedDialog
          base="/api/dashboards"
          item={dash}
          what="dashboard"
          onClose={() => setModal(null)}
          onDeleted={() => navigate("/dashboards")}
          onRestored={(back) => navigate(pageOf(back.id))}
        />
      )}
    </Page>
  );
}

/** Runs the widgets again when the data store moves on: at most every MOVE_GAP_MS, and once when a hidden page is shown again. */
function useDataMoves(runAgain: () => void, lastRun: { readonly current: number }) {
  const updatedAt = useScanStatusPart((s) => s?.data?.updatedAt ?? null);
  const seen = useRef(updatedAt);
  useEffect(() => {
    if (updatedAt === seen.current) return;
    // The status's first answer isn't a move: the widgets have just run on the data it describes.
    if (seen.current === null) {
      seen.current = updatedAt;
      return;
    }
    let timer: ReturnType<typeof setTimeout> | undefined;
    const due = () => {
      if (seen.current === updatedAt || document.visibilityState === "hidden") return;
      const wait = lastRun.current + MOVE_GAP_MS - Date.now();
      clearTimeout(timer);
      if (wait > 0) {
        timer = setTimeout(due, wait);
        return;
      }
      seen.current = updatedAt;
      runAgain();
    };
    due();
    document.addEventListener("visibilitychange", due);
    return () => {
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", due);
    };
  }, [updatedAt, runAgain, lastRun]);
}

/** A widget's controls in edit mode: edit it, its Layout menu, remove it. */
function EditControls({ widget, onStep, onEdit, onRemove }: { widget: Widget; onStep: (s: LayoutStep) => void; onEdit: () => void; onRemove: () => void }) {
  const name = widget.title || "this widget";
  return (
    <>
      <Button variant="ghost" size="sm" shape="square" aria-label={`Edit ${name}`} icon={<PencilSimpleIcon />} onClick={onEdit} />
      <DropdownMenu>
        <DropdownMenu.Trigger render={<Button variant="ghost" size="sm" shape="square" aria-label={`Layout of ${name}`} icon={<ArrowsOutCardinalIcon />} />} />
        <DropdownMenu.Content align="end">
          <DropdownMenu.Group>
            <DropdownMenu.Label>Layout</DropdownMenu.Label>
            {(Object.keys(LAYOUT_STEPS) as LayoutStep[]).map((s) => (
              <DropdownMenu.Item key={s} disabled={!nudge(widget, s)} onClick={() => onStep(s)}>
                {LAYOUT_STEPS[s]}
              </DropdownMenu.Item>
            ))}
          </DropdownMenu.Group>
        </DropdownMenu.Content>
      </DropdownMenu>
      <Button variant="ghost" size="sm" shape="square" aria-label={`Remove ${name}`} icon={<TrashIcon />} onClick={onRemove} />
    </>
  );
}

// ── Editing one widget ──────────────────────────────────────────────────────────

type WidgetFields = Pick<Widget, "kind" | "title"> & Pick<Partial<Widget>, "sql" | "text" | "options">;

const KINDS: Record<WidgetKind, string> = { table: "Table", number: "Number", bar: "Bar chart", line: "Line chart", donut: "Donut", text: "Text" };
const FORMATS: Record<string, string> = { number: "Plain number", percent: "Percent (the value is a fraction)", bytes: "Bytes" };
const AUTOMATIC = "\u0000auto";
const PREVIEW_PX = 280;

/** The options each kind reads, so changing a widget's kind drops the ones it no longer has. */
function optionsFor(kind: WidgetKind, o: WidgetOptions): WidgetOptions | undefined {
  const keep: (keyof WidgetOptions)[] =
    kind === "number"
      ? ["value", "note", "format", "types"]
      : kind === "bar"
        ? ["x", "y", "series", "stacked", "horizontal", "format", "types"]
        : kind === "line"
          ? ["x", "y", "series", "format", "types"]
          : kind === "donut"
            ? ["format", "types"]
            : kind === "table"
              ? ["types"]
              : [];
  const out: WidgetOptions = {};
  for (const k of keep) if (o[k] !== undefined && o[k] !== false && o[k] !== "") (out as Record<string, unknown>)[k] = o[k];
  return Object.keys(out).length ? out : undefined;
}

/** Kind, title, SQL (or text) and options of one widget, with a preview run in the current view. */
function EditWidgetDialog({
  widget,
  env,
  onApply,
  onClose,
}: {
  widget: Widget | null;
  env: WidgetEnv;
  onApply: (fields: WidgetFields) => void;
  onClose: () => void;
}) {
  const [kind, setKind] = useState<WidgetKind>(widget?.kind ?? "table");
  const [title, setTitle] = useState(widget?.title ?? "");
  const [sql, setSql] = useState(widget?.sql ?? "");
  const [text, setText] = useState(widget?.text ?? "");
  const [options, setOptions] = useState<WidgetOptions>(widget?.options ?? {});
  const [tried, setTried] = useState(false);
  // The preview runs what was last asked for, never on every key.
  const [preview, setPreview] = useState<{ sql: string; kind: WidgetKind; n: number }>({ sql: widget?.sql ?? "", kind: widget?.kind ?? "table", n: 0 });
  // The preview runs in the dashboard's view with its parameters. It reports to nobody, and without onUnavailable a
  // 503 is the preview's own error, shown in it.
  const { queue, scope, defs, values, dashboard } = env;
  const previewEnv = useMemo<WidgetEnv>(
    () => ({ queue, scope, defs, values, dashboard, runKey: preview.n, onResult: () => {} }),
    [queue, scope, defs, values, dashboard, preview.n],
  );
  const run = useWidgetRun("preview", preview.kind, preview.kind === "text" || !preview.sql.trim() ? null : preview.sql, previewEnv);
  const columns = run.result?.columns.map((c) => c.name) ?? [];
  const isText = kind === "text";
  const problem = isText
    ? text.trim()
      ? null
      : "Write the widget's text."
    : !title.trim()
      ? "Give the widget a title."
      : sql.trim()
        ? null
        : "Write the widget's SQL.";
  const shownOptions = useMemo(() => optionsFor(preview.kind, options), [preview.kind, options]);
  const shownWidget = useMemo<Widget>(
    () => ({ id: "preview", x: 0, y: 0, w: 12, h: 3, kind: preview.kind, title, sql: preview.sql, options: shownOptions }),
    [preview.kind, preview.sql, title, shownOptions],
  );
  const runPreview = () => setPreview((p) => ({ sql, kind, n: p.n + 1 }));

  const set = (patch: Partial<WidgetOptions>) => setOptions((o) => ({ ...o, ...patch }));
  const column = (label: string, key: "value" | "note" | "x" | "series") => (
    <Select
      label={label}
      items={{ [AUTOMATIC]: "Automatic", ...Object.fromEntries([...new Set([...columns, ...(options[key] ? [options[key]] : [])])].map((c) => [c, c])) }}
      value={options[key] ?? AUTOMATIC}
      onValueChange={(v) => set({ [key]: v && v !== AUTOMATIC ? String(v) : undefined })}
    />
  );
  const done = () => {
    setTried(true);
    if (problem) return;
    onApply({
      kind,
      title: title.trim().slice(0, 120),
      ...(isText ? { text: text.slice(0, 4000) } : { sql }),
      options: optionsFor(kind, options),
    });
  };

  return (
    <Dialog.Root open onOpenChange={(o) => !o && onClose()}>
      <Dialog size="xl" className="flex max-h-[90vh] flex-col p-6">
        <DialogHeader
          title={widget ? `Edit ${widget.title || "widget"}` : "Add widget"}
          description="A widget runs its SQL in each viewer's own view, with the dashboard's parameters."
        />
        <div className="-mx-1 flex min-h-0 flex-col gap-4 overflow-y-auto px-1 pb-1">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-[12rem_minmax(0,1fr)]">
            <Select
              label="Kind"
              items={KINDS}
              value={kind}
              onValueChange={(v) => {
                if (!v) return;
                setKind(v as WidgetKind);
                // A kind asks for its own number of rows, so a preview already run is run again as the new kind.
                if (v !== "text" && preview.sql.trim()) setPreview((p) => ({ ...p, kind: v as WidgetKind, n: p.n + 1 }));
              }}
            />
            <Input
              label="Title"
              required={!isText}
              value={title}
              maxLength={120}
              onChange={(e) => setTitle(e.target.value)}
              error={tried && problem?.includes("title") ? problem : undefined}
            />
          </div>
          {isText ? (
            <InputArea
              label="Text"
              value={text}
              minRows={4}
              maxLength={4000}
              onValueChange={setText}
              description="Paragraphs, **bold**, `code` and [links](https://example.com). Links to pages of Keelson start with /."
              error={tried && problem ? problem : undefined}
            />
          ) : (
            <>
              <SqlEditor
                value={sql}
                onChange={setSql}
                onRun={() => runPreview()}
                label="SQL"
                rows={10}
                errorAt={run.error?.position != null && preview.sql === sql ? run.error.position : null}
              />
              {tried && problem && !problem.includes("title") && <p className="m-0 text-sm text-kumo-danger">{problem}</p>}
              <WidgetOptionsFields kind={kind} options={options} set={set} column={column} hasColumns={columns.length > 0} />
            </>
          )}
          {!isText && (
            <section className="flex flex-col gap-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="m-0 text-base font-medium text-kumo-default">Preview</h3>
                <Button
                  variant="secondary"
                  size="sm"
                  icon={<PlayIcon />}
                  loading={run.running}
                  disabled={!sql.trim()}
                  onClick={() => runPreview()}
                  title="Runs the SQL in the view at the top (Ctrl+Enter or ⌘+Enter in the SQL)"
                >
                  Run preview
                </Button>
              </div>
              {preview.sql.trim() && preview.kind === "number" ? (
                // A number is its own tile, drawn as a new one sits on the dashboard.
                <div className="max-w-xs">
                  <NumberStat widget={shownWidget} run={run} />
                </div>
              ) : (
                <LayerCard className={cn("overflow-hidden", (preview.kind !== "table" || !run.result) && "p-3")}>
                  {preview.sql.trim() ? (
                    <div style={{ height: PREVIEW_PX }} className="flex flex-col">
                      <WidgetBody widget={shownWidget} run={run} />
                    </div>
                  ) : (
                    <p className="m-0 py-6 text-center text-sm text-kumo-subtle">Write the SQL and run the preview to see the widget.</p>
                  )}
                </LayerCard>
              )}
              {!!run.result?.notes.length && (
                <p className="m-0 flex items-start gap-1.5 text-sm text-kumo-subtle">
                  <WarningIcon className="mt-0.5 shrink-0 text-kumo-warning" aria-hidden />
                  <span>
                    {limitsText(limitsOf(run.result.notes))}{" "}
                    <LimitsLink notes={run.result.notes} title={`What limits ${title.trim() || "this widget"}`}>
                      See what's missing
                    </LimitsLink>
                  </span>
                </p>
              )}
            </section>
          )}
        </div>
        <div className="mt-6 flex justify-end gap-2">
          <Dialog.Close
            render={(p) => (
              <Button {...p} variant="secondary">
                Cancel
              </Button>
            )}
          />
          <Button variant="primary" onClick={done}>
            {widget ? "Done" : "Add widget"}
          </Button>
        </div>
      </Dialog>
    </Dialog.Root>
  );
}

/** The options of a widget's kind: which columns play which part (picked from the preview's), and how numbers read. */
function WidgetOptionsFields({
  kind,
  options,
  set,
  column,
  hasColumns,
}: {
  kind: WidgetKind;
  options: WidgetOptions;
  set: (patch: Partial<WidgetOptions>) => void;
  column: (label: string, key: "value" | "note" | "x" | "series") => ReactNode;
  hasColumns: boolean;
}) {
  if (kind === "table" || kind === "text") return null;
  const format = (
    <Select
      label="Numbers"
      items={FORMATS}
      value={options.format ?? "number"}
      onValueChange={(v) => set({ format: v && v !== "number" ? (v as WidgetOptions["format"]) : undefined })}
    />
  );
  return (
    <section className="flex flex-col gap-3">
      <h3 className="m-0 text-base font-medium text-kumo-default">Options</h3>
      <div className="grid grid-cols-1 items-start gap-4 sm:grid-cols-3">
        {kind === "number" && (
          <>
            {column("Value column", "value")}
            {column("Note column", "note")}
          </>
        )}
        {(kind === "bar" || kind === "line") && (
          <>
            {column("Axis column", "x")}
            {column("Series column", "series")}
          </>
        )}
        {format}
      </div>
      {kind === "bar" && (
        <div className="flex flex-wrap gap-6">
          <Switch label="Stacked" checked={!!options.stacked} onCheckedChange={(v) => set({ stacked: v || undefined })} />
          <Switch label="Bars across, for long labels" checked={!!options.horizontal} onCheckedChange={(v) => set({ horizontal: v || undefined })} />
        </div>
      )}
      {!hasColumns && kind !== "donut" && (
        <p className="m-0 text-sm text-kumo-subtle">Run the preview to pick columns from its result. Automatic follows the rules for the kind.</p>
      )}
    </section>
  );
}
