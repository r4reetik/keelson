// Opening, saving and deleting saved queries, and the problems a saved item shows
// when its SQL names what this Keelson no longer has. Open lists the user's own
// queries, those shared with them and the built-in dashboards' widgets as examples, each
// group paged. Save keeps a new private query, or the open one when the user may change
// it; a save that someone else's overtook gets 409 and a way to reload their version.
// Saves and deletes can be undone from their toast.

import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Banner, Button, Dialog, Input, InputArea, Link, Loader, useKumoToastManager } from "@cloudflare/kumo";
import { WarningIcon } from "@phosphor-icons/react";
import type {
  DashboardDto,
  DashboardSummary,
  ParamDef,
  SavedItemMeta,
  SavedQueriesResponse,
  SavedQueryDto,
  SavedQueryInput,
} from "../../../src/shared/data/api.ts";
import { paramNames } from "../../../src/shared/data/sql-text.ts";
import { SEARCH_TEXT, searchRows } from "../../../src/shared/search.ts";
import { api, HttpError, plural, useApi } from "../lib.ts";
import { messageOf } from "../lib/query.ts";
import { defsFor, ParamEditor } from "./params.tsx";
import { usePaged } from "./paging.tsx";
import { SearchBox } from "./search.tsx";
import { audienceLabel } from "./share-dialog.tsx";
import { DialogHeader } from "./ui.tsx";

/** The parameter names a query uses; none while the SQL can't be read that far (a string still being typed). */
export function usedParams(sql: string): string[] {
  try {
    return paramNames(sql);
  } catch {
    return [];
  }
}

// ── Problems ────────────────────────────────────────────────────────────────────

/** A saved item's problems, with the fix in words. */
export function ProblemsBanner({ problems, what }: { problems: readonly string[]; what: "query" | "dashboard" | "widget" }) {
  if (!problems.length) return null;
  return (
    <Banner
      variant="alert"
      icon={<WarningIcon weight="fill" />}
      title={problems.length === 1 ? problems[0] : `This ${what} uses names this Keelson no longer has`}
      description={
        <>
          {problems.length > 1 && (
            <ul className="m-0 mb-1 list-disc pl-5">
              {problems.map((p) => (
                <li key={p}>{p}</li>
              ))}
            </ul>
          )}
          Change the SQL to use the names the schema lists{what === "widget" ? "" : `, then save the ${what}`}.
        </>
      }
    />
  );
}

// ── Open ────────────────────────────────────────────────────────────────────────

/** What Open hands the SQL page: a saved query, or an example's SQL from a built-in dashboard. */
export type OpenedQuery = { kind: "saved"; query: SavedQueryDto } | { kind: "example"; title: string; sql: string; params: ParamDef[] };

interface OpenRow {
  key: string;
  group: "mine" | "shared" | "examples";
  title: string;
  description: string;
  owner: string | null;
  entityName: string | null;
  meta: string;
  problems: number;
  /** What picking it opens; a saved query by its ID, since the list doesn't carry its SQL. */
  open: OpenedQuery | { kind: "fetch"; id: number };
}

const GROUPS: { id: OpenRow["group"]; title: string; empty: string }[] = [
  { id: "mine", title: "Mine", empty: "You haven't saved a query yet." },
  { id: "shared", title: "Shared with me", empty: "Nobody has shared a query with you." },
  { id: "examples", title: "Examples", empty: "No examples." },
];

/** The built-in dashboards' widgets, as examples to start from. Asked for when Open is opened, not before. */
function useExamples(): { rows: OpenRow[]; loading: boolean; error: Error | null } {
  const list = useApi<{ dashboards: DashboardSummary[] }>("/api/dashboards");
  const [state, setState] = useState<{ rows: OpenRow[]; loading: boolean; error: Error | null }>({ rows: [], loading: true, error: null });
  useEffect(() => {
    if (list.error) return setState({ rows: [], loading: false, error: list.error });
    if (!list.data) return;
    const ctrl = new AbortController();
    const builtins = list.data.dashboards.filter((d) => d.builtin);
    Promise.all(builtins.map((d) => api<DashboardDto>(`/api/dashboards/${encodeURIComponent(d.id)}`, { signal: ctrl.signal })))
      .then((dashboards) => {
        const rows: OpenRow[] = [];
        for (const d of dashboards)
          for (const w of d.definition.widgets) {
            if (!w.sql) continue;
            const used = new Set(usedParams(w.sql));
            rows.push({
              key: `example:${d.id}:${w.id}`,
              group: "examples",
              title: w.title || d.title,
              description: d.title,
              owner: null,
              entityName: null,
              meta: `From the ${d.title} dashboard`,
              problems: d.widgetProblems[w.id]?.length ?? 0,
              open: { kind: "example", title: w.title || d.title, sql: w.sql, params: d.definition.params.filter((p) => used.has(p.name)) },
            });
          }
        setState({ rows, loading: false, error: null });
      })
      .catch((e: unknown) => {
        if (!ctrl.signal.aborted) setState({ rows: [], loading: false, error: e instanceof Error ? e : new Error(String(e)) });
      });
    return () => ctrl.abort();
  }, [list.data, list.error]);
  return state;
}

function OpenGroup({ title, empty, rows, q, onPick }: { title: string; empty: string; rows: OpenRow[]; q: string; onPick: (r: OpenRow) => void }) {
  // A group inside a list draws 25 at a time (AGENTS.md).
  const { shown, pager } = usePaged(rows, q, 25);
  return (
    <section className="flex flex-col gap-2">
      <h3 className="m-0 text-sm font-medium text-kumo-default">
        {title} <span className="font-normal text-kumo-subtle tabular-nums">{rows.length}</span>
      </h3>
      {!rows.length ? (
        <p className="m-0 text-sm text-kumo-subtle">{q ? "Nothing matches." : empty}</p>
      ) : (
        <ul className="m-0 flex list-none flex-col divide-y divide-kumo-hairline rounded-lg p-0 ring ring-kumo-line">
          {shown.map((r) => (
            <li key={r.key} className="flex flex-col gap-0.5 px-3 py-2.5">
              <Link render={<button type="button" className="self-start text-left" onClick={() => onPick(r)} />}>{r.title}</Link>
              <span className="text-sm text-kumo-subtle">
                {r.meta}
                {r.problems > 0 && ` · ${plural(r.problems, "name", "names")} to update`}
              </span>
            </li>
          ))}
        </ul>
      )}
      {pager && <div className="flex justify-end">{pager}</div>}
    </section>
  );
}

export function OpenQueryDialog({
  onClose,
  onPick,
  search = "",
}: {
  onClose: () => void;
  onPick: (q: OpenedQuery) => void;
  /** What to search for as it opens: "See all" in the search across the app passes what was typed there. */
  search?: string;
}) {
  const queries = useApi<SavedQueriesResponse>("/api/queries");
  const examples = useExamples();
  const [q, setQ] = useState(search);
  const rows = useMemo<OpenRow[]>(() => {
    const saved = (queries.data?.queries ?? []).map(
      (s): OpenRow => ({
        key: `query:${s.id}`,
        group: s.mine ? "mine" : "shared",
        title: s.title,
        description: s.description,
        owner: s.owner,
        entityName: s.entityName,
        meta: [audienceLabel(s), !s.mine && s.owner ? `by ${s.owner}` : null, s.description || null].filter(Boolean).join(" · "),
        problems: s.problems.length,
        open: { kind: "fetch", id: s.id },
      }),
    );
    return [...saved, ...examples.rows];
  }, [queries.data, examples.rows]);
  const found = useMemo(() => searchRows(rows, q, SEARCH_TEXT.savedQuery), [rows, q]);
  // A saved query's SQL is asked for when it is picked: the list leaves it out, since it can be long and there can be hundreds.
  const [fetching, setFetching] = useState<{ id: number | null; error: Error | null }>({ id: null, error: null });
  // Closing the dialog while a query is asked for drops the request, so it doesn't open after all.
  const asking = useRef<AbortController | null>(null);
  useEffect(() => () => asking.current?.abort(), []);
  const pick = (r: OpenRow) => {
    const open = r.open;
    if (open.kind !== "fetch") {
      onPick(open);
      onClose();
      return;
    }
    if (fetching.id !== null) return;
    setFetching({ id: open.id, error: null });
    const ctrl = new AbortController();
    asking.current = ctrl;
    api<SavedQueryDto>(`/api/queries/${open.id}`, { signal: ctrl.signal })
      .then((query) => {
        onPick({ kind: "saved", query });
        onClose();
      })
      .catch((e: unknown) => {
        if (!ctrl.signal.aborted) setFetching({ id: null, error: e instanceof Error ? e : new Error(String(e)) });
      });
  };
  const error = queries.error ?? examples.error;
  return (
    <Dialog.Root open onOpenChange={(o) => !o && onClose()}>
      <Dialog size="lg" className="flex max-h-[85vh] flex-col p-6">
        <DialogHeader title="Open a query" description="Your saved queries, those shared with you, and the built-in dashboards' queries to start from." />
        <SearchBox
          placeholder="Search queries"
          value={q}
          onChange={setQ}
          busy={queries.loading || examples.loading || fetching.id !== null}
          className="sm:w-full"
        />
        <div className="-mx-1 mt-4 flex min-h-0 flex-col gap-5 overflow-y-auto px-1">
          {error && <Banner variant="error" title="Couldn't list the queries" description={error.message} />}
          {fetching.error && <Banner variant="error" title="Couldn't open the query" description={messageOf(fetching.error)} />}
          {queries.loading && !queries.data ? (
            <div className="flex items-center gap-2 py-6 text-sm text-kumo-subtle">
              <Loader /> Loading…
            </div>
          ) : (
            GROUPS.map((g) => (
              <OpenGroup
                key={g.id}
                title={g.title}
                empty={g.id === "examples" && examples.loading ? "Loading…" : g.empty}
                rows={found.filter((r) => r.group === g.id)}
                q={q}
                onPick={pick}
              />
            ))
          )}
        </div>
      </Dialog>
    </Dialog.Root>
  );
}

// ── Save ────────────────────────────────────────────────────────────────────────

/** Why a query can't be saved yet, before the server is asked: the rules validateSavedQuery in src/server/validate.ts checks, in the form's words. */
export function saveProblems(title: string, description: string, defs: readonly ParamDef[]): string | null {
  const t = title.trim();
  if (!t) return "Give the query a title.";
  if (t.length > 120) return "Keep the title to 120 characters.";
  if (description.length > 2000) return "Keep the description to 2,000 characters.";
  if (defs.length > 20) return "A saved query can have up to 20 parameters.";
  for (const d of defs) {
    const label = d.label.trim();
    if (!label || label.length > 60) return `Give :${d.name} a label of up to 60 characters.`;
    if (d.type === "choice" && !d.choices?.length) return `Give :${d.name} at least one choice.`;
  }
  return null;
}

/** The toast after a save: Undo puts back the version before it, while nobody has saved over it since. */
export function useSavedToast<T extends SavedItemMeta & { id: number | string; title: string }>(base: string, onBack: (item: T) => void) {
  const toasts = useKumoToastManager();
  const toast = useRef(toasts);
  toast.current = toasts;
  const back = useRef(onBack);
  back.current = onBack;
  return (saved: T, updated: boolean) => {
    const undo = async () => {
      try {
        const before = await api<T>(`${base}/${encodeURIComponent(String(saved.id))}/undo`, { method: "POST", body: { updatedAt: saved.updatedAt } });
        back.current(before);
        toast.current.add({ title: `${before.title} is back as it was`, variant: "success" });
      } catch (e) {
        toast.current.add({ title: "Couldn't undo the save", description: messageOf(e), variant: "error" });
      }
    };
    toast.current.add({
      title: `Saved ${saved.title}`,
      variant: "success",
      ...(updated && saved.canUndo ? { actions: [{ children: "Undo", onClick: () => void undo() }] } : {}),
    });
  };
}

export function SaveQueryDialog({
  sql,
  current,
  params,
  onClose,
  onSaved,
  onUndone,
  onReload,
}: {
  sql: string;
  /** The saved query open in the editor, if any: saved over when the user may change it. */
  current: SavedQueryDto | null;
  /** How the parameters are set up so far. */
  params: readonly ParamDef[];
  onClose: () => void;
  onSaved: (q: SavedQueryDto) => void;
  /** The toast's Undo put back the version before the save. */
  onUndone: (q: SavedQueryDto) => void;
  /** Loads the open query's current version, after someone else saved it meanwhile. */
  onReload: () => void;
}) {
  const names = useMemo(() => usedParams(sql), [sql]);
  const [title, setTitle] = useState(current?.title ?? "");
  const [description, setDescription] = useState(current?.description ?? "");
  const [defs, setDefs] = useState<ParamDef[]>(() => defsFor(names, params));
  const [saving, setSaving] = useState<"update" | "new" | null>(null);
  const [error, setError] = useState<{ message: string; conflict: boolean } | null>(null);
  const [tried, setTried] = useState(false);
  const toastSaved = useSavedToast<SavedQueryDto>("/api/queries", onUndone);
  const problem = saveProblems(title, description, defs);
  const canUpdate = !!current?.canEdit;

  const save = async (as: "update" | "new") => {
    setTried(true);
    if (problem) return;
    setSaving(as);
    setError(null);
    const body: SavedQueryInput = { title: title.trim(), description: description.trim(), sql, params: defs };
    try {
      const saved =
        as === "update" && current
          ? await api<SavedQueryDto>(`/api/queries/${current.id}`, { method: "PUT", body: { ...body, updatedAt: current.updatedAt } })
          : await api<SavedQueryDto>("/api/queries", { method: "POST", body });
      onSaved(saved);
      toastSaved(saved, as === "update");
      onClose();
    } catch (e) {
      setError({ message: messageOf(e), conflict: e instanceof HttpError && e.status === 409 });
    } finally {
      setSaving(null);
    }
  };

  return (
    <Dialog.Root open onOpenChange={(o) => !o && onClose()}>
      <Dialog size="lg" className="flex max-h-[85vh] flex-col p-6">
        <DialogHeader
          title={canUpdate ? `Save ${current?.title}` : "Save the query"}
          description={
            canUpdate
              ? "Saves over the query for everyone who sees it. Save as new keeps it as it is and saves a private copy."
              : current
                ? "You can't change this query, so it is saved as a new private query of your own."
                : "Saved queries are private until you share them."
          }
        />
        <div className="-mx-1 flex min-h-0 flex-col gap-5 overflow-y-auto px-1 pb-1">
          {error && (
            <Banner
              variant="error"
              title={error.message}
              action={
                error.conflict ? (
                  <Banner.Action
                    onClick={() => {
                      onReload();
                      onClose();
                    }}
                  >
                    Reload
                  </Banner.Action>
                ) : undefined
              }
            />
          )}
          <Input
            label="Title"
            required
            value={title}
            maxLength={120}
            onChange={(e) => setTitle(e.target.value)}
            error={tried && problem?.includes("title") ? problem : undefined}
          />
          <InputArea label="Description" value={description} onValueChange={setDescription} minRows={2} maxLength={2000} />
          <section className="flex flex-col gap-3">
            <h3 className="m-0 text-base font-medium text-kumo-default">Parameters</h3>
            <ParamEditor defs={defs} onChange={setDefs} />
          </section>
          {tried && problem && !problem.includes("title") && <p className="m-0 text-sm text-kumo-danger">{problem}</p>}
        </div>
        <div className="mt-6 flex flex-wrap justify-end gap-2">
          <Dialog.Close
            render={(p) => (
              <Button {...p} variant="secondary">
                Cancel
              </Button>
            )}
          />
          {canUpdate && (
            <Button variant="secondary" loading={saving === "new"} disabled={saving !== null} onClick={() => void save("new")}>
              Save as new
            </Button>
          )}
          <Button
            variant="primary"
            loading={saving === (canUpdate ? "update" : "new")}
            disabled={saving !== null}
            onClick={() => void save(canUpdate ? "update" : "new")}
          >
            Save
          </Button>
        </div>
      </Dialog>
    </Dialog.Root>
  );
}

// ── Delete ──────────────────────────────────────────────────────────────────────

/** Asks before deleting, naming the item and who else loses it; the toast after offers Undo while Keelson keeps it. */
export function DeleteSavedDialog<T extends SavedItemMeta & { id: number | string; title: string }>({
  base,
  item,
  what,
  onClose,
  onDeleted,
  onRestored,
}: {
  base: string;
  item: T;
  what: "query" | "dashboard";
  onClose: () => void;
  onDeleted: () => void;
  onRestored: (item: T) => void;
}) {
  const toasts = useKumoToastManager();
  const toast = useRef(toasts);
  toast.current = toasts;
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const path = `${base}/${encodeURIComponent(String(item.id))}`;
  const restore = async () => {
    try {
      const back = await api<T>(`${path}/restore`, { method: "POST", body: {} });
      onRestored(back);
      toast.current.add({ title: `${back.title} is back`, variant: "success" });
    } catch (e) {
      toast.current.add({ title: `Couldn't bring the ${what} back`, description: messageOf(e), variant: "error" });
    }
  };
  const remove = async () => {
    setBusy(true);
    setError(null);
    try {
      await api(path, { method: "DELETE", body: {} });
      onDeleted();
      toast.current.add({ title: `Deleted ${item.title}`, variant: "success", actions: [{ children: "Undo", onClick: () => void restore() }] });
      onClose();
    } catch (e) {
      setError(messageOf(e));
    } finally {
      setBusy(false);
    }
  };
  const who: ReactNode = item.audience
    ? `It goes for you and for ${item.audience}, at once.`
    : `It goes from your saved ${what === "query" ? "queries" : "dashboards"}.`;
  return (
    <Dialog.Root open onOpenChange={(o) => !o && onClose()}>
      <Dialog size="base" className="p-6">
        <DialogHeader title={`Delete ${item.title}?`} description={who} />
        {error && <p className="m-0 mb-2 text-sm text-kumo-danger">{error}</p>}
        <p className="m-0 text-sm text-kumo-subtle">You can undo it from the message that follows.</p>
        <div className="mt-6 flex justify-end gap-2">
          <Dialog.Close
            render={(p) => (
              <Button {...p} variant="secondary">
                Cancel
              </Button>
            )}
          />
          <Button variant="destructive" loading={busy} onClick={() => void remove()}>
            Delete
          </Button>
        </div>
      </Dialog>
    </Dialog.Root>
  );
}
