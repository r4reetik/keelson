// The Dashboards page: Keelson's built-in dashboards as cards, since what tells them
// apart is what each is for, then a table of the saved ones the user sees, with who sees
// each, its owner, how many widgets it has and when it changed. New and Import make a
// private dashboard of one's own; its menu opens, copies, exports, shares or deletes it. A dashboard stores no view: whoever opens it runs its
// widgets in the view they pick, with their own access, so sharing never shares results.

import { memo, useCallback, useMemo, useRef, useState, type ReactNode } from "react";
import { Badge, Banner, Button, Dialog, DropdownMenu, Empty, Input, InputArea, LayerCard, Link, Table, useKumoToastManager } from "@cloudflare/kumo";
import {
  ArrowSquareOutIcon,
  CopyIcon,
  DotsThreeIcon,
  DownloadSimpleIcon,
  PlusIcon,
  ShareNetworkIcon,
  SquaresFourIcon,
  TrashIcon,
  UploadSimpleIcon,
} from "@phosphor-icons/react";
import type { DashboardDto, DashboardInput, DashboardSummary, DashboardsResponse } from "../../../src/shared/data/api.ts";
import { MSG } from "../../../src/shared/data/messages.ts";
import { ago, api, downloadFile, navigate, num, plural, SEARCH_TEXT, searchRows, setParams, useApi, useLocation } from "../lib.ts";
import { copiedDefinition, copyTitle, messageOf } from "../lib/query.ts";
import { useShell } from "../shell.tsx";
import { usePaged } from "../components/paging.tsx";
import { DeleteSavedDialog } from "../components/saved-dialogs.tsx";
import { SearchBox } from "../components/search.tsx";
import { audienceLabel, ShareDialog } from "../components/share-dialog.tsx";
import { DialogHeader, ListCard, NoRows, Page, PageState } from "../components/ui.tsx";

const TITLE = "Dashboards";
const DESCRIPTION = "Numbers, tables and charts from queries, run in the view you pick with your own access. Start from a built-in one, or make your own.";

const pathOf = (id: string) => `/api/dashboards/${encodeURIComponent(id)}`;
const pageOf = (id: string) => `/dashboards/${encodeURIComponent(id)}`;

type Modal = { kind: "new" } | { kind: "share"; item: DashboardSummary } | { kind: "delete"; item: DashboardSummary };

export default function DashboardsPage() {
  const { session, can } = useShell();
  const toasts = useKumoToastManager();
  const toast = useRef(toasts);
  toast.current = toasts;
  const list = useApi<DashboardsResponse>("/api/dashboards");
  // The search is in the address, so a link (from the search across the app, or a colleague) lands on it.
  const q = useLocation().params.get("q") || "";
  const [modal, setModal] = useState<Modal | null>(null);
  const [importing, setImporting] = useState(false);
  const file = useRef<HTMLInputElement>(null);
  const rows = list.data?.dashboards ?? EMPTY;
  // One search over both lists.
  const found = useMemo(() => searchRows(rows, q, SEARCH_TEXT.dashboard), [rows, q]);
  const builtin = useMemo(() => found.filter((d) => d.builtin), [found]);
  const saved = useMemo(() => found.filter((d) => !d.builtin), [found]);
  const anySaved = rows.some((d) => !d.builtin);
  const { shown, pager } = usePaged(saved, q);
  const sharing = session.authRequired && can("share");

  const copy = useCallback(
    async (d: DashboardSummary) => {
      try {
        const full = await api<DashboardDto>(pathOf(d.id));
        const made = await api<DashboardDto>("/api/dashboards", {
          method: "POST",
          // A copy of a dashboard shared with an entity keeps reading only that entity, though it is shared with nobody.
          body: { title: copyTitle(full.title), description: full.description, definition: copiedDefinition(full, full.definition) } satisfies DashboardInput,
        });
        toast.current.add({
          title: `Saved ${made.title}`,
          description: "It is private until you share it.",
          variant: "success",
          actions: [{ children: "Open", onClick: () => navigate(pageOf(made.id)) }],
        });
        void list.reload();
      } catch (e) {
        toast.current.add({ title: "Couldn't save a copy", description: messageOf(e), variant: "error" });
      }
    },
    [list.reload],
  );

  const exportOne = useCallback(async (d: DashboardSummary) => {
    try {
      await downloadFile(`${pathOf(d.id)}/export`, "keelson-dashboard.json");
    } catch (e) {
      toast.current.add({ title: "Couldn't export the dashboard", description: messageOf(e), variant: "error" });
    }
  }, []);

  const importFile = async (f: File) => {
    setImporting(true);
    try {
      let envelope: unknown;
      try {
        envelope = JSON.parse(await f.text());
      } catch {
        throw new Error(`${f.name} isn't a dashboard exported from Keelson: it isn't JSON.`);
      }
      const made = await api<DashboardDto>("/api/dashboards/import", { method: "POST", body: envelope });
      const flagged = Object.values(made.widgetProblems ?? {}).filter((p) => p.length).length;
      toast.current.add({
        title: `Imported ${made.title}`,
        description: flagged
          ? `${plural(flagged, "widget")} uses names this Keelson doesn't have; each says what to change.`
          : "It is private until you share it.",
        variant: flagged ? "info" : "success",
      });
      navigate(pageOf(made.id));
    } catch (e) {
      toast.current.add({ title: "Couldn't import the dashboard", description: messageOf(e), variant: "error" });
    } finally {
      setImporting(false);
      if (file.current) file.current.value = "";
    }
  };

  const onAction = useCallback(
    (action: RowAction, d: DashboardSummary) => {
      if (action === "open") navigate(pageOf(d.id));
      else if (action === "copy") void copy(d);
      else if (action === "export") void exportOne(d);
      else setModal({ kind: action, item: d });
    },
    [copy, exportOne],
  );

  const actions = (
    <>
      <input
        ref={file}
        type="file"
        accept="application/json,.json"
        className="hidden"
        aria-hidden
        tabIndex={-1}
        onChange={(e) => {
          const f = e.target.files?.[0];
          if (f) void importFile(f);
        }}
      />
      <Button variant="secondary" icon={<UploadSimpleIcon />} loading={importing} onClick={() => file.current?.click()}>
        Import
      </Button>
      <Button variant="primary" icon={<PlusIcon />} onClick={() => setModal({ kind: "new" })}>
        New dashboard
      </Button>
    </>
  );

  if (list.error || !list.data)
    return <PageState title={TITLE} description={DESCRIPTION} actions={actions} error={list.error} loading={!list.error} empty={false} retry={list.reload} />;

  return (
    <Page title={TITLE} description={DESCRIPTION} actions={actions}>
      {!session.authRequired && <p className="m-0 text-sm text-kumo-subtle">{MSG.sharedWithoutSignIn}</p>}
      <SearchBox placeholder="Search dashboards" label="Search dashboards" value={q} onChange={(term) => setParams({ q: term || null })} />

      {builtin.length > 0 && (
        <Section title="Built-in" description="Open one as it is, or save a copy to change it.">
          <div className="@container">
            <ul className="m-0 grid list-none grid-cols-1 gap-3 p-0 @xl:grid-cols-2 @4xl:grid-cols-3">
              {builtin.map((d) => (
                <li key={d.id} className="flex">
                  <BuiltinCard d={d} onAction={onAction} />
                </li>
              ))}
            </ul>
          </div>
        </Section>
      )}

      {(saved.length > 0 || !q) && (
        <Section title="Saved" description={anySaved ? "Your own, and the ones shared with you." : undefined}>
          {saved.length ? (
            <ListCard
              footer={
                <>
                  <span>
                    {q
                      ? `${num(saved.length)} of ${plural(rows.length - rows.filter((d) => d.builtin).length, "dashboard")}`
                      : plural(saved.length, "dashboard")}
                  </span>
                  {pager}
                </>
              }
            >
              <Table layout="auto">
                <Table.Header variant="compact">
                  <Table.Row>
                    <Table.Head>Dashboard</Table.Head>
                    <Table.Head className="whitespace-nowrap">Who sees it</Table.Head>
                    <Table.Head>Owner</Table.Head>
                    <Table.Head className="text-right">Widgets</Table.Head>
                    <Table.Head>Updated</Table.Head>
                    <Table.Head className="w-12">
                      <span className="sr-only">Options</span>
                    </Table.Head>
                  </Table.Row>
                </Table.Header>
                <Table.Body>
                  {shown.map((d) => (
                    <Row key={d.id} d={d} canShare={sharing && d.canShare} onAction={onAction} />
                  ))}
                </Table.Body>
              </Table>
            </ListCard>
          ) : (
            <LayerCard>
              <Empty
                className="py-10"
                icon={<SquaresFourIcon size={40} className="text-kumo-subtle" />}
                title="No saved dashboards yet"
                description="Make one from your own queries, save a copy of a built-in one, or import a file someone exported."
                contents={
                  <Button variant="secondary" icon={<PlusIcon />} onClick={() => setModal({ kind: "new" })}>
                    New dashboard
                  </Button>
                }
              />
            </LayerCard>
          )}
        </Section>
      )}

      {q && !found.length && (
        <LayerCard>
          <NoRows>No dashboard matches "{q}".</NoRows>
        </LayerCard>
      )}

      {modal?.kind === "new" && <NewDashboardDialog onClose={() => setModal(null)} />}
      {modal?.kind === "share" && (
        <ShareDialog
          base="/api/dashboards"
          item={modal.item}
          onClose={() => setModal(null)}
          onShared={(next) => list.setData((l) => (l ? { dashboards: l.dashboards.map((x) => (x.id === next.id ? { ...x, ...summaryOf(next) } : x)) } : l))}
          onGone={() => list.setData((l) => (l ? { dashboards: l.dashboards.filter((x) => x.id !== modal.item.id) } : l))}
        />
      )}
      {modal?.kind === "delete" && (
        <DeleteSavedDialog
          base="/api/dashboards"
          item={modal.item}
          what="dashboard"
          onClose={() => setModal(null)}
          onDeleted={() => list.setData((l) => (l ? { dashboards: l.dashboards.filter((x) => x.id !== modal.item.id) } : l))}
          onRestored={() => void list.reload()}
        />
      )}
    </Page>
  );
}

const EMPTY: DashboardSummary[] = [];

/** A dashboard's answer without what only the full one carries, for the list. */
function summaryOf(d: DashboardSummary | DashboardDto): DashboardSummary {
  const { definition: _definition, widgetProblems: _problems, ...rest } = d as DashboardDto;
  return rest;
}

type RowAction = "open" | "copy" | "export" | "share" | "delete";
type OnAction = (a: RowAction, d: DashboardSummary) => void;

/** One of the page's two lists, under its name. */
function Section({ title, description, children }: { title: string; description?: string; children: ReactNode }) {
  return (
    <section className="flex flex-col gap-3">
      <div>
        <h2 className="m-0 text-base font-semibold text-kumo-default">{title}</h2>
        {description && <p className="m-0 text-sm text-kumo-subtle">{description}</p>}
      </div>
      {children}
    </section>
  );
}

/** What can be done with a dashboard from the list. */
function Options({ d, canShare = false, onAction }: { d: DashboardSummary; canShare?: boolean; onAction: OnAction }) {
  return (
    <DropdownMenu>
      <DropdownMenu.Trigger
        render={<Button variant="ghost" size="sm" shape="square" icon={<DotsThreeIcon weight="bold" />} aria-label={`${d.title} options`} />}
      />
      <DropdownMenu.Content align="end">
        <DropdownMenu.Item icon={ArrowSquareOutIcon} onClick={() => onAction("open", d)}>
          Open
        </DropdownMenu.Item>
        <DropdownMenu.Item icon={CopyIcon} onClick={() => onAction("copy", d)}>
          Save a copy
        </DropdownMenu.Item>
        <DropdownMenu.Item icon={DownloadSimpleIcon} onClick={() => onAction("export", d)}>
          Export
        </DropdownMenu.Item>
        {canShare && !d.builtin && (
          <DropdownMenu.Item icon={ShareNetworkIcon} onClick={() => onAction("share", d)}>
            Share
          </DropdownMenu.Item>
        )}
        {d.canEdit && !d.builtin && (
          <>
            <DropdownMenu.Separator />
            <DropdownMenu.Item icon={TrashIcon} variant="danger" onClick={() => onAction("delete", d)}>
              Delete
            </DropdownMenu.Item>
          </>
        )}
      </DropdownMenu.Content>
    </DropdownMenu>
  );
}

/** A built-in dashboard: what it is for, and how much is on it. Its title is the card's link, stretched over it, so the menu stays a button of its own. */
function BuiltinCard({ d, onAction }: { d: DashboardSummary; onAction: OnAction }) {
  return (
    <div className="relative flex w-full flex-col gap-1 rounded-lg border border-kumo-line bg-kumo-base p-4 transition-colors hover:border-kumo-brand has-[a:focus-visible]:outline-2 has-[a:focus-visible]:outline-kumo-brand">
      <div className="flex items-center justify-between gap-2">
        <Link
          variant="current"
          href={pageOf(d.id)}
          className="min-w-0 truncate text-base font-semibold text-kumo-default no-underline! after:absolute after:inset-0 focus-visible:outline-none"
        >
          {d.title}
        </Link>
        <div className="relative z-1 -my-1 -mr-1 shrink-0">
          <Options d={d} onAction={onAction} />
        </div>
      </div>
      <p className="m-0 text-sm text-kumo-subtle">{d.description}</p>
      <p className="m-0 mt-auto pt-2 text-sm text-kumo-subtle">{plural(d.widgets, "widget")}</p>
    </div>
  );
}

const Row = memo(function Row({ d, canShare, onAction }: { d: DashboardSummary; canShare: boolean; onAction: OnAction }) {
  return (
    <Table.Row>
      <Table.Cell className="max-w-[32rem]">
        <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
          <Link href={pageOf(d.id)} className="truncate font-medium">
            {d.title}
          </Link>
          {d.problems.length > 0 && (
            <span title={d.problems.join("\n")}>
              <Badge variant="outline">Needs a change</Badge>
            </span>
          )}
        </div>
        {d.description && <div className="line-clamp-2 text-sm text-kumo-subtle">{d.description}</div>}
      </Table.Cell>
      <Table.Cell className="whitespace-nowrap">{audienceLabel(d)}</Table.Cell>
      <Table.Cell className="whitespace-nowrap text-kumo-subtle">{d.mine ? "You" : (d.owner ?? "—")}</Table.Cell>
      <Table.Cell className="text-right tabular-nums">{num(d.widgets)}</Table.Cell>
      <Table.Cell className="whitespace-nowrap text-kumo-subtle" title={new Date(d.updatedAt).toLocaleString()}>
        {`${ago(d.updatedAt)}${d.updatedBy ? ` by ${d.updatedBy}` : ""}`}
      </Table.Cell>
      <Table.Cell>
        <Options d={d} canShare={canShare} onAction={onAction} />
      </Table.Cell>
    </Table.Row>
  );
});

/** A new, empty, private dashboard, opened to add its widgets. */
function NewDashboardDialog({ onClose }: { onClose: () => void }) {
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const create = async () => {
    if (!title.trim()) return setError("Give the dashboard a title.");
    setSaving(true);
    setError(null);
    try {
      const made = await api<DashboardDto>("/api/dashboards", {
        method: "POST",
        body: { title: title.trim(), description: description.trim(), definition: { format: 1, params: [], widgets: [] } } satisfies DashboardInput,
      });
      onClose();
      navigate(`${pageOf(made.id)}?edit=1`);
    } catch (e) {
      setError(messageOf(e));
    } finally {
      setSaving(false);
    }
  };
  return (
    <Dialog.Root open onOpenChange={(o) => !o && onClose()}>
      <Dialog size="base" className="p-6">
        <DialogHeader
          title="New dashboard"
          description="It is private until you share it. You add its widgets next, or from the SQL page's Add to dashboard."
        />
        <form
          className="flex flex-col gap-4"
          onSubmit={(e) => {
            e.preventDefault();
            void create();
          }}
        >
          {error && <Banner variant="error" title={error} />}
          <Input label="Title" required value={title} maxLength={120} onChange={(e) => setTitle(e.target.value)} />
          <InputArea label="Description" value={description} onValueChange={setDescription} minRows={2} maxLength={2000} />
          <div className="mt-2 flex justify-end gap-2">
            <Dialog.Close
              render={(p) => (
                <Button {...p} variant="secondary">
                  Cancel
                </Button>
              )}
            />
            <Button type="submit" variant="primary" loading={saving}>
              Create
            </Button>
          </div>
        </form>
      </Dialog>
    </Dialog.Root>
  );
}
