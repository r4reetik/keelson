// The Dashboards page: Keelson's built-in dashboards first, then the saved ones the
// user sees, with who sees each, its owner, how many widgets it has and when it changed.
// New and Import make a private dashboard of one's own; a row's menu opens, copies,
// exports, shares or deletes it. A dashboard stores no view: whoever opens it runs its
// widgets in the view they pick, with their own access, so sharing never shares results.

import { memo, useCallback, useMemo, useRef, useState } from "react";
import { Badge, Banner, Button, Dialog, DropdownMenu, Input, InputArea, Link, Table, useKumoToastManager } from "@cloudflare/kumo";
import {
  ArrowSquareOutIcon,
  CopyIcon,
  DotsThreeIcon,
  DownloadSimpleIcon,
  PlusIcon,
  ShareNetworkIcon,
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
  // Built-ins first, as the server lists them; the search keeps that order.
  const found = useMemo(() => searchRows(rows, q, SEARCH_TEXT.dashboard), [rows, q]);
  const { shown, pager } = usePaged(found, q);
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
      <ListCard
        toolbar={<SearchBox placeholder="Search dashboards" label="Search dashboards" value={q} onChange={(term) => setParams({ q: term || null })} />}
        footer={
          <>
            <span>{q ? `${num(found.length)} of ${plural(rows.length, "dashboard")}` : plural(rows.length, "dashboard")}</span>
            {pager}
          </>
        }
      >
        {found.length ? (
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
        ) : (
          <NoRows>{q ? "No dashboard matches." : "No dashboards yet."}</NoRows>
        )}
      </ListCard>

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

const Row = memo(function Row({ d, canShare, onAction }: { d: DashboardSummary; canShare: boolean; onAction: (a: RowAction, d: DashboardSummary) => void }) {
  return (
    <Table.Row>
      <Table.Cell className="max-w-[32rem]">
        <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
          <Link href={pageOf(d.id)} className="truncate font-medium">
            {d.title}
          </Link>
          {d.builtin && <Badge variant="neutral">Built-in</Badge>}
          {d.problems.length > 0 && (
            <span title={d.problems.join("\n")}>
              <Badge variant="outline">Needs a change</Badge>
            </span>
          )}
        </div>
        {d.description && <div className="line-clamp-2 text-sm text-kumo-subtle">{d.description}</div>}
      </Table.Cell>
      <Table.Cell className="whitespace-nowrap">{d.builtin ? "Everyone" : audienceLabel(d)}</Table.Cell>
      <Table.Cell className="whitespace-nowrap text-kumo-subtle">{d.builtin ? "Keelson" : d.mine ? "You" : (d.owner ?? "—")}</Table.Cell>
      <Table.Cell className="text-right tabular-nums">{num(d.widgets)}</Table.Cell>
      <Table.Cell className="whitespace-nowrap text-kumo-subtle" title={d.builtin ? undefined : new Date(d.updatedAt).toLocaleString()}>
        {d.builtin ? "—" : `${ago(d.updatedAt)}${d.updatedBy ? ` by ${d.updatedBy}` : ""}`}
      </Table.Cell>
      <Table.Cell>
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
