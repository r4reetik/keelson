// Known addresses: the address ranges people name with tags (a zero trust vendor's
// egress ranges, a bank they allowlist, their offices), so findings say whose
// addresses a security group, firewall rule or allowlist lets in: "open to
// Netskope, ICICI and the internet". Entries are for every entity or for one.
// The entity's own public addresses are labels too, found by its scans.
// Pasting a vendor's list, or a CSV, adds many at once; the export reads back in.
// A label only names; it never changes a finding's severity.

import { memo, useMemo, useRef, useState } from "react";
import {
  Button,
  Dialog,
  DropdownMenu,
  Empty,
  Input,
  InputArea,
  LayerCard,
  Link,
  Pagination,
  Select,
  Table,
  TagInput,
  useKumoToastManager,
} from "@cloudflare/kumo";
import { AddressBookIcon, DotsThreeIcon, PencilSimpleIcon, PlusIcon, TrashIcon, UploadSimpleIcon } from "@phosphor-icons/react";
import {
  ago,
  api,
  EVERY_ENTITY,
  num,
  PUBLIC_LIST_GROUPS,
  haystack,
  holds,
  holdsWords,
  isOwnLabel,
  OWN_LABELS,
  knownAddressesCsv,
  parseCidr,
  parsePaste,
  plural,
  searchWords,
  sharesAddresses,
  sortLabels,
  tagProblem,
  setParams,
  useApi,
  useLocation,
  type KnownAddressesChange,
  type KnownAddressesResponse,
  type KnownAddressInput,
  type KnownAddressRow,
  type OwnAddressesResponse,
  type OwnAddressRow,
  type PublicListGroup,
  type PublicListStatus,
  type PublishedRangesResponse,
} from "../lib.ts";
import { SearchBox } from "../components/search.tsx";
import { useShell } from "../shell.tsx";
import { DialogHeader, FormGrid, ListCard, Page, PageState } from "../components/ui.tsx";
import { CopyMenu, DownloadCsvButton, downloadCsv, SelectionBar, SelectPage, SelectRow, useSelection } from "../components/selection.tsx";
import { MoreLink, MoreNames, namesList, type FullListColumn } from "../components/full-list.tsx";
import { LabelBadge } from "../components/admits.tsx";

const TITLE = "Known addresses";
const DESCRIPTION =
  "Name the address ranges your rules let in: a zero trust service's egress ranges, a bank or partner you allowlist, your offices. Wherever a security group, firewall rule, allowlist or WAF rule admits them, findings say whose they are, for example “open to Netskope, ICICI and the internet”. Your own NAT gateways, servers, CI runners and other public addresses need no entry: scans find them. A tag only names: it never changes a finding's severity.";
const PER_PAGE = 100;
const EVERYONE = "everyone";

type Modal = { kind: "add" } | { kind: "edit"; entry: KnownAddressRow } | { kind: "remove"; entries: KnownAddressRow[] } | null;

export function AddressesPage() {
  const { session, can, limited } = useShell();
  const { data, error, loading, reload, setData } = useApi<KnownAddressesResponse>("/api/addresses");
  const toasts = useKumoToastManager();
  // A finding's "Name them" link brings the ranges nobody named: the add dialog opens with them.
  const { params } = useLocation();
  const [prefill] = useState(() => (params.get("add") ?? "").split(",").filter(Boolean).join("\n"));
  const [modal, setModal] = useState<Modal>(prefill && can("addresses") ? { kind: "add" } : null);
  // A link from the search across the app (?q=) lands on what it found.
  const [q, setQ] = useState(() => params.get("q") ?? "");
  const [tag, setTag] = useState("all");
  const [applies, setApplies] = useState("all");
  const [page, setPage] = useState(1);
  const selection = useSelection([q, tag, applies]);

  const entities = session.entities ?? [];
  const entityName = (id: number) => entities.find((e) => e.id === id)?.name ?? "Another entity";
  const entries = data?.entries ?? [];
  const tags = useMemo(() => sortLabels(entries.flatMap((e) => e.tags)), [entries]);
  const shown = useMemo(() => {
    const term = q.trim().toLowerCase();
    const words = searchWords(term);
    // An address or range typed finds the entries that hold it or share addresses with it.
    const asRange = parseCidr(term) ? term : null;
    return entries.filter(
      (e) =>
        (tag === "all" || e.tags.some((t) => t.toLowerCase() === tag.toLowerCase())) &&
        (applies === "all" || targetOf(e.entityId) === applies) &&
        (!term ||
          (asRange
            ? holds(e.cidr, asRange) || sharesAddresses(e.cidr, asRange)
            : // Every word typed, in any of them: the rule the search across the app finds entries by.
              holdsWords(haystack([e.cidr, ...e.tags, e.note]), words))),
    );
  }, [entries, q, tag, applies]);

  if (error || !data) return <PageState title={TITLE} description={DESCRIPTION} error={error} loading={loading} empty={false} retry={reload} />;

  const editable = (e: KnownAddressRow) => (e.entityId === null ? data.editable.everyone : data.editable.entities.includes(e.entityId));
  const mayAdd = can("addresses") && (data.editable.everyone || data.editable.entities.length > 0);
  const pageRows = shown.slice((page - 1) * PER_PAGE, page * PER_PAGE);
  const pageKeys = pageRows.map((e) => String(e.id));
  const picked = () => (selection.all ? shown : shown.filter((e) => selection.has(String(e.id))));
  const csv = (rows: KnownAddressRow[]) => downloadCsv("known-addresses", knownAddressesCsv(rows, entityName));

  /** Sends a change, shows the list it answers with, and offers to undo it. */
  const change = async (send: () => Promise<KnownAddressesChange>, done: (c: KnownAddressesChange) => string): Promise<boolean> => {
    try {
      const c = await send();
      setData(c.list);
      selection.clear();
      const undo = async () => {
        try {
          if (c.added.length) setData((await api<KnownAddressesChange>("/api/addresses/remove", { method: "POST", body: { ids: c.added } })).list);
          if (c.before.length)
            setData(
              (
                await api<KnownAddressesChange>("/api/addresses", {
                  method: "POST",
                  body: { replace: true, entries: c.before.map((b) => ({ cidr: b.cidr, tags: b.tags, note: b.note, entityId: b.entityId })) },
                })
              ).list,
            );
          // An edit that moved an entry left a new one where it went: the list above has it as it was.
          toasts.add({ title: "Undone", variant: "success" });
        } catch (e) {
          toasts.add({ title: "Couldn't undo", description: (e as Error).message, variant: "error" });
          void reload();
        }
      };
      const undoable = c.added.length || c.before.length;
      toasts.add({ title: done(c), variant: "success", ...(undoable ? { actions: [{ children: "Undo", onClick: () => void undo() }] } : {}) });
      return true;
    } catch (e) {
      toasts.add({ title: "Couldn't save", description: (e as Error).message, variant: "error" });
      void reload();
      return false;
    }
  };

  const filtered = q || tag !== "all" || applies !== "all";
  return (
    <Page
      title={TITLE}
      description={DESCRIPTION}
      actions={
        <>
          {entries.length > 0 && <DownloadCsvButton label="Export CSV" onClick={() => csv(entries)} />}
          {mayAdd && (
            <Button variant="primary" icon={<PlusIcon />} onClick={() => setModal({ kind: "add" })}>
              Add addresses
            </Button>
          )}
        </>
      }
    >
      {entries.length ? (
        <ListCard
          toolbar={
            selection.all || selection.keys.size ? (
              <SelectionBar selection={selection} noun={["entry", "entries"]} total={shown.length} pageKeys={pageKeys}>
                <CopyMenu
                  items={[
                    { label: "Addresses", run: () => ({ lines: picked().map((e) => e.cidr), what: ["address", "addresses"] }) },
                    {
                      label: "Addresses with their tags",
                      run: () => ({ lines: picked().map((e) => `${e.cidr} ${e.tags.join("; ")}`), what: ["entry", "entries"] }),
                    },
                  ]}
                />
                <DownloadCsvButton onClick={() => csv(picked())} />
                {picked().some(editable) && (
                  <Button variant="secondary-destructive" icon={<TrashIcon />} onClick={() => setModal({ kind: "remove", entries: picked().filter(editable) })}>
                    Remove
                  </Button>
                )}
              </SelectionBar>
            ) : (
              <>
                <SearchBox
                  label="Search known addresses"
                  className="sm:w-72"
                  placeholder="Search by address, tag or note"
                  value={q}
                  onChange={(term) => {
                    setQ(term);
                    setPage(1);
                  }}
                />
                <Select
                  aria-label="Tag"
                  className="w-48"
                  value={tag}
                  onValueChange={(v) => {
                    setTag(String(v));
                    setPage(1);
                  }}
                  items={{ all: "Every tag", ...Object.fromEntries(tags.map((t) => [t, `Tag: ${t}`])) }}
                />
                {(entities.length > 1 || entries.some((e) => e.entityId !== null)) && (
                  <Select
                    aria-label="Applies to"
                    className="w-56"
                    value={applies}
                    onValueChange={(v) => {
                      setApplies(String(v));
                      setPage(1);
                    }}
                    items={{
                      all: "Applies to anything",
                      [EVERYONE]: `Applies to: ${EVERY_ENTITY}`,
                      ...Object.fromEntries(entities.map((e) => [targetOf(e.id), `Applies to: ${e.name}`])),
                    }}
                  />
                )}
                {filtered && (
                  <Button
                    variant="ghost"
                    onClick={() => {
                      setQ("");
                      setTag("all");
                      setApplies("all");
                    }}
                  >
                    Clear filters
                  </Button>
                )}
              </>
            )
          }
          footer={
            <>
              <span>
                {filtered
                  ? `${plural(shown.length, "entry", "entries")} of ${plural(entries.length, "entry", "entries")}`
                  : plural(entries.length, "entry", "entries")}
              </span>
              {shown.length > PER_PAGE && <Pagination page={page} setPage={setPage} perPage={PER_PAGE} totalCount={shown.length} />}
            </>
          }
        >
          {shown.length ? (
            <EntryTable
              rows={pageRows}
              pageKeys={pageKeys}
              selection={selection}
              entityName={entityName}
              editable={editable}
              onEdit={(entry) => setModal({ kind: "edit", entry })}
              onRemove={(entry) => setModal({ kind: "remove", entries: [entry] })}
            />
          ) : (
            <div className="px-3 py-8 text-center text-sm text-kumo-subtle">
              No entry matches. An address typed in the search finds the entries that hold it.
            </div>
          )}
        </ListCard>
      ) : (
        <LayerCard className="py-8">
          <Empty
            icon={<AddressBookIcon size={40} className="text-kumo-inactive" />}
            title="No known addresses yet"
            description="Findings name the internet, Cloudflare and private addresses, and call every other range Unknown. Paste a vendor's list of egress ranges, or a partner's addresses, and give them a tag."
            contents={
              mayAdd ? (
                <Button variant="secondary" icon={<PlusIcon />} onClick={() => setModal({ kind: "add" })}>
                  Add addresses
                </Button>
              ) : undefined
            }
          />
        </LayerCard>
      )}

      <ListCard title="Built in">
        <Table layout="auto">
          <Table.Header variant="compact">
            <Table.Row>
              <Table.Head>Label</Table.Head>
              <Table.Head>What it names</Table.Head>
              <Table.Head>Ranges</Table.Head>
            </Table.Row>
          </Table.Header>
          <Table.Body>
            {data.builtIn.map((b) => (
              <Table.Row key={b.label}>
                <Table.Cell>
                  <LabelBadge label={b.label} />
                </Table.Cell>
                <Table.Cell className="min-w-64 max-w-md text-kumo-default">{b.description}</Table.Cell>
                <Table.Cell className="font-mono text-sm">
                  {b.ranges.length ? (
                    <>
                      {b.ranges.slice(0, 2).join(", ")}
                      <MoreNames names={b.ranges} shown={2} title={`${b.label} ranges`} noun={["range", "ranges"]} />
                    </>
                  ) : isOwnLabel(b.label) ? (
                    <OwnAddresses label={b.label} count={data.own[b.label] ?? 0} entityName={entityName} />
                  ) : (
                    <span className="font-sans text-kumo-subtle">Whatever no entry names</span>
                  )}
                </Table.Cell>
              </Table.Row>
            ))}
          </Table.Body>
        </Table>
      </ListCard>

      <VendorLists lists={data.published} />

      {modal?.kind === "add" && (
        <AddDialog
          initial={prefill}
          data={data}
          tags={tags}
          entityName={entityName}
          limited={limited}
          onClose={() => {
            setModal(null);
            if (prefill) setParams({ add: null });
          }}
          onSave={(entries) =>
            change(
              () => api<KnownAddressesChange>("/api/addresses", { method: "POST", body: { entries } }),
              (c) =>
                [
                  c.added.length && `Added ${plural(c.added.length, "entry", "entries")}`,
                  c.before.length && `${c.added.length ? "updated" : "Updated"} ${plural(c.before.length, "entry", "entries")}`,
                  !c.added.length && !c.before.length && "Nothing to change: every entry was already listed",
                ]
                  .filter(Boolean)
                  .join(" and "),
            )
          }
        />
      )}
      {modal?.kind === "edit" && (
        <EditDialog
          entry={modal.entry}
          data={data}
          tags={tags}
          entityName={entityName}
          onClose={() => setModal(null)}
          onSave={(input) =>
            change(
              () => api<KnownAddressesChange>(`/api/addresses/${modal.entry.id}`, { method: "PUT", body: input }),
              () => `${input.cidr} saved`,
            )
          }
        />
      )}
      {modal?.kind === "remove" && (
        <RemoveDialog
          entries={modal.entries}
          onClose={() => setModal(null)}
          onConfirm={() =>
            change(
              () => api<KnownAddressesChange>("/api/addresses/remove", { method: "POST", body: { ids: modal.entries.map((e) => e.id) } }),
              (c) => `Removed ${plural(c.before.length, "entry", "entries")}`,
            )
          }
        />
      )}
    </Page>
  );
}

const EntryTable = memo(function EntryTable({
  rows,
  pageKeys,
  selection,
  entityName,
  editable,
  onEdit,
  onRemove,
}: {
  rows: KnownAddressRow[];
  pageKeys: string[];
  selection: ReturnType<typeof useSelection>;
  entityName: (id: number) => string;
  editable: (e: KnownAddressRow) => boolean;
  onEdit: (e: KnownAddressRow) => void;
  onRemove: (e: KnownAddressRow) => void;
}) {
  return (
    <Table layout="auto">
      <Table.Header variant="compact">
        <Table.Row>
          <Table.Head className="w-10">
            <SelectPage selection={selection} keys={pageKeys} />
          </Table.Head>
          <Table.Head>Address</Table.Head>
          <Table.Head>Tags</Table.Head>
          <Table.Head>Note</Table.Head>
          <Table.Head className="whitespace-nowrap">Applies to</Table.Head>
          <Table.Head>Updated</Table.Head>
          <Table.Head className="w-12">
            <span className="sr-only">Options</span>
          </Table.Head>
        </Table.Row>
      </Table.Header>
      <Table.Body>
        {rows.map((e) => (
          <Table.Row key={e.id}>
            <Table.Cell>
              <SelectRow selection={selection} id={String(e.id)} label={`Select ${e.cidr}`} />
            </Table.Cell>
            <Table.Cell className="whitespace-nowrap font-mono text-sm text-kumo-default">{e.cidr}</Table.Cell>
            <Table.Cell>
              <div className="flex flex-wrap gap-1">
                {e.tags.map((t) => (
                  <LabelBadge key={t} label={t} />
                ))}
              </div>
            </Table.Cell>
            <Table.Cell className="max-w-72">
              <span className="line-clamp-2 text-sm text-kumo-default" title={e.note ?? undefined}>
                {e.note ?? <span className="text-kumo-subtle">None</span>}
              </span>
            </Table.Cell>
            <Table.Cell className="whitespace-nowrap text-kumo-default">{e.entityId === null ? EVERY_ENTITY : entityName(e.entityId)}</Table.Cell>
            <Table.Cell className="whitespace-nowrap text-sm text-kumo-subtle" title={e.updatedAt}>
              {ago(e.updatedAt)}
              {e.updatedBy ? ` by ${e.updatedBy}` : ""}
            </Table.Cell>
            <Table.Cell>
              {editable(e) && (
                <DropdownMenu>
                  <DropdownMenu.Trigger
                    render={<Button variant="ghost" size="sm" shape="square" icon={<DotsThreeIcon weight="bold" />} aria-label={`${e.cidr} options`} />}
                  />
                  <DropdownMenu.Content align="end">
                    <DropdownMenu.Item icon={PencilSimpleIcon} onClick={() => onEdit(e)}>
                      Edit
                    </DropdownMenu.Item>
                    <DropdownMenu.Separator />
                    <DropdownMenu.Item icon={TrashIcon} variant="danger" onClick={() => onRemove(e)}>
                      Remove
                    </DropdownMenu.Item>
                  </DropdownMenu.Content>
                </DropdownMenu>
              )}
            </Table.Cell>
          </Table.Row>
        ))}
      </Table.Body>
    </Table>
  );
});

/** Where an entry can go: every entity, when the user may, and the entities they may change. */
function targets(data: KnownAddressesResponse, entityName: (id: number) => string): Record<string, string> {
  return {
    ...(data.editable.everyone ? { [EVERYONE]: EVERY_ENTITY } : {}),
    ...Object.fromEntries(data.editable.entities.map((id) => [`e:${id}`, entityName(id)])),
  };
}

/** A picker's value for an entity is "e:<id>", never its bare number: an object lists numeric keys first, above "Every entity". */
const targetId = (v: string): number | null => (v === EVERYONE ? null : Number(v.slice(2)));
const targetOf = (id: number | null): string => (id === null ? EVERYONE : `e:${id}`);

/** Tags already used, offered as one click each: the same spelling every time. */
function UsedTags({ tags, chosen, onPick }: { tags: string[]; chosen: string[]; onPick: (t: string) => void }) {
  const left = tags.filter((t) => !chosen.some((c) => c.toLowerCase() === t.toLowerCase())).slice(0, 12);
  if (!left.length) return null;
  return (
    <div className="flex flex-wrap items-center gap-1.5 text-sm text-kumo-subtle">
      <span>Used before:</span>
      {left.map((t) => (
        <Button key={t} type="button" size="xs" variant="secondary" onClick={() => onPick(t)}>
          {t}
        </Button>
      ))}
    </div>
  );
}

function AddDialog({
  initial,
  data,
  tags,
  entityName,
  limited,
  onClose,
  onSave,
}: {
  initial: string;
  data: KnownAddressesResponse;
  tags: string[];
  entityName: (id: number) => string;
  limited: boolean;
  onClose: () => void;
  onSave: (entries: KnownAddressInput[]) => Promise<boolean>;
}) {
  const places = targets(data, entityName);
  const [text, setText] = useState(initial);
  const [every, setEvery] = useState<string[]>([]);
  const [note, setNote] = useState("");
  const [target, setTarget] = useState(Object.keys(places)[0] ?? EVERYONE);
  const [busy, setBusy] = useState(false);
  const file = useRef<HTMLInputElement>(null);
  const parsed = useMemo(() => parsePaste(text, every), [text, every]);

  // An "Applies to" column names entities; anything it names that this user can't add to is a problem of its line.
  const byName = new Map(Object.entries(places).map(([id, name]) => [name.toLowerCase(), id]));
  const resolved = parsed.entries.map((e) => {
    const place = e.appliesTo === null ? target : e.appliesTo === "" ? EVERYONE : byName.get(e.appliesTo.toLowerCase());
    return { e, place };
  });
  const unknownPlace = resolved.filter((r) => !r.place || !(r.place in places));
  const ready = resolved.filter((r) => r.place && r.place in places);
  const existing = new Set(data.entries.map((e) => `${e.cidr}|${e.entityId ?? ""}`));
  const fresh = ready.filter((r) => !existing.has(`${r.e.cidr}|${targetId(r.place!) ?? ""}`)).length;
  const problems = [
    ...parsed.problems,
    ...unknownPlace.map((r) => ({
      line: r.e.line,
      text: r.e.cidr,
      problem: `${r.e.appliesTo === "" ? EVERY_ENTITY : r.e.appliesTo} isn't an entity you can add to.`,
    })),
  ].sort((a, b) => a.line - b.line);
  const hostBits = ready.filter((r) => r.e.hostBits).length;

  return (
    <Dialog.Root open onOpenChange={(o: boolean) => !o && onClose()}>
      <Dialog size="xl" className="max-h-[90vh] overflow-y-auto p-6">
        <DialogHeader
          title="Add addresses"
          description="Paste addresses and CIDR ranges, one or more per line, or a CSV file. A line can go on with its own tags and a note: 203.0.113.0/24, ICICI; Bank, allowlisted for payouts. A range already listed for the same entity keeps its tags and gets the new ones."
        />
        <form
          className="flex flex-col gap-4"
          onSubmit={async (ev) => {
            ev.preventDefault();
            if (!ready.length) return;
            setBusy(true);
            const ok = await onSave(
              ready.map(({ e, place }) => ({
                cidr: e.cidr,
                tags: e.tags,
                ...(e.note || note.trim() ? { note: e.note ?? note.trim() } : {}),
                entityId: targetId(place!),
              })),
            );
            if (ok) onClose();
            else setBusy(false);
          }}
        >
          <div className="flex flex-col gap-2">
            <InputArea
              label="Addresses"
              placeholder={"198.51.100.0/24\n198.51.101.0/24, 2001:db8:1::/48\n203.0.113.10-203.0.113.20 ICICI; Bank"}
              value={text}
              onValueChange={setText}
              minRows={6}
              className="font-mono text-sm"
              spellCheck={false}
              description="Addresses, CIDR ranges, or first-last ranges. A first line of headings (Address, Tags, Note, Applies to) reads a CSV, such as this page's export."
            />
            <div>
              <input
                ref={file}
                type="file"
                accept=".csv,.txt,text/csv,text/plain"
                className="hidden"
                onChange={async (ev) => {
                  const picked = ev.target.files?.[0];
                  if (picked) setText(await picked.text());
                  ev.target.value = "";
                }}
              />
              <Button type="button" size="sm" variant="secondary" icon={<UploadSimpleIcon />} onClick={() => file.current?.click()}>
                Import a CSV file
              </Button>
            </div>
          </div>
          <div className="flex flex-col gap-2">
            <TagInput
              label="Tags for every line"
              value={every}
              onValueChange={setEvery}
              validateValue={(v) => !tagProblem(v)}
              labels={{ invalidValue: (v) => tagProblem(v) ?? `${v} can't be a tag` }}
              description="Whose addresses they are: Netskope, ICICI, Head office. Press Enter after each tag."
            />
            <UsedTags tags={tags} chosen={every} onPick={(t) => setEvery([...every, t])} />
          </div>
          <FormGrid>
            <Input
              className="w-full"
              label="Note"
              placeholder="Allowlisted for payouts"
              value={note}
              onChange={(e) => setNote(e.target.value)}
              autoComplete="off"
              description="For lines without a note of their own. Optional."
            />
            <Select
              className="w-full"
              label="Applies to"
              hideLabel={false}
              value={target}
              onValueChange={(v) => setTarget(String(v))}
              items={places}
              description={
                limited
                  ? "Your own entities' findings. Entries for every entity are kept by someone who sees every entity."
                  : "Every entity's findings, or one entity's only. Another entity never sees an entity's own entries."
              }
            />
          </FormGrid>

          {text.trim() && (
            <div className="rounded-lg bg-kumo-recessed px-4 py-3 text-sm text-kumo-default">
              {ready.length ? (
                <p className="m-0">
                  {plural(ready.length, "entry", "entries")} to save: {plural(fresh, "new one", "new ones")}
                  {ready.length > fresh ? `, ${plural(ready.length - fresh, "already listed", "already listed")} (tags added)` : ""}.
                  {hostBits ? ` ${plural(hostBits, "range was", "ranges were")} written with an address inside it and will be saved as the whole range.` : ""}
                </p>
              ) : (
                <p className="m-0">Nothing to save yet.</p>
              )}
              {problems.length > 0 && (
                <ul className="m-0 mt-2 list-none p-0 text-kumo-danger">
                  {problems.slice(0, 8).map((p) => (
                    <li key={`${p.line}-${p.problem}`}>
                      Line {p.line}: {p.problem}
                    </li>
                  ))}
                  {problems.length > 8 && <li>And {plural(problems.length - 8, "more line", "more lines")} with a problem.</li>}
                </ul>
              )}
            </div>
          )}

          <div className="flex justify-end gap-2">
            <Button type="button" variant="secondary" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" loading={busy} disabled={!ready.length}>
              {ready.length ? `Save ${plural(ready.length, "entry", "entries")}` : "Save"}
            </Button>
          </div>
        </form>
      </Dialog>
    </Dialog.Root>
  );
}

function EditDialog({
  entry,
  data,
  tags,
  entityName,
  onClose,
  onSave,
}: {
  entry: KnownAddressRow;
  data: KnownAddressesResponse;
  tags: string[];
  entityName: (id: number) => string;
  onClose: () => void;
  onSave: (input: KnownAddressInput) => Promise<boolean>;
}) {
  const places = targets(data, entityName);
  const [cidr, setCidr] = useState(entry.cidr);
  const [chosen, setChosen] = useState(entry.tags);
  const [note, setNote] = useState(entry.note ?? "");
  const [target, setTarget] = useState(targetOf(entry.entityId));
  const [busy, setBusy] = useState(false);
  const range = parseCidr(cidr);
  const clash =
    range && data.entries.find((e) => e.id !== entry.id && e.cidr === range.text && e.entityId === targetId(target))
      ? `${range.text} is already listed for ${places[target] ?? "that entity"}. Edit that entry instead.`
      : null;
  const problem = !cidr.trim()
    ? null
    : !range
      ? "Enter an address or a CIDR range, such as 203.0.113.0/24."
      : range.bits === 0
        ? "That is the whole internet, which Keelson always labels Internet."
        : clash;

  return (
    <Dialog.Root open onOpenChange={(o: boolean) => !o && onClose()}>
      <Dialog size="lg" className="p-6">
        <DialogHeader title={`Edit ${entry.cidr}`} />
        <form
          className="flex flex-col gap-4"
          onSubmit={async (ev) => {
            ev.preventDefault();
            if (!range || problem || !chosen.length) return;
            setBusy(true);
            if (await onSave({ cidr: range.text, tags: chosen, note: note.trim() || null, entityId: targetId(target) })) onClose();
            else setBusy(false);
          }}
        >
          <FormGrid>
            <Input
              className="w-full font-mono"
              label="Address or range"
              value={cidr}
              onChange={(e) => setCidr(e.target.value)}
              autoComplete="off"
              spellCheck={false}
              variant={problem ? "error" : "default"}
              error={problem ?? undefined}
              description={problem ? undefined : range?.hostBits ? `Saved as ${range.text}.` : undefined}
            />
            <Select className="w-full" label="Applies to" hideLabel={false} value={target} onValueChange={(v) => setTarget(String(v))} items={places} />
          </FormGrid>
          <div className="flex flex-col gap-2">
            <TagInput
              label="Tags"
              value={chosen}
              onValueChange={setChosen}
              validateValue={(v) => !tagProblem(v)}
              labels={{ invalidValue: (v) => tagProblem(v) ?? `${v} can't be a tag` }}
              description="Press Enter after each tag."
              error={chosen.length ? undefined : "Give it at least one tag."}
            />
            <UsedTags tags={tags} chosen={chosen} onPick={(t) => setChosen([...chosen, t])} />
          </div>
          <Input className="w-full" label="Note" value={note} onChange={(e) => setNote(e.target.value)} autoComplete="off" description="Optional." />
          <div className="flex justify-end gap-2">
            <Button type="button" variant="secondary" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" loading={busy} disabled={!range || !!problem || !chosen.length}>
              Save
            </Button>
          </div>
        </form>
      </Dialog>
    </Dialog.Root>
  );
}

function RemoveDialog({ entries, onClose, onConfirm }: { entries: KnownAddressRow[]; onClose: () => void; onConfirm: () => Promise<boolean> }) {
  const [busy, setBusy] = useState(false);
  const one = entries.length === 1 ? entries[0] : null;
  return (
    <Dialog.Root open onOpenChange={(o: boolean) => !o && onClose()}>
      <Dialog size="base" className="p-6">
        <DialogHeader
          title={one ? `Remove ${one.cidr}?` : `Remove ${plural(entries.length, "entry", "entries")}?`}
          description={`Findings stop naming ${one ? `${one.cidr} as ${one.tags.join(", ")}` : "these addresses"}, and call ${one ? "it" : "them"} Unknown unless another entry holds ${one ? "it" : "them"}. You can undo it right after.`}
        />
        <div className="mt-2 flex justify-end gap-2">
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="destructive"
            loading={busy}
            onClick={async () => {
              setBusy(true);
              if (await onConfirm()) onClose();
              else setBusy(false);
            }}
          >
            Remove
          </Button>
        </div>
      </Dialog>
    </Dialog.Root>
  );
}

/**
 * The address ranges vendors publish about themselves, which Keelson reads from each vendor's own file and labels
 * with like Cloudflare's: what each is, where it is read from, how many ranges it holds (opening them all, from the
 * server), and when it was last read or what went wrong.
 */
/** How many of the entity's own addresses a label stands for, opening what holds each of them. */
function OwnAddresses({ label, count, entityName }: { label: string; count: number; entityName: (id: number) => string }) {
  if (!count) return <span className="font-sans text-kumo-subtle">None found by the latest scans</span>;
  return (
    <span className="font-sans whitespace-nowrap">
      <MoreLink
        list={() => ({
          title: label,
          description: "As each account's latest scan found them. Nobody keeps this list by hand.",
          noun: ["address", "addresses"] as [string, string],
          columns: OWN_COLUMNS(entityName),
          rows: () => api<OwnAddressesResponse>("/api/addresses/own").then((r) => r.addresses.filter((a) => OWN_LABELS[a.kind] === label)),
          keyOf: (a: OwnAddressRow) => `${a.entityId}|${a.accountId}|${a.ip}`,
          file: `keelson-${label.toLowerCase().replaceAll(" ", "-")}`,
        })}
      >
        {num(count)} {count === 1 ? "address" : "addresses"}
      </MoreLink>
    </span>
  );
}

const OWN_COLUMNS = (entityName: (id: number) => string): FullListColumn<OwnAddressRow>[] => [
  { label: "Address", value: (a) => a.ip, copy: { label: "Addresses", what: ["address", "addresses"] }, className: "font-mono text-sm" },
  { label: "What it is", value: (a) => a.what },
  { label: "Where", value: (a) => a.region },
  { label: "Account", value: (a) => a.account },
  { label: "Entity", value: (a) => entityName(a.entityId) },
];

function VendorLists({ lists }: { lists: PublicListStatus[] }) {
  const groups = (Object.keys(PUBLIC_LIST_GROUPS) as PublicListGroup[])
    .map((g) => ({ group: g, lists: lists.filter((l) => l.group === g) }))
    .filter((g) => g.lists.length);
  return (
    <ListCard
      title="Published by vendors"
      footer={
        <span className="text-pretty">
          Read daily from each vendor's own file and checked before use: a file that is broken, too short, or names private or very wide ranges is set aside,
          and its last good copy stays. A vendor's name says whose the addresses are, not that a rule is safe: most of these ranges are shared by all its
          customers.
        </span>
      }
    >
      <Table layout="auto">
        <Table.Header variant="compact">
          <Table.Row>
            <Table.Head>Label</Table.Head>
            <Table.Head>What it names</Table.Head>
            <Table.Head>Ranges</Table.Head>
            <Table.Head>Read</Table.Head>
          </Table.Row>
        </Table.Header>
        <Table.Body>
          {groups.map((g) => [
            <Table.Row key={g.group}>
              <Table.Cell colSpan={4} className="bg-kumo-tint text-xs font-medium uppercase tracking-wide text-kumo-subtle">
                {PUBLIC_LIST_GROUPS[g.group]}
              </Table.Cell>
            </Table.Row>,
            ...g.lists.map((l) => (
              <Table.Row key={l.id}>
                <Table.Cell>
                  <LabelBadge label={l.label} />
                </Table.Cell>
                <Table.Cell className="max-w-xl text-kumo-default">
                  <div>{l.description}</div>
                  <div className="text-sm text-kumo-subtle">
                    From {l.hosts.join(", ")} ·{" "}
                    <Link href={l.docs} target="_blank" rel="noreferrer">
                      What it is
                    </Link>
                  </div>
                </Table.Cell>
                <Table.Cell className="whitespace-nowrap">
                  {l.count ? (
                    <MoreLink
                      list={() => ({
                        ...namesList(`${l.label} ranges`, ["range", "ranges"], []),
                        rows: () => api<PublishedRangesResponse>(`/api/addresses/published/${encodeURIComponent(l.id)}`).then((r) => r.ranges),
                        file: `keelson-${l.id}-ranges`,
                      })}
                    >
                      {num(l.count)} {l.count === 1 ? "range" : "ranges"}
                    </MoreLink>
                  ) : (
                    <span className="text-kumo-subtle">Not read yet</span>
                  )}
                </Table.Cell>
                <Table.Cell className="min-w-40 text-sm">
                  {l.error ? (
                    <span className="text-kumo-danger" title={l.error}>
                      {l.count ? "Last read failed; using the copy before" : "Couldn't read it"}: {l.error}
                    </span>
                  ) : l.updatedAt ? (
                    <span className="text-kumo-subtle">{ago(l.updatedAt)}</span>
                  ) : (
                    <span className="text-kumo-subtle">Not yet</span>
                  )}
                </Table.Cell>
              </Table.Row>
            )),
          ])}
        </Table.Body>
      </Table>
    </ListCard>
  );
}
