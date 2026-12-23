// The schema beside the SQL editor: every table the accounts in view can be asked
// about, grouped as docs/data.md groups them, with each column's type and what it holds,
// the joins a column leads to, and Keelson's helper functions. Clicking a name puts it
// at the editor's caret; clicking a join puts the whole JOIN there. Coverage says which
// tables don't apply to the view and which couldn't be read for some of its accounts.

import { memo, useMemo, useState } from "react";
import { Badge, Button, Link, cn } from "@cloudflare/kumo";
import { CaretDownIcon, CaretRightIcon } from "@phosphor-icons/react";
import type { CoverageResponse, QueryNote, SchemaColumn, SchemaResponse, SchemaTable, TableUse } from "../../../src/shared/data/api.ts";
import type { JoinDef, TableGroup } from "../../../src/shared/data/types.ts";
import { SEARCH_TEXT, searchRows } from "../../../src/shared/search.ts";
import { plural } from "../lib.ts";
import { noteRows } from "../lib/query.ts";
import { MoreLink, type FullList } from "./full-list.tsx";
import { usePaged } from "./paging.tsx";
import { SearchBox } from "./search.tsx";
import { NoRows } from "./ui.tsx";

/** The groups, in docs/data.md's order and words. A new group doesn't compile until it has a name here. */
export const TABLE_GROUPS: Record<TableGroup, string> = {
  core: "Entities, accounts and scans",
  findings: "Findings and triage",
  history: "History",
  reference: "Checks, compliance, known addresses and settings",
  inventory: "Inventory",
  code: "Code and dependencies",
  images: "Images and workloads",
  network: "Network, DNS and Sonar",
  exposure: "Reach and attack paths",
};
const GROUP_ORDER = Object.keys(TABLE_GROUPS) as TableGroup[];

/** What a join puts at the caret: the target joined on its column, and on the account it belongs to. */
export function joinText(source: string, column: string, j: JoinDef): string {
  const on = `${j.table}.${j.column} = ${source}.${column}`;
  if (j.account === "none") return `\nJOIN ${j.table} ON ${on}`;
  const account = j.account === "same" ? "account_id" : j.account;
  return `\nJOIN ${j.table} ON ${j.table}.account_id = ${source}.${account} AND ${on}`;
}

type NoteRow = ReturnType<typeof noteRows>[number];

/** Every account and entity a table's notes name, with why: what a coverage badge opens. */
const notesList = (table: string, what: string, notes: readonly QueryNote[]): FullList<NoteRow> => ({
  title: `${table}: ${what}`,
  noun: ["account or entity", "accounts and entities"],
  columns: [
    { label: "Name", value: (r) => r.name, copy: { label: "Names", what: ["name", "names"] } },
    { label: "Kind", value: (r) => r.kind },
    { label: "Why", value: (r) => r.why },
  ],
  rows: noteRows(notes),
  keyOf: (r) => `${r.kind}:${r.name}:${r.why}`,
  file: `keelson-${table}-coverage`,
});

/** A coverage badge: the count opens every account and entity it is about, for the keyboard and touch too. */
function CoverageBadge({ table, what, notes, children }: { table: string; what: string; notes: readonly QueryNote[]; children: string }) {
  if (!noteRows(notes).length) return <Badge variant="outline">{children}</Badge>;
  return (
    <MoreLink list={() => notesList(table, what, notes)}>
      <Badge variant="outline">{children}</Badge>
    </MoreLink>
  );
}

const columnText = (c: Pick<SchemaColumn, "name" | "description">) => [c.name, c.description];

function Column({ table, c, onInsert }: { table: string; c: SchemaColumn; onInsert: (text: string) => void }) {
  return (
    <li className="flex flex-col gap-0.5 py-1.5">
      <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
        <Link render={<button type="button" className="font-mono text-sm" onClick={() => onInsert(c.name)} />}>{c.name}</Link>
        <span className="font-mono text-xs text-kumo-subtle">{c.type}</span>
        {c.pii && <Badge variant="outline">Personal data</Badge>}
        {c.renamedTo && <Badge variant="outline">Renamed to {c.renamedTo}</Badge>}
        {c.arriving && <Badge variant="outline">Arrives after the rebuild</Badge>}
      </div>
      {c.description && <p className="m-0 text-xs leading-5 text-kumo-subtle">{c.description}</p>}
      {c.values && c.values.length > 0 && <p className="m-0 text-xs leading-5 text-kumo-subtle">One of: {c.values.join(", ")}</p>}
      {c.joins.map((j) => (
        <Link
          key={`${j.table}.${j.column}`}
          render={<button type="button" className="self-start text-left text-xs" onClick={() => onInsert(joinText(table, c.name, j))} />}
        >
          Join {j.table}.{j.column}
        </Link>
      ))}
    </li>
  );
}

const Table = memo(function Table({
  t,
  use,
  notes,
  open,
  matching,
  onToggle,
  onInsert,
}: {
  t: SchemaTable;
  use: TableUse | undefined;
  notes: readonly QueryNote[];
  open: boolean;
  /** The columns a search found, shown when the table is closed. */
  matching: SchemaColumn[] | null;
  onToggle: (name: string) => void;
  onInsert: (text: string) => void;
}) {
  const none = t.scope === "account" && t.accounts === 0;
  const shown = open ? t.columns : (matching ?? []);
  const unknown = notes.filter((n) => n.kind === "unknown" || n.kind === "sonar_off");
  const partial = notes.filter((n) => n.kind === "partial");
  return (
    <li className={cn("flex flex-col py-2", none && "opacity-60")}>
      <div className="flex items-start gap-1.5">
        <Button
          variant="ghost"
          size="xs"
          shape="square"
          aria-label={open ? `Hide the columns of ${t.name}` : `Show the columns of ${t.name}`}
          aria-expanded={open}
          icon={open ? <CaretDownIcon /> : <CaretRightIcon />}
          onClick={() => onToggle(t.name)}
        />
        <div className="flex min-w-0 flex-col gap-0.5">
          <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
            <Link render={<button type="button" className="font-mono text-sm font-medium" onClick={() => onInsert(t.name)} />}>{t.name}</Link>
            {use && use.unknown > 0 && (
              <CoverageBadge table={t.name} what="not read" notes={unknown}>
                {`Not read for ${plural(use.unknown, "account")}`}
              </CoverageBadge>
            )}
            {use && use.partial > 0 && (
              <CoverageBadge table={t.name} what="read in part" notes={partial}>
                {`Partial for ${plural(use.partial, "account")}`}
              </CoverageBadge>
            )}
          </div>
          {none ? (
            <p className="m-0 text-xs leading-5 text-kumo-subtle">Doesn't apply to the accounts in view.</p>
          ) : (
            t.description && <p className="m-0 text-xs leading-5 text-kumo-subtle">{t.description}</p>
          )}
          {t.renamedFrom.length > 0 && <p className="m-0 text-xs leading-5 text-kumo-subtle">Was called {t.renamedFrom.join(", ")}.</p>}
        </div>
      </div>
      {shown.length > 0 && (
        <ul className="m-0 mt-1 ml-7 list-none divide-y divide-kumo-hairline border-l border-kumo-hairline p-0 pl-3">
          {shown.map((c) => (
            <Column key={c.name} table={t.name} c={c} onInsert={onInsert} />
          ))}
        </ul>
      )}
    </li>
  );
});

/** The schema of the view, filtered by a search of table names, column names and what they hold. */
export function SchemaBrowser({
  schema,
  coverage,
  error,
  onInsert,
  className,
}: {
  schema: SchemaResponse | null;
  coverage: CoverageResponse | null;
  error: Error | null;
  onInsert: (text: string) => void;
  className?: string;
}) {
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set());
  const tables = useMemo(() => {
    const all = schema?.tables ?? [];
    // Catalog order within each group, groups in docs/data.md's order.
    return GROUP_ORDER.flatMap((g) => all.filter((t) => t.group === g));
  }, [schema]);
  const found = useMemo(() => searchRows(tables, q, SEARCH_TEXT.schemaTable), [tables, q]);
  const helpers = useMemo(() => searchRows(schema?.helpers ?? [], q, (h) => [h.name, h.description]), [schema, q]);
  const { shown, pager } = usePaged(found, q);
  const uses = useMemo(() => new Map((coverage?.tables ?? []).map((u) => [u.table, u])), [coverage]);
  const notes = useMemo(() => {
    const by = new Map<string, QueryNote[]>();
    for (const n of coverage?.notes ?? []) by.set(n.table, [...(by.get(n.table) ?? []), n]);
    return by;
  }, [coverage]);
  // A table found by its columns alone shows the columns that matched, so a search for a column name leads to it.
  const matches = useMemo(() => {
    if (!q) return null;
    const by = new Map<string, SchemaColumn[]>();
    for (const t of found) if (!searchRows([t], q, (x) => [x.name, x.description]).length) by.set(t.name, searchRows(t.columns, q, columnText));
    return by;
  }, [found, q]);
  const toggle = useMemo(
    () => (name: string) =>
      setOpen((s) => {
        const next = new Set(s);
        if (next.has(name)) next.delete(name);
        else next.add(name);
        return next;
      }),
    [],
  );

  const groups = GROUP_ORDER.map((g) => ({ g, rows: shown.filter((t) => t.group === g) })).filter((x) => x.rows.length);
  return (
    <div className={cn("flex min-h-0 flex-col gap-3", className)}>
      <SearchBox placeholder="Search tables and columns" value={q} onChange={setQ} className="shrink-0 sm:w-full" />
      {error ? (
        <p className="m-0 text-sm text-kumo-danger">{error.message}</p>
      ) : !schema ? (
        <p className="m-0 text-sm text-kumo-subtle">Loading the schema…</p>
      ) : !found.length && !helpers.length ? (
        <NoRows>Nothing matches.</NoRows>
      ) : (
        <div className="flex min-h-0 flex-col gap-4">
          {groups.map(({ g, rows }) => (
            <section key={g} className="flex flex-col">
              <h3 className="m-0 text-xs font-medium tracking-wide text-kumo-subtle uppercase">{TABLE_GROUPS[g]}</h3>
              <ul className="m-0 list-none divide-y divide-kumo-hairline p-0">
                {rows.map((t) => (
                  <Table
                    key={t.name}
                    t={t}
                    use={uses.get(t.name)}
                    notes={notes.get(t.name) ?? EMPTY_NOTES}
                    open={open.has(t.name)}
                    matching={matches?.get(t.name) ?? null}
                    onToggle={toggle}
                    onInsert={onInsert}
                  />
                ))}
              </ul>
            </section>
          ))}
          {pager && <div className="flex justify-end">{pager}</div>}
          {helpers.length > 0 && (
            <section className="flex flex-col gap-1">
              <h3 className="m-0 text-xs font-medium tracking-wide text-kumo-subtle uppercase">Functions</h3>
              <ul className="m-0 list-none divide-y divide-kumo-hairline p-0">
                {helpers.map((h) => (
                  <li key={h.signature} className="flex flex-col gap-0.5 py-1.5">
                    <div className="flex flex-wrap items-baseline gap-x-2">
                      <Link render={<button type="button" className="font-mono text-sm" onClick={() => onInsert(`${h.name}(`)} />}>{h.signature}</Link>
                      <span className="font-mono text-xs text-kumo-subtle">{h.returns}</span>
                    </div>
                    {h.description && <p className="m-0 text-xs leading-5 text-kumo-subtle">{h.description}</p>}
                  </li>
                ))}
              </ul>
            </section>
          )}
        </div>
      )}
    </div>
  );
}

const EMPTY_NOTES: readonly QueryNote[] = [];
