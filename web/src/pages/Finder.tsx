// The Resource finder: everything the accounts in view hold, on every platform, in
// one place. An inventory beside the list counts each kind ("12 S3 buckets, 32 EC2
// instances, 4 OSS buckets", how many the internet reaches, how many have open
// findings) and filters by it. Typing an address, a range or a hostname also asks
// whether it is anywhere in the entity's infrastructure, and how it is tied to it:
// what holds it, which names point at it, which load balancer forwards to it, which
// rules let it in, whose it is by the known addresses, whether an account let it go.
//
// The server counts, filters and pages (GET /api/finder): an organization holds tens
// of thousands of things, and the browser draws fifty.

import { memo, useDeferredValue, useEffect, useRef, type ReactNode } from "react";
import { Badge, Link, Pagination, Select, Switch, Table, cn } from "@cloudflare/kumo";
import { ArrowSquareOutIcon, GlobeIcon, WarningIcon } from "@phosphor-icons/react";
import { useScopedApi, useShell } from "../shell.tsx";
import {
  api,
  dashboardName,
  FINDER_CATEGORIES,
  FINDER_CATEGORY_TEXT,
  FINDER_PAGE,
  num,
  plural,
  PROVIDER_INFO,
  SCORED_SEVERITIES,
  setParams,
  totalScored,
  useLocation,
  withScope,
  type FinderKind,
  type FinderLookup,
  type FinderLookupEntity,
  type FinderRelation,
  type FinderResponse,
  type FinderRow,
} from "../lib.ts";
import { Card, ListCard, NoRows, Page, PageState, ProviderIcon, SeverityBadge } from "../components/ui.tsx";
import { SearchBox } from "../components/search.tsx";
import {
  CopyMenu,
  DownloadCsvButton,
  downloadCsv,
  SelectionBar,
  SelectPage,
  SelectRow,
  useSelection,
  type CopyItem,
  type Selection,
} from "../components/selection.tsx";
import { ReachButton, reachQuery } from "../components/reach.tsx";
import { MoreNames } from "../components/full-list.tsx";

const TITLE = "Resource finder";
const DESCRIPTION =
  "Everything your accounts hold, on every platform, counted and listed in one place. Type an address, a range or a hostname to see whether it is anywhere in your infrastructure, and how.";
const ALL = "all";
const NO_ROWS: FinderRow[] = [];

const LOOKED_UP: Record<FinderLookup["kind"], string> = { address: "Address", range: "Range", hostname: "Hostname" };

const STATUS: Record<FinderLookupEntity["status"], { text: string; variant: "success" | "warning" | "neutral" | "outline" }> = {
  found: { text: "In your infrastructure", variant: "success" },
  released: { text: "Released", variant: "warning" },
  outside: { text: "Not in your accounts", variant: "neutral" },
  unknown: { text: "Not found", variant: "outline" },
};

/** How a relation ties the value to the entity, in a word or two. */
const RELATION: Record<FinderRelation["kind"], string> = {
  holds: "Held by",
  points: "DNS",
  target: "Forwarded to",
  routes: "Routed by",
  admits: "Let in by",
  known: "Known address",
  seen: "Seen from outside",
  released: "Released",
};

/** What Copy offers, for every match or the rows picked. */
const copyItems = (rows: () => Promise<FinderRow[]>): CopyItem[] => [
  { label: "Names", run: async () => ({ lines: (await rows()).map((r) => r.name), what: ["name", "names"] }) },
  { label: "IDs", run: async () => ({ lines: (await rows()).map((r) => r.id ?? r.name), what: ["ID", "IDs"] }) },
  { label: "Addresses", run: async () => ({ lines: (await rows()).flatMap((r) => r.addresses), what: ["address", "addresses"] }) },
];

function downloadRows(rows: FinderRow[]) {
  downloadCsv("keelson-resources-found", [
    [
      "category",
      "platform",
      "kind",
      "name",
      "id",
      "place",
      "entity",
      "account",
      "reachable from the internet",
      "addresses",
      "details",
      "critical",
      "high",
      "medium",
      "low",
    ],
    ...rows.map((r) => [
      r.category,
      PROVIDER_INFO[r.provider].label,
      r.kind,
      r.name,
      r.id ?? "",
      r.place ?? "",
      r.entity,
      r.account,
      r.exposure ?? "",
      r.addresses.join(" "),
      r.detail ?? "",
      r.findings.critical,
      r.findings.high,
      r.findings.medium,
      r.findings.low,
    ]),
  ]);
}

const findingsOf = (r: FinderRow) => `/findings?account=${encodeURIComponent(r.accountId)}&q=${encodeURIComponent(r.id ?? r.name)}`;
const kindKey = (k: Pick<FinderKind, "provider" | "kind">) => `${k.provider}|${k.kind}`;

export function FinderPage() {
  const { multi, view } = useShell();
  const { params } = useLocation();
  const q = params.get("q") || "";
  const category = params.get("category");
  const kind = params.get("kind");
  const exposed = params.get("exposed") === "1";
  const issues = params.get("issues") === "1";
  const page = Math.max(1, Number(params.get("page")) || 1);

  const filters = new URLSearchParams();
  if (q) filters.set("q", q);
  if (category) filters.set("category", category);
  if (kind) filters.set("kind", kind);
  if (exposed) filters.set("exposed", "1");
  if (issues) filters.set("issues", "1");
  const filterQuery = filters.toString();
  const { data, error, loading, reload, stale } = useScopedApi<FinderResponse>(
    `/api/finder?${filterQuery}${filterQuery ? "&" : ""}offset=${(page - 1) * FINDER_PAGE}`,
    null,
    { keep: "finder" },
  );
  // A search keeps the rows on screen, dimmed, until the next ones arrive, and draws them at low priority.
  const latest = data?.rows ?? NO_ROWS;
  const rows = useDeferredValue(latest);
  const behind = stale || rows !== latest;

  /** Changes filters and goes back to the first page. */
  const filter = (next: Record<string, string | null>) => setParams({ ...next, page: null });
  const every = async () => (await api<FinderResponse>(withScope(`/api/finder?${filterQuery}${filterQuery ? "&" : ""}every=1`, view.key))).rows;
  // Rows picked by hand were all on screen once under these filters: kept by key, so a pick on page 1 is still copied from page 3.
  const selection = useSelection([view.key, filterQuery]);
  const seen = useRef(new Map<string, FinderRow>());
  // biome-ignore lint/correctness/useExhaustiveDependencies: the filters are the trigger
  useEffect(() => seen.current.clear(), [view.key, filterQuery]);
  for (const r of latest) seen.current.set(r.key, r);
  const picked = async () => (selection.all ? every() : [...selection.keys].map((k) => seen.current.get(k)).filter((r): r is FinderRow => !!r));

  if (error || !data?.scan) {
    return (
      <PageState
        title={TITLE}
        description={DESCRIPTION}
        error={error}
        loading={!data && loading}
        empty={!!data}
        retry={reload}
        emptyText={data ? "No account in this view has been scanned yet." : undefined}
      />
    );
  }

  const kinds = data.kinds;
  const inCategory = category ? kinds.filter((k) => k.category === category) : kinds;
  const categories = FINDER_CATEGORIES.filter((c) => kinds.some((k) => k.category === c));
  const pickedKind = kind ? kinds.find((k) => kindKey(k) === kind) : undefined;
  const lookup = !stale ? data.lookup : null;
  const exposedAll = kinds.reduce((s, k) => s + k.exposed, 0);

  return (
    <Page title={TITLE} description={DESCRIPTION}>
      <div className="flex flex-col gap-1.5">
        <SearchBox
          label="Find a resource, an address, a range or a hostname"
          placeholder="203.0.113.7, 10.0.0.0/16, api.example.com, an ID or a name"
          value={q}
          onChange={(term) => filter({ q: term || null })}
          busy={loading || behind}
          className="max-w-2xl sm:w-full"
        />
        <p className="m-0 text-sm text-kumo-subtle">
          Every word must match: a name, an ID, a kind, a place, an account. An address or a range also finds what holds part of it.
        </p>
      </div>

      {lookup && <LookupCard lookup={lookup} multi={lookup.entities.length > 1} />}

      <div className="grid grid-cols-1 items-start gap-4 lg:grid-cols-[19rem_minmax(0,1fr)]">
        <Inventory
          kinds={kinds}
          categories={categories}
          picked={kind}
          total={data.all}
          exposed={exposedAll}
          pick={(k) => filter({ kind: k, category: null })}
        />

        <ListCard
          toolbar={
            selection.all || selection.keys.size ? (
              <SelectionBar selection={selection} noun={["thing", "things"]} total={data.total} pageKeys={rows.map((r) => r.key)}>
                <CopyMenu label="Copy" items={copyItems(picked)} />
                <DownloadCsvButton onClick={async () => downloadRows(await picked())} />
              </SelectionBar>
            ) : (
              <>
                <Select
                  aria-label="Category"
                  className="min-w-36 flex-1 sm:w-44 sm:flex-none"
                  value={category ?? ALL}
                  onValueChange={(v) => filter({ category: v === ALL ? null : String(v), kind: null })}
                  items={{ [ALL]: "Every category", ...Object.fromEntries(categories.map((c) => [c, c])) }}
                />
                <Select
                  aria-label="Kind"
                  className="min-w-36 flex-1 sm:w-64 sm:flex-none"
                  value={kind ?? ALL}
                  onValueChange={(v) => filter({ kind: v === ALL ? null : String(v) })}
                  items={{
                    [ALL]: "Every kind",
                    ...Object.fromEntries(inCategory.map((k) => [kindKey(k), `${k.kind} · ${PROVIDER_INFO[k.provider].label} (${num(k.total)})`])),
                    ...(kind && !inCategory.some((k) => kindKey(k) === kind) ? { [kind]: kind.split("|")[1] ?? kind } : {}),
                  }}
                />
                <span className="inline-flex items-center gap-2 text-sm text-kumo-subtle">
                  <Switch aria-label="Only what the internet reaches" checked={exposed} onCheckedChange={(v: boolean) => filter({ exposed: v ? "1" : null })} />
                  <span aria-hidden>Reachable from the internet</span>
                </span>
                <span className="inline-flex items-center gap-2 text-sm text-kumo-subtle">
                  <Switch aria-label="Only what has open findings" checked={issues} onCheckedChange={(v: boolean) => filter({ issues: v ? "1" : null })} />
                  <span aria-hidden>With open findings</span>
                </span>
                <CopyMenu label="Copy every match" items={copyItems(every)} />
                <DownloadCsvButton label="Download every match" onClick={async () => downloadRows(await every())} />
              </>
            )
          }
          footer={
            <>
              <span>
                {data.total === data.all ? plural(data.all, "thing") : `${num(data.total)} of ${plural(data.all, "thing")}`}
                {pickedKind ? ` · ${pickedKind.kind}` : ""} · most findings first
              </span>
              {data.total > FINDER_PAGE && (
                <Pagination
                  page={page}
                  setPage={(p: number) => setParams({ page: p === 1 ? null : String(p) })}
                  perPage={FINDER_PAGE}
                  totalCount={data.total}
                />
              )}
            </>
          }
        >
          {!rows.length ? (
            <NoRows>
              {loading || behind ? "Loading…" : lookup ? "Nothing in the list holds it; what ties it to your infrastructure is above." : "Nothing matches."}
            </NoRows>
          ) : (
            <div aria-busy={behind} className={cn("transition-opacity", behind && "pointer-events-none opacity-50 delay-200")}>
              <Table layout="auto">
                <Table.Header variant="compact">
                  <Table.Row>
                    <Table.Head className="w-8">
                      <SelectPage selection={selection} keys={rows.map((r) => r.key)} />
                    </Table.Head>
                    <Table.Head sticky="left">Resource</Table.Head>
                    <Table.Head>Where</Table.Head>
                    <Table.Head className="whitespace-nowrap">From the internet</Table.Head>
                    <Table.Head>Details</Table.Head>
                    <Table.Head className="whitespace-nowrap">Open findings</Table.Head>
                  </Table.Row>
                </Table.Header>
                <Table.Body>
                  {rows.map((r) => (
                    <FinderLine key={r.key} r={r} multi={multi} selection={selection} />
                  ))}
                </Table.Body>
              </Table>
            </div>
          )}
        </ListCard>
      </div>
    </Page>
  );
}

/** Every kind in view, by category, with how many the internet reaches. Picking one filters the list. */
function Inventory({
  kinds,
  categories,
  picked,
  total,
  exposed,
  pick,
}: {
  kinds: FinderKind[];
  categories: readonly string[];
  picked: string | null;
  total: number;
  exposed: number;
  pick: (kind: string | null) => void;
}) {
  return (
    <Card title="Inventory" actions={<span className="text-sm text-kumo-subtle tabular-nums">{num(total)}</span>} flush>
      <div className="flex flex-col">
        <p className="m-0 border-b border-kumo-hairline px-3 py-2 text-xs text-kumo-subtle">
          {num(exposed)} reachable from the internet. Pick a kind to list it.
        </p>
        {categories.map((c) => (
          <section key={c} className="border-b border-kumo-hairline py-1.5 last:border-b-0">
            <h2
              className="m-0 px-3 pt-1 pb-0.5 text-xs font-medium tracking-wide text-kumo-subtle uppercase"
              title={FINDER_CATEGORY_TEXT[c as keyof typeof FINDER_CATEGORY_TEXT]}
            >
              {c}
            </h2>
            <ul className="m-0 list-none p-0">
              {kinds
                .filter((k) => k.category === c)
                .map((k) => {
                  const key = kindKey(k);
                  const on = picked === key;
                  return (
                    <li key={key}>
                      <button
                        type="button"
                        aria-pressed={on}
                        onClick={() => pick(on ? null : key)}
                        title={`${plural(k.total, k.kind)} on ${PROVIDER_INFO[k.provider].label}: ${num(k.exposed)} reachable from the internet, ${num(k.withFindings)} with open findings`}
                        className={cn(
                          "flex w-full items-center gap-2 px-3 py-1 text-left text-sm text-kumo-default hover:bg-kumo-tint",
                          on && "bg-kumo-tint font-medium",
                        )}
                      >
                        <ProviderIcon provider={k.provider} className="h-3.5 w-3.5" />
                        <span className="min-w-0 flex-1 truncate">{k.kind}</span>
                        {k.withFindings > 0 && (
                          <span className="inline-flex items-center gap-0.5 text-xs text-kumo-danger tabular-nums">
                            <WarningIcon size={12} aria-hidden />
                            {num(k.withFindings)}
                          </span>
                        )}
                        {k.exposed > 0 && (
                          <span className="inline-flex items-center gap-0.5 text-xs text-kumo-warning tabular-nums">
                            <GlobeIcon size={12} aria-hidden />
                            {num(k.exposed)}
                          </span>
                        )}
                        <span className="w-10 text-right tabular-nums">{num(k.total)}</span>
                      </button>
                    </li>
                  );
                })}
            </ul>
          </section>
        ))}
        {!categories.length && <p className="m-0 px-3 py-3 text-sm text-kumo-subtle">Nothing in view yet.</p>}
      </div>
    </Card>
  );
}

/** What each entity in view says about an address, a range or a hostname. */
function LookupCard({ lookup, multi }: { lookup: FinderLookup; multi: boolean }) {
  return (
    <Card title={`${LOOKED_UP[lookup.kind]} ${lookup.value}`}>
      {!lookup.entities.length ? (
        <p className="m-0 text-sm text-kumo-subtle">No entity in view has a scan to look in yet.</p>
      ) : (
        <div className="flex flex-col gap-5">
          {lookup.entities.map((e) => (
            <div key={e.entityId} className="flex flex-col gap-2 text-sm">
              <div className="flex flex-wrap items-center gap-2">
                {multi && <span className="font-medium text-kumo-default">{e.entity}</span>}
                <Badge variant={STATUS[e.status].variant}>{STATUS[e.status].text}</Badge>
                <span className="text-kumo-default">{e.summary}</span>
              </div>
              {e.relations.length > 0 && (
                <ul className="m-0 flex list-none flex-col divide-y divide-kumo-hairline rounded-md p-0 ring ring-kumo-hairline">
                  {e.relations.map((r, i) => (
                    <Relation key={`${r.kind}${i}`} r={r} />
                  ))}
                </ul>
              )}
            </div>
          ))}
        </div>
      )}
    </Card>
  );
}

function Relation({ r }: { r: FinderRelation }) {
  const row = r.row;
  return (
    <li className="flex flex-col gap-1 px-3 py-2 sm:flex-row sm:items-start sm:gap-3">
      <span className="w-32 shrink-0 text-xs text-kumo-subtle sm:pt-0.5">{RELATION[r.kind]}</span>
      <div className="flex min-w-0 flex-1 flex-col gap-1">
        <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-1">
          {r.provider && <ProviderIcon provider={r.provider} className="h-3.5 w-3.5" />}
          <span className="break-words text-kumo-default">{r.text}</span>
          {r.account && <span className="text-xs text-kumo-subtle">{r.account}</span>}
          {row && totalScored(row.findings) > 0 && <Counts row={row} wrap />}
        </span>
        {row && (row.reach || row.link || row.page) && (
          <span className="inline-flex flex-wrap items-center gap-x-4 gap-y-1">
            {row.reach && <ReachButton label="How it is reached" ask={{ title: row.name, query: reachQuery(row.accountId, row.reach) }} />}
            {row.page && (
              <Link variant="plain" href={row.page} className="text-sm">
                Its page
              </Link>
            )}
            {row.link && <ConsoleLink link={row.link} name={row.name} />}
          </span>
        )}
      </div>
    </li>
  );
}

function ConsoleLink({ link, name }: { link: string; name: string }) {
  return (
    <Link href={link} target="_blank" rel="noreferrer" className="text-sm" aria-label={`Open ${name} in the ${dashboardName(link)}`}>
      <span className="inline-flex items-center gap-1 align-middle">
        Open in the {dashboardName(link)} <ArrowSquareOutIcon size={13} />
      </span>
    </Link>
  );
}

function Counts({ row, wrap }: { row: FinderRow; wrap?: boolean }) {
  return (
    <Link variant="plain" href={findingsOf(row)} className={cn("inline-flex items-center gap-x-3 gap-y-1 whitespace-nowrap", wrap && "flex-wrap")}>
      {SCORED_SEVERITIES.filter((s) => row.findings[s]).map((s) => (
        <span key={s} className="inline-flex items-center gap-1.5">
          <SeverityBadge severity={s} />
          <span className="tabular-nums text-kumo-subtle">{row.findings[s]}</span>
        </span>
      ))}
    </Link>
  );
}

/** Memoized: the scan status redraws the page every few seconds while a scan runs. */
const FinderLine = memo(function FinderLine({ r, multi, selection }: { r: FinderRow; multi: boolean; selection: Selection }) {
  const name: ReactNode = r.page ? (
    <Link variant="plain" href={r.page} className="break-words">
      {r.name}
    </Link>
  ) : r.link ? (
    <Link variant="plain" href={r.link} target="_blank" rel="noreferrer" className="break-words">
      {r.name}
    </Link>
  ) : (
    <span className="break-words">{r.name}</span>
  );
  return (
    <Table.Row>
      <Table.Cell>
        <SelectRow selection={selection} id={r.key} label={`Select ${r.name}`} />
      </Table.Cell>
      <Table.Cell sticky="left" className="max-w-96">
        <span className="inline-flex items-center gap-1.5 align-middle">
          <ProviderIcon provider={r.provider} className="h-3.5 w-3.5" />
          {name}
        </span>
        <div className="truncate text-sm text-kumo-subtle">
          {r.kind}
          {r.id && r.id !== r.name ? ` · ${r.id}` : ""}
          {multi ? ` · ${r.entity} · ${r.account}` : ""}
        </div>
        {r.reach && (
          <ReachButton
            label="How it is reached"
            ask={{ title: r.name, description: `${r.kind}${r.place ? ` · ${r.place}` : ""}`, query: reachQuery(r.accountId, r.reach) }}
          />
        )}
      </Table.Cell>
      <Table.Cell className="whitespace-nowrap text-kumo-subtle">{r.place ?? "—"}</Table.Cell>
      <Table.Cell className="min-w-44 max-w-72">
        {r.exposure ? (
          <span className="inline-flex items-start gap-1.5 text-sm">
            <GlobeIcon className="mt-0.5 h-4 w-4 shrink-0 text-kumo-warning" aria-label="Reachable from the internet" />
            <span className="break-words">{r.exposure}</span>
          </span>
        ) : (
          <span className="text-sm text-kumo-subtle">Not reachable</span>
        )}
      </Table.Cell>
      <Table.Cell className="min-w-44 max-w-80 text-sm text-kumo-subtle">
        {r.detail || !r.addresses.length ? <span className="break-words">{r.detail ?? "None"}</span> : null}
        {r.addresses.length > 0 && (
          <div className="font-mono text-xs break-words">
            {r.addresses.slice(0, 3).join(", ")}
            <MoreNames names={r.addresses} shown={3} title={`Addresses of ${r.name}`} noun={["address", "addresses"]} />
          </div>
        )}
        {r.link && r.page && (
          <div>
            <ConsoleLink link={r.link} name={r.name} />
          </div>
        )}
      </Table.Cell>
      <Table.Cell>{totalScored(r.findings) ? <Counts row={r} /> : <span className="text-kumo-subtle">None</span>}</Table.Cell>
    </Table.Row>
  );
});
