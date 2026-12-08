// Attack paths: where a way into something the outside reaches meets an identity
// that can do more. Each row is one thing's worst path, as a chain: who can send
// the request, the name and the steps it takes, the thing with its ways in, the
// role it runs as and what that role reaches. Worst first, filtered by rating,
// platform and what the role reaches, fifty at a time (GET /api/attack-paths).
//
// Worked out on the server from the latest scans and current triage, so a way in
// marked fixed, accepted or a false positive leaves its paths at once; nothing here
// changes a finding's severity.

import { memo, useDeferredValue, useEffect, useRef, useState } from "react";
import { Button, Link, Pagination, Select, Table, cn } from "@cloudflare/kumo";
import { CaretDownIcon, CaretRightIcon } from "@phosphor-icons/react";
import { useScopedApi, useShell } from "../shell.tsx";
import {
  api,
  ATTACK_PAGE,
  ATTACK_RATINGS,
  FOOTHOLD_TEXT,
  IMPACT_FILTER_TEXT,
  num,
  plural,
  PROVIDER_INFO,
  setParams,
  useLocation,
  withScope,
  type AttackChain,
  type AttackPathsResponse,
  type AttackRating,
  type ImpactFilter,
} from "../lib.ts";
import { ConfidenceBadge, ListCard, NoRows, Page, PageState, PlatformMark, SeverityBadge } from "../components/ui.tsx";
import { AttackChainSteps } from "../components/attack-paths.tsx";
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

const TITLE = "Attack paths";
const DESCRIPTION =
  "Where a way into something the internet or a known address reaches meets a role that can do more: who can send the request, the route it takes, the way in, and what the role it runs as reaches. From the latest scans and current triage; it never changes a finding's severity.";
const ALL = "all";
const NO_PATHS: AttackChain[] = [];

const RATING_TEXT: Record<AttackRating, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };

const copyItems = (rows: () => Promise<AttackChain[]>): CopyItem[] => [
  { label: "Titles", run: async () => ({ lines: (await rows()).map((p) => p.title), what: ["path", "paths"] }) },
  { label: "Things", run: async () => ({ lines: (await rows()).map((p) => p.thing.name), what: ["thing", "things"] }) },
  {
    label: "Roles",
    run: async () => ({ lines: (await rows()).flatMap((p) => (p.identity ? [p.identity.name] : [])), what: ["role", "roles"] }),
  },
  {
    label: "Finding IDs",
    run: async () => ({ lines: (await rows()).flatMap((p) => p.footholds.map((f) => f.fingerprint)), what: ["finding", "findings"] }),
  },
];

function downloadPaths(rows: AttackChain[]) {
  downloadCsv("keelson-attack-paths", [
    ["rating", "confidence", "title", "entity", "account", "platforms", "thing", "kind", "place", "from", "route", "ways in", "role", "reaches", "why"],
    ...rows.map((p) => [
      p.rating,
      p.confidence,
      p.title,
      p.entity,
      p.account,
      p.platforms.map((x) => PROVIDER_INFO[x].label).join(" "),
      p.thing.name,
      p.thing.kind,
      p.thing.place,
      p.open ? "The internet" : p.sources.join(", "),
      p.route,
      p.footholds.map((f) => `${f.checkId} ${f.title}${f.on ? ` (on ${f.on})` : ""}`).join("; "),
      p.identity?.name ?? "",
      p.impacts.map((i) => i.text).join("; "),
      p.why,
    ]),
  ]);
}

export function AttackPathsPage() {
  const { multi, view } = useShell();
  const { params } = useLocation();
  const q = params.get("q") || "";
  const rating = params.get("rating");
  const platform = params.get("platform");
  const impact = params.get("impact");
  const thing = params.get("thing");
  const page = Math.max(1, Number(params.get("page")) || 1);

  const filters = new URLSearchParams();
  if (q) filters.set("q", q);
  if (rating) filters.set("rating", rating);
  if (platform) filters.set("platform", platform);
  if (impact) filters.set("impact", impact);
  if (thing) filters.set("thing", thing);
  const filterQuery = filters.toString();
  const { data, error, loading, reload, stale } = useScopedApi<AttackPathsResponse>(
    `/api/attack-paths?${filterQuery}${filterQuery ? "&" : ""}offset=${(page - 1) * ATTACK_PAGE}`,
    null,
    { keep: "attack-paths" },
  );
  const latest = data?.paths ?? NO_PATHS;
  const rows = useDeferredValue(latest);
  const behind = stale || rows !== latest;

  const filter = (next: Record<string, string | null>) => setParams({ ...next, page: null });
  const every = async () => (await api<AttackPathsResponse>(withScope(`/api/attack-paths?${filterQuery}${filterQuery ? "&" : ""}every=1`, view.key))).paths;
  const selection = useSelection([view.key, filterQuery]);
  const seen = useRef(new Map<string, AttackChain>());
  // biome-ignore lint/correctness/useExhaustiveDependencies: the filters are the trigger
  useEffect(() => seen.current.clear(), [view.key, filterQuery]);
  for (const p of latest) seen.current.set(p.key, p);
  const picked = async () => (selection.all ? every() : [...selection.keys].map((k) => seen.current.get(k)).filter((p): p is AttackChain => !!p));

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

  return (
    <Page title={TITLE} description={DESCRIPTION}>
      <fieldset className="m-0 flex flex-wrap items-center gap-2 border-0 p-0">
        <legend className="sr-only">Paths by rating</legend>
        {ATTACK_RATINGS.map((r) => {
          const on = rating === r;
          return (
            <button
              key={r}
              type="button"
              aria-pressed={on}
              onClick={() => filter({ rating: on ? null : r })}
              title={on ? "Show every rating" : `Only ${RATING_TEXT[r].toLowerCase()} paths`}
              className={cn(
                "inline-flex items-center gap-2 rounded-md px-3 py-1.5 text-sm ring ring-kumo-hairline hover:bg-kumo-tint",
                on && "bg-kumo-tint ring-kumo-ring",
              )}
            >
              <SeverityBadge severity={r} />
              <span className="tabular-nums text-kumo-default">{num(data.counts[r])}</span>
            </button>
          );
        })}
        <span className="text-sm text-kumo-subtle">{plural(data.all, "path")} in view</span>
      </fieldset>

      <ListCard
        toolbar={
          selection.all || selection.keys.size ? (
            <SelectionBar selection={selection} noun={["path", "paths"]} total={data.total} pageKeys={rows.map((p) => p.key)}>
              <CopyMenu label="Copy" items={copyItems(picked)} />
              <DownloadCsvButton onClick={async () => downloadPaths(await picked())} />
            </SelectionBar>
          ) : (
            <>
              <SearchBox
                placeholder="Search paths"
                value={q}
                onChange={(term) => filter({ q: term || null })}
                busy={loading || behind}
                className="min-w-48 flex-1 sm:w-64 sm:flex-none"
              />
              <Select
                aria-label="Rating"
                className="min-w-32 flex-1 sm:w-36 sm:flex-none"
                value={rating ?? ALL}
                onValueChange={(v) => filter({ rating: v === ALL ? null : String(v) })}
                items={{ [ALL]: "Every rating", ...Object.fromEntries(ATTACK_RATINGS.map((r) => [r, RATING_TEXT[r]])) }}
              />
              {data.platforms.length > 1 && (
                <Select
                  aria-label="Platform"
                  className="min-w-32 flex-1 sm:w-40 sm:flex-none"
                  value={platform ?? ALL}
                  onValueChange={(v) => filter({ platform: v === ALL ? null : String(v) })}
                  items={{ [ALL]: "Every platform", ...Object.fromEntries(data.platforms.map((p) => [p, PROVIDER_INFO[p].label])) }}
                />
              )}
              <Select
                aria-label="What the role reaches"
                className="min-w-44 flex-1 sm:w-64 sm:flex-none"
                value={impact ?? ALL}
                onValueChange={(v) => filter({ impact: v === ALL ? null : String(v) })}
                items={{ [ALL]: "Whatever the role reaches", ...IMPACT_FILTER_TEXT }}
              />
              {thing && (
                <Button variant="secondary" onClick={() => filter({ thing: null })}>
                  Show every thing
                </Button>
              )}
              <CopyMenu label="Copy every match" items={copyItems(every)} />
              <DownloadCsvButton label="Download every match" onClick={async () => downloadPaths(await every())} />
            </>
          )
        }
        footer={
          <>
            <span>
              {data.total === data.all ? plural(data.all, "path") : `${num(data.total)} of ${plural(data.all, "path")}`} · worst first
              {impact ? ` · ${IMPACT_FILTER_TEXT[impact as ImpactFilter]}` : ""}
            </span>
            {data.total > ATTACK_PAGE && (
              <Pagination page={page} setPage={(p: number) => setParams({ page: p === 1 ? null : String(p) })} perPage={ATTACK_PAGE} totalCount={data.total} />
            )}
          </>
        }
      >
        {!rows.length ? (
          <NoRows>
            {loading || behind
              ? "Loading…"
              : data.all
                ? "No path matches."
                : "No attack paths: nothing the outside reaches has a way in that leads to a role reaching more, as far as the latest scans and triage show."}
          </NoRows>
        ) : (
          <div aria-busy={behind} className={cn("transition-opacity", behind && "pointer-events-none opacity-50 delay-200")}>
            <Table layout="auto">
              <Table.Header variant="compact">
                <Table.Row>
                  <Table.Head className="w-8">
                    <SelectPage selection={selection} keys={rows.map((p) => p.key)} />
                  </Table.Head>
                  <Table.Head className="whitespace-nowrap">Rating</Table.Head>
                  <Table.Head>Path</Table.Head>
                </Table.Row>
              </Table.Header>
              <Table.Body>
                {rows.map((p) => (
                  <PathRow key={p.key} p={p} multi={multi} selection={selection} open={!!thing} />
                ))}
              </Table.Body>
            </Table>
          </div>
        )}
      </ListCard>
    </Page>
  );
}

/** Memoized: the scan status redraws the page every few seconds while a scan runs. */
const PathRow = memo(function PathRow({ p, multi, selection, open }: { p: AttackChain; multi: boolean; selection: Selection; open: boolean }) {
  const [shown, setShown] = useState(open);
  return (
    <Table.Row>
      <Table.Cell className="align-top">
        <SelectRow selection={selection} id={p.key} label={`Select the path to ${p.thing.name}`} />
      </Table.Cell>
      <Table.Cell className="align-top">
        <div className="flex flex-col items-start gap-1">
          <SeverityBadge severity={p.rating} />
          <ConfidenceBadge confidence={p.confidence} />
        </div>
      </Table.Cell>
      <Table.Cell className="min-w-80">
        <div className="flex flex-col gap-2">
          <div className="flex items-start gap-2">
            <button
              type="button"
              aria-expanded={shown}
              aria-label={shown ? "Hide why" : "Show why"}
              onClick={() => setShown(!shown)}
              className="mt-0.5 shrink-0 rounded text-kumo-subtle hover:text-kumo-default"
            >
              {shown ? <CaretDownIcon size={14} /> : <CaretRightIcon size={14} />}
            </button>
            <span className="text-sm font-medium text-pretty text-kumo-default">{p.title}</span>
            <PlatformMark provider={p.platforms} />
          </div>
          <div className="pl-6 text-xs text-kumo-subtle">
            {p.thing.kind} · {p.thing.place}
            {multi ? ` · ${p.entity}` : ""}
          </div>
          <div className="pl-6">
            <AttackChainSteps steps={p.steps} />
          </div>
          {shown && (
            <div className="flex flex-col gap-2 pl-6 text-sm">
              <p className="m-0 text-pretty text-kumo-default">{p.why}</p>
              <ul className="m-0 flex list-none flex-col gap-1 p-0">
                {p.footholds.map((f) => (
                  <li key={f.fingerprint} className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={f.severity} />
                    <Link variant="plain" href={`/findings/${f.fingerprint}`}>
                      {f.title}
                    </Link>
                    <span className="text-xs text-kumo-subtle">
                      {f.checkId} · {FOOTHOLD_TEXT[f.kind].short}
                      {f.on ? ` · on ${f.on}` : ""}
                    </span>
                  </li>
                ))}
              </ul>
              {p.identity?.limit && <p className="m-0 text-xs text-kumo-subtle">Limited by {p.identity.limit}.</p>}
              <span className="inline-flex flex-wrap items-center gap-x-4 gap-y-1">
                <ReachButton
                  label="Every route to it"
                  ask={{
                    title: p.thing.name,
                    description: `${p.thing.kind} · ${p.thing.place}`,
                    query: reachQuery(p.accountId, `node=${encodeURIComponent(p.thing.id)}`),
                  }}
                />
                {p.thing.link && (
                  <Link href={p.thing.link} target="_blank" rel="noreferrer" className="text-sm">
                    Open it in the console
                  </Link>
                )}
              </span>
            </div>
          )}
        </div>
      </Table.Cell>
    </Table.Row>
  );
});
