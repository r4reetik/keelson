// How a thing is reached and where it leads (src/shared/reach.ts), drawn the same
// way wherever a thing is shown: an image's page, a finding, a resource's row, a
// zone's names, the Map's panel and the Resource finder. Each path is a list of
// steps from whoever can take it, through the names in public DNS and the load
// balancers, rules and target groups on the way, to the thing; what it leads to is
// a tree under it.
//
// One dialog for the whole app (ReachProvider, in App.tsx), opened with useReach():
// a list of hundreds of rows offers it on every row, and it must cost nothing until
// one is clicked.

import { createContext, useCallback, useContext, useState, type ReactNode } from "react";
import { Badge, Dialog, Link, Loader } from "@cloudflare/kumo";
import {
  ArrowDownIcon,
  ArrowSquareOutIcon,
  CubeIcon,
  GitBranchIcon,
  GlobeIcon,
  GraphIcon,
  LockSimpleIcon,
  QuestionIcon,
  ShieldWarningIcon,
  TagIcon,
  WarningIcon,
} from "@phosphor-icons/react";
import {
  BUILT_IN,
  dashboardName,
  num,
  plural,
  SCORED_SEVERITIES,
  totalScored,
  useApi,
  type Counts,
  type MapReach,
  type MapVulns,
  type ReachBranch,
  type ReachHop,
  type ReachPath,
  type ReachResponse,
  type ReachVerdict,
  type ThingReach,
} from "../lib.ts";
import { DialogHeader, ErrorState, ProviderIcon, SeverityBadge } from "./ui.tsx";
import { MoreNames } from "./full-list.tsx";

export const VERDICT: Record<ReachVerdict, { text: string; variant: "orange" | "warning" | "neutral" | "outline"; hint: string }> = {
  internet: { text: "Reachable from the internet", variant: "orange", hint: "Anyone on the internet can reach it, directly or through what leads to it" },
  restricted: {
    text: "Some addresses only",
    variant: "warning",
    hint: "Only the addresses its rules name can reach it: a tag, Cloudflare's ranges, or ranges nobody named",
  },
  internal: { text: "Not reachable from outside", variant: "neutral", hint: "Nothing outside can connect to it, as far as the latest scans show" },
  none: { text: "Not reached by requests", variant: "outline", hint: "A repository, or a name that leads outside the connected accounts" },
};

/** Paths shown before "Show every path". */
const FIRST_PATHS = 3;

/** A source as the map names it. */
export const sourceName = (label: string): string => (label === BUILT_IN.internet ? "The internet" : label === BUILT_IN.unknown ? "Other addresses" : label);

function SourceIcon({ label }: { label: string }) {
  if (label === BUILT_IN.internet) return <GlobeIcon size={14} className="shrink-0 text-kumo-warning" aria-hidden />;
  if (label === BUILT_IN.unknown) return <QuestionIcon size={14} className="shrink-0 text-kumo-subtle" aria-hidden />;
  if (label === BUILT_IN.cloudflare) return <ProviderIcon provider="cloudflare" className="h-3.5 w-3.5" />;
  return <TagIcon size={14} className="shrink-0 text-kumo-subtle" aria-hidden />;
}

export function VerdictBadge({ verdict }: { verdict: ReachVerdict }) {
  const v = VERDICT[verdict];
  return (
    <span title={v.hint} className="inline-flex">
      <Badge variant={v.variant} icon={verdict === "internet" ? <GlobeIcon weight="fill" /> : verdict === "internal" ? <LockSimpleIcon /> : undefined}>
        {v.text}
      </Badge>
    </span>
  );
}

/** Open findings in a line: each severity's badge with its count. */
function CountsInline({ counts, href }: { counts: Counts; href: string | null }) {
  if (!totalScored(counts)) return null;
  const body = (
    <span className="inline-flex flex-wrap items-center gap-2">
      {SCORED_SEVERITIES.filter((s) => counts[s]).map((s) => (
        <span key={s} className="inline-flex items-center gap-1">
          <SeverityBadge severity={s} />
          <span className="text-xs tabular-nums text-kumo-subtle">{counts[s]}</span>
        </span>
      ))}
    </span>
  );
  return href ? (
    <Link variant="plain" href={href} title="Its open findings">
      {body}
    </Link>
  ) : (
    body
  );
}

function vulnsText(v: MapVulns | null): string | null {
  if (!v?.images) return null;
  if (!v.scanned) return `Runs ${plural(v.images, "image")}, not scanned yet`;
  const found = [
    v.exploited ? `${num(v.exploited)} known exploited` : "",
    v.critical ? `${num(v.critical)} critical` : "",
    v.high ? `${num(v.high)} high` : "",
  ].filter(Boolean);
  return found.length
    ? `Its ${plural(v.images, "image")}: ${found.join(", ")} vulnerabilities`
    : `Its ${plural(v.images, "image")}: no critical or high vulnerabilities`;
}

/** Who a step lets in, in a line: "The internet on tcp 443 · Office". */
function ReachLine({ reach }: { reach: MapReach[] }) {
  if (!reach.length) return null;
  return (
    <span className="inline-flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs text-kumo-subtle">
      <span>Lets in</span>
      {reach.map((r) => (
        <span key={r.source} className="inline-flex items-center gap-1">
          <SourceIcon label={r.source} />
          <span className="text-kumo-default">{sourceName(r.source)}</span>
          {r.how.length > 0 && <span className="font-mono">{r.how.slice(0, 4).join(", ")}</span>}
        </span>
      ))}
    </span>
  );
}

/** One thing on a path or in a tree: what it is, where, and what is wrong with it. */
function HopBox({ hop, showReach = true }: { hop: ReachHop; showReach?: boolean }) {
  const vulns = vulnsText(hop.vulns);
  return (
    <div className="min-w-0 rounded-md bg-kumo-base px-3 py-2 ring ring-kumo-line">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        {hop.provider && <ProviderIcon provider={hop.provider} className="h-3.5 w-3.5" />}
        {hop.page ? (
          <Link variant="plain" href={hop.page} className="font-medium break-all">
            {hop.name}
          </Link>
        ) : (
          <span className="font-medium break-all text-kumo-default">{hop.name}</span>
        )}
        <span className="text-xs text-kumo-subtle">{[hop.kind, hop.detail, hop.column === "names" ? null : hop.place].filter(Boolean).join(" · ")}</span>
        {hop.link && (
          <Link
            href={hop.link}
            target="_blank"
            rel="noopener noreferrer"
            title={`Open in the ${dashboardName(hop.link)}`}
            aria-label={`Open ${hop.name} in the ${dashboardName(hop.link)}`}
          >
            <ArrowSquareOutIcon size={13} />
          </Link>
        )}
        <CountsInline counts={hop.findings} href={hop.findingsHref} />
      </div>
      {(showReach && hop.reach.length > 0) || vulns || hop.open.length > 0 ? (
        <div className="mt-1 flex flex-col gap-0.5">
          {showReach && <ReachLine reach={hop.reach} />}
          {vulns && (
            <span className="inline-flex items-center gap-1 text-xs text-kumo-default">
              <CubeIcon size={13} className="shrink-0 text-kumo-subtle" aria-hidden />
              {vulns}
            </span>
          )}
        </div>
      ) : null}
    </div>
  );
}

/** How the step before leads to this one: the record or listener, the load balancer's rule and target group. */
function Via({ hop }: { hop: ReachHop }) {
  const parts = [hop.via, hop.rules.length ? `when ${hop.rules.join(" or ")}` : null].filter(Boolean);
  return (
    <div className="flex items-start gap-2 py-1 pl-3 text-xs text-kumo-subtle">
      <ArrowDownIcon size={13} className="mt-0.5 shrink-0" aria-hidden />
      <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
        {parts.length > 0 && <span>{parts.join(", ")}</span>}
        {hop.groups.map((g) => (
          <Badge key={g} variant="outline">
            Target group {g}
          </Badge>
        ))}
        {hop.proxied && <span>Through Cloudflare's proxy</span>}
        {hop.bypass && (
          <span className="inline-flex items-center gap-1 text-kumo-danger">
            <WarningIcon size={13} weight="fill" aria-hidden />
            It has a public address anyone can reach on this port, so the load balancer can be skipped
          </span>
        )}
      </span>
    </div>
  );
}

function PathView({ path, n }: { path: ReachPath; n: number }) {
  const direct = path.hops.length === 1 && !path.names.length;
  return (
    <li className="flex flex-col rounded-lg bg-kumo-elevated p-3 ring ring-kumo-hairline">
      <div className="mb-2 flex flex-wrap items-center gap-2 text-xs">
        <span className="font-medium text-kumo-default">Path {n}</span>
        {path.open ? (
          <Badge variant="orange" icon={<GlobeIcon weight="fill" />}>
            Anyone{path.names.some((x) => x.proxied) && !path.from.some((r) => r.source === BUILT_IN.internet) ? ", through Cloudflare" : ""}
          </Badge>
        ) : path.from.length ? (
          <Badge variant="warning">Some addresses</Badge>
        ) : (
          <Badge variant="neutral">Nobody outside</Badge>
        )}
        {direct && <span className="text-kumo-subtle">Directly, not through anything</span>}
      </div>
      {path.from.length > 0 ? (
        <div className="mb-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
          <span className="text-xs text-kumo-subtle">From</span>
          {path.from.map((r) => (
            <span key={r.source} className="inline-flex items-center gap-1">
              <SourceIcon label={r.source} />
              <span>{sourceName(r.source)}</span>
              {r.how.length > 0 && <span className="font-mono text-xs text-kumo-subtle">{r.how.join(", ")}</span>}
            </span>
          ))}
        </div>
      ) : (
        <p className="m-0 mb-1 text-xs text-kumo-subtle">
          Its first step lets nobody outside in: the names below are in public DNS, but a connection from the internet is refused.
        </p>
      )}
      {path.names.length > 0 && (
        <>
          <div className="rounded-md px-3 py-2 ring ring-kumo-line ring-dashed">
            <div className="text-xs text-kumo-subtle">
              {path.names.length + path.otherNames.length === 1
                ? "Name in public DNS"
                : `${num(path.names.length + path.otherNames.length)} names in public DNS`}
            </div>
            <ul className="m-0 mt-1 flex list-none flex-col gap-0.5 p-0">
              {path.names.map((x) => (
                <li key={x.name} className="flex flex-wrap items-center gap-x-2 text-sm">
                  <span className="font-mono break-all">{x.name}</span>
                  <span className="text-xs text-kumo-subtle">{[x.via, x.proxied ? "proxied by Cloudflare" : null].filter(Boolean).join(", ")}</span>
                  <CountsInline counts={x.findings} href={x.findingsHref} />
                </li>
              ))}
              {path.otherNames.length > 0 && (
                <li className="text-xs">
                  <MoreNames
                    names={[...path.names.map((x) => x.name), ...path.otherNames]}
                    shown={path.names.length}
                    title="Names in public DNS on this path"
                    noun={["name", "names"]}
                  />
                </li>
              )}
            </ul>
          </div>
          <div className="flex items-center gap-2 py-1 pl-3 text-xs text-kumo-subtle">
            <ArrowDownIcon size={13} aria-hidden /> Resolves to
          </div>
        </>
      )}
      {path.hops.map((h, i) => (
        <div key={h.id}>
          {i > 0 && <Via hop={h} />}
          {/* Who the first step lets in is said above; the later steps' own rules only matter for the direct way to them. */}
          <HopBox hop={h} showReach={false} />
        </div>
      ))}
    </li>
  );
}

function Branches({ branches, depth = 0 }: { branches: ReachBranch[]; depth?: number }) {
  return (
    <ul className={depth ? "m-0 mt-1 flex list-none flex-col gap-1 border-l border-kumo-hairline p-0 pl-3" : "m-0 flex list-none flex-col gap-1 p-0"}>
      {branches.map((b) => (
        <li key={b.hop.id}>
          <Via hop={b.hop} />
          <HopBox hop={b.hop} />
          {b.next.length > 0 && <Branches branches={b.next} depth={depth + 1} />}
        </li>
      ))}
    </ul>
  );
}

function Heading({ children }: { children: ReactNode }) {
  return <div className="mb-1.5 text-xs font-medium tracking-wide text-kumo-subtle uppercase">{children}</div>;
}

/** Everything about how one thing is reached. `head` hides the thing's own line, where the page is already about it. */
export function ThingReachView({ t, entityId, head = true }: { t: ThingReach; entityId: number; head?: boolean }) {
  const [all, setAll] = useState(false);
  const paths = all ? t.paths : t.paths.slice(0, FIRST_PATHS);
  const onMap = `/map?entity=${entityId}&q=${encodeURIComponent(t.thing.name)}`;
  return (
    <div className="flex flex-col gap-3 text-sm">
      {head && <HopBox hop={t.thing} />}
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <VerdictBadge verdict={t.verdict} />
        <span className="text-kumo-default">{t.summary}</span>
        <Link href={onMap} className="text-xs">
          <span className="inline-flex items-center gap-1 align-middle">
            <GraphIcon size={13} /> On the map
          </span>
        </Link>
      </div>
      {t.thing.open.length > 0 && (
        <p className="m-0 inline-flex items-start gap-1.5 text-kumo-default">
          <ShieldWarningIcon size={15} className="mt-0.5 shrink-0 text-kumo-danger" aria-hidden />
          Open to anyone on its own address: <span className="font-mono">{t.thing.open.join(", ")}</span>
        </p>
      )}
      {t.paths.length > 0 && (
        <div>
          <Heading>{t.paths.length === 1 ? "How it is reached" : `${num(t.paths.length)} ways it is reached`}</Heading>
          <ol className="m-0 flex list-none flex-col gap-2 p-0">
            {paths.map((p, i) => (
              <PathView key={i} path={p} n={i + 1} />
            ))}
          </ol>
          {t.paths.length > FIRST_PATHS && (
            <Link variant="plain" render={<button type="button" className="mt-2 text-left text-sm" onClick={() => setAll(!all)} />}>
              {all ? "Show the first few" : `Show every path (${num(t.paths.length)})`}
            </Link>
          )}
        </div>
      )}
      {t.leadsTo.length > 0 && (
        <div>
          <Heading>{t.thing.column === "names" ? "Where it leads" : "What it forwards to"}</Heading>
          <Branches branches={t.leadsTo} />
        </div>
      )}
      {t.builtFrom.length > 0 && (
        <div>
          <Heading>Built from</Heading>
          <ul className="m-0 flex list-none flex-col gap-1 p-0">
            {t.builtFrom.map((h) => (
              <li key={h.id} className="flex items-center gap-2">
                <GitBranchIcon size={14} className="shrink-0 text-kumo-subtle" aria-hidden />
                {h.page ? (
                  <Link variant="plain" href={h.page}>
                    {h.name}
                  </Link>
                ) : (
                  <span>{h.name}</span>
                )}
                <span className="text-xs text-kumo-subtle">{h.via}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
      {t.more > 0 && (
        <p className="m-0 text-xs text-kumo-subtle">{plural(t.more, "more path or step", "more paths and steps")} left out; the Map shows all of them.</p>
      )}
    </div>
  );
}

/** The answer of GET /api/reach, for one thing or several. */
export function ReachAnswer({ data, head = true, emptyText }: { data: ReachResponse; head?: boolean; emptyText?: ReactNode }) {
  if (!data.things.length) return <p className="m-0 text-sm text-kumo-subtle">{emptyText ?? data.note}</p>;
  const many = data.things.length > 1;
  return (
    <div className="flex flex-col gap-4">
      {data.things.map((t) =>
        many ? (
          <details key={t.thing.id} open={data.things.length <= 3} className="rounded-lg p-3 ring ring-kumo-line">
            <summary className="flex cursor-pointer flex-wrap items-center gap-2 text-sm select-none">
              {t.thing.provider && <ProviderIcon provider={t.thing.provider} className="h-3.5 w-3.5" />}
              <span className="font-medium break-all">{t.thing.name}</span>
              <span className="text-xs text-kumo-subtle">{t.thing.kind}</span>
              <VerdictBadge verdict={t.verdict} />
            </summary>
            <div className="mt-3">
              <ThingReachView t={t} entityId={data.entityId} head={false} />
            </div>
          </details>
        ) : (
          <ThingReachView key={t.thing.id} t={t} entityId={data.entityId} head={head} />
        ),
      )}
      {data.more > 0 && (
        <p className="m-0 text-xs text-kumo-subtle">
          {plural(data.more, "more thing")} left out here: the <Link href={`/map?entity=${data.entityId}`}>Map</Link> shows every one.
        </p>
      )}
    </div>
  );
}

/** Asks for and shows how something is reached. `query` is GET /api/reach's query, without the "?". Draws nothing while `hideEmpty` and there is nothing to say. */
export function ReachSection({
  query,
  title,
  head = true,
  hideEmpty,
  emptyText,
}: {
  query: string | null;
  title?: string;
  head?: boolean;
  hideEmpty?: boolean;
  emptyText?: ReactNode;
}) {
  const { data, error, loading, reload } = useApi<ReachResponse>(query ? `/api/reach?${query}` : null);
  if (hideEmpty && !data?.things.length && !loading) return null;
  return (
    <div>
      {title && <Heading>{title}</Heading>}
      {error ? (
        hideEmpty ? null : (
          <ErrorState error={error} retry={reload} />
        )
      ) : !data ? (
        loading && (
          <div className="flex items-center gap-2 py-2 text-sm text-kumo-subtle">
            <Loader size="sm" /> Following the paths to it…
          </div>
        )
      ) : (
        <ReachAnswer data={data} head={head} emptyText={emptyText} />
      )}
    </div>
  );
}

interface ReachAsk {
  title: string;
  description?: ReactNode;
  /** GET /api/reach's query, without the "?". */
  query?: string;
  /** The answer, when the page already holds the map it comes from (the Map page). */
  data?: ReachResponse;
}

const Opener = createContext<((ask: ReachAsk) => void) | null>(null);

/** Opens how a thing is reached in the app's one dialog. Stable, so a table given it isn't drawn again for it. */
export function useReach(): (ask: ReachAsk) => void {
  const open = useContext(Opener);
  if (!open) throw new Error("useReach() outside ReachProvider");
  return open;
}

export function ReachProvider({ children }: { children: ReactNode }) {
  const [ask, setAsk] = useState<ReachAsk | null>(null);
  const open = useCallback((next: ReachAsk) => setAsk(next), []);
  return (
    <Opener.Provider value={open}>
      {children}
      <Dialog.Root open={!!ask} onOpenChange={(o: boolean) => !o && setAsk(null)}>
        <Dialog size="xl" className="flex max-h-[calc(100vh-6rem)] flex-col p-6 sm:w-[75vw]">
          {ask && (
            <>
              <DialogHeader title={ask.title} description={ask.description ?? "Every way a request reaches it, from who can send one, and what it leads to."} />
              <div className="min-h-0 overflow-y-auto pr-1">
                {ask.data ? <ReachAnswer data={ask.data} /> : <ReachSection key={ask.query} query={ask.query ?? null} />}
              </div>
            </>
          )}
        </Dialog>
      </Dialog.Root>
    </Opener.Provider>
  );
}

/** A small button that opens how a thing is reached. */
export function ReachButton({ ask, label = "Paths" }: { ask: ReachAsk; label?: string }) {
  const open = useReach();
  return (
    <Link variant="plain" render={<button type="button" className="inline-flex items-center gap-1 whitespace-nowrap text-sm" onClick={() => open(ask)} />}>
      <GraphIcon size={13} aria-hidden /> {label}
    </Link>
  );
}

export const reachQuery = (accountId: string, rest: string) => `account=${encodeURIComponent(accountId)}&${rest}`;
