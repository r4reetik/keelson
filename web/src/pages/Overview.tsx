// The first screen, read top to bottom until you know enough. The top answers "how are we, and is it getting better?":
// a verdict, the numbers with their change, the checks that got worse and better, and the score of each area and
// platform. The details are below it: the failing checks to fix first, attack paths, each new and resolved finding,
// and with several accounts, how they compare. One period (?since=) drives every change on the page.

import { useState } from "react";
import { Banner, Button, Table, Tabs, Link, cn } from "@cloudflare/kumo";
import { ArrowRightIcon, ArrowsClockwiseIcon, FileTextIcon, WarningIcon } from "@phosphor-icons/react";
import { useScanStatusPart, useScopedApi, useShell } from "../shell.tsx";
import {
  ago,
  dateTime,
  link,
  navigate,
  num,
  plural,
  score,
  scopeKeyFor,
  totalScored,
  type AccountSummary,
  type FindingBrief,
  type FindingGroup,
  type Overview,
  type OverviewData,
  ATTACK_RATINGS,
  withScope,
  PROVIDER_INFO,
  withProvider,
  DEFAULT_PERIOD,
  isPeriod,
  OVERVIEW_PERIODS,
  setParams,
  useLocation,
  type OverviewPeriod,
  coverageFix,
  coverageNeed,
} from "../lib.ts";
import {
  Aside,
  Card,
  ConfidenceBadge,
  ListCard,
  NoRows,
  Page,
  PageState,
  AccountName,
  ProviderIcon,
  ScoreMeter,
  SeverityBadge,
  Stat,
  PlatformMark,
} from "../components/ui.tsx";
import { TrendCharts } from "../components/charts.tsx";
import { ChangedChecks, Delta, findingsList, VerdictCard, withDelta } from "../components/progress.tsx";
import { MoreLink, useFullList } from "../components/full-list.tsx";
import { AttackChainSteps } from "../components/attack-paths.tsx";

const TITLE = "Overview";

export function OverviewPage() {
  const { startScan, multi, view, setScope, can, session } = useShell();
  // The first scan's phase, while it runs in this view, and whether any scan runs: the page is drawn again when a
  // phase begins, not on every status check.
  const scanning = useScanStatusPart((s) => (s?.running && s.inScope ? (s.phase ?? "") : null));
  const running = useScanStatusPart((s) => !!s?.running);
  const asked = useLocation().params.get("since");
  const picked: OverviewPeriod = isPeriod(asked) ? asked : DEFAULT_PERIOD;
  const openList = useFullList();
  // The numbers stay on screen, dimmed, while another period's are fetched, and are named by their own until then.
  const { data, error, loading, reload, stale } = useScopedApi<Overview>(`/api/overview?since=${picked}`, null, { keep: "overview" });
  const [since, setSince] = useState<"new" | "resolved">("new");
  const description = multi
    ? `Security posture of ${view.kind === "all" ? "every account in All accounts" : view.kind === "selection" && !view.entity ? `the ${plural(view.accounts.length, "account")} ticked in the view` : `the ${plural(view.accounts.length, "account")} in ${view.label}`}, from each account's latest scan.`
    : `Security posture of this ${view.accounts[0] ? `${PROVIDER_INFO[view.accounts[0].provider].label} ${PROVIDER_INFO[view.accounts[0].provider].account}` : "account"}, from its latest scan.`;

  if (error || !data?.scan) {
    return (
      <PageState
        title={TITLE}
        description={description}
        error={error}
        loading={!data && loading}
        empty={!!data && !data.scan}
        retry={reload}
        // Adding accounts starts their first scan, so most people arrive here while it runs.
        emptyText={
          scanning != null ? `The first scan is running${scanning ? `: ${scanning.toLowerCase()}` : ""}. Results appear here when it finishes.` : undefined
        }
        emptyAction={
          scanning != null ? undefined : !can("scan") ? (
            <span className="text-sm text-kumo-subtle">The first scan hasn't run yet. An analyst, manager or admin can start it.</span>
          ) : (
            <Button variant="primary" icon={<ArrowsClockwiseIcon />} loading={running} onClick={() => startScan()}>
              Run first scan
            </Button>
          )
        }
      />
    );
  }

  const change = data.change;
  const period = change?.period ?? picked;
  const gaps = data.coverage.filter((c) => !c.ok);
  const gapAccounts = [...new Set(gaps.flatMap((g) => (g.notReadableIn || []).map((a) => a.name)))];
  const skipped = new Set(gaps.flatMap((g) => g.skippedChecks || []));
  // Only blame the credential when it is the credential: a scanner that isn't installed or a network that is down isn't.
  const credentialGaps = gaps.length > 0 && gaps.every((g) => coverageFix(g).kind === "credential");
  const categories = Object.entries(data.categoryScores)
    .filter((e): e is [string, number] => e[1] != null)
    .sort((a, b) => a[1] - b[1]);
  const sinceRows = (since === "new" ? change?.newFindings : change?.resolvedFindings) ?? [];
  const sinceTotal = (since === "new" ? change?.added : change?.resolved) ?? 0;
  const paths = data.attackPathCounts;
  const pathTotal = ATTACK_RATINGS.reduce((n, r) => n + paths[r], 0);

  return (
    <Page
      title={TITLE}
      description={description}
      actions={
        <>
          <Tabs
            size="sm"
            value={picked}
            onValueChange={(v) => setParams({ since: v === DEFAULT_PERIOD ? null : String(v) })}
            tabs={Object.entries(OVERVIEW_PERIODS).map(([value, p]) => ({ value, label: p.tab }))}
          />
          {/* The print-ready report for this view; a new tab, so the dashboard stays where it was. */}
          <Button variant="secondary" icon={<FileTextIcon />} onClick={() => window.open(withScope("/report", view.key), "_blank", "noopener")}>
            Audit report
          </Button>
        </>
      }
    >
      <div aria-busy={stale} className={cn("flex min-w-0 flex-col gap-6", stale && "opacity-60")}>
        <VerdictCard change={change} />

        {/* Two to a row on a phone, so the numbers still fit one screen; four where the page has the width, whatever the sidebar takes. */}
        <div className="@container">
          <div className="grid grid-cols-2 gap-3 @lg:gap-4 @4xl:grid-cols-4">
            <Stat
              label="Posture score"
              hint={
                multi
                  ? "Average of the accounts' scores, out of 100, so a small account counts as much as a large one. Accepted risks and false positives don't count against it."
                  : "Average of the category scores, out of 100. Accepted risks and false positives don't count against it."
              }
              value={
                <>
                  {score(data.score)}
                  <span className="text-base font-normal text-kumo-subtle"> / 100</span>
                </>
              }
              note={change ? <Delta value={change.score} good="up" /> : "Changes show after the next scan"}
            />
            <Stat
              label="Critical and high"
              value={num(data.counts.critical + data.counts.high)}
              note={withDelta(<Delta value={change?.urgent} good="down" />, `${num(data.counts.critical)} critical, ${num(data.counts.high)} high`)}
              onClick={() => navigate("/findings?severity=critical,high")}
            />
            <Stat
              label="Failing checks"
              hint="Keelson's checks with at least one open finding, of the ones that had something to judge. Accepted risks and false positives don't count."
              value={num(data.checks.failing)}
              note={withDelta(
                <Delta value={change?.failing} good="down" />,
                `of ${num(data.checks.ran)} that ran${data.checks.skipped ? `, ${num(data.checks.skipped)} couldn't` : ""}`,
              )}
              onClick={() => navigate("/findings")}
            />
            <Stat
              label="Attack paths"
              hint="Ways from outside to something that can do more in your accounts, rated from who can start, how sure the way in is and what it reaches."
              value={num(pathTotal)}
              note={pathTotal ? `${num(paths.critical)} critical, ${num(paths.high)} high` : "None found"}
              onClick={() => navigate("/attack-paths")}
            />
            <Stat
              label="New"
              value={change ? num(change.added) : "—"}
              note={
                change
                  ? `Findings ${OVERVIEW_PERIODS[period].since}${change.firstResults ? `, ${num(change.firstResults)} from first results` : ""}`
                  : "After the next scan"
              }
              onClick={change?.added ? () => openList(findingsList("new", period, view.key)) : undefined}
            />
            <Stat
              label="Resolved"
              hint="Open then, and no longer found by a scan that looked again. Accepted risks and findings whose check gave no result this time aren't counted."
              value={change ? num(change.resolved) : "—"}
              note={change ? `Findings ${OVERVIEW_PERIODS[period].since}` : "After the next scan"}
              onClick={change?.resolved ? () => openList(findingsList("resolved", period, view.key)) : undefined}
            />
            <Stat
              label="Overdue"
              hint="Past their due date, or open longer than the SLA for their severity (set in Settings)."
              value={num(data.triage.overdue)}
              note={data.triage.overdue ? "Past their due date or SLA" : "Nothing past its due date"}
              onClick={() => navigate("/findings?status=overdue")}
            />
            <Stat
              label="Without an owner"
              value={num(data.triage.unowned)}
              note="Critical and high findings"
              onClick={() => navigate("/findings?status=unowned&severity=critical,high")}
            />
          </div>
        </div>

        {change && <ChangedChecks change={change} scope={view.key} />}
      </div>

      <Card title="Score by area" actions={<Aside>Lowest first</Aside>}>
        <div className="grid grid-cols-1 gap-x-10 gap-y-5 md:grid-cols-2 xl:grid-cols-3">
          {categories.map(([cat, v]) => {
            const c = data.categoryCounts[cat];
            const n = totalScored(c);
            return (
              <a
                key={cat}
                {...link(`/findings?category=${encodeURIComponent(cat)}`)}
                className="group rounded focus-visible:ring-2 focus-visible:ring-kumo-brand focus-visible:outline-none"
              >
                <ScoreMeter
                  label={cat}
                  value={v}
                  note={withDelta(
                    change?.categories[cat] ? <Delta value={change.categories[cat]} good="up" /> : null,
                    <span className="group-hover:text-kumo-link">
                      {n ? `${plural(n, "open finding")}${c.critical + c.high ? ` · ${num(c.critical + c.high)} critical or high` : ""}` : "No open findings"}
                    </span>,
                  )}
                />
              </a>
            );
          })}
        </div>
      </Card>

      {/* With several platforms in view, each one's score; clicking narrows the view to it. */}
      {data.byProvider.length > 0 && (
        <Card title="Score by platform" actions={<Aside>Click one to see only it</Aside>}>
          <div className="grid grid-cols-1 gap-x-10 gap-y-5 md:grid-cols-2 xl:grid-cols-3">
            {data.byProvider.map((p) => (
              <button
                key={p.provider}
                type="button"
                onClick={() => setScope(withProvider(view.key, p.provider))}
                className="group flex min-w-0 items-start gap-2.5 rounded text-left focus-visible:ring-2 focus-visible:ring-kumo-brand focus-visible:outline-none"
              >
                <ProviderIcon provider={p.provider} className="mt-0.5 h-4 w-4 shrink-0" />
                <span className="min-w-0 flex-1">
                  {p.score == null ? (
                    <span className="flex justify-between gap-2 text-sm text-kumo-subtle">
                      <span>{PROVIDER_INFO[p.provider].label}</span>
                      <span>Nothing to score yet</span>
                    </span>
                  ) : (
                    <ScoreMeter
                      label={PROVIDER_INFO[p.provider].label}
                      value={p.score}
                      note={withDelta(
                        change?.providers[p.provider] ? <Delta value={change.providers[p.provider]} good="up" /> : null,
                        <span className="group-hover:text-kumo-link">
                          {plural(p.accounts, PROVIDER_INFO[p.provider].account)} · {num(p.counts.critical + p.counts.high)} critical or high
                        </span>,
                      )}
                    />
                  )}
                </span>
              </button>
            ))}
          </div>
        </Card>
      )}

      <TrendCharts points={data.trend} latest={data.counts} Card={Card} />

      <h2 className="m-0 mt-2 text-xl font-semibold text-kumo-default">Details</h2>

      {gaps.length > 0 && (
        <Banner
          variant="alert"
          icon={<WarningIcon weight="fill" />}
          title={
            credentialGaps
              ? `${multi && gapAccounts.length ? `The credential for ${gapAccounts.join(", ")}` : "The account's credential"} can't read ${plural(gaps.length, "data source")}`
              : `Keelson can't read ${plural(gaps.length, "data source")}${multi && gapAccounts.length ? ` for ${gapAccounts.join(", ")}` : ""}`
          }
          description={`${skipped.size ? `${plural(skipped.size, "check")} were skipped, not passed. ` : ""}Missing: ${[...new Set(gaps.map((g) => coverageNeed(g, session.install) || g.label))].slice(0, 3).join("; ")}${gaps.length > 3 ? "; and more" : ""}.`}
          action={<Banner.Action onClick={() => navigate("/scans#coverage")}>See what's missing</Banner.Action>}
        />
      )}

      <ListCard
        title="Failing checks to fix first"
        actions={
          <Button size="sm" variant="ghost" icon={<ArrowRightIcon />} onClick={() => navigate("/findings")}>
            All failing checks
          </Button>
        }
      >
        {data.fixFirst.length ? <GroupTable rows={data.fixFirst} multi={multi} /> : <NoRows>No open critical or high findings.</NoRows>}
      </ListCard>

      {data.attackPaths.length > 0 && <AttackPaths data={data} entities={!view.entity} />}

      {change && (
        <ListCard
          title={`Findings ${OVERVIEW_PERIODS[period].since}`}
          actions={
            <Tabs
              size="sm"
              value={since}
              onValueChange={(v) => setSince(v as "new" | "resolved")}
              tabs={[
                { value: "new", label: `New ${num(change.added)}` },
                { value: "resolved", label: `Resolved ${num(change.resolved)}` },
              ]}
            />
          }
          footer={
            sinceTotal > sinceRows.length || data.triage.reopened ? (
              <>
                {sinceTotal > sinceRows.length && <MoreLink list={() => findingsList(since, period, view.key)}>All {plural(sinceTotal, "finding")}</MoreLink>}
                {data.triage.reopened > 0 && <span>{plural(data.triage.reopened, "open finding")} came back after being resolved.</span>}
              </>
            ) : undefined
          }
        >
          {sinceRows.length ? (
            <BriefTable rows={sinceRows} multi={multi} />
          ) : (
            <NoRows>
              {since === "new" ? "Nothing is new" : "Nothing was resolved"} {OVERVIEW_PERIODS[period].since}.
            </NoRows>
          )}
        </ListCard>
      )}

      {multi && <AccountsCard rows={data.accounts} change={change?.accounts} unscanned={data.unscanned} showEntity={!view.entity} />}

      <p className="text-sm text-kumo-subtle">
        {multi
          ? `${plural(data.scan.accounts, "account")} scanned between ${dateTime(data.scan.oldestFinishedAt)} and ${dateTime(data.scan.finishedAt)}, with ${num(data.scan.apiCalls)} read-only API calls.`
          : `Scanned ${dateTime(data.scan.finishedAt)} with ${num(data.scan.apiCalls)} read-only API calls.`}
        {data.securityCenter.total != null &&
          ` Includes ${num(data.securityCenter.imported)} ${data.securityCenter.imported === 1 ? "finding" : "findings"} the platforms' own detectors reported, and they confirm ${num(data.securityCenter.corroborated)} of Keelson's own.`}
      </p>
    </Page>
  );
}

/**
 * The worst attack paths in view (critical and high), the Attack paths page's own list: who can send the request, the
 * way in, and what the role the thing runs as reaches. Each opens its path on that page.
 */
function AttackPaths({ data, entities }: { data: OverviewData; entities: boolean }) {
  const counts = data.attackPathCounts;
  const total = ATTACK_RATINGS.reduce((n, r) => n + counts[r], 0);
  const worst = [counts.critical ? `${num(counts.critical)} critical` : "", counts.high ? `${num(counts.high)} high` : ""].filter(Boolean).join(", ");
  return (
    <ListCard
      title="Attack paths"
      actions={
        <>
          <Aside>
            {worst} of {plural(total, "path")} · where a way in meets a role that reaches more
          </Aside>
          {total > data.attackPaths.length && (
            <Button size="sm" variant="ghost" icon={<ArrowRightIcon />} onClick={() => navigate("/attack-paths")}>
              All {num(total)}
            </Button>
          )}
        </>
      }
    >
      <ul className="divide-y divide-kumo-hairline">
        {data.attackPaths.map((p) => (
          // The title is the row's link, stretched over it, so a way in on the chain can be a link of its own above it.
          <li
            key={p.key}
            className="relative flex flex-col items-start gap-2 px-4 py-3 hover:bg-kumo-tint has-[a.keelson-row-link:focus-visible]:bg-kumo-tint sm:flex-row sm:gap-3"
          >
            <div className="flex shrink-0 flex-wrap items-start gap-1 pt-0.5 sm:w-24 sm:flex-col">
              <SeverityBadge severity={p.rating} />
              <ConfidenceBadge confidence={p.confidence} />
            </div>
            <div className="min-w-0 flex-1">
              {/* In the text flow, not a wrapping flex row, so a long title wraps under itself and the icon stays beside it. */}
              <div className="text-kumo-default">
                <span className="mr-2 inline-flex align-middle empty:hidden">
                  <PlatformMark provider={p.platforms} />
                </span>
                <a
                  {...link(`/attack-paths?thing=${encodeURIComponent(p.key)}`)}
                  className="keelson-row-link font-medium text-pretty text-kumo-default after:absolute after:inset-0 focus-visible:outline-none"
                >
                  {p.title}
                </a>
              </div>
              {/* The place names the account already; the entity only when several are in view. */}
              <p className="mt-0.5 text-sm break-words text-kumo-subtle [overflow-wrap:anywhere]">
                {p.thing.kind} · {p.thing.place}
                {entities ? ` · ${p.entity}` : ""}
              </p>
              <div className="mt-2">
                <AttackChainSteps steps={p.steps} footholds={p.footholds} />
              </div>
            </div>
            <ArrowRightIcon className="mt-1 hidden shrink-0 text-kumo-subtle sm:block" />
          </li>
        ))}
      </ul>
    </ListCard>
  );
}

function AccountsCard({
  rows,
  change,
  unscanned,
  showEntity,
}: {
  rows: AccountSummary[];
  /** Each compared account's change in score. */
  change: Record<string, number> | undefined;
  unscanned: { id: string; name: string }[];
  showEntity: boolean;
}) {
  const { setScope } = useShell();
  const sorted = [...rows].sort((a, b) => (a.score ?? 101) - (b.score ?? 101));
  return (
    <ListCard
      title="Accounts"
      actions={<Aside>Lowest score first</Aside>}
      footer={
        <span>
          {plural(rows.length + unscanned.length, "account")}
          {unscanned.length ? ` · ${unscanned.length} not scanned yet` : ""}
        </span>
      }
    >
      <Table layout="auto">
        <Table.Header variant="compact">
          <Table.Row>
            <Table.Head>Account</Table.Head>
            {showEntity && <Table.Head>Entity</Table.Head>}
            <Table.Head className="w-48">Score</Table.Head>
            <Table.Head className="text-right">Change</Table.Head>
            <Table.Head className="text-right whitespace-nowrap">Critical and high</Table.Head>
            <Table.Head className="text-right whitespace-nowrap">Open findings</Table.Head>
            <Table.Head className="whitespace-nowrap">Last scan</Table.Head>
          </Table.Row>
        </Table.Header>
        <Table.Body>
          {sorted.map((a) => (
            <Table.Row key={a.id}>
              <Table.Cell className="max-w-64 truncate">
                <Link variant="plain" render={<button type="button" onClick={() => setScope(scopeKeyFor.account(a.id))} />}>
                  <AccountName name={a.name} provider={a.provider} />
                </Link>
              </Table.Cell>
              {showEntity && <Table.Cell className="max-w-48 truncate text-kumo-subtle">{a.entity}</Table.Cell>}
              <Table.Cell>{a.score == null ? "—" : <ScoreMeter label="Score" value={a.score} />}</Table.Cell>
              <Table.Cell className="text-right whitespace-nowrap">{change?.[a.id] == null ? "—" : <Delta value={change[a.id]} good="up" />}</Table.Cell>
              <Table.Cell className="text-right tabular-nums">{num(a.counts.critical + a.counts.high)}</Table.Cell>
              <Table.Cell className="text-right tabular-nums">{num(totalScored(a.counts))}</Table.Cell>
              <Table.Cell className="whitespace-nowrap text-kumo-subtle">{ago(a.finishedAt)}</Table.Cell>
            </Table.Row>
          ))}
          {unscanned.map((a) => (
            <Table.Row key={a.id}>
              <Table.Cell className="max-w-64 truncate">{a.name}</Table.Cell>
              {showEntity && <Table.Cell />}
              <Table.Cell colSpan={5} className="text-kumo-subtle">
                Not scanned yet
              </Table.Cell>
            </Table.Row>
          ))}
        </Table.Body>
      </Table>
    </ListCard>
  );
}

/** One row per check: a single finding opens directly, several open the filtered list. */
function GroupTable({ rows, multi }: { rows: FindingGroup[]; multi: boolean }) {
  return (
    <Table layout="auto">
      <Table.Header variant="compact">
        <Table.Row>
          <Table.Head className="w-28">Severity</Table.Head>
          <Table.Head>Finding</Table.Head>
          <Table.Head>Where</Table.Head>
          <Table.Head className="hidden text-right md:table-cell">Overdue</Table.Head>
        </Table.Row>
      </Table.Header>
      <Table.Body>
        {rows.map((g) => {
          const to = g.fingerprint ? `/findings/${g.fingerprint}` : `/findings?check=${g.checkId}&severity=critical,high`;
          const zones = g.zones.slice(0, 2).join(", ") + (g.zones.length > 2 ? ` +${g.zones.length - 2}` : "");
          const where = [g.count > 1 ? plural(g.count, "place") : null, multi && g.accounts.length ? g.accounts.join(", ") : null, zones || null]
            .filter(Boolean)
            .join(" · ");
          return (
            <Table.Row key={g.checkId}>
              <Table.Cell>
                <SeverityBadge severity={g.severity} />
              </Table.Cell>
              <Table.Cell className="max-w-md">
                <div className="flex min-w-0 items-center gap-2">
                  <PlatformMark provider={g.providers} spans={g.spans} />
                  <Link variant="plain" href={to} className="truncate">
                    {g.title}
                  </Link>
                  <ConfidenceBadge confidence={g.confidence} />
                </div>
              </Table.Cell>
              <Table.Cell className="max-w-xs truncate text-kumo-subtle">{where || "Account-wide"}</Table.Cell>
              <Table.Cell className={`hidden text-right tabular-nums md:table-cell ${g.overdue ? "text-kumo-danger" : "text-kumo-subtle"}`}>
                {g.overdue || "—"}
              </Table.Cell>
            </Table.Row>
          );
        })}
      </Table.Body>
    </Table>
  );
}

function BriefTable({ rows, multi }: { rows: FindingBrief[]; multi: boolean }) {
  return (
    <Table layout="auto">
      <Table.Header variant="compact">
        <Table.Row>
          <Table.Head className="w-28">Severity</Table.Head>
          <Table.Head>Finding</Table.Head>
          <Table.Head>Resource</Table.Head>
          {multi && <Table.Head>Account</Table.Head>}
          <Table.Head className="hidden md:table-cell">Category</Table.Head>
        </Table.Row>
      </Table.Header>
      <Table.Body>
        {rows.map((f) => (
          <Table.Row key={f.fingerprint}>
            <Table.Cell>
              <SeverityBadge severity={f.severity} />
            </Table.Cell>
            <Table.Cell className="max-w-md">
              <span className="mr-2 inline-flex align-middle empty:hidden">
                <PlatformMark provider={f.provider} spans={f.spans} />
              </span>
              <Link variant="plain" className="inline!" href={`/findings/${f.fingerprint}`}>
                {f.title}
              </Link>
            </Table.Cell>
            <Table.Cell className="max-w-sm truncate text-kumo-subtle">
              {f.resource}
              {f.zone && f.zone !== f.resource ? ` · ${f.zone}` : ""}
            </Table.Cell>
            {multi && <Table.Cell className="max-w-48 truncate whitespace-nowrap text-kumo-subtle">{f.account}</Table.Cell>}
            <Table.Cell className="hidden whitespace-nowrap text-kumo-subtle md:table-cell">{f.category}</Table.Cell>
          </Table.Row>
        ))}
      </Table.Body>
    </Table>
  );
}
