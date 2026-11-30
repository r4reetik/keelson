// The first screen: what to fix first, and whether things are getting better.
// Order: attack paths, the four numbers that matter, the most urgent problems
// (grouped by check), what changed since the last scan, trends, categories,
// and with several accounts, how each account compares.

import { useState } from "react";
import { Banner, Button, Table, Tabs, Link } from "@cloudflare/kumo";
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
  withScope,
  PROVIDER_INFO,
  providerList,
  type ProviderId,
  withProvider,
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
  Row,
  ScoreMeter,
  SeverityBadge,
  Stat,
  PlatformMark,
} from "../components/ui.tsx";
import { TrendCharts } from "../components/charts.tsx";

const TITLE = "Overview";

export function OverviewPage() {
  const { startScan, multi, view, setScope, can, session } = useShell();
  // The first scan's phase, while it runs in this view, and whether any scan runs: the page is drawn again when a
  // phase begins, not on every status check.
  const scanning = useScanStatusPart((s) => (s?.running && s.inScope ? (s.phase ?? "") : null));
  const running = useScanStatusPart((s) => !!s?.running);
  const { data, error, loading, reload } = useScopedApi<Overview>("/api/overview");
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

  const prev = data.trend.length > 1 ? data.trend[data.trend.length - 2] : null;
  const delta = prev?.score != null && data.score != null ? Math.round(data.score - prev.score) : null;
  const gaps = data.coverage.filter((c) => !c.ok);
  const gapAccounts = [...new Set(gaps.flatMap((g) => (g.notReadableIn || []).map((a) => a.name)))];
  const skipped = new Set(gaps.flatMap((g) => g.skippedChecks || []));
  // Only blame the credential when it is the credential: a scanner that isn't installed or a network that is down isn't.
  const credentialGaps = gaps.length > 0 && gaps.every((g) => coverageFix(g).kind === "credential");
  const categories = Object.entries(data.categoryScores)
    .filter((e): e is [string, number] => e[1] != null)
    .sort((a, b) => a[1] - b[1]);
  const sinceRows = since === "new" ? data.newSince : data.resolvedSince;

  return (
    <Page
      title={TITLE}
      description={description}
      actions={
        // The print-ready report for this view; a new tab, so the dashboard stays where it was.
        <Button variant="secondary" icon={<FileTextIcon />} onClick={() => window.open(withScope("/report", view.key), "_blank", "noopener")}>
          Audit report
        </Button>
      }
    >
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

      {data.attackPaths.length > 0 && <AttackPaths data={data} multi={multi} />}

      <Row cols={4}>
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
          note={
            delta == null
              ? "Trend starts with the next scan"
              : delta === 0
                ? "No change since the previous scan"
                : `${delta > 0 ? "+" : ""}${delta} since the previous scan`
          }
        />
        <Stat
          label="Critical and high"
          value={num(data.counts.critical + data.counts.high)}
          note={`${num(data.counts.critical)} critical, ${num(data.counts.high)} high`}
          onClick={() => navigate("/findings?severity=critical,high")}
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
      </Row>

      {/* With several providers in view, each one's score; clicking narrows the view to it. */}
      {data.byProvider.length > 0 && (
        <Row cols={data.byProvider.length >= 4 ? 4 : data.byProvider.length === 3 ? 3 : 2}>
          {data.byProvider.map((p) => (
            <Stat
              key={p.provider}
              label={`${PROVIDER_INFO[p.provider].label} score`}
              hint={`Average of the ${PROVIDER_INFO[p.provider].label} ${PROVIDER_INFO[p.provider].accounts}' scores in this view. Click to show only ${PROVIDER_INFO[p.provider].label}.`}
              value={
                <span className="inline-flex items-center gap-2">
                  <ProviderIcon provider={p.provider} className="h-5 w-5" />
                  {score(p.score)}
                  <span className="text-base font-normal text-kumo-subtle"> / 100</span>
                </span>
              }
              note={`${plural(p.accounts, PROVIDER_INFO[p.provider].account)} · ${num(p.counts.critical + p.counts.high)} critical and high`}
              onClick={() => setScope(withProvider(view.key, p.provider))}
            />
          ))}
        </Row>
      )}

      <ListCard
        title="Fix these first"
        actions={
          <Button size="sm" variant="ghost" icon={<ArrowRightIcon />} onClick={() => navigate("/findings?severity=critical,high")}>
            All critical and high
          </Button>
        }
      >
        {data.fixFirst.length ? <GroupTable rows={data.fixFirst} multi={multi} /> : <NoRows>No open critical or high findings.</NoRows>}
      </ListCard>

      {data.previousAt && (
        <ListCard
          title={multi ? "Since each account's previous scan" : `Since the previous scan · ${dateTime(data.previousAt)}`}
          actions={
            <>
              <Tabs
                size="sm"
                value={since}
                onValueChange={(v) => setSince(v as "new" | "resolved")}
                tabs={[
                  { value: "new", label: `New ${num(data.newSinceCount)}` },
                  { value: "resolved", label: `Resolved ${num(data.resolvedSince.length)}` },
                ]}
              />
              {since === "new" && data.newSinceCount > data.newSince.length && (
                <Button size="sm" variant="ghost" icon={<ArrowRightIcon />} onClick={() => navigate("/findings?status=new")}>
                  All {num(data.newSinceCount)}
                </Button>
              )}
            </>
          }
          footer={data.triage.reopened ? <span>{plural(data.triage.reopened, "open finding")} came back after being resolved.</span> : undefined}
        >
          {sinceRows.length ? (
            <BriefTable rows={sinceRows} linked={since === "new"} multi={multi} />
          ) : (
            <NoRows>{since === "new" ? "Nothing new since the previous scan." : "Nothing was resolved since the previous scan."}</NoRows>
          )}
        </ListCard>
      )}

      <TrendCharts points={data.trend} latest={data.counts} Card={Card} />

      <Card title="Score by category" actions={<Aside>Lowest first</Aside>}>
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
                  note={
                    <span className="group-hover:text-kumo-link">
                      {n ? `${plural(n, "open finding")}${c.critical + c.high ? ` · ${num(c.critical + c.high)} critical or high` : ""}` : "No open findings"}
                    </span>
                  }
                />
              </a>
            );
          })}
        </div>
      </Card>

      {multi && <AccountsCard rows={data.accounts} unscanned={data.unscanned} showEntity={!view.entity} />}

      <p className="text-sm text-kumo-subtle">
        {multi
          ? `${plural(data.scan.accounts, "account")} scanned between ${dateTime(data.scan.oldestFinishedAt)} and ${dateTime(data.scan.finishedAt)}, with ${num(data.scan.apiCalls)} read-only API calls.`
          : `Scanned ${dateTime(data.scan.finishedAt)} with ${num(data.scan.apiCalls)} read-only API calls.`}
        {data.securityCenter.total != null &&
          ` Includes ${num(data.securityCenter.imported)} Cloudflare Security Center insights; ${num(data.securityCenter.corroborated)} more confirm Keelson's own findings.`}
      </p>
    </Page>
  );
}

/** What each provider's attack paths are correlated from. */
const PATH_SOURCES: Record<ProviderId, string> = {
  cloudflare: "DNS, rules, tunnels, Access, traffic and the audit log",
  vercel: "deployment protection, secrets, the firewall and domains",
  aws: "IAM, security groups, buckets, databases and DNS",
  alibaba: "RAM, security groups, OSS buckets, databases and DNS",
  gcp: "IAM, service accounts, firewall rules, buckets, workload identity and Cloud DNS",
  googleworkspace: "2-Step Verification, administrators, sharing settings and groups",
  github: "organization settings, branch protection and code security alerts",
  gitlab: "group settings, protected branches, webhooks, deploy keys and tokens, and dependencies",
  gitea: "organization access, branch rules, webhooks and deploy keys",
  internet: "certificate logs, public DNS and Shodan",
};

function AttackPaths({ data, multi }: { data: Extract<Overview, { trend: unknown }>; multi: boolean }) {
  const providers = [...new Set(data.accounts.map((a) => a.provider))];
  return (
    <ListCard
      title="Attack paths"
      actions={
        <>
          {/* One provider: what its paths are built from. Several: just their names, so the line stays short however many there are. */}
          <Aside>Correlated from {providers.length === 1 ? PATH_SOURCES[providers[0]] : `your ${providerList(providers)} configuration`}</Aside>
          {data.attackPathCount > data.attackPaths.length && (
            <Button size="sm" variant="ghost" icon={<ArrowRightIcon />} onClick={() => navigate("/findings?category=Attack%20surface")}>
              All {num(data.attackPathCount)}
            </Button>
          )}
        </>
      }
    >
      <ul className="divide-y divide-kumo-hairline">
        {data.attackPaths.map((p) => (
          <li key={p.fingerprint}>
            <a
              {...link(`/findings/${p.fingerprint}`)}
              className="flex flex-col items-start gap-2 px-4 py-3 hover:bg-kumo-tint focus-visible:bg-kumo-tint focus-visible:outline-none sm:flex-row sm:gap-3"
            >
              <div className="shrink-0 pt-0.5 sm:w-24">
                <SeverityBadge severity={p.severity} />
              </div>
              <div className="min-w-0 flex-1">
                {/* In the text flow, not a wrapping flex row, so a long title wraps under itself and the icon stays beside it. */}
                <div className="text-kumo-default">
                  <span className="mr-2 inline-flex align-middle empty:hidden">
                    <PlatformMark provider={p.provider} spans={p.spans} />
                  </span>
                  <span className="font-medium">{p.title}</span>
                  <span className="ml-2 inline-flex align-middle empty:hidden">
                    <ConfidenceBadge confidence={p.confidence} />
                  </span>
                </div>
                <p className="mt-0.5 text-sm break-words text-kumo-subtle [overflow-wrap:anywhere]">
                  {multi && <span className="font-medium text-kumo-default">{p.account}: </span>}
                  {p.detail}
                </p>
              </div>
              <ArrowRightIcon className="mt-1 hidden shrink-0 text-kumo-subtle sm:block" />
            </a>
          </li>
        ))}
      </ul>
    </ListCard>
  );
}

function AccountsCard({ rows, unscanned, showEntity }: { rows: AccountSummary[]; unscanned: { id: string; name: string }[]; showEntity: boolean }) {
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
              <Table.Cell className="text-right tabular-nums">{num(a.counts.critical + a.counts.high)}</Table.Cell>
              <Table.Cell className="text-right tabular-nums">{num(totalScored(a.counts))}</Table.Cell>
              <Table.Cell className="whitespace-nowrap text-kumo-subtle">{ago(a.finishedAt)}</Table.Cell>
            </Table.Row>
          ))}
          {unscanned.map((a) => (
            <Table.Row key={a.id}>
              <Table.Cell className="max-w-64 truncate">{a.name}</Table.Cell>
              {showEntity && <Table.Cell />}
              <Table.Cell colSpan={4} className="text-kumo-subtle">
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

function BriefTable({ rows, linked, multi }: { rows: FindingBrief[]; linked: boolean; multi: boolean }) {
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
              {linked ? (
                <Link variant="plain" href={`/findings/${f.fingerprint}`}>
                  {f.title}
                </Link>
              ) : (
                <span className="text-kumo-default">{f.title}</span>
              )}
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
