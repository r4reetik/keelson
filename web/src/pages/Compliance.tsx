// Compliance: how the accounts in view stand against each framework, from what
// Keelson's checks read, laid out for deciding what to do: how every framework
// stands, which check to fix first, which permission would
// settle more, which section and account are furthest behind, then every
// requirement with its status, why, and what is left to show outside Keelson.
// It's an indication, never an assessment, and asks for nothing by hand.
// Framework, status (or reason), section and search live in the URL.

import { Fragment, useMemo, useState } from "react";
import { Badge, Button, cn, LayerCard, Link, Select, Table, useKumoToastManager } from "@cloudflare/kumo";
import { ArrowSquareOutIcon, CaretDownIcon, CaretRightIcon, DownloadSimpleIcon, XIcon } from "@phosphor-icons/react";
import { useScopedApi, useShell } from "../shell.tsx";
import {
  ago,
  CONTROL_REASON_INFO,
  CONTROL_REASONS,
  CONTROL_STATUS_HINT,
  CONTROL_STATUS_LABEL,
  CONTROL_STATUSES,
  downloadFile,
  FRAMEWORK_IDS,
  num,
  plural,
  scopeKeyFor,
  searchRows,
  setParams,
  useLocation,
  withScope,
  type ComplianceAccount,
  type ComplianceFix,
  type ComplianceGap,
  type ComplianceResponse,
  type ControlCheck,
  type ControlReason,
  type ControlResult,
  type ControlStatus,
  type FrameworkId,
  type StatusCounts,
} from "../lib.ts";
import { AccountName, Card, ListCard, NoRows, Page, PageState, PlatformMark, Row, SeverityBadge, Stat, Tag } from "../components/ui.tsx";
import { MoreLink, MoreNames, type FullList } from "../components/full-list.tsx";
import { usePaged } from "../components/paging.tsx";
import { SearchBox } from "../components/search.tsx";

const TITLE = "Compliance";
const DESCRIPTION =
  "How the accounts in view stand against each framework, from what Keelson's checks read, and what to do next. It's an indication, not an assessment or a certificate.";
const ALL = "all";
/** Rows a summary card shows before its "all" link. */
const TOP = 5;

const STATUS_BADGE: Record<ControlStatus, "error" | "warning" | "success" | "neutral"> = {
  not_compliant: "error",
  partial: "warning",
  compliant: "success",
  undetermined: "neutral",
};
const STATUS_FILL: Record<ControlStatus, string> = {
  not_compliant: "bg-kumo-danger",
  partial: "bg-kumo-warning",
  compliant: "bg-kumo-success",
  undetermined: "bg-kumo-line",
};

export function ControlStatusBadge({ status }: { status: ControlStatus }) {
  // On every row of the checklist, so its hint is a title: a Kumo Tooltip would mount a component per row.
  return (
    <span className="inline-flex" title={CONTROL_STATUS_HINT[status]}>
      <Badge variant={STATUS_BADGE[status]} appearance="dot">
        {CONTROL_STATUS_LABEL[status]}
      </Badge>
    </span>
  );
}

const inWords = (counts: StatusCounts) => CONTROL_STATUSES.map((s) => `${CONTROL_STATUS_LABEL[s]}: ${num(counts[s])}`).join(", ");

/** The four statuses as parts of one bar. The numbers beside it say the same, so colour isn't the only sign. */
function StatusBar({ counts }: { counts: StatusCounts }) {
  return (
    <span role="img" aria-label={inWords(counts)} title={inWords(counts)} className="flex h-2 w-full gap-px overflow-hidden rounded-full">
      {CONTROL_STATUSES.map(
        (s) => counts[s] > 0 && <span key={s} className={cn("h-full min-w-1", STATUS_FILL[s])} style={{ flexGrow: counts[s], flexBasis: 0 }} />,
      )}
    </span>
  );
}

const isReason = (s: string): s is ControlReason => (CONTROL_REASONS as readonly string[]).includes(s);
const isStatus = (s: string): s is ControlStatus => (CONTROL_STATUSES as readonly string[]).includes(s);

export function CompliancePage() {
  const { params } = useLocation();
  const { view } = useShell();
  const toasts = useKumoToastManager();
  const framework = (FRAMEWORK_IDS as readonly string[]).includes(params.get("framework") || "") ? (params.get("framework") as FrameworkId) : FRAMEWORK_IDS[0];
  const { data, error, loading, reload } = useScopedApi<ComplianceResponse>(`/api/compliance?framework=${framework}`);
  const asked = params.get("status") || ALL;
  const status = isReason(asked) || isStatus(asked) ? asked : ALL;
  const group = params.get("group") || ALL;
  const q = params.get("q") || "";
  const [expanded, setExpanded] = useState<Set<string>>(new Set());

  const controls = useMemo(
    () =>
      searchRows(data?.controls ?? [], q, (c) => [c.id, c.title, c.refs, ...c.checks.map((k) => k.id)]).filter(
        (c) => (status === ALL || c.status === status || c.reason === status) && (group === ALL || c.group === group),
      ),
    [data, status, group, q],
  );
  const { shown, pager } = usePaged(controls, [framework, status, group, q, view.key]);

  if (error || !data || data.framework.id !== framework)
    return <PageState title={TITLE} description={DESCRIPTION} error={error} loading={loading || !error} empty={false} retry={reload} />;
  if (!data.scan) return <PageState title={TITLE} description={DESCRIPTION} error={null} loading={false} empty />;

  const { counts, reasons } = data;
  const decided = counts.not_compliant + counts.partial + counts.compliant;
  const exportCsv = async () => {
    try {
      await downloadFile(withScope(`/api/export/compliance.csv?framework=${framework}`, view.key), "compliance.csv");
    } catch (e) {
      toasts.add({ title: "Couldn't export", description: (e as Error).message, variant: "error" });
    }
  };
  const pick = (s: ControlStatus) => setParams({ status: status === s ? null : s });
  const flip = (id: string) => {
    const n = new Set(expanded);
    if (n.has(id)) n.delete(id);
    else n.add(id);
    setExpanded(n);
  };
  const filtered = status !== ALL || group !== ALL || !!q;

  return (
    <Page
      title={TITLE}
      description={DESCRIPTION}
      actions={
        <Button variant="secondary" icon={<DownloadSimpleIcon />} onClick={() => void exportCsv()}>
          Export CSV
        </Button>
      }
    >
      <Frameworks frameworks={data.frameworks} current={framework} />

      <div className="flex flex-col gap-1">
        <h2 className="m-0 text-xl font-semibold text-kumo-default">{data.framework.name}</h2>
        <p className="m-0 max-w-4xl text-sm text-kumo-subtle">
          {data.framework.about} {data.framework.scopeNote}{" "}
          <Link href={data.framework.url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1">
            The standard, from {data.framework.publisher} <ArrowSquareOutIcon aria-hidden />
          </Link>
        </p>
      </div>

      <Row>
        <Stat
          label="Not compliant"
          value={num(counts.not_compliant)}
          note={`of ${plural(decided, "requirement")} Keelson could decide`}
          hint={CONTROL_STATUS_HINT.not_compliant}
          onClick={() => pick("not_compliant")}
        />
        <Stat
          label="Partially compliant"
          value={num(counts.partial)}
          note={reasons.accepted ? `${num(reasons.accepted)} only through accepted risk` : "Medium or low findings left"}
          hint={CONTROL_STATUS_HINT.partial}
          onClick={() => pick("partial")}
        />
        <Stat
          label="Compliant"
          value={num(counts.compliant)}
          note={
            counts.compliant
              ? reasons.met_by_configuration
                ? `${num(reasons.met_by_configuration)} with evidence to keep`
                : "Every check behind them holds"
              : reasons.needs_evidence
                ? `${num(reasons.needs_evidence)} hold, but need evidence`
                : "None yet"
          }
          hint={CONTROL_STATUS_HINT.compliant}
          onClick={() => pick("compliant")}
        />
        <Stat
          label="Can't be determined"
          value={num(counts.undetermined)}
          note={undecided(reasons)}
          hint={CONTROL_STATUS_HINT.undetermined}
          onClick={() => pick("undetermined")}
        />
      </Row>

      <Fixes fixes={data.fixes} />
      <Gaps gaps={data.gaps} />

      <Row cols={data.accounts.length > 1 ? 2 : undefined}>
        <Sections data={data} group={group} wide={data.accounts.length <= 1} />
        {data.accounts.length > 1 && <Accounts accounts={data.accounts} />}
      </Row>

      <ListCard
        title="Requirements"
        toolbar={
          <>
            <SearchBox
              className="sm:w-auto sm:flex-1"
              label="Search requirements"
              placeholder="Search requirements or check IDs"
              value={q}
              onChange={(term) => setParams({ q: term || null })}
            />
            <Select
              aria-label="Status"
              className="min-w-36 flex-1 sm:w-60 sm:flex-none"
              value={status}
              onValueChange={(v) => setParams({ status: v === ALL ? null : String(v) })}
              items={{
                [ALL]: "Every status",
                ...Object.fromEntries(CONTROL_STATUSES.map((s) => [s, `${CONTROL_STATUS_LABEL[s]} (${counts[s]})`])),
                ...Object.fromEntries(
                  CONTROL_REASONS.filter((r) => reasons[r] || r === status).map((r) => [r, `${CONTROL_REASON_INFO[r].label} (${reasons[r]})`]),
                ),
              }}
            />
            <Select
              aria-label="Section"
              className="min-w-36 flex-1 sm:w-64 sm:flex-none"
              value={group}
              onValueChange={(v) => setParams({ group: v === ALL ? null : String(v) })}
              items={{ [ALL]: `Every ${data.framework.groupWord}`, ...Object.fromEntries(data.groups.map((g) => [g, g])) }}
            />
            {filtered && (
              <Button size="sm" variant="ghost" icon={<XIcon />} onClick={() => setParams({ status: null, group: null, q: null })}>
                Clear filters
              </Button>
            )}
          </>
        }
        footer={
          <>
            <span>
              {plural(controls.length, "requirement")}
              {filtered ? ` of ${num(data.controls.length)}` : ""}
            </span>
            {pager}
            <span>From the latest scans and current triage.</span>
          </>
        }
      >
        {controls.length ? (
          <Table layout="auto">
            <Table.Header variant="compact">
              <Table.Row>
                <Table.Head className="w-10">
                  <span className="sr-only">Expand</span>
                </Table.Head>
                <Table.Head>Requirement</Table.Head>
                <Table.Head>Status</Table.Head>
                <Table.Head>Open findings</Table.Head>
                <Table.Head className="hidden md:table-cell">Checks behind it</Table.Head>
              </Table.Row>
            </Table.Header>
            <Table.Body>
              {data.groups.map((g) => {
                const rows = shown.filter((c) => c.group === g);
                if (!rows.length) return null;
                return (
                  <Fragment key={g}>
                    <Table.Row>
                      <Table.Cell colSpan={5} className="bg-kumo-recessed py-2 text-sm font-medium text-kumo-default">
                        {g}
                      </Table.Cell>
                    </Table.Row>
                    {rows.map((c) => (
                      <ControlRows key={c.id} control={c} open={expanded.has(c.id)} onFlip={() => flip(c.id)} />
                    ))}
                  </Fragment>
                );
              })}
            </Table.Body>
          </Table>
        ) : (
          <NoRows>No requirements match.</NoRows>
        )}
      </ListCard>
    </Page>
  );
}

const undecided = (reasons: Record<ControlReason, number>): string =>
  [
    reasons.no_permission && `${num(reasons.no_permission)} need a permission`,
    reasons.needs_evidence && `${num(reasons.needs_evidence)} need evidence`,
    reasons.partly_checked && `${num(reasons.partly_checked)} only part checked`,
    reasons.out_of_scope && `${num(reasons.out_of_scope)} aren't in configuration`,
  ]
    .filter(Boolean)
    .slice(0, 2)
    .join(", ") || "Nothing in view to check";

/** Every framework at a glance; picking one shows it below. */
function Frameworks({ frameworks, current }: { frameworks: ComplianceResponse["frameworks"]; current: FrameworkId }) {
  return (
    <nav aria-label="Frameworks" className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,13rem),1fr))] gap-3">
      {frameworks.map((f) => (
        <button
          key={f.id}
          type="button"
          aria-pressed={f.id === current}
          title={f.name}
          onClick={() => setParams({ framework: f.id === FRAMEWORK_IDS[0] ? null : f.id, status: null, group: null, q: null })}
          className="group rounded-lg text-left"
        >
          <LayerCard className={cn("flex h-full flex-col gap-2 p-3", f.id === current ? "ring-2 ring-kumo-brand" : "group-hover:ring-kumo-line")}>
            <span className="font-medium text-kumo-default">{f.short}</span>
            <StatusBar counts={f.counts} />
            <span className="text-sm text-kumo-subtle">
              {num(f.counts.not_compliant)} not compliant, {num(f.counts.compliant)} compliant
            </span>
          </LayerCard>
        </button>
      ))}
    </nav>
  );
}

const fixText = (f: ComplianceFix) => (f.alone.length ? `The only thing open on ${num(f.alone.length)}` : "With other open checks");

const fixList = (fixes: ComplianceFix[]): FullList<ComplianceFix> => ({
  title: "Checks to fix",
  description: "Every check with open findings behind this framework's requirements, the one that does most first.",
  noun: ["check", "checks"],
  columns: [
    { label: "Check", value: (f) => f.check.id, copy: { label: "Check IDs", what: ["check ID", "check IDs"] } },
    { label: "Title", value: (f) => f.check.title, cell: (f) => <Link href={findingsOf(f.check.id)}>{f.check.title}</Link> },
    { label: "Worst severity", value: (f) => f.check.worst ?? "" },
    { label: "Open findings", value: (f) => String(f.check.open) },
    { label: "Requirements", value: (f) => f.controls, copy: { label: "Requirements", what: ["requirement", "requirements"] } },
    { label: "Only thing open on", value: (f) => f.alone },
  ],
  rows: fixes,
  keyOf: (f) => f.check.id,
  file: "keelson-compliance-fixes",
});

const findingsOf = (checkId: string) => `/findings?check=${encodeURIComponent(checkId)}`;

function Fixes({ fixes }: { fixes: ComplianceFix[] }) {
  if (!fixes.length) return null;
  return (
    <ListCard
      title="Fix first"
      footer={
        <>
          <span>Ordered by how many requirements each makes not compliant, then how many have nothing else open.</span>
          {fixes.length > TOP && <MoreLink list={() => fixList(fixes)}>All {num(fixes.length)} checks</MoreLink>}
        </>
      }
    >
      <Table layout="auto">
        <Table.Header variant="compact">
          <Table.Row>
            <Table.Head>Check</Table.Head>
            <Table.Head>Open findings</Table.Head>
            <Table.Head>Requirements it holds back</Table.Head>
          </Table.Row>
        </Table.Header>
        <Table.Body>
          {fixes.slice(0, TOP).map((f) => (
            <Table.Row key={f.check.id}>
              <Table.Cell className="max-w-xl">
                <div className="flex min-w-0 items-center gap-2">
                  <PlatformMark provider={f.check.provider} spans={f.check.spans} />
                  <Link href={findingsOf(f.check.id)} className="min-w-0 truncate">
                    {f.check.title}
                  </Link>
                </div>
                {f.check.since && <div className="mt-0.5 text-sm text-kumo-subtle">Oldest open {ago(f.check.since)}</div>}
              </Table.Cell>
              <Table.Cell className="whitespace-nowrap">
                <OpenCount worst={f.check.worst} open={f.check.open} />
              </Table.Cell>
              <Table.Cell>
                <Link render={<button type="button" onClick={() => setParams({ q: f.check.id, status: null, group: null })} />}>
                  {plural(f.controls.length, "requirement")}
                </Link>
                <div className="mt-0.5 text-sm text-kumo-subtle">{fixText(f)}</div>
              </Table.Cell>
            </Table.Row>
          ))}
        </Table.Body>
      </Table>
    </ListCard>
  );
}

const gapList = (gaps: ComplianceGap[]): FullList<ComplianceGap> => ({
  title: "Data Keelson couldn't read",
  description: "Requirements nobody can decide until Keelson can read these.",
  noun: ["source", "sources"],
  columns: [
    { label: "Data source", value: (g) => g.label },
    { label: "What it needs", value: (g) => g.permission ?? "", copy: { label: "Permissions", what: ["permission", "permissions"] } },
    { label: "Accounts", value: (g) => g.accounts.map((a) => a.name) },
    { label: "Requirements", value: (g) => g.controls },
  ],
  rows: gaps,
  keyOf: (g) => g.key,
  file: "keelson-compliance-gaps",
});

function Gaps({ gaps }: { gaps: ComplianceGap[] }) {
  if (!gaps.length) return null;
  return (
    <ListCard
      title="Grant to decide more"
      footer={
        <>
          <span>
            Nothing is known to be wrong here: Keelson couldn't read it. <Link href="/scans">Data coverage</Link> says why.
          </span>
          {gaps.length > TOP && <MoreLink list={() => gapList(gaps)}>All {num(gaps.length)} sources</MoreLink>}
        </>
      }
    >
      <Table layout="auto">
        <Table.Header variant="compact">
          <Table.Row>
            <Table.Head>Data source</Table.Head>
            <Table.Head>Accounts</Table.Head>
            <Table.Head>Undecided without it</Table.Head>
          </Table.Row>
        </Table.Header>
        <Table.Body>
          {gaps.slice(0, TOP).map((g) => (
            <Table.Row key={g.key}>
              <Table.Cell className="max-w-xl">
                <div className="flex min-w-0 items-center gap-2">
                  <PlatformMark provider={g.provider} />
                  <span className="min-w-0 text-kumo-default">{g.label}</span>
                </div>
                {g.permission && <div className="mt-0.5 text-sm [overflow-wrap:anywhere] text-kumo-subtle">Needs {g.permission}</div>}
              </Table.Cell>
              <Table.Cell>
                {g.accounts
                  .slice(0, 2)
                  .map((a) => a.name)
                  .join(", ")}
                <MoreNames names={g.accounts.map((a) => a.name)} shown={2} title={g.label} noun={["account", "accounts"]} />
              </Table.Cell>
              <Table.Cell className="whitespace-nowrap">{plural(g.controls.length, "requirement")}</Table.Cell>
            </Table.Row>
          ))}
        </Table.Body>
      </Table>
    </ListCard>
  );
}

function Sections({ data, group, wide }: { data: ComplianceResponse; group: string; wide: boolean }) {
  const rows = data.groups.map((name) => {
    const counts = Object.fromEntries(CONTROL_STATUSES.map((s) => [s, 0])) as StatusCounts;
    for (const c of data.controls) if (c.group === name) counts[c.status]++;
    return { name, counts };
  });
  return (
    <Card title="By section" className={cn(wide && "sm:col-span-2 xl:col-span-4")}>
      <ul className="m-0 flex list-none flex-col gap-3 p-0">
        {rows.map((r) => (
          <li key={r.name} className="flex flex-col gap-1.5">
            <div className="flex items-baseline justify-between gap-3 text-sm">
              <Link
                aria-pressed={group === r.name}
                className="min-w-0 truncate text-left"
                render={<button type="button" title={r.name} onClick={() => setParams({ group: group === r.name ? null : r.name })} />}
              >
                {r.name}
              </Link>
              <Tally counts={r.counts} />
            </div>
            <StatusBar counts={r.counts} />
          </li>
        ))}
      </ul>
    </Card>
  );
}

/** What stands in the way in a section or account, in a few words. */
function Tally({ counts }: { counts: StatusCounts }) {
  const parts = [
    counts.not_compliant && `${num(counts.not_compliant)} not compliant`,
    counts.partial && `${num(counts.partial)} partial`,
    !counts.not_compliant && !counts.partial && (counts.compliant ? `${num(counts.compliant)} compliant` : "Can't be determined"),
  ].filter(Boolean);
  return <span className="shrink-0 whitespace-nowrap text-kumo-subtle tabular-nums">{parts.join(", ")}</span>;
}

function Accounts({ accounts }: { accounts: ComplianceAccount[] }) {
  const { setScope } = useShell();
  const { shown, pager } = usePaged(accounts, null, 12);
  return (
    <Card title="By account" footer={pager}>
      <ul className="m-0 flex list-none flex-col gap-3 p-0">
        {shown.map((a) => (
          <li key={a.id} className="flex flex-col gap-1.5">
            <div className="flex items-baseline justify-between gap-3 text-sm">
              <Link
                className="min-w-0 truncate text-left"
                render={<button type="button" title={a.entity ?? undefined} onClick={() => setScope(scopeKeyFor.account(a.id))} />}
              >
                <AccountName name={a.name} provider={a.provider} />
              </Link>
              <Tally counts={a.counts} />
            </div>
            <StatusBar counts={a.counts} />
          </li>
        ))}
      </ul>
    </Card>
  );
}

function OpenCount({ worst, open }: { worst: ControlResult["worst"]; open: number }) {
  return (
    <span className="inline-flex items-center gap-2">
      {worst && <SeverityBadge severity={worst} />}
      <span className="text-kumo-default tabular-nums">{num(open)}</span>
    </span>
  );
}

function ControlRows({ control: c, open, onFlip }: { control: ControlResult; open: boolean; onFlip: () => void }) {
  const providers = [...new Set(c.checks.map((k) => k.provider))];
  const ran = c.checks.filter((k) => k.evaluated > 0 || k.open > 0);
  return (
    <>
      <Table.Row className="cursor-pointer" onClick={onFlip}>
        <Table.Cell onClick={(e: React.MouseEvent) => e.stopPropagation()}>
          <Button
            variant="ghost"
            size="sm"
            shape="square"
            aria-expanded={open}
            aria-label={`${open ? "Collapse" : "Expand"} ${c.id}`}
            onClick={onFlip}
            icon={open ? <CaretDownIcon /> : <CaretRightIcon />}
          />
        </Table.Cell>
        <Table.Cell className="w-full min-w-56">
          <div className="flex min-w-0 items-baseline gap-2">
            <Tag>{c.id}</Tag>
            <span className="min-w-0 text-kumo-default">{c.title}</span>
          </div>
          {c.topics.length > 0 && <div className="mt-0.5 text-sm text-kumo-subtle">{c.topics.map((t) => t.label).join(" · ")}</div>}
        </Table.Cell>
        <Table.Cell>
          <ControlStatusBadge status={c.status} />
          <div className="mt-0.5 text-sm text-kumo-subtle" title={CONTROL_REASON_INFO[c.reason].hint}>
            {CONTROL_REASON_INFO[c.reason].label}
          </div>
        </Table.Cell>
        <Table.Cell className="whitespace-nowrap">
          {c.worst ? (
            <>
              <OpenCount worst={c.worst} open={c.open} />
              {c.since && <div className="mt-0.5 text-sm text-kumo-subtle">Since {ago(c.since)}</div>}
            </>
          ) : (
            <span className="text-kumo-subtle">{c.checks.length ? "None" : ""}</span>
          )}
        </Table.Cell>
        <Table.Cell className="hidden whitespace-nowrap text-kumo-subtle md:table-cell">
          {c.checks.length ? (
            <span className="inline-flex items-center gap-2">
              <span className="tabular-nums" title="Checks with nothing open, of those that found something to judge in the accounts in view">
                {num(ran.filter((k) => !k.open).length)} of {num(ran.length)} hold
              </span>
              <PlatformMark provider={providers} />
            </span>
          ) : null}
        </Table.Cell>
      </Table.Row>
      {open && (
        <Table.Row>
          <Table.Cell colSpan={5} className="bg-kumo-recessed p-4">
            <ControlDetail control={c} />
          </Table.Cell>
        </Table.Row>
      )}
    </>
  );
}

function ControlDetail({ control: c }: { control: ControlResult }) {
  return (
    <div className="flex flex-col gap-3 text-sm">
      <div className="flex max-w-4xl flex-col gap-1">
        <p className="m-0 text-kumo-default">
          <span className="font-medium">{CONTROL_STATUS_LABEL[c.status]}: </span>
          {CONTROL_REASON_INFO[c.reason].hint}
        </p>
        {c.evidence && (
          <p className="m-0 text-kumo-default">
            <span className="font-medium">To show yourself: </span>
            {c.evidence}
          </p>
        )}
        {c.refs && (
          <p className="m-0 text-kumo-default">
            <span className="font-medium">Keelson's checks cover: </span>
            {c.refs}
          </p>
        )}
        {c.note && <p className="m-0 text-kumo-subtle">{c.note}</p>}
      </div>
      {c.topics.length > 0 && (
        <ul className="m-0 flex list-none flex-col gap-1 p-0">
          {c.topics.map((t) => (
            <li key={t.id}>
              <span className="font-medium text-kumo-default">{t.label}: </span>
              <span className="text-kumo-subtle">{t.about}</span>
              {t.unanswered && <span className="font-medium text-kumo-default"> Nothing in the accounts in view answers this.</span>}
            </li>
          ))}
        </ul>
      )}
      {c.checks.length > 0 ? (
        <div className="overflow-hidden rounded-lg bg-kumo-base ring ring-kumo-hairline">
          <Table layout="auto">
            <Table.Header variant="compact">
              <Table.Row>
                <Table.Head>Check</Table.Head>
                <Table.Head>Result in view</Table.Head>
              </Table.Row>
            </Table.Header>
            <Table.Body>
              {[...c.checks].sort(byResult).map((k) => (
                <Table.Row key={k.id}>
                  <Table.Cell className="max-w-xl">
                    <div className="flex min-w-0 items-center gap-2">
                      <PlatformMark provider={k.provider} spans={k.spans} />
                      <Tag>{k.id}</Tag>
                      <span className="truncate text-kumo-default">{k.title}</span>
                    </div>
                  </Table.Cell>
                  <Table.Cell className="whitespace-nowrap">
                    <CheckResult check={k} />
                  </Table.Cell>
                </Table.Row>
              ))}
            </Table.Body>
          </Table>
        </div>
      ) : (
        c.reason !== "out_of_scope" && <p className="m-0 text-kumo-subtle">None of the checks behind this requirement are for the platforms in view.</p>
      )}
    </div>
  );
}

// Open findings first, then what couldn't run, then passes, then checks with nothing to evaluate.
const rank = (k: ControlCheck) => (k.open ? 0 : k.skipped || k.disabled ? 1 : k.evaluated ? 2 : 3);
const byResult = (a: ControlCheck, b: ControlCheck) => rank(a) - rank(b) || a.id.localeCompare(b.id);

function CheckResult({ check: k }: { check: ControlCheck }) {
  const accepted = k.accepted > 0 && (
    <Link href={`/findings?check=${encodeURIComponent(k.id)}&status=accepted`} className="ml-2">
      {num(k.accepted)} accepted
    </Link>
  );
  if (k.open)
    return (
      <>
        <Link href={`/findings?check=${encodeURIComponent(k.id)}`} className="text-kumo-danger">
          {plural(k.open, "open finding")}
        </Link>
        {accepted}
      </>
    );
  if (k.disabled) return <span className="text-kumo-warning">Turned off on the Checks page</span>;
  if (k.skipped) return <span className="text-kumo-warning">Missing permission in at least one account</span>;
  if (k.evaluated)
    return (
      <span className="text-kumo-default">
        Nothing open on {plural(k.evaluated, "resource")} checked
        {accepted}
      </span>
    );
  return <span className="text-kumo-subtle">Nothing to check</span>;
}
