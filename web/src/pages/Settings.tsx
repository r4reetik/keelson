// Instance-wide settings. Every control saves as soon as it changes, like the
// switches on the Accounts and Checks pages; text fields save when they lose focus.

import { useEffect, useRef, useState } from "react";
import { Banner, Button, Dialog, Input, Link, Select, Switch, Tooltip, useKumoToastManager } from "@cloudflare/kumo";
import { ArrowCircleUpIcon, ArrowSquareOutIcon, CheckCircleIcon, CopyIcon, InfoIcon, WarningIcon } from "@phosphor-icons/react";
import type { DataStatus } from "../../../src/shared/data/api.ts";
import { copyText } from "../components/selection.tsx";
import { formatBytes, storeSizeText } from "../lib/query.ts";
import {
  ago,
  api,
  link,
  plural,
  ROLE_INFO,
  SCANNER_TOOLS,
  SCORED_SEVERITIES,
  SEVERITY_LABEL,
  toolNeed,
  useApi,
  type ExploitFileRow,
  type ScannerRow,
  type ScannersResponse,
  type Settings,
  type UpdateStatus,
} from "../lib.ts";
import { Card, DialogHeader, FormGrid, Page, PageState, SettingRow, SettingRows } from "../components/ui.tsx";
import { useScopedApi, useShell } from "../shell.tsx";

const TITLE = "Settings";
const DESCRIPTION = "Scan schedule, history, how findings are tracked, updates, and the scanners Keelson runs. These apply to every account.";
const UPGRADING_DOCS = "https://github.com/r4reetik/keelson/blob/main/docs/upgrading.md";
const POSTGRES_DOCS = "https://github.com/r4reetik/keelson/blob/main/docs/postgres.md";
const HOURS = Object.fromEntries(Array.from({ length: 24 }, (_, h) => [String(h), `${String(h).padStart(2, "0")}:00 UTC`]));
type Save = (patch: Record<string, unknown>, label: string) => Promise<boolean>;

export function SettingsPage() {
  const { data, error, loading, reload, setData } = useApi<Settings>("/api/settings");
  const toasts = useKumoToastManager();
  const { can, session } = useShell();
  const editable = can("settings");

  if (error || !data) return <PageState title={TITLE} description={DESCRIPTION} error={error} loading={loading} empty={false} retry={reload} />;

  const save: Save = async (patch, label) => {
    try {
      setData(await api<Settings>("/api/settings", { method: "PUT", body: patch }));
      toasts.add({ title: `${label} saved`, variant: "success" });
      return true;
    } catch (e) {
      toasts.add({ title: "Couldn't save", description: (e as Error).message, variant: "error" });
      void reload();
      return false;
    }
  };

  return (
    <Page title={TITLE} description={DESCRIPTION}>
      {!editable && (
        <Banner
          variant="default"
          icon={<InfoIcon weight="fill" />}
          title={`Only admins can change these settings. Your role (${ROLE_INFO[session.user?.role ?? "viewer"].label}) can see them.`}
        />
      )}
      {/* A disabled fieldset disables every control inside it, so a role that can't save sees the values without editing them. */}
      <fieldset disabled={!editable} className="contents">
        <ScansCard s={data} save={save} locked={!editable} />
        <PolicyCard s={data} save={save} />
        <LinksCard s={data} save={save} />
        <UpdatesCard s={data} save={save} locked={!editable} />
      </fieldset>
      <ScannersCard editable={editable} />
      {editable && <SqlDataCard />}
    </Page>
  );
}

/** A number field that saves on blur or Enter, and only when the value changed and is valid. */
function NumberField({
  label,
  value,
  min,
  max,
  unit,
  onSave,
}: {
  label: string;
  value: number;
  min: number;
  max: number;
  unit?: string;
  onSave: (n: number) => void;
}) {
  const [v, setV] = useState(String(value));
  const n = Number(v);
  const valid = Number.isInteger(n) && n >= min && n <= max;
  const commit = () => {
    if (valid && n !== value) onSave(n);
    else if (!valid) setV(String(value));
  };
  return (
    <div className="flex items-center gap-2">
      <Input
        aria-label={label}
        className="w-full"
        type="number"
        min={min}
        max={max}
        value={v}
        onChange={(e) => setV(e.target.value)}
        onBlur={commit}
        onKeyDown={(e) => {
          if (e.key === "Enter") commit();
        }}
        variant={valid ? "default" : "error"}
      />
      {unit && <span className="shrink-0 text-sm text-kumo-subtle">{unit}</span>}
    </div>
  );
}

/** `locked`: the fieldset already disables everything; switches also need it passed to look disabled. */
function ScansCard({ s, save, locked }: { s: Settings; save: Save; locked: boolean }) {
  return (
    <Card title="Scans">
      <SettingRows>
        <SettingRow
          end
          title="Daily scan"
          description="Scan every account once a day, one after another. Accounts can be left out of the daily scan on the Accounts page. You can always run a scan by hand."
        >
          <Switch
            aria-label="Daily scan"
            checked={s.schedule.enabled}
            disabled={locked}
            onCheckedChange={(v: boolean) => save({ schedule: { enabled: v } }, v ? "Daily scan on" : "Daily scan off")}
          />
        </SettingRow>
        <SettingRow title="Time" description="When the daily scan starts. A missed scan runs shortly after Keelson next starts.">
          <Select
            aria-label="Scan time"
            className="w-full"
            value={String(s.schedule.hourUtc)}
            items={HOURS}
            disabled={!s.schedule.enabled || locked}
            onValueChange={(v) => save({ schedule: { hourUtc: Number(v), minuteUtc: 0 } }, "Scan time")}
          />
        </SettingRow>
        <SettingRow
          end
          title="Confirm subdomain takeovers"
          description="Sends a GET to each of your hostnames that points at a cloud provider (S3, Vercel, Heroku, GitHub Pages and others), at most 100 per scan, and checks for that provider's 'doesn't exist' page. Turn off to keep every request inside your providers' APIs."
        >
          <Switch
            aria-label="Confirm subdomain takeovers"
            checked={s.probes.takeover}
            disabled={locked}
            onCheckedChange={(v: boolean) => save({ probes: { takeover: v } }, v ? "Takeover checks on" : "Takeover checks off")}
          />
        </SettingRow>
        <SettingRow
          title="History"
          description="How long to keep each account's scans. The latest scan is always kept, and so is the last one that completed before the most recent 90 days (or before this period, when it is shorter), because the finding history in the SQL data starts from it. With 90 days or fewer, a scan that finished on the period's first day can stay a day longer."
        >
          <NumberField
            key={s.retentionDays}
            label="Days of history"
            value={s.retentionDays}
            min={7}
            max={3650}
            unit="days"
            onSave={(n) => save({ retentionDays: n }, "History")}
          />
        </SettingRow>
      </SettingRows>
    </Card>
  );
}

function PolicyCard({ s, save }: { s: Settings; save: Save }) {
  return (
    <Card
      title="Findings policy"
      description={
        <>
          Company email domains, used to spot outside members and Access rules, are set per entity on the <Link {...link("/accounts")}>Accounts page</Link>.
        </>
      }
    >
      <SettingRows>
        <SettingRow title="Days to fix (SLA)" description="Findings without a due date are flagged overdue after this many days, by severity.">
          <FormGrid cols={4}>
            {SCORED_SEVERITIES.map((k) => (
              <div key={`${k}-${s.slaDays[k]}`} className="flex flex-col gap-1.5">
                <span className="text-sm font-medium text-kumo-default">{SEVERITY_LABEL[k]}</span>
                <NumberField
                  label={`${SEVERITY_LABEL[k]} SLA in days`}
                  value={s.slaDays[k]}
                  min={1}
                  max={3650}
                  onSave={(n) => save({ slaDays: { [k]: n } }, `${SEVERITY_LABEL[k]} SLA`)}
                />
              </div>
            ))}
          </FormGrid>
        </SettingRow>
      </SettingRows>
    </Card>
  );
}

function LinksCard({ s, save }: { s: Settings; save: Save }) {
  const [baseUrl, setBaseUrl] = useState(s.baseUrl || "");
  const commit = () => {
    if (baseUrl.trim().replace(/\/$/, "") !== (s.baseUrl || "")) void save({ baseUrl }, "Link URL");
  };
  // The address this page was opened at is almost always the answer, unless it's this machine only.
  const here = location.origin;
  const offerHere = !baseUrl.trim() && !/^https?:\/\/(localhost|127\.|\[::1\])/.test(here);
  return (
    <Card
      title="Notifications"
      description={
        <>
          Each entity sends its own accounts' alerts to its own Slack channel or webhook, so alerts never cross between companies. Set them on the{" "}
          <Link {...link("/accounts")}>Accounts page</Link>.
        </>
      }
    >
      <SettingRows>
        <SettingRow title="Link URL" description="Optional. The address people use to open Keelson, so alerts can link straight to each finding.">
          <Input
            aria-label="Keelson URL"
            className="w-full"
            placeholder="https://keelson.internal.example.com"
            value={baseUrl}
            onChange={(e) => setBaseUrl(e.target.value)}
            onBlur={commit}
            onKeyDown={(e) => {
              if (e.key === "Enter") commit();
            }}
            description={
              offerHere ? (
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  onClick={() => {
                    setBaseUrl(here);
                    void save({ baseUrl: here }, "Link URL");
                  }}
                >
                  Use {here}
                </Button>
              ) : undefined
            }
          />
        </SettingRow>
      </SettingRows>
    </Card>
  );
}

/** How to move to `version`, for the way this copy was installed. */
function upgradeSteps(u: UpdateStatus, version: string): { text: string; command: string } {
  if (u.command) {
    // Set by whoever runs this installation (KEELSON_UPDATE_COMMAND), such as the AWS deployment's keelsonctl.
    return { text: "This installation has its own way to update. Run this where Keelson runs:", command: u.command };
  }
  if (u.install === "docker") {
    const sameLine = u.latest?.sameLine;
    return {
      text: sameLine
        ? `If your image tag is :${u.line} or :latest, pull it again and restart. With a pinned version, change the tag to :${version} first.`
        : `${version} starts a new release line. Change your image tag to :${version
            .split(".")
            .slice(0, version.startsWith("0.") ? 2 : 1)
            .join(".")} (or :${version}), then pull and restart.`,
      command: "docker compose pull && docker compose up -d",
    };
  }
  return {
    text: "In your clone, check out the release, build it and restart Keelson.",
    command: `git fetch --tags && git checkout v${version} && npm ci && npm run build`,
  };
}

function UpdatesCard({ s, save, locked }: { s: Settings; save: Save; locked: boolean }) {
  const { data: u, reload, setData } = useApi<UpdateStatus>("/api/updates", s.updates.check);
  const [checking, setChecking] = useState(false);
  const checkNow = async () => {
    setChecking(true);
    try {
      setData(await api<UpdateStatus>("/api/updates/check", { method: "POST", body: {} }));
    } catch {
      void reload();
    } finally {
      setChecking(false);
    }
  };
  const steps = u?.latest && upgradeSteps(u, u.latest.version);
  return (
    <div id="updates" className="scroll-mt-6">
      <Card title="Updates">
        <SettingRows>
          <SettingRow
            end
            title="Check for updates"
            description={
              u?.lockedOff
                ? "Turned off for this installation with KEELSON_UPDATE_CHECK=off."
                : "Shortly after start and then daily, reads the public list of Keelson releases on GitHub. Nothing about this installation is sent."
            }
          >
            <Switch
              aria-label="Check for updates"
              checked={s.updates.check && !u?.lockedOff}
              disabled={u?.lockedOff || locked}
              onCheckedChange={(v: boolean) => save({ updates: { check: v } }, v ? "Update checks on" : "Update checks off")}
            />
          </SettingRow>
          {u && (
            <div className="flex flex-col gap-3 py-4 last:pb-0">
              {u.latest ? (
                <Banner
                  variant={u.breaking ? "alert" : undefined}
                  icon={u.breaking ? <WarningIcon weight="fill" /> : <ArrowCircleUpIcon weight="fill" />}
                  title={`Keelson ${u.latest.version} is available`}
                  description={
                    <>
                      You're on {u.current}
                      {u.newerCount > 1 ? `, ${u.newerCount} releases behind` : ""}.{" "}
                      {u.breaking
                        ? "It includes breaking changes: read the release notes before upgrading."
                        : u.latest.sameLine
                          ? "It's a compatible update."
                          : "It starts a new release line; the release notes list what changed."}{" "}
                      <Link href={u.latest.url} target="_blank" rel="noreferrer">
                        Release notes
                      </Link>
                    </>
                  }
                />
              ) : (
                <div className="flex items-center gap-2 text-sm text-kumo-default">
                  <CheckCircleIcon weight="fill" className="text-kumo-success" />
                  {u.enabled
                    ? u.checkedAt
                      ? `Keelson ${u.current} is the latest version.`
                      : `Running Keelson ${u.current}. The first check runs shortly after start.`
                    : `Running Keelson ${u.current}. Update checks are off.`}
                </div>
              )}
              {steps && (
                <div className="flex flex-col gap-2 text-sm text-kumo-subtle">
                  <span>{steps.text}</span>
                  <code className="rounded-md bg-kumo-recessed px-3 py-2 font-mono text-xs text-kumo-default">{steps.command}</code>
                  <span>
                    Your database is backed up automatically before an upgrade changes it.{" "}
                    <Link href={UPGRADING_DOCS} target="_blank" rel="noreferrer">
                      Upgrading Keelson
                    </Link>
                  </span>
                </div>
              )}
              {u.inLine && (
                <p className="text-sm text-kumo-default">
                  Not ready for {u.latest?.version}? {u.inLine.version} is the newest compatible update on {u.line}
                  {u.command ? ". " : ": "}
                  {!u.command && (
                    <>
                      <code className="rounded bg-kumo-recessed px-1.5 py-0.5 font-mono text-xs">
                        {u.install === "docker" ? `ghcr.io/r4reetik/keelson:${u.line}` : `git checkout v${u.inLine.version}`}
                      </code>{" "}
                    </>
                  )}
                  <Link href={u.inLine.url} target="_blank" rel="noreferrer">
                    Notes
                  </Link>
                </p>
              )}
              <div className="flex flex-wrap items-center gap-3 text-xs text-kumo-subtle">
                {u.enabled && (
                  <Button size="sm" variant="secondary" loading={checking} onClick={checkNow}>
                    Check now
                  </Button>
                )}
                {u.checkedAt && <span>Last checked {ago(u.checkedAt)}</span>}
                {u.error && <span>· The last check failed ({u.error}); it will try again tomorrow.</span>}
              </div>
            </div>
          )}
        </SettingRows>
      </Card>
    </div>
  );
}

/**
 * The scanners Keelson runs, and the two vulnerability databases they match against. Keelson checks for newer ones every
 * 15 minutes and downloads them as soon as they are out; Update now checks at once. Only admins see the button.
 */
function ScannersCard({ editable }: { editable: boolean }) {
  const { data, error, reload, setData } = useApi<ScannersResponse>("/api/scanners");
  const toasts = useKumoToastManager();
  const busy = !!data?.scanners.some((r) => r.database?.checking || r.database?.updating);
  // While a database is checked or downloads, ask how it is going every few seconds; otherwise once a minute, so a
  // check that ran on its own shows.
  useEffect(() => {
    const timer = setInterval(() => void reload(), busy ? 3000 : 60_000);
    return () => clearInterval(timer);
  }, [busy, reload]);

  const update = async (r: ScannerRow) => {
    try {
      setData(await api<ScannersResponse>(`/api/scanners/${r.key}/database`, { method: "POST", body: {} }));
    } catch (e) {
      toasts.add({ title: `Couldn't update ${r.name}'s database`, description: (e as Error).message, variant: "error" });
    }
  };

  return (
    <div id="scanners" className="flex scroll-mt-6 flex-col gap-6">
      <Card
        title="Scanners"
        description="The tools Keelson runs for dependencies, workflows, container images and Sonar. Every 15 minutes Keelson asks whether Anchore or Aqua has published a newer Grype or Trivy database, and downloads it as soon as it is out. The next scans match against it."
      >
        {error ? (
          <p className="text-sm text-kumo-danger">Couldn't read the scanners: {error.message}</p>
        ) : !data ? (
          <p className="text-sm text-kumo-subtle">Reading the scanners…</p>
        ) : (
          <SettingRows>
            {data.scanners.map((r) => (
              <SettingRow
                key={r.key}
                end
                title={r.name}
                description={
                  <span className="flex flex-col gap-1">
                    <span>{r.purpose}</span>
                    {r.installed ? (
                      r.database && <DatabaseLine r={r} />
                    ) : (
                      <span>
                        Needs {toolNeed(r.key, data.install)}.{" "}
                        {data.install === "source" && (
                          <Link href={SCANNER_TOOLS[r.key].installUrl} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1">
                            How to install {r.name} <ArrowSquareOutIcon />
                          </Link>
                        )}
                      </span>
                    )}
                  </span>
                }
              >
                <div className="flex items-center gap-3">
                  <span className={r.installed ? "text-sm tabular-nums text-kumo-default" : "text-sm text-kumo-subtle"}>
                    {r.installed ? (r.version ?? "Installed") : "Not installed"}
                  </span>
                  {editable && r.installed && r.database && (
                    <Tooltip
                      content={r.database.builtAt ? "Checks for a newer database now, and downloads it if there is one" : "Downloads the database now"}
                      render={
                        <Button size="sm" variant="secondary" loading={r.database.checking || r.database.updating} onClick={() => update(r)}>
                          {r.database.updating ? "Updating" : r.database.checking ? "Checking" : "Update now"}
                        </Button>
                      }
                    />
                  )}
                </div>
              </SettingRow>
            ))}
          </SettingRows>
        )}
      </Card>
      {data && <ExploitationCard rows={data.exploitation} />}
    </div>
  );
}

/**
 * The public files that say which vulnerabilities are exploited or likely to be: CISA's list, FIRST's EPSS scores and
 * the two exploit collections, each with where it is from, how much it holds and when it was read.
 */
function ExploitationCard({ rows }: { rows: ExploitFileRow[] }) {
  return (
    <Card
      title="Exploitation data"
      description="What tells Keelson that a vulnerability in an image or on a server is being exploited, or is likely to be. Each is one public file, read from its own project once a day with no credential and nothing about you, asked every 15 minutes whether it changed, and applied again on every scan. A file that can't be read, or that isn't whole, keeps its last good copy. They order vulnerabilities and are shown beside them; none changes a finding's severity. An attack path's rating counts a public exploit for a vulnerability a scan confirmed, and never a score."
    >
      <SettingRows>
        {rows.map((r) => (
          <SettingRow
            key={r.key}
            end
            title={r.name}
            description={
              <span className="flex flex-col gap-1">
                <span>
                  {r.what}. From{" "}
                  <Link href={r.link} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1">
                    {r.from} <ArrowSquareOutIcon />
                  </Link>
                </span>
                {r.off ? (
                  <span>Turned off for this Keelson (KEELSON_EXPLOIT_DATA=off).</span>
                ) : (
                  <>
                    <span>
                      {r.readAt
                        ? `Read ${ago(r.readAt)}${r.published ? `; scores for ${r.published.slice(0, 10)}` : ""}.`
                        : "Not read yet: the first scan of images or servers reads it."}
                    </span>
                    {r.error && (
                      <span className="text-kumo-danger">
                        The last read failed: {r.error}. {r.count != null ? "The last good copy stays in use, and " : ""}Keelson tries again within the hour.
                      </span>
                    )}
                  </>
                )}
              </span>
            }
          >
            <span className={r.count != null ? "text-sm tabular-nums text-kumo-default" : "text-sm text-kumo-subtle"}>
              {r.off ? "Off" : r.count != null ? plural(r.count, "CVE") : "No copy"}
            </span>
          </SettingRow>
        ))}
      </SettingRows>
    </Card>
  );
}

/** When a scanner's database was built, where it comes from, and what the last check for a newer one found. */
function DatabaseLine({ r }: { r: ScannerRow }) {
  const d = r.database!;
  return (
    <>
      <span>
        {d.builtAt ? `Database built ${ago(d.builtAt)}` : "No database yet: the first scan that needs it downloads it"}. It comes from {d.from}, {d.size}.
      </span>
      {d.updating ? (
        <span>Downloading the newer database{d.published ? `, published ${ago(d.published)}` : ""}.</span>
      ) : d.checking ? (
        <span>Checking whether a newer one is out.</span>
      ) : d.error ? (
        <span className="text-kumo-danger">{d.error}</span>
      ) : d.checkedAt && d.builtAt ? (
        <span>
          {d.newer && d.published ? `A newer one was published ${ago(d.published)}.` : "It is the newest."} Checked {ago(d.checkedAt)}; Keelson checks every 15
          minutes.
        </span>
      ) : (
        <span>Keelson checks for a newer one every 15 minutes{d.builtAt ? "" : " once a scan has downloaded it"}.</span>
      )}
    </>
  );
}

// ── SQL data ────────────────────────────────────────────────────────────────────

const STATE_TEXT: Record<DataStatus["state"], string> = {
  building: "Building its SQL data. Queries wait until it is done.",
  rebuilding: "Rebuilding. Queries keep working on the data from before.",
  updating: "Ready. Some accounts' latest scans are on their way in.",
  ready: "Ready.",
  failed: "Failed. Queries and dashboards can't run until it is fixed.",
  off: "Off.",
  stopping: "Stopping.",
};
const WRITER_TEXT: Record<"running" | "restarting" | "stopped", string> = { running: "Running", restarting: "Restarting", stopped: "Stopped" };
const KILLED_TEXT: Record<string, string> = {
  timeout: "took too long",
  memory: "used too much memory",
  disk: "wrote too much to disk",
  cancel: "were stopped by the person who ran them",
  crash: "crashed",
  pressure: "were stopped to keep the machine responsive",
};
const ms = (n: number | null) => (n == null ? "—" : `${Math.round(n).toLocaleString()} ms`);
/** How long since a time, without "ago": "under a minute", "12 min", "3 h", "2 d". */
const waited = (iso: string) => {
  const since = ago(iso);
  return since === "just now" ? "under a minute" : since.replace(/ ago$/, "");
};
/** How long something took, in the largest unit that reads well: "850 ms", "42 s", "3 min 20 s". */
const took = (n: number) =>
  n < 1000 ? ms(n) : n < 60_000 ? `${Math.round(n / 1000)} s` : `${Math.floor(n / 60_000)} min ${Math.round((n % 60_000) / 1000)} s`;

/**
 * Admins only: where Keelson keeps its SQL data and how it is doing, from GET /api/data/status. A rebuild keeps
 * queries working on the current data; on PostgreSQL, whether its query roles are hardened, with the script that does
 * it while they aren't.
 */
function SqlDataCard() {
  const status = useScopedApi<DataStatus>("/api/data/status");
  const toasts = useKumoToastManager();
  const toast = useRef(toasts);
  toast.current = toasts;
  const [confirming, setConfirming] = useState(false);
  // What was asked for, and what the status said when it was asked: it shows as running until the status moves on.
  const [asked, setAsked] = useState<{ what: "rebuild" | "check"; before: string | null } | null>(null);
  const d = status.data;
  const a = d?.admin;
  const size = d && a ? storeSizeText(d.backend, a) : null;
  const progress = a?.progress ?? d?.progress ?? null;
  const { reload } = status;
  // While something moves (a build, a restart, something asked for), ask every 5 s; otherwise every minute.
  const moving = !!d && (d.state === "building" || d.state === "rebuilding" || a?.writer.state === "restarting" || asked != null);
  useEffect(() => {
    const timer = setInterval(() => void reload(), moving ? 5000 : 60_000);
    return () => clearInterval(timer);
  }, [moving, reload]);
  const checkedAt = a?.postgres?.checkedAt ?? null;
  const builtAt = d?.builtAt ?? null;
  const state = d?.state;
  useEffect(() => {
    if (asked?.what === "check" && checkedAt !== asked.before) setAsked(null);
    if (asked?.what === "rebuild" && (state === "rebuilding" || state === "building" || state === "failed" || builtAt !== asked.before)) setAsked(null);
  }, [asked, checkedAt, builtAt, state]);
  useEffect(() => {
    if (!asked) return;
    const timer = setTimeout(() => setAsked(null), 60_000);
    return () => clearTimeout(timer);
  }, [asked]);

  const post = async (what: "rebuild" | "check") => {
    const before = what === "check" ? checkedAt : builtAt;
    try {
      await api(`/api/data/${what}`, { method: "POST", body: {} });
      setAsked({ what, before });
      toast.current.add({ title: what === "rebuild" ? "Keelson is rebuilding its SQL data" : "Keelson is checking PostgreSQL again", variant: "success" });
      void reload();
    } catch (e) {
      toast.current.add({
        title: what === "rebuild" ? "Couldn't start the rebuild" : "Couldn't check again",
        description: (e as Error).message,
        variant: "error",
      });
    }
  };
  const copyScript = async (sql: string) => {
    try {
      await copyText(sql);
      toast.current.add({ title: "Copied the script", variant: "success" });
    } catch (e) {
      toast.current.add({ title: "Couldn't copy", description: (e as Error).message, variant: "error" });
    }
  };

  return (
    <div id="sql-data" className="scroll-mt-6">
      <Card
        title="SQL data"
        description="The copy of Keelson's data that the SQL page and dashboards read. Keelson keeps it up to date as scans finish; queries only read it."
        actions={
          d && d.backend !== "off" ? (
            <Button size="sm" variant="secondary" loading={asked?.what === "rebuild"} onClick={() => setConfirming(true)}>
              Rebuild now
            </Button>
          ) : undefined
        }
      >
        {status.error ? (
          <p className="text-sm text-kumo-danger">Couldn't read the SQL data's status: {status.error.message}</p>
        ) : !d ? (
          <p className="text-sm text-kumo-subtle">Reading the SQL data's status…</p>
        ) : d.backend === "off" ? (
          <p className="m-0 text-sm text-kumo-default">SQL and dashboards are turned off (KEELSON_DATA_BACKEND=off).</p>
        ) : (
          <div className="flex flex-col gap-4">
            {a?.message && <Banner variant="error" icon={<WarningIcon weight="fill" />} title="The SQL data failed" description={a.message} />}
            {a && a.warnings.length > 0 && (
              <Banner
                variant="alert"
                icon={<WarningIcon weight="fill" />}
                title={a.warnings.length === 1 ? a.warnings[0] : `${a.warnings.length} things to look at`}
                description={
                  a.warnings.length > 1 ? (
                    <ul className="m-0 list-disc pl-5">
                      {a.warnings.map((w) => (
                        <li key={w}>{w}</li>
                      ))}
                    </ul>
                  ) : undefined
                }
              />
            )}
            <SettingRows>
              <SettingRow title="Where it is" description={a?.target}>
                <span className="text-sm text-kumo-default">
                  {d.backend === "postgres" ? "PostgreSQL" : "SQLite"}: {STATE_TEXT[d.state]}
                </span>
              </SettingRow>
              <SettingRow
                title="Last update"
                description={
                  [
                    d.generation != null ? `Generation ${d.generation}` : null,
                    d.builtAt ? `built ${ago(d.builtAt)}` : null,
                    a?.lastBuild ? `the last full build took ${took(a.lastBuild.ms)} for ${a.lastBuild.rows.toLocaleString()} rows` : null,
                  ]
                    .filter(Boolean)
                    .join(", ") || undefined
                }
              >
                <span className="text-sm text-kumo-default">{d.updatedAt ? ago(d.updatedAt) : "Nothing yet"}</span>
              </SettingRow>
              {(progress || (a && a.pending > 0)) && (
                <SettingRow title="Work in progress">
                  <span className="text-sm text-kumo-default">
                    {[
                      progress && `Building: ${progress.done.toLocaleString()} of ${progress.total.toLocaleString()} accounts`,
                      a && a.pending > 0 && `${a.pending.toLocaleString()} changes waiting`,
                    ]
                      .filter(Boolean)
                      .join(". ")}
                  </span>
                </SettingRow>
              )}
              {size && (
                <SettingRow title="Size" description={size.description}>
                  <span className="text-sm text-kumo-default">{size.value}</span>
                </SettingRow>
              )}
              {a && (
                <SettingRow
                  title="Writer"
                  description={
                    [
                      a.writer.restarts ? `Restarted ${a.writer.restarts.toLocaleString()} ${a.writer.restarts === 1 ? "time" : "times"}` : "Never restarted",
                      a.writer.lastExit ? `last stopped: ${a.writer.lastExit}` : null,
                      a.writer.pausedUntil ? `updates paused until ${new Date(a.writer.pausedUntil).toLocaleTimeString()}` : null,
                    ]
                      .filter(Boolean)
                      .join("; ") || undefined
                  }
                >
                  <span className="text-sm text-kumo-default">
                    {WRITER_TEXT[a.writer.state]}
                    {a.writer.rssBytes != null ? `, using ${formatBytes(a.writer.rssBytes)}` : ""}
                    {a.writer.heapUsedBytes != null ? ` (${formatBytes(a.writer.heapUsedBytes)} of ${formatBytes(a.writer.heapLimitBytes)} heap)` : ""}
                  </span>
                </SettingRow>
              )}
              {a && (
                <SettingRow
                  title="Accounts behind"
                  description={
                    a.behind.oldestSince
                      ? `Their latest scans aren't in the SQL data yet. The oldest has waited ${waited(a.behind.oldestSince)}.`
                      : "Every account's latest scan is in the SQL data."
                  }
                >
                  <span className="text-sm text-kumo-default">{a.behind.accounts.toLocaleString()}</span>
                </SettingRow>
              )}
              {a && a.skipped.length > 0 && (
                <SettingRow title="Skipped" description="What the writer stopped on twice and now leaves out, until the account's next scan or a restart.">
                  <ul className="m-0 flex list-none flex-col gap-1 p-0 text-sm text-kumo-default">
                    {a.skipped.map((x) => (
                      <li key={`${x.account}:${x.reason}`}>
                        {x.account}: <span className="text-kumo-subtle">{x.reason}</span>
                      </li>
                    ))}
                  </ul>
                </SettingRow>
              )}
              {a && (
                <SettingRow
                  title="Queries, last 15 minutes"
                  description={
                    Object.entries(a.pool.killed)
                      .filter(([, n]) => n > 0)
                      .map(([k, n]) => `${n.toLocaleString()} ${KILLED_TEXT[k] ?? k}`)
                      .join(", ") || "None was stopped."
                  }
                >
                  <span className="text-sm text-kumo-default">
                    {a.pool.served.toLocaleString()} served (p50 {ms(a.pool.p50Ms)}, p95 {ms(a.pool.p95Ms)}), {a.pool.refused.toLocaleString()} refused,{" "}
                    {a.pool.running.toLocaleString()} running, {a.pool.waiting.toLocaleString()} waiting
                  </span>
                </SettingRow>
              )}
              {a?.postgres && (
                <SettingRow
                  title="Hardened"
                  description={
                    <span className="flex flex-col gap-1">
                      <span>
                        PostgreSQL {a.postgres.serverVersion}, {a.postgres.connections.toLocaleString()} connections ({a.postgres.busy.toLocaleString()} busy)
                        {a.postgres.checkedAt ? `. Checked ${ago(a.postgres.checkedAt)}` : ""}.
                      </span>
                      <Link href={POSTGRES_DOCS} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1">
                        Running Keelson's SQL data on PostgreSQL <ArrowSquareOutIcon />
                      </Link>
                    </span>
                  }
                >
                  <div className="flex items-center gap-3">
                    <span className={a.postgres.hardened === false ? "text-sm text-kumo-danger" : "text-sm text-kumo-default"}>
                      {a.postgres.hardened == null ? "Not checked yet" : a.postgres.hardened ? "Yes" : "No"}
                    </span>
                    <Button size="sm" variant="secondary" loading={asked?.what === "check"} onClick={() => void post("check")}>
                      Check again
                    </Button>
                  </div>
                </SettingRow>
              )}
            </SettingRows>
            {a?.postgres && (a.postgres.hardened === false || (a.postgres.hardened === true && a.postgres.hardeningSql)) && (
              <div className="flex flex-col gap-3 rounded-lg border border-kumo-hairline p-4">
                <p className="m-0 text-sm text-kumo-default">
                  {a.postgres.hardened === false
                    ? "Until it is hardened, people limited to some entities can't use SQL."
                    : "Some of Keelson's PostgreSQL roles are missing the settings the hardening script gives them."}
                </p>
                {a.postgres.leaks.length > 0 && (
                  <div className="text-sm text-kumo-default">
                    What Keelson's query roles could read:
                    <ul className="m-0 mt-1 list-disc pl-5 text-kumo-subtle">
                      {a.postgres.leaks.map((l) => (
                        <li key={l}>{l}</li>
                      ))}
                    </ul>
                  </div>
                )}
                {a.postgres.hardeningSql && (
                  <div className="flex flex-col gap-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-sm text-kumo-default">Run this as a superuser, then Check again:</span>
                      <Button size="sm" variant="secondary" icon={<CopyIcon />} onClick={() => void copyScript(a.postgres!.hardeningSql!)}>
                        Copy
                      </Button>
                    </div>
                    <pre className="m-0 max-h-64 overflow-auto rounded-md bg-kumo-tint p-3 font-mono text-xs leading-5 whitespace-pre text-kumo-default">
                      {a.postgres.hardeningSql}
                    </pre>
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </Card>
      {confirming && (
        <Dialog.Root open onOpenChange={(o) => !o && setConfirming(false)}>
          <Dialog size="base" className="p-6">
            <DialogHeader
              title="Rebuild the SQL data?"
              description="Keelson builds its SQL data again from scratch. Queries and dashboards keep working on the current data while it runs, and switch to the new data when it is done."
            />
            <div className="mt-6 flex justify-end gap-2">
              <Dialog.Close
                render={(p) => (
                  <Button {...p} variant="secondary">
                    Cancel
                  </Button>
                )}
              />
              <Button
                variant="primary"
                onClick={() => {
                  setConfirming(false);
                  void post("rebuild");
                }}
              >
                Rebuild
              </Button>
            </div>
          </Dialog>
        </Dialog.Root>
      )}
    </div>
  );
}
