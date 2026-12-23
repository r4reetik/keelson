// The projectors of the accounts and scans, findings and triage, and reference tables
// (src/data/project/core.ts, findings.ts and reference.ts) on the scanned mock: each
// writes exactly its tables' columns, its rows are what the pages answer for the same data
// (the Findings page, the Overview, Checks, Compliance, Known addresses, Accounts and
// Settings), a list a scan didn't keep gives no rows and `unknown` rather than an empty
// table, the NULLs mean what the catalog says, and no entity's known addresses
// label another entity's findings. Also targetsOf (src/server/locate.ts), which
// finding_targets is made from. Every value is the mock's, which is fictional.

import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { scannedMock } from "./helpers/mock-repo.ts";
import { Scanner } from "../src/scanner.ts";
import { createApp } from "../src/server/app.ts";
import { Auth } from "../src/server/security.ts";
import { locate, targetsOf, type EntityScan } from "../src/server/locate.ts";
import { TABLE_BY_NAME, TABLES } from "../src/shared/data/catalog.ts";
import type { TableDef } from "../src/shared/data/types.ts";
import { parseCidr } from "../src/shared/cidr.ts";
import { checksOf, FRAMEWORKS } from "../src/compliance/index.ts";
import { FRAMEWORK_IDS } from "../src/shared/compliance.ts";
import { CATEGORIES, CHECKS, SC_CLASSES } from "../src/providers/catalog.ts";
import { FOOTHOLD_CHECKS } from "../src/shared/attack.ts";
import { PROVIDER_INFO, PROVIDERS, type ProviderId } from "../src/shared/providers.ts";
import { displayName } from "../src/shared/scope.ts";
import { isoDate } from "../src/shared/time.ts";
import { projectors as coreSet, timestamp } from "../src/data/project/core.ts";
import { imageKey, projectors as findingsSet } from "../src/data/project/findings.ts";
import { projectors as referenceSet } from "../src/data/project/reference.ts";
import type { AccountInput, AccountProjector, EntityInput, Row, TableOutput } from "../src/data/project/types.ts";
import type { Account, DoneScan, Repo } from "../src/store/repo.ts";
import type { Coverage, Finding } from "../src/shared/api.ts";
import { OTHER_LTD_MARKERS } from "../dev/mock/seed.ts";
import { MOCK_KNOWN } from "../dev/mock/addresses.ts";
import { MOCK_ACCOUNT, MOCK_ACCOUNT_2 } from "../dev/mock/cloudflare.ts";
import { MOCK_AWS_ACCOUNT } from "../dev/mock/aws.ts";

type Mock = Awaited<ReturnType<typeof scannedMock>>;
type Table = { rows: Row[]; status?: TableOutput["status"] };

const ACCOUNT_PROJECTORS: AccountProjector[] = [...(coreSet.account ?? []), ...(findingsSet.account ?? []), ...(referenceSet.account ?? [])];
const ENTITY_PROJECTORS = [...(coreSet.entity ?? []), ...(findingsSet.entity ?? []), ...(referenceSet.entity ?? [])];
const GLOBAL_PROJECTORS = [...(coreSet.global ?? []), ...(findingsSet.global ?? []), ...(referenceSet.global ?? [])];

/** The tables of these groups the writer keeps itself: no projector writes them. */
const WRITER_TABLES = new Set(["scans", "scan_categories", "table_status", "resolved_findings", "triage_events"]);

const NOT_SCANNED = { state: "unknown", reason: "Not scanned yet" };
const NOT_KEPT = { state: "unknown", reason: "Scanned before Keelson kept this" };

const def = (name: string): TableDef => {
  const t = TABLE_BY_NAME.get(name);
  assert.ok(t, `${name} is in the catalog`);
  return t;
};

const applies = (table: string, provider: ProviderId) => {
  const p = def(table).platforms;
  return p === "all" || p.includes(provider);
};

/** The page APIs over a scanned mock's store, with sign-in off (everyone an admin who sees every entity). */
function pages(m: Mock) {
  const scanner = new Scanner(m.repo, m.vault, () => {});
  const auth = new Auth({ insecureNoAuth: true, loopback: true, trustProxy: false, allowedHosts: [] }, m.repo.users);
  const app = createApp({ repo: m.repo, scanner, auth, vault: m.vault, webDir: null, version: "test" });
  const get = async (path: string): Promise<any> => {
    const r = await app.request(path, { headers: { host: "127.0.0.1:4317" } });
    assert.equal(r.status, 200, `${path} answers`);
    return r.json();
  };
  return { get, close: () => scanner.close() };
}

/** What the writer gives an account's projectors, with the clock's day. */
function accountInput(repo: Repo, account: Account, o: { scan?: DoneScan | null; today?: string } = {}): AccountInput {
  const settings = repo.settings.get();
  const scan = o.scan === undefined ? repo.scans.latest(account.id) : o.scan;
  const prev = scan ? repo.scans.previous(account.id, scan.id) : null;
  return {
    repo,
    account,
    entity: repo.entities.get(account.entityId)!,
    entityAccounts: repo.accounts.list().filter((a) => a.entityId === account.entityId),
    scan,
    findings: scan ? repo.findings.forScan(scan.id, settings.slaDays) : [],
    previous: prev ? new Set(repo.scans.fingerprints(prev.id).map((f) => f.fingerprint)) : null,
    previousUse: new Map(),
    book: repo.addresses.book(account.entityId),
    settings,
    today: o.today ?? isoDate(),
    now: Date.now(),
  };
}

function collect(outputs: Iterable<TableOutput>, into = new Map<string, Table>()): Map<string, Table> {
  for (const o of outputs) {
    assert.ok(!into.has(o.table), `${o.table} is given once`);
    into.set(o.table, { rows: [...o.rows], ...(o.status ? { status: o.status } : {}) });
  }
  return into;
}

/** Every table of the account's projectors that applies to its platform. */
function accountTables(input: AccountInput): Map<string, Table> {
  const out = new Map<string, Table>();
  for (const p of ACCOUNT_PROJECTORS) if (p.tables.every((t) => applies(t, input.account.provider))) collect(p.project(input), out);
  return out;
}

function globalTables(repo: Repo): Map<string, Table> {
  const input = { repo, settings: repo.settings.get(), overrides: repo.settings.overrides(), today: isoDate() };
  const out = new Map<string, Table>();
  for (const p of GLOBAL_PROJECTORS) collect(p.project(input), out);
  return out;
}

function entityInput(repo: Repo, entityId: number, skip: string[] = []): EntityInput {
  const accounts = repo.accounts.list().filter((a) => a.entityId === entityId);
  const scans = new Map<string, DoneScan>();
  for (const a of accounts) {
    const scan = skip.includes(a.id) ? null : repo.scans.latest(a.id);
    if (scan) scans.set(a.id, scan);
  }
  return {
    repo,
    entity: repo.entities.get(entityId)!,
    accounts,
    scans,
    book: repo.addresses.book(entityId),
    settings: repo.settings.get(),
    today: isoDate(),
    now: Date.now(),
  };
}

const rowsOf = (tables: Map<string, Table>, name: string): Row[] => {
  const t = tables.get(name);
  assert.ok(t, `${name} is given`);
  return t.rows;
};

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const DAY = /^\d{4}-\d{2}-\d{2}$/;

/** Each row has exactly the table's own columns (and `extra`), of their logical types, NULL only where allowed, unique by key. */
function checkRows(name: string, rows: readonly Row[], extra: readonly string[] = []): void {
  const t = def(name);
  const expected = [...extra, ...t.columns.map((c) => c.name)].sort();
  const keys = new Set<string>();
  for (const row of rows) {
    assert.deepEqual(Object.keys(row).sort(), expected, `${name}: its columns`);
    for (const c of t.columns) {
      const v = row[c.name];
      const at = `${name}.${c.name}`;
      if (v === null) {
        assert.ok(c.nullable, `${at} is never NULL`);
        continue;
      }
      if (c.type === "text") assert.equal(typeof v, "string", at);
      else if (c.type === "integer") assert.ok(Number.isInteger(v), `${at} is an integer: ${String(v)}`);
      else if (c.type === "real") assert.ok(typeof v === "number" && Number.isFinite(v), at);
      else if (c.type === "boolean") assert.equal(typeof v, "boolean", at);
      else if (c.type === "timestamp") assert.match(String(v), ISO, at);
      else if (c.type === "date") assert.match(String(v), DAY, at);
      else if (c.type === "json") assert.equal(typeof v, "object", at);
      else if (c.type === "cidr") assert.equal(parseCidr(String(v))?.text, v, `${at} is canonical`);
      if (c.values) assert.ok(c.values.includes(String(v)), `${at}: ${String(v)} is one of its values`);
    }
    const key = (t.scope === "entity" ? ["entity_id", ...t.key] : t.key).map((k) => JSON.stringify(row[k])).join("|");
    if (t.key.length || t.scope === "entity") {
      assert.ok(!keys.has(key), `${name}: key ${key} is unique`);
      keys.add(key);
    }
  }
}

let full: Mock;
let two: Mock;
let fullPages: ReturnType<typeof pages>;
let twoPages: ReturnType<typeof pages>;

before(async () => {
  full = await scannedMock({ entities: "full" });
  two = await scannedMock({ entities: "two" });
  fullPages = pages(full);
  twoPages = pages(two);
});

after(() => {
  fullPages?.close();
  twoPages?.close();
  full?.cleanup();
  two?.cleanup();
});

describe("what each projector writes", () => {
  test("every table of the three groups but the writer's own has one projector, with exactly its columns", () => {
    const owners = new Map<string, string>();
    const own = (table: string, who: string) => {
      assert.ok(!owners.has(table), `${table} is written by ${owners.get(table)} and ${who}`);
      owners.set(table, who);
    };
    for (const p of ACCOUNT_PROJECTORS) {
      for (const t of p.tables) {
        own(t, "an account projector");
        assert.equal(def(t).scope, "account", `${t} is an account table`);
        assert.equal(def(t).group, p.group, `${t} is in its projector's group`);
        assert.ok(!def(t).entityPass, `${t} isn't the entity pass's`);
      }
      // A projector's tables apply to the same platforms, so the writer runs it whole or not at all.
      for (const provider of PROVIDERS) assert.equal(new Set(p.tables.map((t) => applies(t, provider))).size, 1, `${p.tables.join(", ")} on ${provider}`);
    }
    for (const p of ENTITY_PROJECTORS) {
      for (const t of p.tables) {
        own(t, "an entity projector");
        assert.ok(def(t).entityPass, `${t} is the entity pass's`);
      }
    }
    for (const p of GLOBAL_PROJECTORS) {
      for (const t of p.tables) {
        own(t, "a global projector");
        assert.notEqual(def(t).scope, "account", `${t} isn't an account table`);
      }
    }
    const expected = TABLES.filter((t) => ["core", "findings", "reference"].includes(t.group) && !WRITER_TABLES.has(t.name)).map((t) => t.name);
    assert.deepEqual([...owners.keys()].sort(), expected.sort());
  });

  test("on the full mock every row has its table's columns and types, and every table is given", () => {
    const { repo } = full;
    for (const a of repo.accounts.list()) {
      const tables = accountTables(accountInput(repo, a));
      const wanted = ACCOUNT_PROJECTORS.flatMap((p) => p.tables).filter((t) => applies(t, a.provider));
      assert.deepEqual([...tables.keys()].sort(), wanted.sort(), `${a.provider}: its tables`);
      for (const [name, t] of tables) checkRows(name, t.rows);
    }
    for (const e of repo.entities.list()) {
      const input = entityInput(repo, e.id);
      for (const p of ENTITY_PROJECTORS) {
        const seen = new Set<string>();
        for (const o of p.project(input)) {
          assert.ok(
            input.accounts.some((a) => a.id === o.accountId),
            "an entity pass writes only its entity's accounts",
          );
          seen.add(`${o.accountId}|${o.table}`);
          checkRows(o.table, [...o.rows]);
        }
        const applying = input.accounts.filter((a) => p.tables.every((t) => applies(t, a.provider)));
        assert.equal(seen.size, applying.length * p.tables.length, "every account of the entity its tables are for gets each table once");
      }
    }
    const globals = globalTables(repo);
    assert.deepEqual([...globals.keys()].sort(), GLOBAL_PROJECTORS.flatMap((p) => p.tables).sort());
    for (const [name, t] of globals) checkRows(name, t.rows, def(name).scope === "entity" ? ["entity_id"] : []);
  });
});

describe("rows the pages answer", () => {
  test("findings are what the Findings page shows, with is_new as its new since the last scan", async () => {
    const { repo } = full;
    let triaged = 0;
    let labelled = 0;
    let fresh = 0;
    for (const a of repo.accounts.list()) {
      const input = accountInput(repo, a);
      const tables = accountTables(input);
      const rows = new Map(rowsOf(tables, "findings").map((r) => [r.fingerprint as string, r]));
      const page = await fullPages.get(`/api/findings?scope=a:${a.id}`);
      const added = new Set<string>(page.newFingerprints);
      assert.equal(rows.size, page.findings.length, `${a.provider}: as many findings as the page`);
      for (const f of page.findings as Finding[]) {
        const row = rows.get(f.fingerprint);
        assert.ok(row, `${f.checkId} on ${a.provider} has a row`);
        assert.equal(row.scan_id, input.scan!.id);
        const t = f.triage;
        assert.deepEqual(
          Object.fromEntries(Object.entries(row).filter(([k]) => !["scan_id", "last_seen", "reopen_count", "reopened_at"].includes(k))),
          {
            fingerprint: f.fingerprint,
            check_id: f.checkId,
            reported_by: f.source,
            severity: f.severity,
            category: f.category,
            location: f.zone,
            resource: f.resource,
            title: f.title,
            detail: f.detail,
            link: f.link,
            confidence: f.confidence,
            evidence: f.evidence,
            first_seen: timestamp(f.firstSeen),
            reopened: f.reopened,
            is_new: added.has(f.fingerprint),
            triage_status: t?.status ?? null,
            status: f.status,
            settled: f.settled,
            is_open: !f.settled,
            owner: t?.owner ?? null,
            note: t?.note ?? null,
            due_date: t?.dueDate ?? null,
            accept_until: t?.acceptUntil ?? null,
            triaged_at: t ? timestamp(t.updatedAt) : null,
            triaged_by: t?.updatedBy ?? null,
            due: f.due,
            overdue: f.overdue,
            lets_in: f.admits?.labels ?? null,
          },
          `${f.checkId} ${f.resource}`,
        );
        // Its ranges are the page's "Who it lets in", range by range.
        const ranges = rowsOf(tables, "finding_ranges").filter((r) => r.fingerprint === f.fingerprint);
        assert.deepEqual(
          ranges.map((r) => ({ range: r.cidr, labels: r.labels, whole: r.whole })),
          (f.admits?.ranges ?? []).map(({ range, labels, whole }) => ({ range, labels, whole })),
        );
        if (t) triaged++;
        if (f.admits) labelled++;
        if (row.is_new) fresh++;
      }
    }
    // The mock covers what's compared: triage (Mock Co's past), labelled ranges and findings new since the scan before.
    assert.ok(triaged >= 5 && labelled > 10 && fresh > 0, `triaged ${triaged}, labelled ${labelled}, new ${fresh}`);
  });

  test("triage is read for the writer's day: an accepted risk that lapsed is open, and what passed its due date is overdue", () => {
    const { repo } = full;
    const a = repo.accounts.get(MOCK_ACCOUNT)!;
    const today = isoDate();
    const later = isoDate(Date.now() + 400 * 86_400_000);
    const now = new Map(rowsOf(accountTables(accountInput(repo, a, { today })), "findings").map((r) => [r.fingerprint, r]));
    const then = new Map(rowsOf(accountTables(accountInput(repo, a, { today: later })), "findings").map((r) => [r.fingerprint, r]));
    const accepted = [...now.values()].filter((r) => r.status === "accepted");
    assert.ok(accepted.length, "Mock Co has an accepted risk that hasn't lapsed");
    for (const r of accepted) {
      const lapsed = then.get(r.fingerprint)!;
      assert.equal(lapsed.status, "open", "past its accept_until it reads as open");
      assert.equal(lapsed.settled, false);
      assert.equal(lapsed.is_open, true);
      assert.equal(lapsed.overdue, true, "and it is long past its due date");
      assert.equal(lapsed.triage_status, "accepted", "what was stored stays");
    }
    for (const r of then.values()) {
      if (!r.settled) assert.equal(r.overdue, r.due !== null && String(r.due) < later);
      assert.equal(r.due, now.get(r.fingerprint)!.due, "due doesn't depend on the day");
    }
  });

  test("scores and categories are the Overview's, with current triage", async () => {
    const { repo } = full;
    for (const a of repo.accounts.list()) {
      const input = accountInput(repo, a);
      const tables = accountTables(input);
      const [row] = rowsOf(tables, "accounts");
      const o = await fullPages.get(`/api/overview?scope=a:${a.id}`);
      const page = o.accounts[0];
      assert.equal(row.score, page.score, `${a.provider}: score`);
      assert.equal(row.display_name, page.name);
      assert.equal(row.scan_score, input.scan!.score);
      assert.equal(row.latest_scan_id, input.scan!.id);
      assert.equal(row.latest_scan_at, timestamp(input.scan!.finished_at));
      const categories = rowsOf(tables, "account_categories");
      const totals = JSON.parse(input.scan!.category_totals!);
      assert.deepEqual(categories.map((r) => r.category).sort(), Object.keys(totals).sort());
      for (const r of categories) {
        assert.equal(r.weight, totals[r.category as string].total);
        assert.equal(r.evaluated, totals[r.category as string].evaluated);
        if ((CATEGORIES as readonly string[]).includes(r.category as string)) assert.equal(r.score, page.categoryScores[r.category as string], `${r.category}`);
      }
      for (const [c, s] of Object.entries(page.categoryScores))
        if (s !== null)
          assert.ok(
            categories.some((r) => r.category === c),
            `${c} has a row`,
          );
    }
  });

  test("coverage and check stats are the latest scan's, as the Overview and Checks list them", async () => {
    const { repo } = full;
    for (const a of repo.accounts.list()) {
      const input = accountInput(repo, a);
      const tables = accountTables(input);
      const o = await fullPages.get(`/api/overview?scope=a:${a.id}`);
      const coverage = new Map(rowsOf(tables, "coverage").map((r) => [r.data_source, r]));
      assert.equal(coverage.size, new Set((o.coverage as Coverage[]).map((c) => c.key || c.label)).size);
      for (const c of o.coverage as Coverage[]) {
        const r = coverage.get(c.key || c.label);
        assert.ok(r, `${c.label} has a row`);
        assert.deepEqual(
          { label: r.label, ok: r.ok, http_status: r.http_status, message: r.message, permission: r.permission, scan_id: r.scan_id },
          { label: c.label, ok: c.ok, http_status: c.status ?? null, message: c.message || null, permission: c.permission || null, scan_id: input.scan!.id },
        );
      }
      const skipped = new Set((o.coverage as Coverage[]).flatMap((c) => (c.skippedChecks ?? []).map((id) => `${c.key || c.label}|${id}`)));
      assert.deepEqual(new Set(rowsOf(tables, "coverage_skipped_checks").map((r) => `${r.data_source}|${r.check_id}`)), skipped);

      const checks = await fullPages.get(`/api/checks?scope=a:${a.id}`);
      const stats = new Map(rowsOf(tables, "check_stats").map((r) => [r.check_id, r]));
      for (const c of checks.checks as { id: string; evaluated: number; failed: number }[]) {
        const r = stats.get(c.id);
        if (!r) assert.ok(c.evaluated === 0 && c.failed === 0, `${c.id} has stats`);
        else assert.deepEqual([r.evaluated, r.failed], [c.evaluated, c.failed], c.id);
      }
      assert.deepEqual([...stats.keys()].sort(), Object.keys(input.scan!.snap.checks ?? {}).sort());
    }
  });

  test("checks and their sources are the Checks page's, with the instance's overrides, plus Security Center classes", async () => {
    const { repo } = full;
    const [turnedOff, raised] = [CHECKS[0].id, CHECKS[1].id];
    repo.settings.setOverride(turnedOff, true, null);
    repo.settings.setOverride(raised, false, "critical");
    try {
      const tables = globalTables(repo);
      const rows = new Map(rowsOf(tables, "checks").map((r) => [r.check_id, r]));
      const page = await fullPages.get("/api/checks?scope=all");
      assert.equal(page.checks.length, CHECKS.length, "every check is in view on the full mock");
      // The Checks page doesn't say who reports a check; its definition does.
      const reportedByOf = new Map(CHECKS.map((d) => [d.id, d.reportedBy]));
      for (const [id, kind] of Object.entries(FOOTHOLD_CHECKS)) assert.equal(rows.get(id)?.way_in, kind, `${id} is a way in`);
      for (const c of page.checks) {
        const r = rows.get(c.id);
        assert.ok(r, `${c.id} has a row`);
        assert.deepEqual(
          {
            platform: r.platform,
            category: r.category,
            severity: r.severity,
            title: r.title,
            why: r.why,
            fix: r.fix,
            docs: r.docs,
            spans: r.spans,
            disabled: r.disabled,
            severity_override: r.severity_override,
            reported_by: r.reported_by,
          },
          {
            platform: c.provider,
            category: c.category,
            severity: c.severity,
            title: c.title,
            why: c.why,
            fix: c.fix,
            docs: c.docs,
            spans: c.spans,
            disabled: c.disabled,
            severity_override: c.severityOverride,
            reported_by: reportedByOf.get(c.id) ?? "custom",
          },
          c.id,
        );
        assert.equal(r.effective_severity, c.severityOverride ?? c.severity);
        const sources = rowsOf(tables, "check_sources").filter((s) => s.check_id === c.id);
        assert.deepEqual(sources.map((s) => s.data_source).sort(), [...new Set<string>(c.requires)].sort(), `${c.id} reads`);
      }
      assert.equal(rows.get(turnedOff)!.disabled, true);
      assert.equal(rows.get(raised)!.effective_severity, "critical");
      const classes = [...rows.values()].filter((r) => r.reported_by === "security_center");
      assert.deepEqual(
        classes.map((r) => r.check_id).sort(),
        Object.keys(SC_CLASSES)
          .map((c) => `SC:${c}`)
          .sort(),
      );
      for (const r of classes) {
        assert.equal(r.platform, "cloudflare");
        assert.deepEqual([r.why, r.fix, r.docs, r.way_in, r.spans], [null, null, null, null, []]);
      }
      assert.deepEqual(
        rowsOf(tables, "categories"),
        CATEGORIES.map((category, position) => ({ category, position })),
      );
    } finally {
      repo.settings.setOverride(turnedOff, false, null);
      repo.settings.setOverride(raised, false, null);
    }
  });

  test("compliance tables list each framework's controls as the Compliance page does", async () => {
    const tables = globalTables(full.repo);
    for (const id of FRAMEWORK_IDS) {
      const page = await fullPages.get(`/api/compliance?scope=all&framework=${id}`);
      assert.deepEqual(
        rowsOf(tables, "compliance_frameworks"),
        page.frameworks.map((i: { id: string; name: string; short: string; version: string; publisher: string; url: string }) => ({
          framework_id: i.id,
          name: i.name,
          short_name: i.short,
          version: i.version,
          publisher: i.publisher,
          url: i.url,
        })),
      );
      const controls = rowsOf(tables, "compliance_controls").filter((r) => r.framework_id === id);
      assert.deepEqual(
        controls.map((r) => [r.control_id, r.title, r.control_group, r.refs, r.note, r.in_scope, r.evidence, r.by_configuration]),
        page.controls.map(
          (c: { id: string; title: string; group: string; refs: string | null; note: string | null; evidence: string | null; reason: string }) => [
            c.id,
            c.title,
            c.group,
            c.refs,
            c.note,
            c.reason !== "out_of_scope",
            c.evidence,
            FRAMEWORKS[id].controls.some((d) => d.id === c.id && checksOf(d).length > 0 && (d.configuration || !d.evidence)),
          ],
        ),
        `${id}: its controls, in order`,
      );
      assert.deepEqual(
        controls.map((r) => r.position),
        controls.map((_, i) => i),
      );
      for (const c of FRAMEWORKS[id].controls) {
        const behind = rowsOf(tables, "control_checks").filter((r) => r.framework_id === id && r.control_id === c.id);
        assert.deepEqual(new Set(behind.map((r) => r.check_id)), new Set(checksOf(c)), `${id} ${c.id}: its checks`);
        for (const r of behind) assert.equal(r.topic_id === null, r.via === "check", "a topic only for a check reached through one");
      }
    }
  });

  test("known addresses and built-in ranges are the Known addresses page's", async () => {
    const tables = globalTables(full.repo);
    const page = await fullPages.get("/api/addresses");
    assert.ok(page.entries.length >= 6, "the mock names addresses for every entity and for two");
    assert.deepEqual(
      rowsOf(tables, "known_addresses"),
      [...page.entries]
        .sort((a, b) => a.id - b.id)
        .map((e) => ({
          entity_id: e.entityId,
          address_id: e.id,
          cidr: e.cidr,
          tags: e.tags,
          note: e.note,
          updated_at: timestamp(e.updatedAt),
          updated_by: e.updatedBy,
        })),
    );
    assert.deepEqual(
      rowsOf(tables, "known_address_tags").map((r) => `${r.entity_id}|${r.address_id}|${r.tag}`),
      [...page.entries].sort((a, b) => a.id - b.id).flatMap((e) => e.tags.map((tag: string) => `${e.entityId}|${e.id}|${tag}`)),
    );
    const builtIn = rowsOf(tables, "builtin_ranges");
    for (const b of page.builtIn) {
      assert.deepEqual(
        builtIn.filter((r) => r.label === b.label).map((r) => r.cidr),
        b.ranges.map((r: string) => parseCidr(r)!.text),
        b.label,
      );
    }
    assert.deepEqual([...new Set(builtIn.map((r) => r.label))], ["Internet", "Cloudflare", "Private"]);
  });

  test("entities, accounts and platforms are the Accounts page's, and alert URLs never reach a row", async () => {
    const { repo } = full;
    const other = repo.entities.list().find((e) => e.name === "Other Ltd")!;
    const url = "https://hooks.slack.example/services/T000/B000/mock-only";
    repo.entities.update(other.id, { ...other, notifications: { slackWebhookUrl: url, webhookUrl: "", minSeverity: "critical" } });
    try {
      const tables = globalTables(repo);
      const page = await fullPages.get("/api/accounts");
      const created = new Map(repo.store.all<{ id: number; created_at: string }>("SELECT id, created_at FROM entities").map((r) => [r.id, r.created_at]));
      assert.deepEqual(
        rowsOf(tables, "entities"),
        page.entities.map((e: any) => ({
          entity_id: e.id,
          name: e.name,
          include_in_all: e.includeInAll,
          position: e.position,
          created_at: timestamp(created.get(e.id)),
          alert_min_severity: e.notifications.slackConfigured || e.notifications.webhookConfigured ? e.notifications.minSeverity : null,
          slack_alerts: e.notifications.slackConfigured,
          webhook_alerts: e.notifications.webhookConfigured,
        })),
      );
      assert.equal(rowsOf(tables, "entities").find((r) => r.entity_id === other.id)!.alert_min_severity, "critical");
      assert.deepEqual(
        rowsOf(tables, "entity_domains"),
        page.entities.flatMap((e: any) => [...e.orgDomains].sort().map((d: string) => ({ entity_id: e.id, domain: d.toLowerCase() }))),
      );
      assert.ok(!JSON.stringify([...tables.values()]).includes("hooks.slack.example"), "no alert URL is stored");
      for (const e of page.entities) {
        for (const a of e.accounts) {
          const [row] = rowsOf(accountTables(accountInput(repo, repo.accounts.get(a.id)!)), "accounts");
          assert.deepEqual([row.name, row.alias, row.display_name, row.scheduled], [a.name ?? a.id, a.alias ?? null, a.display, a.scheduled], a.id);
        }
      }
      assert.deepEqual(
        rowsOf(tables, "platforms"),
        PROVIDERS.map((p) => {
          const i = PROVIDER_INFO[p];
          return {
            platform: p,
            label: i.label,
            category: i.category,
            account_word: i.account,
            location_word: i.resource,
            credential_word: i.credential,
            console_name: i.dashboard,
            self_hosted: !!i.selfHosted,
            per_entity: !!i.perEntity,
          };
        }),
      );
    } finally {
      repo.entities.update(other.id, other);
    }
  });

  test("settings and SLA days are the readable settings, with the writer's day", async () => {
    const s = await fullPages.get("/api/settings");
    const tables = globalTables(full.repo);
    assert.deepEqual(rowsOf(tables, "settings"), [
      {
        retention_days: s.retentionDays,
        schedule_enabled: s.schedule.enabled,
        schedule_time_utc: `${String(s.schedule.hourUtc).padStart(2, "0")}:${String(s.schedule.minuteUtc).padStart(2, "0")}`,
        takeover_probes: s.probes.takeover,
        update_checks: s.updates.check,
        base_url: s.baseUrl || null,
        today: isoDate(),
      },
    ]);
    assert.deepEqual(rowsOf(tables, "sla_days"), [
      { severity: "critical", days: s.slaDays.critical },
      { severity: "high", days: s.slaDays.high },
      { severity: "medium", days: s.slaDays.medium },
      { severity: "low", days: s.slaDays.low },
      { severity: "info", days: null },
    ]);
  });
});

describe("what wasn't read, and what NULL means", () => {
  test("an account without a done scan is 'Not scanned yet' in every table, with only its accounts row", () => {
    const { repo } = full;
    const a = repo.accounts.get(MOCK_AWS_ACCOUNT)!;
    const tables = accountTables(accountInput(repo, a, { scan: null }));
    for (const [name, t] of tables) {
      assert.deepEqual(t.status, NOT_SCANNED, name);
      if (name !== "accounts") assert.deepEqual(t.rows, [], `${name} has no rows, not an empty list that reads as none`);
    }
    const [row] = rowsOf(tables, "accounts");
    assert.deepEqual([row.latest_scan_id, row.latest_scan_at, row.score, row.scan_score], [null, null, null, null]);
    assert.equal(row.display_name, displayName(a));

    const input = entityInput(repo, a.entityId, [a.id]);
    const outputs = [...ENTITY_PROJECTORS.flatMap((p) => [...p.project(input)])];
    const mine = outputs.filter((o) => o.accountId === a.id);
    assert.deepEqual(
      mine.map((o) => [o.table, [...o.rows].length, o.status]),
      [
        ["finding_targets", 0, NOT_SCANNED],
        ["finding_sightings", 0, NOT_SCANNED],
        ["finding_sighting_addresses", 0, NOT_SCANNED],
      ],
    );
  });

  test("a snapshot from before Keelson kept coverage, check stats or category totals gives no rows and says so", () => {
    const { repo } = full;
    const a = repo.accounts.get(MOCK_AWS_ACCOUNT)!;
    const scan = repo.scans.latest(a.id)!;
    const old: DoneScan = { ...scan, category_totals: null, snap: { ...scan.snap, coverage: undefined, checks: undefined } };
    const tables = accountTables(accountInput(repo, a, { scan: old }));
    for (const name of ["coverage", "coverage_skipped_checks", "check_stats", "account_categories"]) {
      assert.deepEqual(tables.get(name), { rows: [], status: NOT_KEPT }, name);
    }
    const [row] = rowsOf(tables, "accounts");
    assert.equal(row.score, null, "no category totals: no score, as the Overview gives");
    assert.equal(row.scan_score, scan.score, "what the scan stored stays");
    assert.equal(tables.get("findings")!.status, undefined, "findings were read");
    assert.ok(rowsOf(tables, "findings").length > 0);
  });

  test("skipped checks leave findings partial, and a source named twice is one row", () => {
    const { repo } = full;
    const a = repo.accounts.get(MOCK_AWS_ACCOUNT)!;
    const scan = repo.scans.latest(a.id)!;
    const extra: Coverage[] = [
      { key: "madeUp", label: "Made-up source", ok: true },
      { key: "madeUp", label: "Made-up source", ok: false, status: 403, message: "Refused", permission: "mock:Read", skippedChecks: ["MOCK-001", "MOCK-002"] },
      { key: "otherMadeUp", label: "Other made-up source", ok: false, skippedChecks: ["MOCK-002"] },
    ];
    const tables = accountTables(accountInput(repo, a, { scan: { ...scan, snap: { ...scan.snap, coverage: [...(scan.snap.coverage ?? []), ...extra] } } }));
    assert.deepEqual(tables.get("findings")!.status, { state: "partial", reason: "2 checks were skipped because data couldn't be read" });
    const madeUp = rowsOf(tables, "coverage").filter((r) => r.data_source === "madeUp");
    assert.deepEqual(madeUp, [
      { scan_id: scan.id, data_source: "madeUp", label: "Made-up source", ok: false, http_status: 403, message: "Refused", permission: "mock:Read" },
    ]);
    const other = rowsOf(tables, "coverage").find((r) => r.data_source === "otherMadeUp")!;
    assert.deepEqual([other.http_status, other.message, other.permission], [null, null, null], "nothing said is NULL, not an empty text");
    assert.deepEqual(
      rowsOf(tables, "coverage_skipped_checks").filter((r) => String(r.check_id).startsWith("MOCK-")),
      [
        { data_source: "madeUp", check_id: "MOCK-001" },
        { data_source: "madeUp", check_id: "MOCK-002" },
        { data_source: "otherMadeUp", check_id: "MOCK-002" },
      ],
    );
    const one = accountTables(accountInput(repo, a, { scan: { ...scan, snap: { ...scan.snap, coverage: [extra[2]] } } }));
    assert.deepEqual(one.get("findings")!.status, { state: "partial", reason: "1 check was skipped because data couldn't be read" });
  });

  test("NULL in findings means what the catalog says", () => {
    const { repo } = full;
    let none = 0;
    for (const a of repo.accounts.list()) {
      for (const r of rowsOf(accountTables(accountInput(repo, a)), "findings")) {
        if (r.triage_status === null) {
          none++;
          assert.deepEqual([r.owner, r.note, r.due_date, r.accept_until, r.triaged_at, r.triaged_by], [null, null, null, null, null, null]);
          assert.equal(r.status, "open", "never triaged reads as open");
        }
        assert.equal(r.reopened, (r.reopen_count as number) > 0);
        if (r.reopen_count === 0) assert.equal(r.reopened_at, null);
        assert.ok(r.first_seen !== null && r.last_seen !== null, "every finding of a kept scan has history");
        // Every finding of the mock has a first-seen time and a scored severity, so it has a due date.
        assert.notEqual(r.due, null);
        assert.equal(r.is_open, !r.settled);
        const ranges = (r.evidence as { admits?: unknown } | null)?.admits;
        if (!Array.isArray(ranges) || !ranges.length) assert.equal(r.lets_in, null, "no ranges named: NULL, never an empty list");
      }
    }
    assert.ok(none > 100);
  });
});

describe("what findings name", () => {
  test("image keys are 16 hex characters of the image's stored key, and name images the snapshot lists", () => {
    const k = "img:123456789012.dkr.ecr.eu-west-1.amazonaws.com/web@sha256:0000";
    assert.equal(imageKey(k), createHash("sha256").update(k).digest("hex").slice(0, 16));
    assert.match(imageKey(k), /^[0-9a-f]{16}$/);
    const { repo } = full;
    let named = 0;
    for (const a of repo.accounts.list()) {
      const input = accountInput(repo, a);
      const tables = accountTables(input);
      if (!applies("finding_images", a.provider)) {
        assert.ok(!tables.has("finding_images"), `${a.provider} has no images`);
        continue;
      }
      const listed = new Set((input.scan!.snap.images?.images ?? []).map((i) => imageKey(i.key)));
      const rows = rowsOf(tables, "finding_images");
      for (const f of input.findings) {
        const images = (f.evidence?.image as { images?: { key: string }[] } | undefined)?.images ?? [];
        assert.deepEqual(
          rows.filter((r) => r.fingerprint === f.fingerprint).map((r) => r.image_key),
          [...new Set(images.map((i) => imageKey(i.key)))].sort(),
          `${f.checkId} ${f.resource}`,
        );
      }
      for (const r of rows) assert.ok(listed.has(r.image_key as string), "an image the snapshot lists");
      named += rows.length;
    }
    assert.ok(named > 5, `the mock's image findings name images: ${named}`);
  });

  test("finding targets are what 'In your infrastructure' follows, read in the finding's own entity", () => {
    const { repo } = full;
    let total = 0;
    for (const e of repo.entities.list()) {
      const input = entityInput(repo, e.id);
      const [projector] = ENTITY_PROJECTORS;
      const targets = new Map<string, Set<string>>();
      for (const o of projector.project(input)) {
        for (const r of o.rows) {
          const set = targets.get(r.fingerprint as string) ?? new Set();
          set.add(`${r.target_kind}|${r.value}`);
          targets.set(r.fingerprint as string, set);
          total++;
        }
      }
      // The route's list of the entity's scans.
      const scans: EntityScan[] = input.accounts.flatMap((a) => {
        const scan = repo.scans.latest(a.id);
        return scan ? [{ provider: a.provider, accountId: a.id, account: displayName(a), snap: scan.snap }] : [];
      });
      for (const a of input.accounts) {
        const scan = input.scans.get(a.id);
        if (!scan) continue;
        for (const f of repo.findings.forScan(scan.id, repo.settings.get().slaDays)) {
          const mine = targets.get(f.fingerprint) ?? new Set<string>();
          const located = locate(
            { accountId: a.id, zone: f.zone, title: f.title, checkId: f.checkId, resource: f.resource, detail: f.detail, evidence: f.evidence },
            scans,
            repo.addresses.book(e.id),
          );
          for (const item of located.items) assert.ok(mine.has(`${item.kind === "address" ? "ip" : "hostname"}|${item.value}`), `${f.checkId}: ${item.value}`);
          const text = [f.resource, f.detail, JSON.stringify(f.evidence ?? {})].join(" ").toLowerCase();
          for (const t of mine) assert.ok(text.includes(t.split("|")[1]), `${f.checkId} names ${t}`);
        }
      }
    }
    assert.ok(total > 50, `the mock's findings name addresses and hostnames: ${total}`);
  });

  test("targetsOf leaves out the ranges a rule lets in, emails, private addresses, the zone and names no scan knows", () => {
    const dns = (host: string, target: string) => ({ host, zone: "example.com", type: "A", target, proxied: false });
    const scans: EntityScan[] = [
      { provider: "cloudflare", accountId: "cf1", account: "Example", snap: { links: { cloudflareDns: [dns("app.example.com", "203.0.113.10")] } } },
    ];
    const finding = {
      zone: "example.com",
      resource: "app.example.com",
      detail: "Reached from 203.0.113.10 and 10.0.0.5. Owner ops@api.example.com. See unknown.example.org and example.com.",
      evidence: { admits: ["198.51.100.7/32", "0.0.0.0/0"], seen: "198.51.100.8" },
    };
    assert.deepEqual(targetsOf(finding, scans), { ips: ["203.0.113.10", "198.51.100.8"], hostnames: ["app.example.com"] });
    // A new list is a new index: a name another scan of the entity now knows counts.
    const more: EntityScan[] = [
      ...scans,
      { provider: "aws", accountId: "111122223333", account: "Example AWS", snap: { links: { route53Dns: [dns("unknown.example.org", "203.0.113.11")] } } },
    ];
    assert.deepEqual(targetsOf(finding, more).hostnames, ["app.example.com", "unknown.example.org"]);
    assert.deepEqual(targetsOf(finding, scans).hostnames, ["app.example.com"], "the first list still has its own index");
  });
});

describe("entities stay apart", () => {
  test("Other Ltd's known addresses never label Mock Group's findings, and its own rows carry its marks", async () => {
    const { repo } = two;
    const group = repo.entities.list().find((e) => e.name === "Mock Group")!;
    const otherEntity = repo.entities.list().find((e) => e.name === OTHER_LTD_MARKERS.entity)!;
    const office = parseCidr(MOCK_KNOWN.otherOffice)!.text;
    let seenOffice = 0;
    for (const a of repo.accounts.list().filter((x) => x.entityId === group.id)) {
      const tables = accountTables(accountInput(repo, a));
      const text = JSON.stringify([...tables.values()]);
      for (const marker of Object.values(OTHER_LTD_MARKERS)) assert.ok(!text.includes(marker), `${a.provider}: nothing of Other Ltd (${marker})`);
      for (const r of rowsOf(tables, "finding_ranges")) {
        if (r.cidr === office) {
          seenOffice++;
          assert.deepEqual(r.labels, ["Unknown"], "Other Ltd's office reads as Unknown in Mock Group");
          assert.equal(r.whole, false);
        }
      }
      assert.equal(rowsOf(tables, "accounts")[0].alias, null, "no alias: NULL");
    }
    assert.ok(seenOffice > 0, "Mock Group's database group admits Other Ltd's office range");

    const otherAccount = repo.accounts.get(MOCK_ACCOUNT_2)!;
    const tables = accountTables(accountInput(repo, otherAccount));
    const [account] = rowsOf(tables, "accounts");
    assert.deepEqual([account.alias, account.display_name], [OTHER_LTD_MARKERS.alias, OTHER_LTD_MARKERS.alias]);
    const triaged = rowsOf(tables, "findings").filter((r) => r.triage_status !== null);
    assert.equal(triaged.length, 1);
    assert.deepEqual(
      [triaged[0].owner, triaged[0].note, triaged[0].triage_status, triaged[0].status, triaged[0].triaged_by],
      [OTHER_LTD_MARKERS.owner, OTHER_LTD_MARKERS.note, "open", "open", "admin"],
    );
    const page = await twoPages.get(`/api/findings?scope=a:${MOCK_ACCOUNT_2}`);
    assert.equal(page.findings.find((f: Finding) => f.triage)?.fingerprint, triaged[0].fingerprint);

    const entries = rowsOf(globalTables(repo), "known_addresses");
    assert.deepEqual(
      entries.filter((r) => r.entity_id === otherEntity.id).map((r) => [r.cidr, r.tags]),
      [[office, [OTHER_LTD_MARKERS.tag]]],
      "Other Ltd's entry is placed in its own entity",
    );
    assert.ok(entries.every((r) => r.entity_id === otherEntity.id || !(r.tags as string[]).includes(OTHER_LTD_MARKERS.tag)));
  });
});
