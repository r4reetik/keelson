// Projection parity: on the full mock and each backend, the SQL answer equals what
// the pages show for the same view: open findings by severity and status, the findings
// themselves, scores, the posture starter's trend, resources, repositories, dependencies
// and their vulnerabilities, images and theirs, hostnames and addresses, and triage. A page
// and a query that disagree mean one of them is wrong, whichever a user believes.
//
// One full mock app per backend, shared by every suite in SUITES: this file's own comparisons first, then one
// suite per area in test/parity/<area>.ts (helpers in test/helpers/parity.ts). A new area adds its suite there
// and one entry here.

import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { BACKENDS, type DataApp, fullMockApp, rows, scoped } from "./helpers/data.ts";
import { allPages as allPagesOf, type ParityContext, type ParitySuite, sorted, truth } from "./helpers/parity.ts";
import { exposure } from "./parity/exposure.ts";
import { network } from "./parity/network.ts";
import { reference } from "./parity/reference.ts";
import { images } from "./parity/images.ts";
import { resources } from "./parity/resources.ts";
import { findings } from "./parity/findings.ts";
import { starterOf } from "../src/shared/data/starters.ts";

/** The pages' own comparisons: findings, scores, trends, inventory, dependencies, images, the attack surface and triage. */
const pages: ParitySuite = (ctx) => {
  let app: DataApp;
  /** The views compared: every account, one entity, and one account. */
  let scopes: string[];
  before(() => {
    app = ctx.app();
    scopes = ctx.scopes();
  });

  /** Every row of a page the server pages, 200 at a time. */
  const allPages = <T>(path: string, scope: string): Promise<T[]> => allPagesOf<T>(app, path, scope);

  test("open findings by severity, and findings by status, as the Overview counts them", async () => {
    for (const scope of scopes) {
      const overview = await app.json(scoped("/api/overview", scope));
      const bySeverity = await rows(app, "SELECT severity, count(*) AS n FROM findings WHERE is_open GROUP BY severity", scope);
      const counts = Object.fromEntries(bySeverity.rows.map(([s, n]) => [s, Number(n)]));
      for (const [severity, n] of Object.entries(overview.counts as Record<string, number>)) assert.equal(counts[severity] ?? 0, n, `${scope}: ${severity}`);

      const byStatus = await rows(app, "SELECT status, count(*) AS n FROM findings GROUP BY status", scope);
      const status = Object.fromEntries(byStatus.rows.map(([s, n]) => [s, Number(n)]));
      const [extra] = (
        await rows(
          app,
          [
            "SELECT",
            "  sum(CASE WHEN is_open AND overdue THEN 1 ELSE 0 END) AS overdue,",
            "  sum(CASE WHEN is_open AND reopened THEN 1 ELSE 0 END) AS reopened,",
            "  sum(CASE WHEN is_open AND (owner IS NULL OR owner = '') AND severity IN ('critical', 'high') THEN 1 ELSE 0 END) AS unowned",
            "FROM findings",
          ].join("\n"),
          scope,
        )
      ).rows;
      assert.deepEqual(
        {
          open: status.open ?? 0,
          inProgress: status.in_progress ?? 0,
          accepted: status.accepted ?? 0,
          falsePositive: status.false_positive ?? 0,
          overdue: Number(extra[0] ?? 0),
          reopened: Number(extra[1] ?? 0),
          unowned: Number(extra[2] ?? 0),
        },
        overview.triage,
        scope,
      );
    }
  });

  test("the findings are the Findings page's, with the same severity, status and overdue", async () => {
    for (const scope of scopes) {
      const page = await app.json(scoped("/api/findings", scope));
      const expected = page.findings.map(
        (f: { accountId: string; fingerprint: string; severity: string; status: string; overdue: boolean; settled: boolean }) =>
          `${f.accountId}|${f.fingerprint}|${f.severity}|${f.status}|${f.overdue}|${!f.settled}`,
      );
      const got = (await rows(app, "SELECT account_id, fingerprint, severity, status, overdue, is_open FROM findings", scope)).rows.map(
        ([a, fp, sev, st, overdue, open]) => `${a}|${fp}|${sev}|${st}|${truth(overdue)}|${truth(open)}`,
      );
      assert.deepEqual(sorted(got), sorted(expected), scope);
    }
  });

  test("scores are the Overview's, for each account and for the view", async () => {
    for (const scope of scopes) {
      const overview = await app.json(scoped("/api/overview", scope));
      const got = new Map((await rows(app, "SELECT account_id, score FROM accounts WHERE latest_scan_id IS NOT NULL", scope)).rows.map(([a, s]) => [a, s]));
      assert.equal(got.size, overview.accounts.length, scope);
      for (const a of overview.accounts as { id: string; score: number | null }[]) {
        assert.ok(got.has(a.id), `${scope}: ${a.id}`);
        const score = got.get(a.id);
        if (a.score === null) assert.equal(score, null, `${scope}: ${a.id}`);
        else assert.ok(Math.abs(Number(score) - a.score) < 0.01, `${scope}: ${a.id} scores ${score}, the Overview ${a.score}`);
      }
      const [[mean]] = (await rows(app, "SELECT avg(score) AS score FROM accounts WHERE latest_scan_id IS NOT NULL", scope)).rows;
      if (overview.score === null) assert.equal(mean, null);
      // The Overview rounds a view's mean to one decimal (mean() in src/server/scope.ts).
      else assert.equal(Math.round(Number(mean) * 10) / 10, overview.score, `${scope}: ${mean} against ${overview.score}`);
    }
  });

  test("the numbers the posture and triage starters open with are the Overview's", async () => {
    const tile = async (slug: string, id: string, scope: string) => {
      const sql = starterOf(`builtin:${slug}`)!.definition.widgets.find((w) => w.id === id)!.sql!;
      const result = await rows(app, sql, scope);
      assert.equal(result.rows.length, 1, `${slug}/${id} is one number`);
      return Object.fromEntries(result.columns.map((c, i) => [c.name, result.rows[0][i]]));
    };
    for (const scope of scopes) {
      const overview = await app.json(scoped("/api/overview", scope));
      const score = (await tile("posture", "score", scope)).score;
      if (overview.score === null) assert.equal(score, null, scope);
      else assert.equal(Math.round(Number(score) * 10) / 10, overview.score, scope);
      const worst = await tile("posture", "critical-high", scope);
      assert.equal(Number(worst.findings), overview.counts.critical + overview.counts.high, scope);
      assert.equal(worst.note, `${overview.counts.critical} critical, ${overview.counts.high} high`, scope);
      for (const slug of ["posture", "triage"]) {
        assert.equal(Number((await tile(slug, "overdue", scope)).findings), overview.triage.overdue, `${scope}: ${slug} overdue`);
        assert.equal(Number((await tile(slug, "unowned", scope)).findings), overview.triage.unowned, `${scope}: ${slug} without an owner`);
      }
      assert.equal(Number((await tile("triage", "in-progress", scope)).findings), overview.triage.inProgress, scope);
      assert.equal(Number((await tile("triage", "accepted", scope)).findings), overview.triage.accepted, scope);
    }
  });

  test("the posture starter's trend counts what the Overview's trend counts, from the same scans", async () => {
    const trend = starterOf("builtin:posture")!.definition.widgets.find((w) => w.id === "trend")!.sql!;
    const sla = app.repo.settings.get().slaDays;
    for (const scope of scopes) {
      const overview = await app.json(scoped("/api/overview", scope));
      // Each account's done scans, as the Overview's trend reads them, and what each held.
      const series = (overview.accounts as { id: string }[]).map((a) =>
        app.repo.scans.trend(a.id, 10_000).map((s) => ({ day: String(s.finished_at).slice(0, 10), id: s.id })),
      );
      const held = new Map<number, Record<string, number>>();
      const countsOf = (scanId: number) => {
        let c = held.get(scanId);
        if (!c) {
          c = {};
          for (const f of app.repo.findings.forScan(scanId, sla)) c[f.severity] = (c[f.severity] ?? 0) + 1;
          held.set(scanId, c);
        }
        return c;
      };
      const result = await rows(app, trend, scope);
      assert.ok(result.rows.length > 0, `${scope}: the trend has days`);
      const today = new Date().toISOString().slice(0, 10);
      assert.ok(
        result.rows.some(([day]) => day === today),
        `${scope}: today is a full day`,
      );
      for (const [day, severity, findings] of result.rows) {
        let expected = 0;
        for (const scans of series) {
          // The scan that stands for the day: the last one that finished on it or before it.
          const standing = scans.filter((s) => s.day <= String(day)).at(-1);
          assert.ok(standing, `${scope}: ${day} is drawn though an account had no scan by then`);
          expected += countsOf(standing.id)[String(severity)] ?? 0;
        }
        assert.equal(Number(findings), expected, `${scope}: ${severity} on ${day}`);
      }
    }
  });

  test("resources and repositories are the Resources and Repositories pages' rows", async () => {
    for (const scope of scopes) {
      const resources = (await app.json(scoped("/api/resources", scope))).resources;
      const pageRows = (resources?.rows ?? []) as { region: string; kind: string; id: string }[];
      const sqlRows = (await rows(app, "SELECT location, kind, resource_id FROM resources", scope)).rows;
      assert.deepEqual(sorted(sqlRows.map((r) => r.join("|"))), sorted(pageRows.map((r) => `${r.region}|${r.kind}|${r.id}`)), `${scope}: resources`);

      const repos = ((await app.json(scoped("/api/repos", scope))).repos ?? []) as { owner?: string | null; name: string }[];
      const sqlRepos = (await rows(app, "SELECT owner, name FROM repositories", scope)).rows;
      assert.deepEqual(sorted(sqlRepos.map(([o, n]) => `${o ?? ""}/${n}`)), sorted(repos.map((r) => `${r.owner ?? ""}/${r.name}`)), `${scope}: repositories`);
    }
  });

  test("dependencies and their vulnerabilities are the Dependencies page's", async () => {
    for (const scope of scopes) {
      const packages = await allPages<{ name: string; version: string; ecosystem: string; uses: { accountId: string; repo: string }[] }>(
        "/api/sbom/packages",
        scope,
      );
      const expected = packages.flatMap((p) => p.uses.map((u) => `${u.accountId}|${u.repo}|${p.ecosystem}|${p.name}@${p.version}`));
      const got = (await rows(app, "SELECT DISTINCT account_id, repository, ecosystem, name, version FROM dependencies", scope)).rows.map(
        ([a, r, e, n, v]) => `${a}|${r}|${e}|${n}@${v}`,
      );
      assert.deepEqual(sorted(got), sorted([...new Set(expected)]), `${scope}: dependencies`);

      const vulns = await allPages<{ id: string }>("/api/sbom/vulnerabilities", scope);
      const sqlVulns = (await rows(app, "SELECT DISTINCT vuln_id FROM dependency_vulnerabilities", scope)).rows.map(([v]) => String(v));
      assert.deepEqual(sorted(sqlVulns), sorted(vulns.map((v) => v.id)), `${scope}: dependency vulnerabilities`);
    }
  });

  test("images and their vulnerabilities are the Images page's", async () => {
    for (const scope of scopes) {
      const images = await allPages<{ accountId: string; registry: string; repository: string; digest: string | null }>("/api/images/list", scope);
      const got = (await rows(app, "SELECT account_id, registry, image_repository, digest FROM images", scope)).rows.map(
        ([a, reg, r, d]) => `${a}|${reg}|${r}|${d ?? ""}`,
      );
      assert.deepEqual(sorted(got), sorted(images.map((i) => `${i.accountId}|${i.registry}|${i.repository}|${i.digest ?? ""}`)), `${scope}: images`);

      const vulns = await allPages<{ id: string }>("/api/images/vulnerabilities", scope);
      const sqlVulns = (await rows(app, "SELECT DISTINCT vuln_id FROM image_vulnerabilities", scope)).rows.map(([v]) => String(v));
      assert.deepEqual(sorted(sqlVulns), sorted(vulns.map((v) => v.id)), `${scope}: image vulnerabilities`);
    }
  });

  test("hostnames and addresses are the Attack surface page's", async () => {
    for (const scope of scopes) {
      const surface = (await app.json(scoped("/api/surface", scope))).surface;
      const hosts = (surface?.hosts ?? []) as { name: string }[];
      const addresses = (surface?.addresses ?? []) as { ip: string }[];
      const sqlHosts = (await rows(app, "SELECT hostname FROM surface_hostnames", scope)).rows.map(([h]) => String(h));
      const sqlAddresses = (await rows(app, "SELECT ip FROM surface_addresses", scope)).rows.map(([ip]) => String(ip));
      assert.deepEqual(sorted(sqlHosts), sorted(hosts.map((h) => h.name)), `${scope}: hostnames`);
      assert.deepEqual(sorted(sqlAddresses), sorted(addresses.map((a) => a.ip)), `${scope}: addresses`);
    }
  });

  test("what is triaged is the Triaged page's, present or resolved", async () => {
    for (const scope of scopes) {
      const page = (await app.json(scoped("/api/triaged", scope))).findings as { accountId: string; fingerprint: string; present: boolean }[];
      const got = (
        await rows(
          app,
          [
            "SELECT account_id, fingerprint, 'present' AS place FROM findings WHERE triage_status IS NOT NULL",
            "UNION ALL",
            "SELECT account_id, fingerprint, 'resolved' AS place FROM resolved_findings WHERE triage_status IS NOT NULL",
          ].join("\n"),
          scope,
        )
      ).rows.map(([a, fp, place]) => `${a}|${fp}|${place}`);
      if (scope === "all") assert.ok(page.length > 0, "the mock has triaged findings");
      assert.deepEqual(sorted(got), sorted(page.map((f) => `${f.accountId}|${f.fingerprint}|${f.present ? "present" : "resolved"}`)), scope);
    }
  });
};

const SUITES: readonly ParitySuite[] = [pages, reference, network, resources, images, findings, exposure];

for (const backend of BACKENDS) {
  describe(`the SQL data agrees with the pages on ${backend.name}`, { skip: backend.skip }, () => {
    let app: DataApp | undefined;
    let scopes: string[] = [];

    before(async () => {
      app = await fullMockApp({ backend: await backend.target() });
      scopes = ["all", `e:${app.mockGroup}`, `a:${app.mockAccounts[0]}`];
    });
    after(async () => {
      await app?.cleanup();
    });

    const ctx: ParityContext = {
      app: () => {
        if (!app) throw new Error("The parity app isn't made yet.");
        return app;
      },
      scopes: () => scopes,
    };
    for (const suite of SUITES) suite(ctx);
  });
}
