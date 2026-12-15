// Query performance: a count over every finding in view and a lookup by
// vulnerability are quick, and runaway queries don't hold up the server: the main thread's
// event loop and /api/health keep answering while they run. The smoke size runs in
// `npm run check` with five times the targets' slack; KEELSON_TEST_PERF=1 runs the large
// sizes at the targets themselves: on SQLite 300 accounts in 30 entities, on PostgreSQL
// 1,000 accounts and 10 million findings spread over all of them, both with 10,000 images of
// 1,000 components in five AWS accounts, one of which holds 95% of them (as a real
// organization's registry does), and a 1,000-entity case on each. Findings and images are written
// straight to the control store as scans would (findings of real checks, image results in
// the account's cache), so the plane builds them like any other.

import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { monitorEventLoopDelay, performance } from "node:perf_hooks";
import { BACKENDS, dataApp, query, rebuilt, rows, seeding } from "./helpers/data.ts";
import type { TestApp } from "./helpers/app.ts";
import { seedFullMock } from "../dev/mock/seed.ts";
import { CHECKS } from "../src/providers/catalog.ts";
import { SEVERITIES } from "../src/shared/severity.ts";
import { MSG } from "../src/shared/data/messages.ts";
import { IMAGE_FORMAT } from "../src/core/images.ts";
import type { Result } from "../src/core/types.ts";
import type { ImageEntry, ImageScan, ImageVuln, VulnSeverity } from "../src/shared/images.ts";
import type { DataPlane } from "../src/data/plane.ts";

const LARGE = process.env.KEELSON_TEST_PERF === "1";

interface Size {
  entities: number;
  accounts: number;
  findings: number;
  /** Images of each image account. */
  images: number[];
  components: number;
  vulns: number;
  slack: number;
}

/** The sizes to measure at, and how much slack the targets get at each. */
// 10 million image components, 9.5 million of them in one account: on PostgreSQL the skew is what made the planner scan
// whole tables for a view of one small account while the scope was a run-time parameter.
const IMAGES_LARGE = { images: [9500, 125, 125, 125, 125], components: 1000, vulns: 200 };
const SIZES: Record<"sqlite" | "postgres", Size> = LARGE
  ? {
      sqlite: { entities: 30, accounts: 300, findings: 600_000, ...IMAGES_LARGE, slack: 1 },
      postgres: { entities: 30, accounts: 1000, findings: 10_000_000, ...IMAGES_LARGE, slack: 1 },
    }
  : {
      sqlite: { entities: 1, accounts: 2, findings: 20_000, images: [45, 5], components: 500, vulns: 100, slack: 5 },
      postgres: { entities: 1, accounts: 2, findings: 20_000, images: [45, 5], components: 500, vulns: 100, slack: 5 },
    };

/** The query targets, in ms: an a: count or indexed lookup, an all count, and a vuln_id lookup over every image, per
 *  backend; `components` is the count of every image component in All accounts, null where only measured. */
const TARGETS = {
  sqlite: { account: 50, count: 50, lookup: 50, components: null, loopP99: 50, health: 200 },
  postgres: { account: 50, count: 5000, lookup: 100, components: 5000, loopP99: 50, health: 200 },
};

/** The 1,000-entity case (LARGE only): one account and a few findings each. */
const MANY_ENTITIES = 1000;

/** A query that never ends on its own: it stops at the time limit or when its request goes away. */
const RUNAWAY = "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r) SELECT count(*) AS n FROM r";

/** The vulnerability the lookups ask for: in one image of every hundred. */
const LOOKED_UP = "GHSA-perf-7-3";

const median = (list: number[]): number => [...list].sort((a, b) => a - b)[Math.floor(list.length / 2)];
const hex = (s: string, n: number): string => createHash("sha256").update(s).digest("hex").slice(0, n);

/** Fictional AWS account IDs, counted from one no real account has. */
let awsIds = 0;

/** Adds `count` Cloudflare (or AWS) accounts to an entity, returning their IDs. */
function addAccounts(app: TestApp, entityId: number, count: number, tag: string, provider: "cloudflare" | "aws" = "cloudflare"): string[] {
  const ids: string[] = [];
  for (let a = 0; a < count; a++) {
    const id = provider === "aws" ? String(900_000_000_000 + ++awsIds) : hex(`${tag}-${a}`, 32);
    app.repo.accounts.add({ id, provider, name: `${tag} ${a + 1}`, entityId, tokenId: `perf-${id}`, tokenKind: "user" });
    ids.push(id);
  }
  return ids;
}

/** Writes `count` findings of real Cloudflare checks into one done scan of each of `accounts`, as a scan would. */
function seedFindings(app: TestApp, accounts: string[], count: number): void {
  const checks = CHECKS.filter((c) => c.provider === "cloudflare");
  const per = Math.ceil(count / accounts.length);
  for (const [a, account] of accounts.entries()) {
    const findings: Result[] = [];
    for (let i = 0; i < per; i++) {
      const check = checks[i % checks.length];
      const resource = `host-${i}.zone-${a}.example`;
      findings.push({
        checkId: check.id,
        source: "custom",
        category: check.category,
        title: check.title,
        zone: `zone-${a}-${i % 50}.example`,
        resource,
        pass: false,
        severity: SEVERITIES[i % SEVERITIES.length],
        detail: "",
        evidence: null,
        link: null,
        fingerprint: hex(`${account}|${check.id}|${resource}`, 20),
      });
    }
    const scan = app.repo.scans.create(account, "manual");
    app.repo.scans.complete(scan.id, { findings, score: 50, counts: {}, categories: {}, snapshot: {}, calls: 1 });
  }
}

const VULN_SEVERITIES: VulnSeverity[] = ["critical", "high", "medium", "low"];

/**
 * Gives each of `accounts` a done scan listing `perAccount[i]` images, and each image a stored result of `components`
 * packages and `vulns` vulnerabilities, as an image scan leaves them (ImagesSnapshot and img: cache entries).
 */
function seedImages(app: TestApp, accounts: string[], perAccount: number[], components: number, vulns: number): number {
  let n = 0;
  for (const [a, account] of accounts.entries()) {
    const registry = `${account}.dkr.ecr.us-east-1.amazonaws.com`;
    const images: ImageEntry[] = [];
    for (let i = 0; i < perAccount[a]; i++, n++) {
      const repository = `perf/app-${i % 200}`;
      const digest = `sha256:${hex(`image-${n}`, 64)}`;
      const key = `img:${registry}/${repository}@${digest}`;
      const imageVulns: ImageVuln[] = Array.from({ length: vulns }, (_, j) => ({
        id: `GHSA-perf-${n % 100}-${j}`,
        pkg: `pkg-${j}`,
        version: "1.0.0",
        type: "npm",
        layer: "app",
        path: "app/package-lock.json",
        fixedIn: "1.0.1",
        status: "fixed",
        severity: VULN_SEVERITIES[j % VULN_SEVERITIES.length],
        cvss: 7.5,
        kev: false,
        title: `Perf vulnerability ${j}`,
        url: null,
      }));
      const result: ImageScan = {
        format: IMAGE_FORMAT,
        registry,
        repository,
        digest,
        os: { family: "debian", name: "12.5", eol: false },
        architecture: "amd64",
        created: "2026-11-01T00:00:00.000Z",
        size: 100_000_000,
        user: "app",
        source: null,
        revision: null,
        packages: Array.from({ length: components }, (_, j) => ({
          name: `pkg-${j}`,
          version: "1.0.0",
          type: j % 2 ? "npm" : "debian",
          layer: j % 2 ? "app" : "os",
          path: null,
          purl: null,
          licenses: ["MIT"],
        })),
        vulns: imageVulns,
        secrets: [],
        scannedAt: "2026-11-30T00:00:00.000Z",
        dbUpdated: "2026-11-30T00:00:00.000Z",
        trivy: "0.0.0",
        platform: null,
        layers: ["sha256:aaaa"],
        baseLayers: null,
        baseName: null,
        runtimes: [],
      };
      app.repo.cache.put(account, key, result);
      const counts = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
      for (const v of imageVulns) counts[v.severity]++;
      images.push({
        key,
        registry,
        repository,
        region: "us-east-1",
        digest,
        tags: [`v${i}`],
        pushedAt: "2026-11-01T00:00:00.000Z",
        pulledAt: null,
        public: false,
        own: true,
        why: ["newest in its repository"],
        summary: {
          os: "debian 12.5",
          eol: false,
          created: result.created,
          size: result.size,
          packages: components,
          vulns: counts,
          fixable: counts,
          exploited: [],
          secrets: 0,
          source: null,
          revision: null,
          scannedAt: result.scannedAt,
        },
        error: null,
      });
    }
    const scan = app.repo.scans.create(account, "manual");
    app.repo.scans.complete(scan.id, {
      findings: [],
      score: 100,
      counts: {},
      categories: {},
      snapshot: { images: { images, repositories: 200, waiting: 0, trivy: "0.0.0", dbUpdated: "2026-11-30T00:00:00.000Z" } },
      calls: 1,
    });
  }
  return n;
}

/** The median time of five runs of a query, after one to warm up. */
async function timed(app: TestApp, sql: string, scope: string, params?: Record<string, string>): Promise<number> {
  const times: number[] = [];
  for (let i = 0; i < 6; i++) {
    const start = performance.now();
    const r = await query(app, { sql, scope, ...(params ? { params } : {}) });
    const ms = performance.now() - start;
    assert.equal(r.status, 200, r.raw.slice(0, 300));
    if (i > 0) times.push(ms);
  }
  return median(times);
}

for (const backend of BACKENDS) {
  const kind = backend.name === "SQLite" ? "sqlite" : "postgres";
  const size = SIZES[kind];
  const target = TARGETS[kind];
  const build = LARGE ? 4 * 3_600_000 : 600_000;

  describe(`query performance on ${backend.name}, ${LARGE ? "large" : "smoke"}`, { skip: backend.skip }, () => {
    let app: TestApp & { data: DataPlane };
    let accounts: string[];
    let imageAccounts: string[];
    let images: number;

    before(
      async () => {
        app = dataApp(await backend.target());
        await app.idle(180_000);
        await seeding(() => seedFullMock(app.repo, app.vault, app.scanner));
        accounts = [];
        const perEntity = Math.ceil(size.accounts / size.entities);
        const entities: number[] = [];
        for (let e = 0; e < size.entities; e++) {
          const entity = app.repo.entities.create(`Perf ${e + 1}`);
          entities.push(entity.id);
          accounts.push(...addAccounts(app, entity.id, Math.min(perEntity, size.accounts - accounts.length), `Perf ${e + 1}`));
        }
        seedFindings(app, accounts, size.findings);
        imageAccounts = addAccounts(app, entities[0], size.images.length, "Perf images", "aws");
        images = seedImages(app, imageAccounts, size.images, size.components, size.vulns);
        // The image results are cache entries, which no change tells the plane about: a full build reads them.
        await rebuilt(app, build);
      },
      { timeout: build + 600_000 },
    );
    after(async () => {
      await app?.cleanup();
    });

    test("a count of every finding in All accounts, and in one account, is quick", async (t) => {
      const [[n]] = (await rows(app, "SELECT count(*) AS n FROM findings", "all")).rows;
      assert.ok(Number(n) >= size.findings, `only ${n} findings were built`);
      const ms = await timed(app, "SELECT count(*) AS n FROM findings", "all");
      assert.ok(ms < target.count * size.slack, `count(*) in all took ${ms.toFixed(1)} ms`);
      const one = await timed(app, "SELECT count(*) AS n FROM findings", `a:${accounts[0]}`);
      t.diagnostic(
        `measured: count(*) in all ${ms.toFixed(1)} ms (target ${target.count * size.slack} ms), in one account ${one.toFixed(1)} ms (target ${target.account * size.slack} ms)`,
      );
      assert.ok(one < target.account * size.slack, `count(*) in one account took ${one.toFixed(1)} ms`);
    });

    test("a lookup by vulnerability ID over every image is quick", async (t) => {
      const [[built]] = (await rows(app, "SELECT count(*) AS n FROM images", "all")).rows;
      assert.ok(Number(built) >= images, `only ${built} of ${images} images were built`);
      const [[components]] = (await rows(app, "SELECT count(*) AS n FROM image_components", "all")).rows;
      assert.ok(Number(components) >= images * size.components, `only ${components} image components were built`);
      const found = await rows(app, "SELECT count(*) AS n FROM image_vulnerabilities WHERE vuln_id = :v", "all", { v: LOOKED_UP });
      assert.equal(Number(found.rows[0][0]), Math.ceil((images - 7) / 100), "the vulnerability is in one image of every hundred");
      const ms = await timed(app, "SELECT account_id, image_key, package_name FROM image_vulnerabilities WHERE vuln_id = :v", "all", { v: LOOKED_UP });
      t.diagnostic(`measured: the image lookup took ${ms.toFixed(1)} ms (target ${target.lookup * size.slack} ms)`);
      assert.ok(ms < target.lookup * size.slack, `the lookup took ${ms.toFixed(1)} ms`);
      const deps = await rows(app, "SELECT vuln_id FROM dependency_vulnerabilities LIMIT 1", "all");
      if (deps.rows.length) {
        const dms = await timed(app, "SELECT account_id, repository, package_key FROM dependency_vulnerabilities WHERE vuln_id = :v", "all", {
          v: String(deps.rows[0][0]),
        });
        t.diagnostic(`measured: the dependency lookup took ${dms.toFixed(1)} ms (target ${target.lookup * size.slack} ms)`);
        assert.ok(dms < target.lookup * size.slack, `the dependency lookup took ${dms.toFixed(1)} ms`);
      }
    });

    test("over skewed image tables: a count in All accounts, a count in a small account, and lookups in one account are quick", async (t) => {
      const [[n]] = (await rows(app, "SELECT count(*) AS n FROM image_components", "all")).rows;
      assert.ok(Number(n) >= images * size.components, `only ${n} image components were built`);
      const all = await timed(app, "SELECT count(*) AS n FROM image_components", "all");
      const small = imageAccounts[imageAccounts.length - 1];
      const [[inSmall]] = (await rows(app, "SELECT count(*) AS n FROM image_components", `a:${small}`)).rows;
      assert.ok(Number(inSmall) >= size.images[size.images.length - 1] * size.components, `only ${inSmall} components in the small account`);
      assert.ok(Number(inSmall) < Number(n) / 5, `the small account holds ${inSmall} of ${n} components`);
      const one = await timed(app, "SELECT count(*) AS n FROM image_components", `a:${small}`);
      const [[check]] = (await rows(app, "SELECT check_id FROM findings ORDER BY check_id LIMIT 1", `a:${accounts[0]}`)).rows;
      const byCheck = await timed(app, "SELECT count(*) AS n FROM findings WHERE check_id = :c", `a:${accounts[0]}`, { c: String(check) });
      const byVuln = await timed(app, "SELECT image_key, package_name FROM image_vulnerabilities WHERE vuln_id = :v", `a:${imageAccounts[0]}`, {
        v: LOOKED_UP,
      });
      const limit = target.account * size.slack;
      t.diagnostic(
        `measured: image components counted in all ${all.toFixed(1)} ms (target ${target.components === null ? "none" : `${target.components * size.slack} ms`}), ` +
          `in a small account ${one.toFixed(1)} ms (target ${target.lookup * size.slack} ms); in one account, findings by check ${byCheck.toFixed(1)} ms and the image lookup ${byVuln.toFixed(1)} ms (target ${limit} ms)`,
      );
      if (target.components !== null) assert.ok(all < target.components * size.slack, `count(*) of image components in all took ${all.toFixed(1)} ms`);
      // The small account holds 125,000 rows, which are read from the table (no visibility map before a vacuum): the
      // image lookups' target, not a one-account count's. On a store the writer built, 37 ms.
      assert.ok(one < target.lookup * size.slack, `count(*) of image components in a small account took ${one.toFixed(1)} ms`);
      assert.ok(byCheck < limit, `findings by check in one account took ${byCheck.toFixed(1)} ms`);
      assert.ok(byVuln < limit, `the image lookup in one account took ${byVuln.toFixed(1)} ms`);
    });

    test("the event loop and /api/health keep up while runaway queries run", { timeout: 120_000 }, async (t) => {
      const delay = monitorEventLoopDelay({ resolution: 10 });
      const users = [app, app.as("analyst"), app.as("viewer")];
      const aborts = users.map(() => new AbortController());
      const running = users.map((u, i) => query(u, { sql: RUNAWAY, scope: "all" }, { signal: aborts[i].signal }).catch(() => null));
      const health: number[] = [];
      delay.enable();
      try {
        // Two seconds in, while the runaways hold every query process, then forty requests 50 ms apart.
        await new Promise((r) => setTimeout(r, 2000));
        for (let i = 0; i < 40; i++) {
          const start = performance.now();
          const res = await app.call("/api/health");
          health.push(performance.now() - start);
          assert.equal(res.status, 200);
          await new Promise((r) => setTimeout(r, 50));
        }
      } finally {
        delay.disable();
        for (const a of aborts) a.abort();
        await Promise.all(running);
      }
      const p99 = delay.percentile(99) / 1e6;
      t.diagnostic(
        `measured: the event loop's p99 delay ${p99.toFixed(1)} ms (target ${target.loopP99 * size.slack} ms), /api/health median ${median(health).toFixed(1)} ms (target ${target.health * size.slack} ms)`,
      );
      assert.ok(p99 < target.loopP99 * size.slack, `the event loop's delay reached ${p99.toFixed(1)} ms at p99`);
      assert.ok(median(health) < target.health * size.slack, `/api/health took ${median(health).toFixed(1)} ms at the median`);
    });
  });

  describe(`${MANY_ENTITIES.toLocaleString("en-US")} entities on ${backend.name}`, {
    skip: backend.skip || (LARGE ? false : "KEELSON_TEST_PERF=1 only"),
  }, () => {
    let app: TestApp & { data: DataPlane };
    let entities: number[];

    before(
      async () => {
        app = dataApp(await backend.target());
        await app.idle(180_000);
        entities = [];
        const accounts: string[] = [];
        for (let e = 0; e < MANY_ENTITIES; e++) {
          const entity = app.repo.entities.create(`Many ${e + 1}`);
          entities.push(entity.id);
          accounts.push(...addAccounts(app, entity.id, 1, `Many ${e + 1}`));
        }
        seedFindings(app, accounts, MANY_ENTITIES * 100);
        await rebuilt(app, build);
      },
      { timeout: build + 600_000 },
    );
    after(async () => {
      await app?.cleanup();
    });

    test("a query in one entity's view is quick", async (t) => {
      for (const id of [entities[0], entities[MANY_ENTITIES / 2], entities[MANY_ENTITIES - 1]]) {
        const [[n]] = (await rows(app, "SELECT count(*) AS n FROM findings", `e:${id}`)).rows;
        assert.equal(Number(n), 100);
        const ms = await timed(app, "SELECT count(*) AS n FROM findings", `e:${id}`);
        t.diagnostic(`measured: count(*) in e:${id} took ${ms.toFixed(1)} ms (target ${target.account * size.slack} ms)`);
        assert.ok(ms < target.account * size.slack, `count(*) in e:${id} took ${ms.toFixed(1)} ms`);
      }
    });

    if (backend.name === "SQLite")
      test("All accounts, over more entities than SQLite can attach, is refused with its sentence", async () => {
        const r = await query(app, { sql: "SELECT count(*) AS n FROM findings", scope: "all" });
        assert.equal(r.status, 400, r.raw.slice(0, 300));
        assert.equal(r.body.error, MSG.closure);
      });
    else
      test("All accounts over every entity is answered on PostgreSQL", async (t) => {
        const [[n]] = (await rows(app, "SELECT count(*) AS n FROM findings", "all")).rows;
        assert.equal(Number(n), MANY_ENTITIES * 100);
        const ms = await timed(app, "SELECT count(*) AS n FROM findings", "all");
        t.diagnostic(`measured: count(*) in all took ${ms.toFixed(1)} ms (target ${target.count * size.slack} ms)`);
        assert.ok(ms < target.count * size.slack, `count(*) in all took ${ms.toFixed(1)} ms`);
      });
  });
}
