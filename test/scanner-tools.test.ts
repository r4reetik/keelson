// Settings' Scanners card and keeping the databases current: which scanners are
// installed, when Grype's and Trivy's databases were built, a check every 15 minutes
// that downloads a newer one as soon as it is out, and Update now, which runs the
// same check at once. Only admins can ask for one, a download runs in the background,
// and a failure is reported, not thrown away.

import { test, describe, before, after, afterEach, mock } from "node:test";
import assert from "node:assert/strict";
import { installMockAnchore, mockDatabases, mockPublishNewer } from "../dev/mock/anchore.ts";
import { installMockTrivy } from "../dev/mock/trivy.ts";
import { installMockZizmor, MOCK_ZIZMOR_VERSION } from "../dev/mock/zizmor.ts";
import { amass } from "../src/providers/internet/amass.ts";
import { anchore, grypeBuilt } from "../src/core/anchore.ts";
import { trivy } from "../src/core/trivy.ts";
import { DATABASE_CHECK_MS, ScannerTools } from "../src/scanner-tools.ts";
import { makeApp } from "./helpers/app.ts";

const until = async (done: () => Promise<boolean>) => {
  for (let i = 0; i < 200; i++) {
    if (await done()) return;
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.fail("timed out");
};

const databaseOf = async (tools: ScannerTools, key: "grype" | "trivy") => (await tools.status()).scanners.find((r) => r.key === key)!.database!;

/**
 * Stops the clock 20 minutes after one of Aqua's six-hourly builds, when the mock's Trivy copy is dated less than an
 * hour before now: these tests once failed only in that window, when they published a "newer" database at now.
 */
const justAfterABuild = () => mock.timers.enable({ apis: ["Date"], now: Date.parse("2026-12-03T06:20:00Z") });

describe("scanners in Settings", () => {
  const restore: (() => void)[] = [];
  const realAmass = amass.path;
  before(() => {
    restore.push(installMockTrivy());
    restore.push(installMockZizmor());
    amass.path = () => "/mock/amass";
  });
  after(() => {
    for (const r of restore) r();
    amass.path = realAmass;
  });
  afterEach(() => mockDatabases.reset());

  test("lists every scanner, and when the databases were built", async () => {
    const undo = installMockAnchore();
    const t = makeApp({ configured: true });
    const s = await t.as("viewer").json("/api/scanners");
    assert.deepEqual(
      s.scanners.map((r: any) => r.key),
      ["syft", "grype", "grant", "trivy", "amass", "zizmor"],
    );
    assert.ok(s.scanners.every((r: any) => r.installed));
    const by = Object.fromEntries(s.scanners.map((r: any) => [r.key, r]));
    assert.equal(by.syft.database, null, "Syft has no database");
    assert.equal(by.grype.version, "0.0.0-mock-grype");
    assert.deepEqual([by.zizmor.version, by.zizmor.database], [MOCK_ZIZMOR_VERSION, null], "zizmor has no database: what it knows is in the binary");
    for (const key of ["grype", "trivy"]) {
      assert.ok(by[key].database.builtAt, `${key}'s database has a build date`);
      assert.equal(by[key].database.updating, false);
      assert.equal(by[key].database.checking, false);
      assert.equal(by[key].database.checkedAt, null, "not checked yet");
    }
    t.cleanup();
    undo();
  });

  test("Update now is an admin's: it checks, downloads a newer database in the background, and the build date moves", async () => {
    const undo = installMockAnchore();
    justAfterABuild();
    mockDatabases.updateMs = 40;
    mockPublishNewer();
    const t = makeApp({ configured: true });
    try {
      for (const role of ["viewer", "analyst", "manager"] as const)
        assert.equal((await t.as(role).call("/api/scanners/grype/database", { method: "POST", body: "{}" })).status, 403, role);
      const before = (await t.json("/api/scanners")).scanners.find((r: any) => r.key === "grype").database.builtAt;
      const started = await t.as("admin").json("/api/scanners/grype/database", "POST", {});
      const now = started.scanners.find((r: any) => r.key === "grype").database;
      assert.ok(now.checking || now.updating, "it is under way when the answer comes back");
      // Asking again while it runs starts nothing new.
      await t.as("admin").json("/api/scanners/grype/database", "POST", {});
      const grype = async () => (await t.json("/api/scanners")).scanners.find((r: any) => r.key === "grype").database;
      await until(async () => {
        const d = await grype();
        return !d.checking && !d.updating;
      });
      const done = await grype();
      assert.ok(done.updatedAt);
      assert.ok(done.checkedAt);
      assert.equal(done.error, null);
      assert.equal(done.newer, false, "the newest is in place");
      assert.notEqual(done.builtAt, before, "the new database's build date is read again");
      assert.equal(done.builtAt, mockDatabases.published);
      assert.equal(mockDatabases.updates, 1);
    } finally {
      mock.timers.reset();
      t.cleanup();
      undo();
    }
  });

  test("Update now on the newest database downloads nothing and says so", async () => {
    const undo = installMockAnchore();
    const t = makeApp({ configured: true });
    try {
      await t.as("admin").json("/api/scanners/trivy/database", "POST", {});
      const trivyDb = async () => (await t.json("/api/scanners")).scanners.find((r: any) => r.key === "trivy").database;
      await until(async () => !!(await trivyDb()).checkedAt);
      const d = await trivyDb();
      assert.equal(d.newer, false);
      assert.equal(d.updatedAt, null);
      assert.equal(mockDatabases.updates, 0, "nothing was downloaded");
    } finally {
      t.cleanup();
      undo();
    }
  });

  test("a failed check or download says why; a scanner without a database or not installed is refused", async () => {
    const undo = installMockAnchore({ missing: ["grype"] });
    justAfterABuild();
    const t = makeApp({ configured: true });
    const admin = t.as("admin");
    const trivyDb = async () => (await admin.json("/api/scanners")).scanners.find((r: any) => r.key === "trivy").database;
    try {
      assert.equal((await admin.call("/api/scanners/syft/database", { method: "POST", body: "{}" })).status, 404);
      const missing = await admin.call("/api/scanners/grype/database", { method: "POST", body: "{}" });
      assert.equal(missing.status, 409);
      assert.match(((await missing.json()) as { error: string }).error, /Grype isn't installed/);

      mockPublishNewer();
      mockDatabases.fail = true;
      await admin.json("/api/scanners/trivy/database", "POST", {});
      await until(async () => {
        const d = await trivyDb();
        return !d.checking && !d.updating;
      });
      assert.match((await trivyDb()).error, /^Couldn't download the newer database: .*connection refused/);

      mockDatabases.fail = false;
      mockDatabases.checkFail = true;
      await admin.json("/api/scanners/trivy/database", "POST", {});
      await until(async () => !(await trivyDb()).checking);
      assert.match((await trivyDb()).error, /^Couldn't check for a newer database: .*connection refused/);
    } finally {
      mock.timers.reset();
      t.cleanup();
      undo();
    }
  });

  test("every 15 minutes: a newer database is downloaded as soon as it is out, once", async () => {
    const undo = installMockAnchore();
    const logs: string[] = [];
    const tools = new ScannerTools(null, (m) => logs.push(m));
    justAfterABuild();
    try {
      await tools.checkAll();
      assert.equal(mockDatabases.updates, 0, "nothing newer, nothing downloaded");
      assert.equal((await databaseOf(tools, "grype")).newer, false);

      // Anchore and Aqua publish a newer database each.
      mockPublishNewer();
      await tools.checkAll();
      assert.equal(mockDatabases.updates, 2, "both are downloaded");
      for (const key of ["grype", "trivy"] as const) {
        const d = await databaseOf(tools, key);
        assert.equal(d.builtAt, mockDatabases.published, key);
        assert.equal(d.newer, false, key);
        assert.ok(d.updatedAt, key);
      }
      assert.ok(logs.some((l) => /Grype: a newer database is out/.test(l)));

      await tools.checkAll();
      assert.equal(mockDatabases.updates, 2, "the next round finds both current");
    } finally {
      mock.timers.reset();
      undo();
    }
  });

  test("a database no scan has downloaded is left to the first scan that needs it, unless someone asks", async () => {
    const undo = installMockAnchore();
    mockDatabases.none = true;
    const tools = new ScannerTools(null);
    try {
      await tools.checkAll();
      assert.equal(mockDatabases.updates, 0);
      const d = await databaseOf(tools, "grype");
      assert.equal(d.builtAt, null);
      assert.ok(d.checkedAt, "it was still asked about");

      assert.equal(tools.update("grype"), "started");
      await until(async () => !(await databaseOf(tools, "grype")).checking && !(await databaseOf(tools, "grype")).updating);
      assert.equal(mockDatabases.updates, 1, "Update now downloads the first one");
      assert.ok((await databaseOf(tools, "grype")).builtAt);
    } finally {
      undo();
    }
  });

  test("a Trivy database whose registry date stays newer after a download isn't downloaded again every round", async () => {
    const undo = installMockAnchore();
    const realRefresh = trivy.refreshDb;
    // A mirror that still served the older database: the download changes nothing on disk.
    trivy.refreshDb = async () => {
      mockDatabases.updates++;
    };
    mockDatabases.published = new Date(Date.now() + 7 * 3600_000).toISOString();
    const tools = new ScannerTools(null);
    try {
      await tools.checkAll();
      const after = mockDatabases.updates;
      assert.equal(after, 2, "Grype's and Trivy's");
      await tools.checkAll();
      assert.equal(mockDatabases.updates, after, "the same published database isn't downloaded again");
      assert.equal((await databaseOf(tools, "trivy")).newer, false);
    } finally {
      trivy.refreshDb = realRefresh;
      undo();
    }
  });

  test("the check runs a minute after start and then every 15 minutes, and stops", async () => {
    const undo = installMockAnchore();
    const realCheck = anchore.grypeDbCheck;
    let checks = 0;
    anchore.grypeDbCheck = async (bin, dir) => {
      checks++;
      return realCheck(bin, dir);
    };
    mock.timers.enable({ apis: ["setTimeout", "setInterval"] });
    const tools = new ScannerTools(null);
    const stop = tools.start();
    try {
      mock.timers.tick(59_000);
      assert.equal(checks, 0);
      mock.timers.tick(1_000);
      await tools.checkAll();
      assert.equal(checks, 1, "a minute after start");
      mock.timers.tick(DATABASE_CHECK_MS);
      await tools.checkAll();
      assert.equal(checks, 2, "and again 15 minutes on");
      stop();
      mock.timers.tick(DATABASE_CHECK_MS * 4);
      await new Promise((r) => setImmediate(r));
      assert.equal(checks, 2, "nothing after stop");
    } finally {
      stop();
      mock.timers.reset();
      anchore.grypeDbCheck = realCheck;
      undo();
    }
  });

  test("Grype's build date is read from its status in either schema, and none without a database", () => {
    assert.equal(grypeBuilt('{"schemaVersion":"v6.0.2","built":"2026-11-22T04:12:00Z","valid":true}'), "2026-11-22T04:12:00.000Z");
    assert.equal(grypeBuilt('{"location":"/x","built":"2026-11-21T00:00:00Z","schemaVersion":5}'), "2026-11-21T00:00:00.000Z");
    assert.equal(grypeBuilt('{"schemaVersion":"","valid":false,"error":"database does not exist"}'), null);
    assert.equal(grypeBuilt("not json"), null);
  });
});
