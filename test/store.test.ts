// Store migrations, finding history, and the latest scan's snapshot kept in memory.

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fingerprint } from "../src/core/engine.ts";
import { Store, MIGRATIONS } from "../src/store/db.ts";
import { Repo, DEFAULT_SETTINGS } from "../src/store/repo.ts";
import { scanSnapshots } from "../src/store/scans.ts";
import type { ScanSnapshot } from "../src/shared/api.ts";
import { ACCOUNT } from "./fixtures/inventory.ts";
import type { Result } from "../src/core/types.ts";

describe("store: migration 2 and reopen tracking", () => {
  test("a v1 database migrates in place and keeps its data", () => {
    const dir = mkdtempSync(join(tmpdir(), "keelson-mig-"));
    const path = join(dir, "keelson.db");
    const db = new DatabaseSync(path);
    db.exec("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)");
    db.exec(MIGRATIONS[0]);
    db.prepare("INSERT INTO schema_migrations VALUES (1, 'x')").run();
    db.prepare("INSERT INTO scans (account_id, started_at, trigger, status) VALUES (?, ?, 'old', 'done')").run(ACCOUNT, "2026-01-01T00:00:00Z");
    db.close();
    const store = new Store(path);
    const cols = store.all<{ name: string }>("PRAGMA table_info(finding_history)").map((c) => c.name);
    assert.ok(cols.includes("reopen_count") && cols.includes("reopened_at"));
    assert.equal(store.all("SELECT * FROM scans").length, 1);
    store.close();
    rmSync(dir, { recursive: true, force: true });
  });

  test("a finding that disappears and comes back is marked reopened", () => {
    const repo = new Repo(new Store(":memory:"));
    const f: Result = {
      checkId: "IAM-001",
      source: "custom",
      category: "Identity & access",
      title: "t",
      zone: null,
      resource: "a@x",
      pass: false,
      severity: "high",
      detail: "",
      evidence: null,
      link: null,
    };
    f.fingerprint = fingerprint(ACCOUNT, f);
    const scan = (items: Result[]) => {
      const { id } = repo.scans.create(ACCOUNT, "t");
      repo.scans.complete(id, { findings: items, score: 1, counts: {}, categories: {}, snapshot: {}, calls: 1 });
      return id;
    };
    const first = scan([f]);
    assert.equal(repo.findings.forScan(first, DEFAULT_SETTINGS.slaDays)[0].reopened, false);
    scan([]);
    const third = scan([f]);
    assert.equal(repo.findings.forScan(third, DEFAULT_SETTINGS.slaDays)[0].reopened, true);
  });
});

describe("store: the latest scan's snapshot is parsed once and kept until the next scan", () => {
  const snapshot = (zone: string) => ({ zones: [{ name: zone }] }) as unknown as Partial<ScanSnapshot>;
  const scan = (repo: Repo, accountId: string, zone: string) => {
    const { id } = repo.scans.create(accountId, "t");
    repo.scans.complete(id, { findings: [], score: 80, counts: {}, categories: {}, snapshot: snapshot(zone), calls: 1 });
    return id;
  };
  /** Runs with the cache's settings as given, and puts them back. */
  const withSettings = (settings: Partial<typeof scanSnapshots>, run: () => void) => {
    const before = { ...scanSnapshots };
    Object.assign(scanSnapshots, settings);
    try {
      run();
    } finally {
      Object.assign(scanSnapshots, before);
    }
  };

  test("everyone who asks gets the one parse, the next scan replaces it, and the scan's other columns are read every time", () => {
    withSettings({ budget: 1_000_000, freeze: true }, () => {
      const store = new Store(":memory:");
      const repo = new Repo(store);
      assert.equal(repo.scans.latest(ACCOUNT), null);
      const first = scan(repo, ACCOUNT, "one.example");
      const a = repo.scans.latest(ACCOUNT)!;
      const b = repo.scans.latest(ACCOUNT)!;
      assert.equal(a.id, first);
      assert.deepEqual(a.snap, snapshot("one.example"));
      assert.equal(b.snap, a.snap, "the same object, not parsed again");
      assert.equal(b.snapshot, a.snapshot);
      // It is shared, so it can only be read: a page that sorted or added to it would change it for every other.
      assert.ok(Object.isFrozen(a.snap) && Object.isFrozen(a.snap.zones) && Object.isFrozen(a.snap.zones![0]));
      assert.throws(() => (a.snap.zones as unknown[]).push({}), TypeError);

      // What isn't the snapshot comes from the database each time.
      store.db.prepare("UPDATE scans SET score = 12 WHERE id = ?").run(first);
      const c = repo.scans.latest(ACCOUNT)!;
      assert.equal(c.score, 12);
      assert.equal(c.snap, a.snap);

      // A scan that fails changes nothing; the next one that finishes is read, and the old one let go.
      repo.scans.fail(repo.scans.create(ACCOUNT, "t").id, "no", 0);
      assert.equal(repo.scans.latest(ACCOUNT)!.snap, a.snap);
      const second = scan(repo, ACCOUNT, "two.example");
      const d = repo.scans.latest(ACCOUNT)!;
      assert.equal(d.id, second);
      assert.deepEqual(d.snap, snapshot("two.example"));
      assert.equal(repo.scans.latest(ACCOUNT)!.snap, d.snap);

      // Whoever rewrites a done scan behind the store says so.
      store.db.prepare("UPDATE scans SET snapshot = ? WHERE id = ?").run(JSON.stringify(snapshot("three.example")), second);
      assert.equal(repo.scans.latest(ACCOUNT)!.snap, d.snap, "nothing changes a done scan's snapshot, so it isn't read again");
      repo.scans.forget();
      assert.deepEqual(repo.scans.latest(ACCOUNT)!.snap, snapshot("three.example"));
    });
  });

  test("what is kept has a limit: the snapshot used longest ago goes first, and one too large for it is parsed each time", () => {
    const size = JSON.stringify(snapshot("a.example")).length;
    // Room for two.
    withSettings({ budget: size * 2, freeze: false }, () => {
      const repo = new Repo(new Store(":memory:"));
      for (const account of ["a", "b", "c"]) scan(repo, account, `${account}.example`);
      const a = repo.scans.latest("a")!.snap;
      const b = repo.scans.latest("b")!.snap;
      assert.equal(repo.scans.latest("a")!.snap, a, "a was used last");
      const c = repo.scans.latest("c")!.snap;
      assert.equal(repo.scans.latest("c")!.snap, c);
      assert.equal(repo.scans.latest("a")!.snap, a, "still kept");
      const again = repo.scans.latest("b")!.snap;
      assert.notEqual(again, b, "b made room for c");
      assert.deepEqual(again, b);
      assert.ok(!Object.isFrozen(again), "frozen only when asked, as the tests do");
    });
    withSettings({ budget: size - 1 }, () => {
      const repo = new Repo(new Store(":memory:"));
      scan(repo, "a", "a.example");
      const one = repo.scans.latest("a")!.snap;
      assert.notEqual(repo.scans.latest("a")!.snap, one);
      assert.deepEqual(repo.scans.latest("a")!.snap, one);
    });
  });
});

describe("store: an account's cache", () => {
  test("a large value is compressed off the main thread, so the server answers meanwhile, and reads back as it was put", async () => {
    const repo = new Repo(new Store(":memory:"));
    repo.accounts.add({ id: "a", name: null, entityId: repo.entities.create("Mock Group").id, tokenId: "t", tokenKind: "user" });
    const cache = repo.cache.for("a");
    // A few megabytes that don't compress to nothing, like an account's image index. Compared as text: a failed
    // comparison of the values themselves would print every number.
    let seed = 7;
    const value = { numbers: Array.from({ length: 400_000 }, () => (seed = (seed * 1103515245 + 12345) % 2147483648)) };
    const text = JSON.stringify(value);
    let turns = 0;
    const timer = setInterval(() => turns++, 1);
    const written = cache.putLarge!("big", value);
    assert.equal(cache.get("big"), null, "it is stored once compressed, not before");
    await written;
    clearInterval(timer);
    assert.ok(turns > 0, "other work ran while it was being compressed");
    assert.ok(JSON.stringify(cache.get("big")) === text, "it reads back as it was put");
    // The same row as a plain put writes: one replaces the other.
    cache.put("big", { small: true });
    assert.deepEqual(cache.get("big"), { small: true });
    await cache.putLarge!("big", value);
    assert.deepEqual(cache.keys(""), ["big"]);
    assert.ok(JSON.stringify(cache.get("big")) === text);
  });
});
