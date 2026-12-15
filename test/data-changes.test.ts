// What the control store tells the SQL data layer's writer, and when: every
// repository method that writes says what changed exactly once, after its write
// commits, and nothing when the write rolls back or changes nothing. Also the two
// Store additions that carry it: afterCommit, and a read-only connection for another
// process that refuses a schema it would misread. And the fixtures the data layer's
// tests start from: the mock worlds the seeds scan (the same rows every time,
// down to the day counts in findings, and Other Ltd's markers where tests look for
// them), and a generation written by hand in the SQLite store's layout (src/data/sqlite/names.ts).

import { strict as assert } from "node:assert";
import { existsSync, mkdtempSync, readdirSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { after, describe, test } from "node:test";
import { MIGRATIONS, Store } from "../src/store/db.ts";
import { Repo } from "../src/store/repo.ts";
import { type Change, Changes } from "../src/store/changes.ts";
import { log } from "../src/log.ts";
import { pacing } from "../src/providers/internet/client.ts";
import { Scanner } from "../src/scanner.ts";
import { TokenVault } from "../src/config.ts";
import type { Row } from "../src/data/project/types.ts";
import { LAYOUT } from "../src/data/sqlite/names.ts";
import { PLATFORMS } from "../src/shared/providers.ts";
import { MOCK_ACCOUNT, MOCK_ACCOUNT_2 } from "../dev/mock/cloudflare.ts";
import { MOCK_INSTANT, mockClock } from "../dev/mock/clock.ts";
import { installMocks, OTHER_LTD_MARKERS, seedTwoEntities } from "../dev/mock/seed.ts";
import { scannedMock, unpaced } from "./helpers/mock-repo.ts";
import { FIXTURE_TABLES, writeFixtureGeneration } from "./helpers/data-fixture.ts";

/** A repo in memory, and what it told its listener: each change with whether a transaction was still open then. */
function watched() {
  const repo = new Repo(new Store(":memory:"));
  const told: { change: Change; inTransaction: boolean }[] = [];
  repo.changes.on((change) => told.push({ change, inTransaction: repo.store.db.isTransaction }));
  /** What was told since the last call, after checking none of it was told inside a transaction. */
  const take = (): Change[] => {
    for (const t of told) assert.equal(t.inTransaction, false, `${t.change.kind} was told before its write committed`);
    return told.splice(0).map((t) => t.change);
  };
  return { repo, take };
}

/** Log lines written meanwhile, for checking a failure is logged rather than thrown. */
function logged(fn: () => void): string[] {
  const lines: string[] = [];
  const real = log.error;
  log.error = (msg) => {
    lines.push(msg);
  };
  try {
    fn();
  } finally {
    log.error = real;
  }
  return lines;
}

const scanData = { findings: [], score: 50, counts: {}, categories: {}, snapshot: {}, calls: 1 };

describe("Store.afterCommit", () => {
  test("runs at once outside a transaction, and after the outermost commit inside one", () => {
    const store = new Store(":memory:");
    const ran: string[] = [];
    store.afterCommit(() => ran.push("outside"));
    assert.deepEqual(ran, ["outside"]);
    const out = store.tx(() => {
      store.afterCommit(() => ran.push(`first, open: ${store.db.isTransaction}`));
      store.tx(() => store.afterCommit(() => ran.push(`nested, open: ${store.db.isTransaction}`)));
      assert.deepEqual(ran, ["outside"], "nothing runs before the commit, a nested transaction's included");
      return 42;
    });
    assert.equal(out, 42);
    assert.deepEqual(ran, ["outside", "first, open: false", "nested, open: false"]);
    store.close();
  });

  test("is dropped when the transaction rolls back", () => {
    const store = new Store(":memory:");
    const ran: string[] = [];
    assert.throws(
      () =>
        store.tx(() => {
          store.afterCommit(() => ran.push("outer"));
          store.tx(() => store.afterCommit(() => ran.push("nested")));
          throw new Error("rolled back");
        }),
      /rolled back/,
    );
    assert.equal(ran.length, 0);
    // Nothing is left over for the next transaction.
    store.tx(() => store.afterCommit(() => ran.push("next")));
    assert.deepEqual(ran, ["next"]);
    store.close();
  });

  test("a step that throws is logged by its class, and neither stops the others nor reaches the caller", () => {
    const store = new Store(":memory:");
    const ran: string[] = [];
    const lines = logged(() => {
      store.tx(() => {
        store.afterCommit(() => {
          throw new TypeError("a value that must not be logged");
        });
        store.afterCommit(() => ran.push("second"));
      });
      store.afterCommit(() => {
        throw new RangeError("another value");
      });
    });
    assert.deepEqual(ran, ["second"]);
    assert.equal(lines.length, 2);
    assert.match(lines[0], /TypeError/);
    assert.match(lines[1], /RangeError/);
    for (const line of lines) assert.doesNotMatch(line, /value/);
    store.close();
  });
});

describe("Store.openReadOnly", () => {
  const dir = mkdtempSync(join(tmpdir(), "keelson-readonly-"));
  after(() => rmSync(dir, { recursive: true, force: true }));

  test("reads what the writer keeps, and can't write", () => {
    const path = join(dir, "keelson.db");
    const writer = new Repo(new Store(path));
    const entity = writer.entities.create("Mock Group");
    const reader = Store.openReadOnly(path);
    assert.equal(reader.get<{ name: string }>("SELECT name FROM entities WHERE id = ?", entity.id)?.name, "Mock Group");
    // Its transactions only read: it never asks for the write lock.
    assert.equal(
      reader.tx(() => reader.get<{ n: number }>("SELECT count(*) AS n FROM entities")?.n),
      1,
    );
    assert.throws(
      () => reader.run("INSERT INTO entities (name, include_in_all, org_domains, notifications, position, created_at) VALUES ('x', 1, '[]', '{}', 9, 'now')"),
      /readonly/,
    );
    assert.throws(() => reader.db.exec("CREATE TABLE x (a)"), /readonly/);
    // What the writer commits later is seen by the next read.
    writer.entities.create("Other Ltd");
    assert.equal(reader.get<{ n: number }>("SELECT count(*) AS n FROM entities")?.n, 2);
    reader.close();
    writer.store.close();
  });

  test("refuses a schema older or newer than this code's, and migrates nothing", () => {
    for (const [name, version] of [
      ["older.db", MIGRATIONS.length - 1],
      ["newer.db", MIGRATIONS.length + 1],
      ["none.db", 0],
    ] as const) {
      const path = join(dir, name);
      const db = new DatabaseSync(path);
      if (version) {
        db.exec("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)");
        db.prepare("INSERT INTO schema_migrations (version, applied_at) VALUES (?, 'then')").run(version);
      } else db.exec("CREATE TABLE something_else (a)");
      db.close();
      assert.throws(
        () => Store.openReadOnly(path),
        (e: Error) => e.message.includes(`has database schema ${version}`) && e.message.includes(`expects schema ${MIGRATIONS.length}`),
        name,
      );
      const untouched = new DatabaseSync(path, { readOnly: true });
      const tables = (untouched.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name").all() as { name: string }[]).map((t) => t.name);
      assert.deepEqual(tables, version ? ["schema_migrations"] : ["something_else"], `${name} wasn't migrated`);
      untouched.close();
    }
  });
});

describe("Changes", () => {
  test("a listener that throws is logged and doesn't stop the others; unsubscribing stops one", () => {
    const changes = new Changes();
    const seen: string[] = [];
    const stop = changes.on(() => seen.push("first"));
    changes.on(() => {
      throw new Error("the change it was given");
    });
    changes.on(() => seen.push("third"));
    const lines = logged(() => changes.emit({ kind: "checks" }));
    assert.deepEqual(seen, ["first", "third"]);
    assert.equal(lines.length, 1);
    assert.doesNotMatch(lines[0], /given/);
    stop();
    // The throwing listener is still subscribed, so this emit logs too: caught here rather than printed by the test run.
    assert.equal(logged(() => changes.emit({ kind: "settings" })).length, 1);
    assert.deepEqual(seen, ["first", "third", "third"]);
  });
});

describe("what each repository tells", () => {
  test("entities and accounts: accounts, once per write that changed a row", () => {
    const { repo, take } = watched();
    const group = repo.entities.create("Mock Group");
    const other = repo.entities.create("Other Ltd");
    assert.deepEqual(take(), [{ kind: "accounts" }, { kind: "accounts" }]);

    repo.entities.update(group.id, { ...group, name: "Mock Group Renamed" });
    assert.deepEqual(take(), [{ kind: "accounts" }]);
    repo.entities.update(999, { ...group });
    assert.deepEqual(take(), [], "no such entity");

    repo.entities.move(other.id, "up");
    assert.deepEqual(take(), [{ kind: "accounts" }]);
    repo.entities.move(other.id, "up");
    assert.deepEqual(take(), [], "already first");

    repo.accounts.add({ id: "acct-1", name: "One", entityId: group.id, tokenId: "t1", tokenKind: "user" });
    repo.accounts.add({ id: "acct-2", name: "Two", entityId: group.id, tokenId: "t2", tokenKind: "user", provider: "vercel" });
    assert.deepEqual(take(), [{ kind: "accounts" }, { kind: "accounts" }]);

    repo.accounts.update("acct-1", { alias: "Production" });
    assert.deepEqual(take(), [{ kind: "accounts" }]);
    repo.accounts.update("nobody", { alias: "x" });
    assert.deepEqual(take(), [], "no such account");

    repo.accounts.move("acct-2", "up");
    assert.deepEqual(take(), [{ kind: "accounts" }]);
    repo.accounts.move("acct-2", "up");
    repo.accounts.move("nobody", "down");
    assert.deepEqual(take(), [], "nothing moved");

    repo.accounts.setEntity("acct-2", other.id);
    assert.deepEqual(take(), [{ kind: "accounts" }]);
    repo.accounts.setEntity("nobody", other.id);
    assert.deepEqual(take(), []);

    repo.accounts.remove("acct-2");
    assert.deepEqual(take(), [{ kind: "accounts" }]);
    repo.accounts.remove("acct-2");
    assert.deepEqual(take(), [], "already gone");

    // An entity's known addresses go with it, so its removal says so too.
    repo.entities.delete(other.id);
    assert.deepEqual(take(), [{ kind: "accounts" }, { kind: "addresses", entityIds: [other.id] }]);
    repo.entities.delete(other.id);
    assert.deepEqual(take(), []);
  });

  test("scans: scan, for each account a finished, failed, pruned or interrupted scan belongs to", () => {
    const { repo, take } = watched();
    const e = repo.entities.create("Mock Group");
    for (const id of ["acct-1", "acct-2"]) repo.accounts.add({ id, name: id, entityId: e.id, tokenId: id, tokenKind: "user" });
    take();

    const first = repo.scans.create("acct-1", "manual");
    assert.deepEqual(take(), [], "a scan that starts changes nothing the writer reads");
    repo.scans.complete(first.id, scanData);
    assert.deepEqual(take(), [{ kind: "scan", accountId: "acct-1" }]);

    const failed = repo.scans.create("acct-2", "manual");
    repo.scans.fail(failed.id, "The token was refused.", 1);
    assert.deepEqual(take(), [{ kind: "scan", accountId: "acct-2" }]);
    repo.scans.fail(999, "no such scan", 0);
    assert.deepEqual(take(), []);

    // A completed scan whose transaction rolls back tells nothing.
    const rolled = repo.scans.create("acct-1", "manual");
    assert.throws(() =>
      repo.store.tx(() => {
        repo.scans.complete(rolled.id, scanData);
        throw new Error("rolled back");
      }),
    );
    assert.deepEqual(take(), []);
    assert.equal(repo.store.get<{ status: string }>("SELECT status FROM scans WHERE id = ?", rolled.id)?.status, "running");

    // Interrupted scans of two accounts, one of them twice: one change per account.
    repo.scans.create("acct-2", "manual");
    repo.scans.create("acct-2", "schedule");
    repo.scans.recoverInterrupted();
    assert.deepEqual(
      take().sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b))),
      [
        { kind: "scan", accountId: "acct-1" },
        { kind: "scan", accountId: "acct-2" },
      ],
    );
    repo.scans.recoverInterrupted();
    assert.deepEqual(take(), [], "none left running");

    // Pruning tells only when it removed a scan.
    repo.scans.prune("acct-1", 30);
    assert.deepEqual(take(), []);
    // The interrupted scan, failed: a done scan that finished in the finding history's window is kept, as the scan that
    // stood before it would be, whenever it started.
    repo.store.run("UPDATE scans SET started_at = '2020-01-01T00:00:00.000Z' WHERE id = ?", rolled.id);
    const latest = repo.scans.create("acct-1", "manual");
    repo.scans.complete(latest.id, scanData);
    take();
    repo.scans.prune("acct-1", 30);
    assert.deepEqual(take(), [{ kind: "scan", accountId: "acct-1" }]);
  });

  test("triage: the fingerprints whose triage changed, and nothing for a change that changes nothing", () => {
    const { repo, take } = watched();
    const [a, b, c] = ["a", "b", "c"].map((x) => x.repeat(20));
    repo.findings.setTriage([a, b, a], { status: "in_progress", owner: "sam@mock.example" }, "admin");
    assert.deepEqual(take(), [{ kind: "triage", fingerprints: [a, b] }]);
    repo.findings.setTriage([a, c], { status: "in_progress", owner: "sam@mock.example" }, "admin");
    assert.deepEqual(take(), [{ kind: "triage", fingerprints: [c] }], "a already had it");
    repo.findings.setTriage([a], { owner: "sam@mock.example" }, "admin");
    assert.deepEqual(take(), []);
    assert.throws(() =>
      repo.store.tx(() => {
        repo.findings.setTriage([b], { status: "accepted" }, "admin");
        throw new Error("rolled back");
      }),
    );
    assert.deepEqual(take(), []);
    assert.equal(repo.findings.triageOf(b)?.status, "in_progress");
  });

  test("known addresses: the entities whose entries changed, old and new, or null when an entry is for every entity", () => {
    const { repo, take } = watched();
    const [one, two] = [repo.entities.create("One"), repo.entities.create("Two")].map((e) => e.id);
    take();
    const entry = (cidr: string, entityId: number | null) => ({ cidr, entityId, tags: ["Office"], note: null });

    const office = repo.addresses.put(entry("192.0.2.0/28", one), "admin");
    assert.deepEqual(take(), [{ kind: "addresses", entityIds: [one] }]);
    const shared = repo.addresses.put(entry("198.18.0.0/23", null), "admin");
    assert.deepEqual(take(), [{ kind: "addresses", entityIds: null }]);
    // The same range and entity again replaces its tags: still a write.
    repo.addresses.put({ ...entry("192.0.2.0/28", one), tags: ["Head office"] }, "admin");
    assert.deepEqual(take(), [{ kind: "addresses", entityIds: [one] }]);

    // An entry moved from one entity to another changes both.
    repo.addresses.update(office, entry("192.0.2.0/28", two), "admin");
    assert.deepEqual(take(), [{ kind: "addresses", entityIds: [one, two] }]);
    // From an entity to every entity, or back: every entity.
    repo.addresses.update(office, entry("192.0.2.0/28", null), "admin");
    assert.deepEqual(take(), [{ kind: "addresses", entityIds: null }]);
    repo.addresses.update(shared, entry("198.18.0.0/23", one), "admin");
    assert.deepEqual(take(), [{ kind: "addresses", entityIds: null }]);
    repo.addresses.update(999, entry("203.0.113.0/24", one), "admin");
    assert.deepEqual(take(), [], "no such entry");

    // Removing: the union of the entries' entities.
    const third = repo.addresses.put(entry("203.0.113.0/24", two), "admin");
    take();
    repo.addresses.remove([shared, third, 999]);
    assert.deepEqual(take(), [{ kind: "addresses", entityIds: [one, two] }]);
    repo.addresses.remove([office]);
    assert.deepEqual(take(), [{ kind: "addresses", entityIds: null }]);
    repo.addresses.remove([office, 999]);
    assert.deepEqual(take(), [], "already gone");

    // A batch tells once, when it commits, a batch inside it included.
    repo.addresses.batch(() => {
      repo.addresses.put(entry("192.0.2.16/28", two), "admin");
      repo.addresses.batch(() => repo.addresses.put(entry("192.0.2.32/28", one), "admin"));
      assert.deepEqual(take(), [], "nothing before the batch commits");
    });
    assert.deepEqual(take(), [{ kind: "addresses", entityIds: [one, two] }]);
    // A batch that fails changes nothing, so it tells nothing.
    assert.throws(() =>
      repo.addresses.batch(() => {
        repo.addresses.put(entry("192.0.2.48/28", null), "admin");
        throw new Error("the import failed");
      }),
    );
    assert.deepEqual(take(), []);
    assert.equal(repo.addresses.find("192.0.2.48/28", null), null);
    // Inside a transaction of the caller's, it waits for that one to commit.
    repo.store.tx(() => {
      repo.addresses.put(entry("192.0.2.64/28", one), "admin");
      assert.deepEqual(take(), []);
    });
    assert.deepEqual(take(), [{ kind: "addresses", entityIds: [one] }]);
  });

  test("vendors' lists: published, once per change of their ranges, and never for the same ranges again", () => {
    const { repo, take } = watched();
    assert.equal(repo.addresses.publishedVersion(), "", "no lists yet");
    const lists = [{ id: "github-hooks" as const, ranges: ["192.0.2.0/24"] }];
    repo.addresses.setPublished(lists, []);
    assert.deepEqual(take(), [{ kind: "published", lists }]);
    const version = repo.addresses.publishedVersion();
    assert.match(version, /^[0-9a-f]{32}$/);
    assert.deepEqual(repo.addresses.publishedLists(), lists);

    // The same array, or the same ranges in a new one (a refresh that changed nothing), tell nothing.
    repo.addresses.setPublished(lists, []);
    repo.addresses.setPublished([{ id: "github-hooks", ranges: ["192.0.2.0/24"] }], []);
    assert.deepEqual(take(), []);
    assert.equal(repo.addresses.publishedVersion(), version);

    // A range more is a change, and so is going back to none.
    const more = [{ id: "github-hooks" as const, ranges: ["192.0.2.0/24", "198.51.100.0/24"] }];
    repo.addresses.setPublished(more, []);
    assert.deepEqual(take(), [{ kind: "published", lists: more }]);
    assert.notEqual(repo.addresses.publishedVersion(), version);
    repo.addresses.setPublished([], []);
    assert.deepEqual(take(), [{ kind: "published", lists: [] }]);
    assert.equal(repo.addresses.publishedVersion(), "");
  });

  test("settings and checks: settings only when a readable setting changed, checks when an override was written", () => {
    const { repo, take } = watched();
    const settings = repo.settings.get();
    repo.settings.save({ ...settings, retentionDays: settings.retentionDays + 1 });
    assert.deepEqual(take(), [{ kind: "settings" }]);
    repo.settings.save(repo.settings.get());
    assert.deepEqual(take(), [], "saved as it was");
    // Values kept beside the settings, which the SQL data never holds.
    repo.settings.put("externalIds", { 1: "keelson-mock" });
    repo.settings.delete("externalIds");
    assert.deepEqual(take(), []);

    repo.settings.setOverride("CF-001", true, null);
    assert.deepEqual(take(), [{ kind: "checks" }]);
    repo.settings.setOverride("CF-001", false, "low");
    assert.deepEqual(take(), [{ kind: "checks" }]);
    repo.settings.setOverride("CF-001", false, null);
    assert.deepEqual(take(), [{ kind: "checks" }], "back to the default");
    repo.settings.setOverride("CF-001", false, null);
    assert.deepEqual(take(), [], "no override to remove");
  });

  test("what the SQL data doesn't hold tells nothing", () => {
    const { repo, take } = watched();
    repo.users.create({ username: "sam", name: null, role: "viewer", passwordHash: "", mustChangePassword: false, createdBy: null });
    assert.deepEqual(take(), []);
  });
});

// ── The fixtures ────────────────────────────────────────────────────────────────────

const DAY_MS = 86_400_000;

/** The account's latest scan. */
function latestScan(repo: Repo, accountId: string): { id: number; status: string; snapshot: string | null } {
  return repo.store.get<{ id: number; status: string; snapshot: string | null }>(
    "SELECT id, status, snapshot FROM scans WHERE account_id = ? ORDER BY id DESC LIMIT 1",
    accountId,
  )!;
}

/** Each account's latest scan: its status and its findings' fingerprints, sorted. */
function scanned(repo: Repo): Record<string, { status: string; fingerprints: string[] }> {
  return Object.fromEntries(
    repo.accounts.list().map((a) => {
      const latest = latestScan(repo, a.id);
      const fingerprints = repo.store
        .all<{ fingerprint: string }>("SELECT fingerprint FROM findings WHERE scan_id = ?", latest.id)
        .map((f) => f.fingerprint)
        .sort();
      return [a.id, { status: latest.status, fingerprints }];
    }),
  );
}

/** A date and time as JSON text holds it. */
const DATE_TIME = /\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?/g;

/**
 * `value` as text that two seedings of one world must give alike. Dates with a time are removed: the scans' own clock
 * writes some (when a scan ran, the start of the week an activity list covers). Every array's items and every object's
 * keys are sorted: which answer comes first decides some orders (the coverage list), and the data store's rows have
 * none. Day counts and plain dates stay, since the mocks' clock is what keeps them the same (dev/mock/clock.ts).
 */
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).sort().join(",")}]`;
  if (value !== null && typeof value === "object") {
    const fields = Object.entries(value).sort(([a], [b]) => (a < b ? -1 : 1));
    return `{${fields.map(([k, v]) => `${JSON.stringify(k)}:${canonical(v)}`).join(",")}}`;
  }
  if (typeof value === "string") return JSON.stringify(value.replace(DATE_TIME, "<time>"));
  return JSON.stringify(value);
}

/**
 * What the data store's rows of these accounts are made from, as canonical() text: each latest scan's snapshot, and each
 * of its findings' check, resource, severity, title, detail and evidence, by fingerprint.
 */
function latestRows(repo: Repo, accountIds: readonly string[]): Record<string, string> {
  const rows: Record<string, string> = {};
  for (const id of accountIds) {
    const scan = latestScan(repo, id);
    rows[`${id} snapshot`] = canonical(scan.snapshot === null ? null : JSON.parse(scan.snapshot));
    const findings = repo.store.all<{
      fingerprint: string;
      check_id: string;
      resource: string;
      severity: string;
      title: string;
      detail: string | null;
      evidence: string | null;
    }>("SELECT fingerprint, check_id, resource, severity, title, detail, evidence FROM findings WHERE scan_id = ?", scan.id);
    for (const f of findings) {
      const evidence = f.evidence === null ? null : JSON.parse(f.evidence);
      rows[`${id} ${f.fingerprint}`] = canonical({ check: f.check_id, resource: f.resource, severity: f.severity, title: f.title, detail: f.detail, evidence });
    }
  }
  return rows;
}

/** IAM-008's detail on the mock's ci-deploy token, in the account's latest scan. */
function lastUsed(repo: Repo, accountId: string): (string | null)[] {
  return repo.store
    .all<{ detail: string | null }>(
      "SELECT detail FROM findings WHERE scan_id = ? AND check_id = 'IAM-008' AND resource = 'ci-deploy'",
      latestScan(repo, accountId).id,
    )
    .map((f) => f.detail);
}

/** The mock's token ci-deploy was last used 200 days before the instant the mocks' clock is fixed at, so every scan counts 200. */
const LAST_USED = ['"ci-deploy" was last used 200 days ago.'];

describe("the mock worlds", () => {
  test("two entities: Mock Group is the same with or without Other Ltd, and every run gives the same rows", async () => {
    const restore = installMocks();
    const restorePacing = unpaced();
    const seed = async (withOther: boolean) => {
      const repo = new Repo(new Store(":memory:"));
      const vault = new TokenVault(null);
      const scanner = new Scanner(repo, vault, () => {});
      await seedTwoEntities(repo, vault, scanner, { withOther });
      scanner.close();
      return repo;
    };
    try {
      const [alone, both, again] = [await seed(false), await seed(true), await seed(true)];
      const group = (repo: Repo) => repo.entities.list().find((e) => e.name === "Mock Group")!.id;
      assert.equal(group(alone), group(both));
      const mine = (repo: Repo) => Object.fromEntries(Object.entries(scanned(repo)).filter(([id]) => repo.accounts.get(id)!.entityId === group(repo)));
      assert.deepEqual(mine(both), mine(alone), "Mock Group's accounts and findings don't depend on Other Ltd");
      assert.deepEqual(scanned(again), scanned(both), "the same rows in every run");
      for (const [id, s] of Object.entries(scanned(both))) {
        assert.equal(s.status, "done", id);
        assert.ok(s.fingerprints.length, `${id} found something`);
      }
      // Row for row, not only by fingerprint: each finding's words and evidence, day counts included, and each snapshot.
      const accountsOf = (repo: Repo, entityId?: number) =>
        repo.accounts
          .list()
          .filter((a) => entityId === undefined || a.entityId === entityId)
          .map((a) => a.id);
      const groupRows = latestRows(alone, accountsOf(alone, group(alone)));
      assert.deepEqual(latestRows(both, accountsOf(both, group(both))), groupRows, "Mock Group's rows don't depend on Other Ltd");
      assert.deepEqual(latestRows(again, accountsOf(again, group(again))), groupRows, "Mock Group's rows are the same in every run");
      assert.deepEqual(latestRows(again, accountsOf(again)), latestRows(both, accountsOf(both)), "every account's rows are the same in every run");
      // Seeding fixes the mocks' clock at the process's one instant, so a day count doesn't depend on how long an answer took.
      assert.equal(mockClock.at, MOCK_INSTANT);
      for (const repo of [alone, both, again]) assert.deepEqual(lastUsed(repo, MOCK_ACCOUNT), LAST_USED);
      // To the millisecond: the audit log entry the mock dates a day before that instant, as the snapshot keeps it.
      const audit = (repo: Repo) =>
        (JSON.parse(latestScan(repo, MOCK_ACCOUNT).snapshot!) as { activity: { events: { when: string }[] } }).activity.events.map((e) => e.when);
      for (const repo of [alone, both, again]) assert.deepEqual(audit(repo), [new Date(MOCK_INSTANT - DAY_MS).toISOString()]);
      assert.deepEqual([...new Set(alone.accounts.list().map((a) => a.provider))].sort(), ["aws", "cloudflare", "github", "internet", "vercel"]);
      assert.equal(alone.entities.list().length, 1);

      // Other Ltd's markers, only in Other Ltd.
      const other = both.entities.list().find((e) => e.name === OTHER_LTD_MARKERS.entity)!;
      assert.deepEqual(
        both.accounts
          .list()
          .filter((a) => a.entityId === other.id)
          .map((a) => a.provider)
          .sort(),
        ["cloudflare", "gitea"],
      );
      assert.equal(both.accounts.get(MOCK_ACCOUNT_2)!.alias, OTHER_LTD_MARKERS.alias);
      assert.deepEqual(
        both.addresses
          .list()
          .filter((e) => e.tags.includes(OTHER_LTD_MARKERS.tag))
          .map((e) => e.entityId),
        [other.id],
      );
      const triaged = both.store.all<{ fingerprint: string; owner: string; note: string }>("SELECT fingerprint, owner, note FROM triage");
      assert.deepEqual(
        triaged.map((t) => [t.owner, t.note]),
        [[OTHER_LTD_MARKERS.owner, OTHER_LTD_MARKERS.note]],
      );
      assert.ok(scanned(both)[MOCK_ACCOUNT_2].fingerprints.includes(triaged[0].fingerprint), "triage on one of Other Ltd's findings");
      assert.deepEqual(
        both.store.all<{ fingerprint: string }>("SELECT fingerprint FROM triage"),
        again.store.all<{ fingerprint: string }>("SELECT fingerprint FROM triage"),
      );
    } finally {
      restorePacing();
      restore();
    }
  });

  test("the full mock: the mock server's three entities, every platform scanned, the same rows in every run, in a store another process can open", async () => {
    const [m, again] = [await scannedMock({ entities: "full" }), await scannedMock({ entities: "full" })];
    const every = (repo: Repo) => repo.accounts.list().map((a) => a.id);
    assert.deepEqual(latestRows(again.repo, every(again.repo)), latestRows(m.repo, every(m.repo)), "the same rows in every run");
    for (const repo of [m.repo, again.repo]) assert.deepEqual(lastUsed(repo, MOCK_ACCOUNT), LAST_USED);
    // Mock Co's past is dated by the mocks' clock too, to the millisecond: its first scan three weeks before the clock's
    // instant, and each triage change at the same time in every run.
    const firstScan = (repo: Repo) =>
      repo.store.get<{ started_at: string }>("SELECT started_at FROM scans WHERE account_id = ? ORDER BY id LIMIT 1", MOCK_ACCOUNT)!;
    assert.equal(firstScan(m.repo).started_at, new Date(MOCK_INSTANT - 21 * DAY_MS).toISOString());
    const past = (repo: Repo) =>
      repo.store
        .all<{ fingerprint: string; at: string; changes: string }>("SELECT fingerprint, at, changes FROM triage_events ORDER BY id")
        .map((e) => ({ ...e }));
    assert.deepEqual(past(again.repo), past(m.repo));
    again.cleanup();

    assert.deepEqual(
      m.repo.entities.list().map((e) => [e.name, e.includeInAll]),
      [
        ["Mock Group", true],
        ["Other Ltd", false],
        ["Side Projects", true],
      ],
    );
    const group = m.repo.entities.list()[0].id;
    assert.deepEqual(
      [
        ...new Set(
          m.repo.accounts
            .list()
            .filter((a) => a.entityId === group)
            .map((a) => a.provider),
        ),
      ].sort(),
      [...PLATFORMS, "internet"].sort(),
    );
    for (const [id, s] of Object.entries(scanned(m.repo))) assert.equal(s.status, "done", id);
    assert.ok(m.repo.store.get<{ n: number }>("SELECT count(*) AS n FROM triage_events")!.n > 0, "Mock Co has a triage history");
    assert.ok(m.repo.scans.latest(MOCK_ACCOUNT));
    const reader = Store.openReadOnly(join(m.dataDir, "keelson.db"));
    assert.equal(reader.get<{ n: number }>("SELECT count(*) AS n FROM accounts")!.n, m.repo.accounts.list().length);
    reader.close();
    m.cleanup();
    m.cleanup();
    assert.equal(existsSync(m.dataDir), false);
  });

  test("installing the mocks leaves Sonar's waits between requests alone; a test's seeding turns them off and puts them back", async () => {
    const real = { ...pacing };
    assert.ok(
      Object.values(real).every((ms) => ms > 0),
      "the real waits to start with",
    );
    // The mock server installs the mocks for good and seeds without unpaced(), so its Sonar scans wait as they always have.
    const restore = installMocks();
    assert.deepEqual({ ...pacing }, real);
    const restorePacing = unpaced();
    assert.ok(Object.values(pacing).every((ms) => ms === 0));
    restorePacing();
    restore();
    assert.deepEqual({ ...pacing }, real);
    const m = await scannedMock({ entities: "two" });
    assert.deepEqual({ ...pacing }, real, "scannedMock puts them back");
    m.cleanup();
  });
});

describe("a generation written by hand", () => {
  const dir = mkdtempSync(join(tmpdir(), "keelson-fixture-"));
  after(() => rmSync(dir, { recursive: true, force: true }));
  const entities = [
    {
      entityId: 1,
      accounts: [
        { accountId: "acct-1", platform: "cloudflare" as const },
        { accountId: "acct-2", platform: "aws" as const },
      ],
    },
    { entityId: 2, accounts: [{ accountId: "acct-3", platform: "cloudflare" as const }] },
    { entityId: 3, accounts: [] },
  ];
  const finding = (account: string, fp: string) => ({
    account_id: account,
    fingerprint: fp.repeat(20),
    scan_id: 7,
    check_id: "CF-001",
    severity: "high",
    category: "dns",
    resource: "www.mock.example",
    title: "A record points nowhere",
    is_open: true,
  });

  test("one table of each scope, the account table as wide as the catalog allows", () => {
    assert.deepEqual(
      FIXTURE_TABLES.map((t) => t.scope),
      ["global", "entity", "account"],
    );
    const findings = FIXTURE_TABLES[2];
    assert.equal(findings.columns.length + 3, 199, "199 columns with the three standard ones");
    assert.deepEqual(
      new Set(findings.columns.map((c) => c.type)),
      new Set(["text", "integer", "real", "boolean", "timestamp", "date", "json", "cidr", "inet"]),
    );
  });

  test("the SQLite store's layout: internal tables, templates, a table per entity, shapes", () => {
    const { file, physical } = writeFixtureGeneration(join(dir, "store"), {
      generation: 4,
      entities,
      rows: {
        checks: [
          {
            check_id: "CF-001",
            platform: "cloudflare",
            category: "dns",
            severity: "high",
            title: "A check",
            disabled: false,
            attack_path: null,
            spans: ["aws"],
          },
        ],
        entity_domains: [
          { entity_id: 1, domain: "mock.example" },
          { entity_id: 2, domain: "other.example" },
        ],
        findings: [
          { ...finding("acct-1", "a"), evidence: { port: 22 }, address: "192.0.2.10", network: "192.0.2.0/24", score: 7.5, extra_004: false },
          finding("acct-2", "b"),
          finding("acct-3", "c"),
        ],
      },
    });
    assert.equal(file, join(dir, "store", "store-4.db"));
    assert.equal(statSync(file).mode & 0o777, 0o600);
    assert.deepEqual(
      [...physical.keys()].sort(),
      ["0:checks", "0:entity_domains", "0:findings", "1:entity_domains", "1:findings", "2:entity_domains", "2:findings", "3:entity_domains"],
      "templates at 0, account tables only where an entity has accounts",
    );
    for (const name of physical.values()) assert.match(name, /^__kd_t_[a-z2-7]{20}$/);

    const db = new DatabaseSync(file, { readOnly: true });
    try {
      assert.equal((db.prepare("PRAGMA journal_mode").get() as { journal_mode: string }).journal_mode, "wal");
      const meta = Object.fromEntries(
        (db.prepare("SELECT key, value FROM __kd_x_meta").all() as { key: string; value: string }[]).map((r) => [r.key, r.value]),
      );
      assert.equal(meta.layout, String(LAYOUT));
      assert.equal(meta.generation, "4");
      assert.ok(meta.built_at && meta.today && meta["group:findings"]);
      assert.equal(meta["rows:findings"], "3");

      const mapped = db.prepare("SELECT entity_id, logical, physical, hash FROM __kd_x_tables").all() as {
        entity_id: number;
        logical: string;
        physical: string;
        hash: string;
      }[];
      for (const m of mapped) assert.equal(physical.get(`${m.entity_id}:${m.logical}`), m.physical);
      const shapes = db.prepare("SELECT logical, hash, shape FROM __kd_x_shapes").all() as { logical: string; hash: string; shape: string }[];
      assert.equal(shapes.length, FIXTURE_TABLES.length);
      for (const s of shapes) {
        assert.match(s.hash, /^[0-9a-f]{16}$/);
        assert.ok(mapped.filter((m) => m.logical === s.logical).every((m) => m.hash === s.hash));
        const shape = JSON.parse(s.shape);
        assert.deepEqual(Object.keys(shape), ["name", "scope", "alsoGlobal", "columns", "key", "indexes", "narrow"]);
        if (shape.scope === "account") {
          assert.deepEqual(
            shape.columns.slice(0, 3).map((c: { name: string }) => c.name),
            ["account_id", "entity_id", "platform"],
          );
          assert.deepEqual(shape.key, ["account_id", "fingerprint"]);
          assert.equal(shape.columns.length, 199);
        }
        if (shape.scope === "entity") assert.deepEqual(shape.key, ["entity_id", "domain"]);
      }

      // Physical tables: STRICT, the narrow one without a rowid, account_id and platform stored but never entity_id.
      const ddl = (name: string) => (db.prepare("SELECT sql FROM sqlite_schema WHERE name = ?").get(name) as { sql: string }).sql;
      for (const name of physical.values()) assert.match(ddl(name), /\) STRICT/);
      assert.match(ddl(physical.get("1:entity_domains")!), /WITHOUT ROWID$/);
      const columns = (name: string) => (db.prepare("SELECT name FROM pragma_table_info(?)").all(name) as { name: string }[]).map((c) => c.name);
      assert.deepEqual(columns(physical.get("1:findings")!).slice(0, 3), ["account_id", "platform", "fingerprint"]);
      assert.equal(columns(physical.get("1:findings")!).length, 198);
      assert.ok(!columns(physical.get("1:entity_domains")!).includes("entity_id"));
      const indexes = db
        .prepare("SELECT name FROM sqlite_schema WHERE type = 'index' AND tbl_name = ? AND sql IS NOT NULL")
        .all(physical.get("1:findings")!) as {
        name: string;
      }[];
      assert.equal(indexes.length, 2);
      for (const i of indexes) assert.match(i.name, /^__kd_i_[a-z2-7]{20}$/);

      // Rows went to their entity's tables, as SQLite stores them.
      const rows = db
        .prepare(`SELECT account_id, platform, fingerprint, is_open, evidence, score, extra_004 FROM "${physical.get("1:findings")}" ORDER BY account_id`)
        .all();
      assert.deepEqual(
        rows.map((r) => ({ ...r })),
        [
          { account_id: "acct-1", platform: "cloudflare", fingerprint: "a".repeat(20), is_open: 1, evidence: '{"port":22}', score: 7.5, extra_004: 0 },
          { account_id: "acct-2", platform: "aws", fingerprint: "b".repeat(20), is_open: 1, evidence: null, score: null, extra_004: null },
        ],
      );
      assert.equal((db.prepare(`SELECT count(*) AS n FROM "${physical.get("0:findings")}"`).get() as { n: number }).n, 0, "templates are empty");
      assert.deepEqual(
        (db.prepare(`SELECT domain FROM "${physical.get("2:entity_domains")}"`).all() as { domain: string }[]).map((r) => r.domain),
        ["other.example"],
      );
      assert.deepEqual(
        (db.prepare("SELECT account_id, entity_id, platform FROM __kd_x_accounts ORDER BY account_id").all() as object[]).map((r) => ({ ...r })),
        [
          { account_id: "acct-1", entity_id: 1, platform: "cloudflare" },
          { account_id: "acct-2", entity_id: 1, platform: "aws" },
          { account_id: "acct-3", entity_id: 2, platform: "cloudflare" },
        ],
      );
    } finally {
      db.close();
    }
  });

  test("refuses rows it can't place, without writing a value into the error", () => {
    const write = (rows: Record<string, Row[]>, generation: number) => () => writeFixtureGeneration(join(dir, "bad"), { generation, entities, rows });
    assert.throws(write({ zones: [] }, 1), /no table "zones"/);
    assert.throws(write({ findings: [{ ...finding("acct-1", "a"), secret_column: "x" }] }, 2), /no column "secret_column"/);
    assert.throws(write({ findings: [finding("someone-else", "a")] }, 3), /an account no entity holds/);
    assert.throws(write({ findings: [{ ...finding("acct-1", "a"), is_open: "very-secret-value" }] }, 4), (e: Error) => !e.message.includes("very-secret"));
    assert.throws(write({ entity_domains: [{ entity_id: 9, domain: "x.example" }] }, 5), /an entity the fixture doesn't have/);
    // A write that fails leaves no file behind.
    assert.deepEqual(readdirSync(join(dir, "bad")), []);
    // A generation's file name is never reused.
    writeFixtureGeneration(join(dir, "again"), { generation: 1, entities, rows: {} });
    assert.throws(() => writeFixtureGeneration(join(dir, "again"), { generation: 1, entities, rows: {} }), /EEXIST/);
  });
});
