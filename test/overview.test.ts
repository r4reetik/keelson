// The Overview's comparison with an earlier time (src/server/progress.ts, src/shared/overview.ts): which scan each
// account is compared with, and that only what a scan looked for again and didn't find is told as an improvement.

import { afterEach, beforeEach, describe, test } from "node:test";
import assert from "node:assert/strict";
import { installMockCloudflare, MOCK_ACCOUNT, MOCK_ACCOUNT_2, MOCK_TOKEN_2 } from "../dev/mock/cloudflare.ts";
import { seedAccount } from "../dev/mock/accounts.ts";
import { makeApp } from "./helpers/app.ts";
import { DAY_MS } from "../src/shared/time.ts";
import { verdictOf, type OverviewChange, type OverviewChanges } from "../src/shared/overview.ts";
import type { OverviewData } from "../src/shared/api.ts";
import type { Severity } from "../src/shared/severity.ts";
import type { Result } from "../src/core/types.ts";

type Made = { check: string; resource: string; severity?: Severity; category?: string; source?: string };
const CATEGORY = "DNS";
const day = (days: number) => new Date(Date.now() - days * DAY_MS).toISOString();

describe("what changed since then", () => {
  let restore: () => void;
  let t: ReturnType<typeof makeApp>;
  beforeEach(() => {
    restore = installMockCloudflare();
    t = makeApp({ configured: true });
  });
  afterEach(() => {
    t.cleanup();
    restore();
  });

  /** A done scan `days` ago with these findings, its checks' results and, optionally, the sources it couldn't read. */
  const scan = (days: number, made: Made[], o: { account?: string; ran?: string[]; skipped?: string[]; total?: number } = {}) => {
    const account = o.account ?? MOCK_ACCOUNT;
    const { id } = t.repo.scans.create(account, "test");
    const ran = o.ran ?? ["DNS-001", "DNS-002", "WAF-001"];
    t.repo.scans.complete(id, {
      findings: made.map(
        (m) =>
          ({
            fingerprint: `${account.slice(0, 4)}-${m.check}-${m.resource}`,
            checkId: m.check,
            source: m.source ?? "custom",
            severity: m.severity ?? "high",
            category: m.category ?? CATEGORY,
            zone: "mock.example",
            resource: m.resource,
            title: `${m.check} title`,
            link: "",
            pass: false,
          }) as unknown as Result,
      ),
      score: 0,
      counts: {},
      categories: { [CATEGORY]: { total: o.total ?? 100, evaluated: 10 }, "WAF & bots": { total: 50, evaluated: 5 } },
      snapshot: {
        checks: Object.fromEntries(ran.map((c) => [c, { evaluated: 1, failed: 0 }])),
        coverage: o.skipped ? [{ key: "dnsRecords", label: "DNS records", ok: false, skippedChecks: o.skipped }] : [],
      },
      calls: 1,
    });
    t.repo.store.run("UPDATE scans SET started_at = ?, finished_at = ? WHERE id = ?", day(days), day(days), id);
    return id;
  };
  const overview = (since = "7d", scope = "all") => t.json(`/api/overview?since=${since}&scope=${scope}`) as Promise<OverviewData>;
  const change = async (since = "7d", scope = "all"): Promise<OverviewChange> => (await overview(since, scope)).change!;
  const settle = (fp: string, days: number, status: "accepted" | "false_positive" | "open") => {
    t.repo.findings.setTriage([fp], { status }, "admin");
    t.repo.store.run("UPDATE triage_events SET at = ? WHERE id = (SELECT MAX(id) FROM triage_events)", day(days));
  };
  const a = { check: "DNS-001", resource: "a" };
  const b = { check: "DNS-001", resource: "b" };
  const c = { check: "DNS-002", resource: "c", severity: "critical" as const };

  test("each period compares with the scan that stood then", async () => {
    scan(40, [a, b, c]);
    scan(10, [a, b]);
    scan(2, [a]);
    scan(0, []);
    const got: Record<string, unknown> = {};
    for (const p of ["scan", "7d", "30d", "90d"]) {
      const x = await change(p);
      got[p] = [x.resolved, x.urgent, x.late];
    }
    // Ninety days reach further back than the first scan, so that one stands in and is said to.
    assert.deepEqual(got, { scan: [1, -1, 0], "7d": [2, -2, 0], "30d": [3, -3, 0], "90d": [3, -3, 1] });
    assert.deepEqual((await overview()).change, await change("7d"), "a week unless asked otherwise");
    assert.equal((await t.call("/api/overview?since=forever")).status, 400);
  });

  test("a check's findings then and now decide whether it got better or worse", async () => {
    scan(8, [a, b, c]);
    scan(0, [a, { check: "WAF-001", resource: "x", severity: "low", category: "WAF & bots" }]);
    const x = await change();
    assert.deepEqual(
      x.better.map((k) => [k.checkId, k.before, k.now]),
      [
        ["DNS-002", 1, 0],
        ["DNS-001", 2, 1],
      ],
      "worst first",
    );
    assert.deepEqual(
      x.worse.map((k) => [k.checkId, k.before, k.now]),
      [["WAF-001", 0, 1]],
    );
    assert.equal(x.failing, 0, "two checks failed then, and two do now");
    assert.deepEqual((await overview()).checks, { failing: 2, ran: 3, skipped: 0 });
    // Failing weight went from 22 to 6 of the category's 100.
    assert.equal(x.categories[CATEGORY], 16);
    assert.equal(verdictOf(x), "better");
  });

  test("accepting a risk raises the score, and isn't told as an improvement", async () => {
    scan(8, [a, b]);
    scan(0, [a, b]);
    settle(`${MOCK_ACCOUNT.slice(0, 4)}-DNS-001-a`, 1, "accepted");
    const x = await change();
    assert.deepEqual([x.settled, x.resolved, x.better.length], [1, 0, 0]);
    assert.ok(x.score! > 0 && x.urgent === -1, "the numbers on screen do change");
    assert.deepEqual(x.worked, { weight: 0, urgent: 0, categories: {} });
    assert.equal(verdictOf(x), "accepted");
  });

  test("triage is read as it was on the day compared with", async () => {
    scan(8, [a, b]);
    scan(0, [a, b]);
    // Accepted before the earlier scan: settled on both sides, so nothing changed.
    settle(`${MOCK_ACCOUNT.slice(0, 4)}-DNS-001-a`, 9, "accepted");
    let x = await change();
    assert.deepEqual([x.settled, x.score, x.urgent], [0, 0, 0]);
    assert.equal(verdictOf(x), "same");
    // Opened again since: it counts now and didn't then, but it isn't new.
    settle(`${MOCK_ACCOUNT.slice(0, 4)}-DNS-001-a`, 1, "open");
    x = await change();
    assert.deepEqual([x.added, x.lapsed, x.urgent], [0, 1, 1]);
    assert.equal(verdictOf(x), "same");
  });

  test("a finding whose check didn't run again isn't resolved", async () => {
    scan(8, [a, c, { check: "WAF-001", resource: "x" }]);
    // DNS-001 couldn't read its source, WAF-001 was turned off, and only DNS-002 looked and found nothing.
    scan(0, [], { ran: ["DNS-002"], skipped: ["DNS-001"] });
    t.repo.settings.setOverride("WAF-001", true, null);
    const x = await change();
    assert.deepEqual([x.resolved, x.unread, x.urgent], [1, 2, -1]);
    assert.deepEqual(
      x.better.map((k) => k.checkId),
      ["DNS-002"],
    );
    assert.deepEqual((await overview()).checks, { failing: 0, ran: 1, skipped: 1 });
  });

  test("a check that is off, can't run or skipped itself never makes the page say it improved", async () => {
    // The score rises in each: the failing check's weight is gone from it.
    for (const last of [{ ran: ["DNS-002"], skipped: ["DNS-001"] }, { ran: ["DNS-002"] }]) {
      scan(8, [a, { ...c, severity: "medium" }]);
      scan(0, [{ ...c, severity: "medium" }], { ...last, total: 94 });
      const x = await change();
      assert.ok(x.score! > 0);
      assert.deepEqual([x.resolved, x.unread, x.worked.weight, x.better.length, verdictOf(x)], [0, 1, 0, 0, "same"]);
      t.repo.store.run("DELETE FROM scans");
    }
  });

  test("Security Center's insights are resolved only while they can be read", async () => {
    const insight = { check: "SC:exposed_rdp", resource: "h", severity: "critical" as const, source: "security_center" };
    scan(8, [insight]);
    const last = scan(0, []);
    let x = await change();
    assert.deepEqual([x.resolved, x.unread, verdictOf(x)], [1, 0, "better"]);
    const snapshot = JSON.stringify({ checks: {}, coverage: [{ key: "securityCenter", label: "Security Center insights", ok: false, skippedChecks: [] }] });
    t.repo.store.run("UPDATE scans SET snapshot = ? WHERE id = ?", snapshot, last);
    t.repo.scans.forget();
    x = await change();
    assert.deepEqual([x.resolved, x.unread, verdictOf(x)], [0, 1, "same"]);
  });

  test("changing a check's severity isn't an improvement", async () => {
    for (const severity of ["low", "info"] as const) {
      scan(8, [a]);
      scan(0, [{ ...a, severity }]);
      const x = await change();
      assert.deepEqual([x.added, x.resolved, x.worked.weight, x.failing, verdictOf(x)], [0, 0, 0, 0, "same"], severity);
      t.repo.store.run("DELETE FROM scans");
    }
    scan(8, [{ ...a, severity: "info" }]);
    scan(0, [a]);
    const x = await change();
    assert.deepEqual([x.added, x.lapsed, x.failing, verdictOf(x)], [0, 0, 0, "same"], "raised from info");
  });

  test("a new finding from a check with no earlier result is said to be one", async () => {
    scan(8, [], { ran: ["DNS-001"] });
    scan(0, [a, c]);
    const x = await change();
    assert.deepEqual([x.added, x.firstResults], [2, 1]);
    // The critical one is from a check that looked for the first time: only the other is known to have appeared.
    assert.deepEqual([x.worked, x.worse.map((k) => k.checkId), x.failing], [{ weight: 6, urgent: 1, categories: { [CATEGORY]: 6 } }, ["DNS-001"], 1]);
  });

  test("an account with one scan isn't compared, and the first scan of all has nothing to compare", async () => {
    scan(0, [a]);
    assert.equal((await overview()).change, null);
    assert.equal((await overview("scan")).change, null);
    seedAccount(t.repo, t.vault, { id: MOCK_ACCOUNT_2, token: MOCK_TOKEN_2, name: "Other Ltd", entity: "Other Ltd" });
    scan(9, [a, b], { account: MOCK_ACCOUNT_2 });
    scan(0, [a], { account: MOCK_ACCOUNT_2 });
    const x = await change();
    assert.deepEqual([x.compared, x.uncompared, x.resolved, x.added], [1, 1, 1, 0]);
    assert.deepEqual(Object.keys(x.accounts), [MOCK_ACCOUNT_2]);
    // Nothing of one entity in another's view.
    const mine = t.repo.accounts.get(MOCK_ACCOUNT)!.entityId;
    assert.equal((await overview("7d", `e:${mine}`)).change, null);
  });

  test("an account not scanned since then is said to be that, not unchanged", async () => {
    scan(12, [a]);
    // Accepted after the scan and before the week began: nothing of this week's.
    settle(`${MOCK_ACCOUNT.slice(0, 4)}-DNS-001-a`, 10, "accepted");
    const x = await change();
    assert.deepEqual([x.compared, x.stale, x.added, x.resolved, x.settled, x.score, verdictOf(x)], [1, 1, 0, 0, 0, 0, "unscanned"]);
  });

  test("the short lists open in full, within the view", async () => {
    const many = Array.from({ length: 9 }, (_, i) => ({ check: "DNS-001", resource: `r${i}` }));
    scan(8, many);
    scan(0, [c]);
    const x = await change();
    assert.deepEqual([x.resolved, x.resolvedFindings.length], [9, 5]);
    const all = (await t.json("/api/overview/changes?since=7d&scope=all")) as OverviewChanges;
    assert.equal(all.resolvedFindings.length, 9);
    assert.deepEqual(
      all.newFindings.map((f) => f.resource),
      ["c"],
    );
    const other = seedAccount(t.repo, t.vault, { id: MOCK_ACCOUNT_2, token: MOCK_TOKEN_2, name: "Other Ltd", entity: "Other Ltd" });
    assert.deepEqual(await t.json(`/api/overview/changes?scope=e:${other.entityId}`), { worse: [], better: [], newFindings: [], resolvedFindings: [] });
  });
});

test("after real scans, the change since then is what the trend shows", async () => {
  const restore = installMockCloudflare();
  const t = makeApp({ configured: true });
  try {
    await t.scanner.start("test").done;
    await t.scanner.start("test").done;
    const first = t.repo.scans.trend(MOCK_ACCOUNT)[0];
    t.repo.store.run("UPDATE scans SET started_at = ?, finished_at = ? WHERE id = ?", day(9), day(9), first.id);
    const fp = t.repo.findings.forScan(first.id, t.repo.settings.get().slaDays).find((f) => f.severity === "critical" || f.severity === "high")!.fingerprint;
    t.repo.findings.setTriage([fp], { status: "accepted" }, "admin");
    const o = (await t.json(`/api/overview?scope=a:${MOCK_ACCOUNT}`)) as OverviewData;
    const [then, now] = [o.trend[0], o.trend.at(-1)!];
    assert.equal(o.change!.score, Math.round((now.score! - then.score!) * 10) / 10, "the score's change is the chart's");
    const high = (p: typeof then) => (p.counts.critical ?? 0) + (p.counts.high ?? 0);
    assert.equal(o.change!.urgent, high(now) - high(then));
  } finally {
    t.cleanup();
    restore();
  }
});

test("the verdict needs all findings and the critical and high ones to agree", () => {
  const v = (weight: number, urgent: number, o: { score?: number; settled?: number; stale?: number } = {}) =>
    verdictOf({ compared: 2, stale: 0, score: 0, settled: 0, ...o, worked: { weight, urgent } });
  assert.deepEqual(
    [v(-9, -2), v(-3, 0), v(0, -1), v(9, 2), v(1, 0), v(-4, 1), v(4, -1), v(0, 0)],
    ["better", "better", "better", "worse", "worse", "mixed", "mixed", "same"],
  );
  assert.equal(v(0, 0, { score: 4, settled: 1 }), "accepted");
  assert.equal(v(0, 0, { score: 4 }), "same", "a check that was turned off raises the score too");
  assert.equal(v(6, 1, { score: 4, settled: 9 }), "worse", "accepting risks doesn't hide what got worse");
  assert.equal(v(0, 0, { stale: 2 }), "unscanned");
  assert.equal(v(-6, -1, { stale: 1 }), "better");
});
