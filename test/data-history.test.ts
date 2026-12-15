// The history's transitions (src/data/project/history.ts) on scripted days: findings
// opened, resolved and reopened; two scans on one day, the second replacing the first; days
// without a scan carried; fill-in seeding the window's first day from the scan before it
// without counting what it seeds as opened; a retentionDays shorter than 90; and the daily
// counts against what /api/overview's trend computes for the same scans. The tests keep the
// three tables in memory and apply what each call returns, as the writer applies it to
// the data store.

import { describe, test } from "node:test";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { HISTORY_DAYS, history } from "../src/data/project/history.ts";
import type { DayChange, DayFinding, Row, SpanRow } from "../src/data/project/types.ts";
import { fingerprint, severityCounts } from "../src/core/engine.ts";
import type { Result } from "../src/core/types.ts";
import { SEVERITIES, type Severity } from "../src/shared/severity.ts";
import { DAY_MS, isoDate } from "../src/shared/time.ts";
import { makeApp } from "./helpers/app.ts";
import { MOCK_ACCOUNT } from "../dev/mock/cloudflare.ts";

const addDays = (day: string, n: number): string => isoDate(Date.parse(`${day}T00:00:00.000Z`) + n * DAY_MS);
const dayOf = (at: string): string => at.slice(0, 10);
const keyOf = (s: { fingerprint: string; first_day: string }) => `${s.fingerprint}|${s.first_day}`;

const finding = (fp: string, check: string, severity: Severity, category = "DNS"): DayFinding => ({ fingerprint: fp, check_id: check, severity, category });

/** finding_spans, finding_daily and account_days of one account, kept the way the writer keeps them. */
class History {
  readonly spans = new Map<string, SpanRow>();
  readonly daily = new Map<string, Row[]>();
  readonly days = new Map<string, Row>();
  /** Each applied scan's findings: what the writer reads back for the scan of the day before. */
  readonly scans = new Map<number, readonly DayFinding[]>();

  apply(day: string, scanId: number, findings: readonly DayFinding[], previousDayScanId: number | null, o: { seed?: boolean } = {}): DayChange {
    const all = [...this.spans.values()];
    const previousDay = previousDayScanId === null ? undefined : this.scans.get(previousDayScanId);
    this.scans.set(scanId, findings);
    const change = history.applyDay(
      {
        open: all.filter((s) => s.resolved_day === null),
        ofDay: all.filter((s) => s.first_day === day || s.resolved_day === day),
        previousDayScanId,
        previousDay,
      },
      day,
      scanId,
      findings,
      o,
    );
    for (const k of change.deleteSpans) this.spans.delete(keyOf(k));
    for (const s of change.putSpans) this.spans.set(keyOf(s), s);
    this.daily.set(day, [...change.daily]);
    this.days.set(day, change.accountDay);
    return change;
  }

  carry(day: string, scanId: number): void {
    const { daily, accountDay } = history.carryDay(day, scanId, this.daily.get(addDays(day, -1)) ?? []);
    this.daily.set(day, daily);
    this.days.set(day, accountDay);
  }

  /** The fingerprints open on a day: open_on(first_day, resolved_day, d), as docs/data.md defines it. */
  openOn(day: string): Set<string> {
    return new Set([...this.spans.values()].filter((s) => s.first_day <= day && (s.resolved_day === null || s.resolved_day > day)).map((s) => s.fingerprint));
  }

  /** A day's rows as `check severity: open opened resolved`, for reading. */
  dailyText(day: string): string[] {
    return (this.daily.get(day) ?? []).map((r) => `${r.check_id} ${r.severity}: ${r.open_findings} ${r.opened} ${r.resolved}`);
  }

  state() {
    const sorted = <T>(m: Map<string, T>) => [...m.entries()].sort(([a], [b]) => (a < b ? -1 : 1));
    return { spans: sorted(this.spans), daily: sorted(this.daily), days: sorted(this.days) };
  }
}

interface Scan {
  id: number;
  finished_at: string;
  findings: DayFinding[];
}

/** The writer's fill-in: seed the window's first day from the scan before it, then apply or carry each day. */
function fillIn(scans: readonly Scan[], first: string, today: string): History {
  const h = new History();
  const of = new Map(scans.map((s) => [s.id, s.findings]));
  const sorted = [...scans].sort((a, b) => Date.parse(a.finished_at) - Date.parse(b.finished_at) || a.id - b.id);
  const seed = sorted.filter((s) => dayOf(s.finished_at) < first).at(-1) ?? null;
  let previous: number | null = seed?.id ?? null;
  for (const s of history.standingScans(scans, first, today)) {
    if (s.day === first && seed) {
      h.apply(first, seed.id, seed.findings, seed.id, { seed: true });
      if (!s.carried) h.apply(first, s.scanId, of.get(s.scanId)!, seed.id);
    } else if (s.carried) h.carry(s.day, s.scanId);
    else h.apply(s.day, s.scanId, of.get(s.scanId)!, previous);
    previous = s.scanId;
  }
  return h;
}

/** The writer as scans arrive: each scan applied to its day, days without one carried, up to today. */
function live(scans: readonly Scan[], today: string): History {
  const h = new History();
  let lastDay: string | null = null;
  let lastScan: number | null = null;
  let dayBefore: number | null = null;
  for (const s of scans) {
    const day = dayOf(s.finished_at);
    if (lastDay !== null && day > lastDay) {
      for (let d = addDays(lastDay, 1); d < day; d = addDays(d, 1)) h.carry(d, lastScan!);
      dayBefore = lastScan;
    }
    h.apply(day, s.id, s.findings, dayBefore);
    lastDay = day;
    lastScan = s.id;
  }
  if (lastDay !== null) for (let d = addDays(lastDay, 1); d <= today; d = addDays(d, 1)) h.carry(d, lastScan!);
  return h;
}

const A = finding("a", "C-1", "high");
const B = finding("b", "C-2", "medium");
const C = finding("c", "C-3", "low");
const D = finding("d", "C-4", "critical");
const E = finding("e", "C-5", "low", "TLS & HTTPS");

describe("applyDay and carryDay", () => {
  test("a finding opened, resolved and reopened", () => {
    const h = new History();
    h.apply("2026-11-01", 1, [A, B], null);
    h.apply("2026-11-02", 2, [A], 1);
    h.apply("2026-11-03", 3, [A, B], 2);
    assert.deepEqual(
      h.state().spans.map(([, s]) => s),
      [
        {
          fingerprint: "a",
          check_id: "C-1",
          severity: "high",
          category: "DNS",
          first_day: "2026-11-01",
          first_scan_id: 1,
          last_scan_id: null,
          resolved_day: null,
          resolved_scan_id: null,
        },
        {
          fingerprint: "b",
          check_id: "C-2",
          severity: "medium",
          category: "DNS",
          first_day: "2026-11-01",
          first_scan_id: 1,
          last_scan_id: 1,
          resolved_day: "2026-11-02",
          resolved_scan_id: 2,
        },
        {
          fingerprint: "b",
          check_id: "C-2",
          severity: "medium",
          category: "DNS",
          first_day: "2026-11-03",
          first_scan_id: 3,
          last_scan_id: null,
          resolved_day: null,
          resolved_scan_id: null,
        },
      ],
    );
    assert.deepEqual(h.dailyText("2026-11-01"), ["C-1 high: 1 1 0", "C-2 medium: 1 1 0"]);
    assert.deepEqual(h.dailyText("2026-11-02"), ["C-1 high: 1 0 0", "C-2 medium: 0 0 1"]);
    assert.deepEqual(h.dailyText("2026-11-03"), ["C-1 high: 1 0 0", "C-2 medium: 1 1 0"]);
    assert.deepEqual([...h.openOn("2026-11-02")], ["a"]);
    assert.deepEqual([...h.openOn("2026-11-03")].sort(), ["a", "b"]);
    assert.deepEqual(h.days.get("2026-11-03"), { day: "2026-11-03", scan_id: 3, carried: false });
  });

  test("two scans on one day: the second replaces the first", () => {
    // A finding only the first scan of the day had leaves no trace, and one only the second has opened that day.
    const h = new History();
    h.apply("2026-11-01", 1, [A], null);
    h.apply("2026-11-02", 2, [A, B], 1);
    const second = h.apply("2026-11-02", 3, [A, C], 1);
    assert.deepEqual(second.deleteSpans, [{ fingerprint: "b", first_day: "2026-11-02" }]);
    assert.deepEqual(h.dailyText("2026-11-02"), ["C-1 high: 1 0 0", "C-3 low: 1 1 0"]);
    assert.deepEqual([...h.openOn("2026-11-02")].sort(), ["a", "c"]);
    assert.deepEqual(h.days.get("2026-11-02"), { day: "2026-11-02", scan_id: 3, carried: false });
    assert.equal(h.spans.get("c|2026-11-02")!.first_scan_id, 3);

    // A finding the first scan resolved and the second still holds is open again, as if never resolved.
    const back = new History();
    back.apply("2026-11-01", 1, [A], null);
    back.apply("2026-11-02", 2, [], 1);
    assert.equal(back.spans.get("a|2026-11-01")!.resolved_day, "2026-11-02");
    back.apply("2026-11-02", 3, [A], 1);
    assert.deepEqual(
      [...back.spans.values()],
      [
        {
          fingerprint: "a",
          check_id: "C-1",
          severity: "high",
          category: "DNS",
          first_day: "2026-11-01",
          first_scan_id: 1,
          last_scan_id: null,
          resolved_day: null,
          resolved_scan_id: null,
        },
      ],
    );
    assert.deepEqual(back.dailyText("2026-11-02"), ["C-1 high: 1 0 0"]);

    // The severity the day's last scan gives wins, and the daily rows are counted under it.
    const severity = new History();
    severity.apply("2026-11-01", 1, [A], null);
    severity.apply("2026-11-02", 2, [{ ...A, severity: "critical" }], 1);
    severity.apply("2026-11-02", 3, [{ ...A, severity: "low" }], 1);
    assert.equal(severity.spans.get("a|2026-11-01")!.severity, "low");
    assert.deepEqual(severity.dailyText("2026-11-02"), ["C-1 low: 1 0 0"]);

    // A severity or category the replaced scan gave doesn't outlive it: the span ends, and its resolved row counts,
    // under what the day before's scan said.
    const dropped = new History();
    dropped.apply("2026-11-01", 1, [{ ...A, severity: "low" }], null);
    dropped.apply("2026-11-02", 2, [{ ...A, severity: "critical", category: "TLS & HTTPS" }], 1);
    dropped.apply("2026-11-02", 3, [], 1);
    assert.equal(dropped.spans.get("a|2026-11-01")!.severity, "low");
    assert.equal(dropped.spans.get("a|2026-11-01")!.category, "DNS");
    assert.deepEqual(dropped.dailyText("2026-11-02"), ["C-1 low: 0 0 1"]);
    // And a span the replaced scan changed and then another resolved is open again as the day before left it.
    dropped.apply("2026-11-02", 4, [{ ...A, severity: "low" }], 1);
    assert.equal(dropped.spans.get("a|2026-11-01")!.resolved_day, null);
    assert.deepEqual(dropped.dailyText("2026-11-02"), ["C-1 low: 1 0 0"]);

    // Applying the day's two scans in turn ends where applying only the last one does.
    for (const [first, last] of [
      [
        [A, B],
        [A, C],
      ],
      [[], [A]],
      [[B, C, D], []],
      [
        [
          { ...A, severity: "critical" },
          { ...D, category: "WAF" },
        ],
        [],
      ],
      [[{ ...A, severity: "low" }], [B]],
      [[], [{ ...D, severity: "info" }]],
    ] as const) {
      const twice = new History();
      twice.apply("2026-11-01", 1, [A, D], null);
      twice.apply("2026-11-02", 2, first, 1);
      twice.apply("2026-11-02", 3, last, 1);
      const once = new History();
      once.apply("2026-11-01", 1, [A, D], null);
      once.apply("2026-11-02", 3, last, 1);
      assert.deepEqual(twice.state(), once.state());
    }
  });

  test("days without a scan carry the day before's counts, and resolve nothing", () => {
    const h = new History();
    h.apply("2026-11-01", 1, [A, B], null);
    h.carry("2026-11-02", 1);
    h.carry("2026-11-03", 1);
    h.apply("2026-11-04", 2, [A], 1);
    h.carry("2026-11-05", 2);
    assert.deepEqual(h.dailyText("2026-11-02"), ["C-1 high: 1 0 0", "C-2 medium: 1 0 0"]);
    assert.deepEqual(h.dailyText("2026-11-03"), ["C-1 high: 1 0 0", "C-2 medium: 1 0 0"]);
    assert.deepEqual(h.dailyText("2026-11-04"), ["C-1 high: 1 0 0", "C-2 medium: 0 0 1"]);
    assert.deepEqual(h.dailyText("2026-11-05"), ["C-1 high: 1 0 0"], "a group that holds nothing isn't carried");
    assert.deepEqual(h.days.get("2026-11-03"), { day: "2026-11-03", scan_id: 1, carried: true });
    const b = h.spans.get("b|2026-11-01")!;
    assert.deepEqual([b.resolved_day, b.resolved_scan_id, b.last_scan_id], ["2026-11-04", 2, 1]);
    assert.deepEqual([...h.openOn("2026-11-03")].sort(), ["a", "b"]);
    assert.deepEqual([...h.openOn("2026-11-04")], ["a"]);

    assert.deepEqual(
      history.standingScans(
        [
          { id: 2, finished_at: "2026-11-04T08:00:00.000Z" },
          { id: 1, finished_at: "2026-11-01T10:00:00.000Z" },
          { id: 3, finished_at: "not a time" },
        ],
        "2026-11-01",
        "2026-11-05",
      ),
      [
        { day: "2026-11-01", scanId: 1, carried: false },
        { day: "2026-11-02", scanId: 1, carried: true },
        { day: "2026-11-03", scanId: 1, carried: true },
        { day: "2026-11-04", scanId: 2, carried: false },
        { day: "2026-11-05", scanId: 2, carried: true },
      ],
    );
    // Of two scans on one day the one that finished last stands; nothing stands before the first scan.
    assert.deepEqual(
      history.standingScans(
        [
          { id: 7, finished_at: "2026-11-03T23:00:00.000Z" },
          { id: 6, finished_at: "2026-11-03T01:00:00.000Z" },
        ],
        "2026-11-01",
        "2026-11-04",
      ),
      [
        { day: "2026-11-03", scanId: 7, carried: false },
        { day: "2026-11-04", scanId: 7, carried: true },
      ],
    );
  });

  test("fill-in seeds the window's first day from the scan before it, without counting what it seeds as opened", () => {
    const today = "2026-12-06";
    const { first } = history.historyWindow(today, 30);
    assert.equal(first, "2026-11-07");
    const before: Scan[] = [
      { id: 1, finished_at: "2026-11-01T10:00:00.000Z", findings: [A, B] },
      { id: 2, finished_at: "2026-11-03T10:00:00.000Z", findings: [A, B, C] },
    ];
    const h = fillIn([...before, { id: 3, finished_at: "2026-11-09T10:00:00.000Z", findings: [A, D] }], first, today);
    assert.deepEqual(h.days.get(first), { day: first, scan_id: 2, carried: true }, "the scan before the window stands for its first day");
    assert.deepEqual(h.dailyText(first), ["C-1 high: 1 0 0", "C-2 medium: 1 0 0", "C-3 low: 1 0 0"]);
    assert.deepEqual(h.dailyText("2026-11-08"), h.dailyText(first));
    assert.deepEqual(h.dailyText("2026-11-09"), ["C-1 high: 1 0 0", "C-2 medium: 0 0 1", "C-3 low: 0 0 1", "C-4 critical: 1 1 0"]);
    assert.equal(h.spans.get(`a|${first}`)!.first_scan_id, 2, "a span from before the window starts on its first day, with the scan that stood the day before");
    assert.deepEqual(
      [...h.daily.values()].flat().filter((r) => Number(r.opened) > 0),
      [{ day: "2026-11-09", check_id: "C-4", severity: "critical", category: "DNS", open_findings: 1, opened: 1, resolved: 0 }],
    );
    assert.deepEqual([...h.days.keys()].sort().at(-1), today);
    assert.equal(h.days.size, 30);
    assert.ok(![...h.daily.keys()].some((d) => d < first), "nothing before the window");

    // When a scan also finished on the first day, the seed stands until it, and only what it adds is opened.
    const same = fillIn([...before, { id: 4, finished_at: `${first}T12:00:00.000Z`, findings: [A, E] }], first, today);
    assert.deepEqual(same.days.get(first), { day: first, scan_id: 4, carried: false });
    assert.deepEqual(same.dailyText(first), ["C-1 high: 1 0 0", "C-2 medium: 0 0 1", "C-3 low: 0 0 1", "C-5 low: 1 1 0"]);
    assert.equal(same.spans.get(`a|${first}`)!.first_scan_id, 2);
    assert.deepEqual([same.spans.get(`b|${first}`)!.last_scan_id, same.spans.get(`b|${first}`)!.resolved_scan_id], [2, 4]);
  });

  test("the window is 90 days, or retentionDays when shorter, and a day must be a UTC date", () => {
    assert.equal(HISTORY_DAYS, 90);
    assert.deepEqual(history.historyWindow("2026-12-06", 180), { first: "2026-09-08" });
    assert.deepEqual(history.historyWindow("2026-12-06", 90), { first: "2026-09-08" });
    assert.deepEqual(history.historyWindow("2026-12-06", 30), { first: "2026-11-07" });
    assert.deepEqual(history.historyWindow("2026-12-06", 7), { first: "2026-11-30" });
    assert.deepEqual(history.historyWindow("2026-12-06", 1), { first: "2026-12-06" });
    assert.deepEqual(history.historyWindow("2026-03-01", 2), { first: "2026-02-28" });
    for (const bad of ["2026-13-01", "12/06/2026", "2026-12-6", ""]) {
      assert.throws(() => history.historyWindow(bad, 30), /YYYY-MM-DD/);
      assert.throws(() => history.applyDay({ open: [], ofDay: [], previousDayScanId: null }, bad, 1, [], {}), /YYYY-MM-DD/);
      assert.throws(() => history.carryDay(bad, 1, []), /YYYY-MM-DD/);
    }
    // Scans in the window are applied; one before it only seeds the first day.
    const h = fillIn(
      [
        { id: 1, finished_at: "2026-10-01T00:00:00.000Z", findings: [A] },
        { id: 2, finished_at: "2026-11-30T00:00:00.000Z", findings: [B] },
      ],
      "2026-11-30",
      "2026-12-06",
    );
    assert.equal(h.days.size, 7);
    assert.deepEqual(h.days.get("2026-11-30"), { day: "2026-11-30", scan_id: 2, carried: false });
    assert.deepEqual(h.dailyText("2026-11-30"), ["C-1 high: 0 0 1", "C-2 medium: 1 1 0"]);
  });
});

describe("against the Overview's trend", () => {
  test("each day's counts are the trend's for the scan that stands for it, as scans arrive and when filled in", async () => {
    const t = makeApp({ configured: true });
    try {
      const today = isoDate();
      const at = (days: number, time: string) => `${addDays(today, -days)}T${time}.000Z`;
      const result = (check: string, severity: Severity, resource: string): Result => {
        const r: Result = {
          checkId: check,
          source: "custom",
          category: "DNS",
          title: `Mock ${check}`,
          zone: "example.com",
          resource,
          pass: false,
          severity,
          detail: "",
          evidence: null,
          link: null,
        };
        return { ...r, fingerprint: fingerprint(MOCK_ACCOUNT, r) };
      };
      const a = result("MOCK-1", "critical", "a.example.com");
      const b = result("MOCK-2", "high", "b.example.com");
      const c = result("MOCK-3", "low", "c.example.com");
      const d = result("MOCK-4", "medium", "d.example.com");
      const e = result("MOCK-5", "info", "e.example.com");
      const script: [string, Result[]][] = [
        [at(6, "10:00:00"), [a, b, c]],
        [at(5, "09:00:00"), [a, b, d]],
        // The same day: this one stands for it.
        [at(5, "18:00:00"), [a, d, e]],
        // Two days without a scan, then one, then two more without.
        [at(3, "12:00:00"), [a, c, d]],
        // The same finding at another severity.
        [at(0, "00:00:01"), [b, c, { ...a, severity: "high" }]],
      ];
      const scans: Scan[] = [];
      for (const [finished, results] of script) {
        const { id } = t.repo.scans.create(MOCK_ACCOUNT, "manual");
        t.repo.scans.complete(id, { findings: results, score: null, counts: severityCounts(results), categories: {}, snapshot: {}, calls: 0 });
        t.repo.store.run("UPDATE scans SET started_at = ?, finished_at = ? WHERE id = ?", finished, finished, id);
        // What the writer reads of a scan's findings for its day.
        const findings = t.repo.scans.fingerprints(id).map((f) => finding(f.fingerprint, f.check_id, f.severity as Severity, f.category));
        scans.push({ id, finished_at: finished, findings });
      }

      const { first } = history.historyWindow(today, t.repo.settings.get().retentionDays);
      const filled = fillIn(scans, first, today);
      const arrived = live(scans, today);
      assert.deepEqual(filled.state(), arrived.state(), "filling in gives what applying each scan as it came gave");

      const overview = await t.json(`/api/overview?scope=a:${MOCK_ACCOUNT}`);
      const points = new Map<string, Partial<Record<Severity, number>>>(
        overview.trend.map((p: { at: string; counts: Record<string, number> }) => [p.at, p.counts]),
      );
      assert.equal(points.size, scans.length);
      const standing = history.standingScans(scans, first, today);
      assert.deepEqual(
        standing.map((s) => [s.day, s.scanId, s.carried]),
        [
          [addDays(today, -6), scans[0].id, false],
          [addDays(today, -5), scans[2].id, false],
          [addDays(today, -4), scans[2].id, true],
          [addDays(today, -3), scans[3].id, false],
          [addDays(today, -2), scans[3].id, true],
          [addDays(today, -1), scans[3].id, true],
          [today, scans[4].id, false],
        ],
      );
      for (const s of standing) {
        const counts = Object.fromEntries(SEVERITIES.map((sev) => [sev, 0]));
        for (const r of filled.daily.get(s.day) ?? []) counts[String(r.severity)] += Number(r.open_findings);
        const scan = scans.find((x) => x.id === s.scanId)!;
        const point = points.get(scan.finished_at)!;
        assert.deepEqual(counts, Object.fromEntries(SEVERITIES.map((sev) => [sev, point[sev] ?? 0])), `${s.day}: the trend's counts for scan ${s.scanId}`);
        assert.deepEqual(filled.openOn(s.day), new Set(scan.findings.map((f) => f.fingerprint)), `${s.day}: open is what its scan held`);
        assert.deepEqual(filled.days.get(s.day), { day: s.day, scan_id: s.scanId, carried: s.carried });
      }
      // The finding whose severity changed keeps one span, rated as the latest scan rates it.
      assert.deepEqual(
        [...filled.spans.values()].filter((sp) => sp.fingerprint === a.fingerprint).map((sp) => [sp.first_day, sp.severity, sp.resolved_day]),
        [[addDays(today, -6), "high", null]],
      );
    } finally {
      await t.cleanup();
    }
  });
});

describe("which scans are kept", () => {
  // The prune after every scan keeps what the finding history reads whether the SQL data is on or off: it is the control
  // store's, and the scanner runs it the same way in both. What Settings says about the period must be what it does, for
  // periods of 90 days or fewer, where the history's window is the period, and longer ones, where it is 90 days.
  const now = Date.parse("2026-12-15T12:00:00.000Z");
  const daysAgo = (days: number, hours = 0): string => new Date(now - days * DAY_MS - hours * 3_600_000).toISOString();
  async function keptAfterPrune(retentionDays: number, scans: { at: string; failed?: boolean }[]): Promise<number[]> {
    const t = makeApp({ configured: true });
    try {
      const repo = t.repo;
      for (const s of scans) {
        const { id } = repo.scans.create(MOCK_ACCOUNT, "manual");
        if (s.failed) repo.scans.fail(id, "The token was refused.", 1);
        else
          repo.scans.complete(id, {
            findings: [],
            score: null,
            counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
            categories: {},
            snapshot: { coverage: [] } as never,
            calls: 1,
          });
        repo.store.run("UPDATE scans SET started_at = ?, finished_at = ? WHERE id = ?", s.at, s.at, id);
      }
      const ids = repo.store.all<{ id: number }>("SELECT id FROM scans WHERE account_id = ? ORDER BY id", MOCK_ACCOUNT).map((r) => r.id);
      repo.scans.prune(MOCK_ACCOUNT, retentionDays, now);
      const left = new Set(repo.store.all<{ id: number }>("SELECT id FROM scans WHERE account_id = ?", MOCK_ACCOUNT).map((r) => r.id));
      // Positions in `scans`, so each case reads as which of its scans stayed.
      return ids.flatMap((id, n) => (left.has(id) ? [n] : []));
    } finally {
      await t.cleanup();
    }
  }

  test("90 days or fewer: the latest, the last one completed before the period, and one finished on its first day", async () => {
    const kept = await keptAfterPrune(7, [
      { at: "2026-11-25T12:00:00.000Z" }, // 0: older still
      { at: "2026-12-01T12:00:00.000Z" }, // 1: the last completed before the period
      { at: "2026-12-04T12:00:00.000Z", failed: true }, // 2: failed, so it seeds nothing
      { at: "2026-12-08T01:00:00.000Z" }, // 3: the period starts 2026-12-08 at noon; this finished that morning
      { at: "2026-12-12T12:00:00.000Z" }, // 4: in the period
      { at: "2026-12-15T11:00:00.000Z" }, // 5: the latest
    ]);
    assert.deepEqual(kept, [1, 3, 4, 5]);
  });

  test("over 90 days (the default 180): the last one completed before the most recent 90 days, and nothing on the period's first day", async () => {
    const kept = await keptAfterPrune(180, [
      { at: daysAgo(400) }, // 0: before the period, with a scan between it and the 90 days
      { at: daysAgo(180, 1) }, // 1: on the period's first day, before the cutoff: pruned like any other
      { at: daysAgo(100) }, // 2: the last completed before the 90 days, inside the period anyway
      { at: daysAgo(30) }, // 3
      { at: daysAgo(0, 1) }, // 4: the latest
    ]);
    assert.deepEqual(kept, [2, 3, 4]);
  });

  test("over 90 days: the last one completed before the 90 days is kept even when older than the period", async () => {
    const kept = await keptAfterPrune(180, [{ at: daysAgo(500) }, { at: daysAgo(400) }, { at: daysAgo(30) }, { at: daysAgo(0, 1) }]);
    assert.deepEqual(kept, [1, 2, 3]);
  });

  test("Settings, the changelog and the deployment guide say so", () => {
    const flat = (path: string): string => readFileSync(path, "utf8").replace(/\s+/g, " ");
    for (const path of ["web/src/pages/Settings.tsx", "CHANGELOG.md", "docs/deployment.md"]) {
      const text = flat(path);
      assert.match(text, /the last (one|scan) that completed before the most recent 90 days/, path);
      assert.match(text, /90 days or fewer, a scan that finished on the period's first day can (also )?stay a day longer\./, path);
    }
  });
});
