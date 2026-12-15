// Parity of what the Findings page shows beside a finding: who last changed its resource is the finding view's
// lastChange, the "Seen from the internet" filter picks the findings SQL says were seen or not, the findings CSV's
// seenFromInternet and lastChange cells are the tables' summaries, and the detectors that report a finding too, or
// don't, are its evidence's. Run by test/data-parity.test.ts, on each backend.

import { test } from "node:test";
import assert from "node:assert/strict";
import { rows, scoped } from "../helpers/data.ts";
import { type ParitySuite, sorted, truth } from "../helpers/parity.ts";
import { changeLine, type LastChange } from "../../src/shared/changes.ts";
import { csvCell } from "../../src/shared/csv.ts";
import type { Evidence } from "../../src/shared/api.ts";

/** A finding as the API answers it, with the fields compared here. */
interface PageFinding {
  accountId: string;
  fingerprint: string;
  evidence: Evidence | null;
  lastChange?: LastChange;
}

const instant = (v: unknown): number | null => (v === null || v === undefined ? null : Date.parse(String(v)));

export const findings: ParitySuite = (ctx) => {
  test("who last changed each finding's resource is the finding view's", async () => {
    const app = ctx.app();
    const page = (await app.json(scoped("/api/findings", "all"))).findings as PageFinding[];
    const result = await rows(
      app,
      "SELECT account_id, fingerprint, event, changed_at, identity_kind, user_name, role_name, session_name, access_key_last4, how, via_service, person, looked_up_name, region, complete, log_days, activity_log, summary FROM finding_last_change",
      "all",
    );
    const got = new Map(result.rows.map((r) => [`${r[0]}|${r[1]}`, r]));
    assert.deepEqual(
      sorted([...got.keys()]),
      sorted(page.filter((f) => f.lastChange).map((f) => `${f.accountId}|${f.fingerprint}`)),
      "a row for each finding the page shows a last change on",
    );
    assert.ok(got.size > 0, "the mock looked changes up");
    for (const [, r] of got) {
      const [, fp, event, changedAt, kind, user, role, session, key, how, service, person, name, region, complete, days, log, summary] = r;
      const view = (await app.json(`/api/finding/${fp}`)).finding as PageFinding;
      const c = view.lastChange;
      assert.ok(c, `${fp} has a last change on its page`);
      const l = c.last;
      assert.deepEqual(
        [event, instant(changedAt), kind, user, role, session, key, how, service, person, name, region, truth(complete), Number(days), log, summary],
        [
          l?.event ?? null,
          instant(l?.at),
          l?.kind ?? null,
          l?.user ?? null,
          l?.role ?? null,
          l?.session ?? null,
          l?.key ?? null,
          l?.how ?? null,
          l?.service ?? null,
          c.person ?? null,
          c.name,
          c.region,
          c.complete,
          c.days,
          c.log,
          changeLine(c, (iso) => iso.slice(0, 10)),
        ],
        String(fp),
      );
    }
  });

  test('the Findings page\'s "Seen from the internet" filter picks the findings SQL says were seen, or not', async () => {
    const app = ctx.app();
    let picked = 0;
    for (const scope of ctx.scopes()) {
      for (const [want, value] of [
        ["yes", true],
        ["no", false],
      ] as const) {
        // The export applies the Findings page's filters on the server, with the page's own rule.
        const page = (await app.json(scoped(`/api/export/findings.json?seen=${want}`, scope))).findings as PageFinding[];
        const got = (await rows(app, "SELECT account_id, fingerprint, seen FROM finding_sightings WHERE seen IS NOT NULL", scope)).rows
          .filter(([, , seen]) => truth(seen) === value)
          .map(([a, fp]) => `${a}|${fp}`);
        assert.deepEqual(sorted(got), sorted(page.map((f) => `${f.accountId}|${f.fingerprint}`)), `${scope}: seen=${want}`);
        picked += got.length;
      }
    }
    assert.ok(picked > 0, "the mock has findings Sonar speaks to");
  });

  test("the findings CSV's seenFromInternet and lastChange cells are the tables' summaries", async () => {
    const app = ctx.app();
    for (const scope of ctx.scopes()) {
      // The CSV and the JSON export list the same findings in the same order; the CSV has no fingerprint column.
      const page = (await app.json(scoped("/api/export/findings.json", scope))).findings as PageFinding[];
      const csv = (await (await app.call(scoped("/api/export/findings.csv", scope))).text()).replace(/^﻿/, "");
      const lines = csv.split("\r\n");
      const heading = lines[0].split(",");
      assert.deepEqual(heading.slice(-2), ["seenFromInternet", "lastChange"], "the two columns are the CSV's last");
      assert.equal(lines.length - 1, page.length, `${scope}: a line per finding`);
      const summaries = async (table: string) =>
        new Map((await rows(app, `SELECT account_id, fingerprint, summary FROM ${table}`, scope)).rows.map(([a, fp, s]) => [`${a}|${fp}`, String(s)]));
      const seen = await summaries("finding_sightings");
      const changed = await summaries("finding_last_change");
      page.forEach((f, i) => {
        const key = `${f.accountId}|${f.fingerprint}`;
        const tail = `,${csvCell(seen.get(key) ?? "")},${csvCell(changed.get(key) ?? "")}`;
        assert.ok(lines[i + 1].endsWith(tail), `${scope}: ${key} ends with ${tail}`);
      });
    }
  });

  test("the detectors that report a finding too, or don't, are its evidence's", async () => {
    const app = ctx.app();
    const page = (await app.json(scoped("/api/findings", "all"))).findings as PageFinding[];
    const result = await rows(app, "SELECT account_id, fingerprint, detector, reports, detail FROM finding_detectors", "all");
    const got = new Map<string, string[]>();
    for (const [a, fp, detector, reports, detail] of result.rows) {
      const key = `${a}|${fp}`;
      got.set(key, [...(got.get(key) ?? []), `${detector}|${truth(reports)}|${detail}`]);
    }
    const named = page.filter((f) => f.evidence?.alsoReported?.length || f.evidence?.notReported?.length || f.evidence?.securityCenter?.length);
    assert.deepEqual(sorted([...got.keys()]), sorted(named.map((f) => `${f.accountId}|${f.fingerprint}`)), "a row for each finding whose evidence names one");
    assert.ok(named.length > 0, "the mock has findings a detector reports too");
    for (const f of named) {
      const view = (await app.json(`/api/finding/${f.fingerprint}`)).finding as PageFinding;
      const e = view.evidence ?? {};
      const expected = new Set([
        ...(e.alsoReported ?? []).map((x) => `${x.by}|true|${x.what}`),
        ...(e.securityCenter ?? []).map((c) => `security_center|true|${c}`),
        ...(e.notReported ?? []).map((x) => `${x.by}|false|${x.where}`),
      ]);
      assert.deepEqual(sorted(got.get(`${f.accountId}|${f.fingerprint}`) ?? []), sorted([...expected]), f.fingerprint);
    }
  });
};
