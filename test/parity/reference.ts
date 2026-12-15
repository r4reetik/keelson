// Parity of the reference tables and what the platforms' detectors add: every check's way in is the Attack paths
// page's (FOOTHOLD_CHECKS), who reports each check and finding is the Findings page's, the detectors are DETECTORS,
// each account's detector counts sum to the Overview's, and the vendors' address lists are the Known addresses
// page's. Run by test/data-parity.test.ts, on each backend.

import { test } from "node:test";
import assert from "node:assert/strict";
import { rows, scoped } from "../helpers/data.ts";
import { type ParitySuite, sorted } from "../helpers/parity.ts";
import { CHECKS, SC_CLASSES } from "../../src/providers/catalog.ts";
import { FOOTHOLD_CHECKS } from "../../src/shared/attack.ts";
import { DETECTORS, type DetectorId, sourceLabel } from "../../src/shared/detectors.ts";
import type { PublicListStatus } from "../../src/shared/public-ranges.ts";

export const reference: ParitySuite = (ctx) => {
  test("each check's way in is the Attack paths page's, and who reports it its definition's", async () => {
    const app = ctx.app();
    const got = (await rows(app, "SELECT check_id, way_in, reported_by FROM checks", "all")).rows.map(([id, w, r]) => `${id}|${w ?? ""}|${r}`);
    const expected = [
      ...CHECKS.map((d) => `${d.id}|${Object.hasOwn(FOOTHOLD_CHECKS, d.id) ? FOOTHOLD_CHECKS[d.id] : ""}|${d.reportedBy ?? "custom"}`),
      ...Object.keys(SC_CLASSES).map((c) => `SC:${c}||security_center`),
    ];
    assert.deepEqual(sorted(got), sorted(expected));
    assert.ok(
      got.some((r) => !r.endsWith("|custom") && !r.endsWith("|security_center")),
      "some check is a platform's detector",
    );
  });

  test("who reported each finding is the Findings page's", async () => {
    const app = ctx.app();
    for (const scope of ctx.scopes()) {
      const page = (await app.json(scoped("/api/findings", scope))).findings as { accountId: string; fingerprint: string; source: string }[];
      const got = (await rows(app, "SELECT account_id, fingerprint, reported_by FROM findings", scope)).rows.map(([a, fp, r]) => `${a}|${fp}|${r}`);
      assert.deepEqual(sorted(got), sorted(page.map((f) => `${f.accountId}|${f.fingerprint}|${f.source}`)), scope);
      if (scope === "all")
        assert.ok(
          page.some((f) => f.source !== "custom"),
          "the mock has findings a detector reported",
        );
    }
  });

  test("detectors are DETECTORS, with Keelson's own checks", async () => {
    const app = ctx.app();
    const got = (await rows(app, "SELECT detector, label, platform, kind FROM detectors", "all")).rows.map((r) => r.map((v) => v ?? "").join("|"));
    const expected = [
      `custom|${sourceLabel("custom")}||keelson`,
      ...(Object.keys(DETECTORS) as DetectorId[]).map((id) => {
        const d = DETECTORS[id];
        return "provider" in d ? `${id}|${d.label}|${d.provider}|platform` : `${id}|${d.label}||tool`;
      }),
    ];
    assert.deepEqual(sorted(got), sorted(expected));
  });

  test("the accounts' detector counts add up to the Overview's", async () => {
    const app = ctx.app();
    for (const scope of ctx.scopes()) {
      const overview = (await app.json(scoped("/api/overview", scope))).securityCenter as { imported: number; corroborated: number; total: number | null };
      const [[listed, confirmed, reported]] = (
        await rows(
          app,
          "SELECT COALESCE(SUM(detector_listed), 0) AS listed, COALESCE(SUM(detector_confirmed), 0) AS confirmed, SUM(detector_reported) AS reported FROM accounts",
          scope,
        )
      ).rows;
      assert.equal(Number(listed), overview.imported, `${scope}: listed`);
      assert.equal(Number(confirmed), overview.corroborated, `${scope}: confirmed`);
      // SUM is NULL exactly when every account's is, as the Overview's total is null when no scan says one.
      assert.equal(reported === null ? null : Number(reported), overview.total, `${scope}: reported`);
      if (scope === "all") assert.ok(overview.imported > 0 && overview.total !== null, "the mock's detectors reported something");
    }
  });

  test("the vendors' address lists are the Known addresses page's", async () => {
    const app = ctx.app();
    const page = (await app.json("/api/addresses")).published as PublicListStatus[];
    const got = (await rows(app, "SELECT list_id, label, list_group, description, docs, source_hosts FROM address_lists", "all")).rows.map(
      ([id, label, group, description, docs, hosts]) =>
        JSON.stringify([id, label, group, description, docs, typeof hosts === "string" ? JSON.parse(hosts) : hosts]),
    );
    assert.deepEqual(sorted(got), sorted(page.map((l) => JSON.stringify([l.id, l.label, l.group, l.description, l.docs, l.hosts]))));
  });
};
