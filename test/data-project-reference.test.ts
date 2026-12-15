// The reference tables and the detector columns, projected in process on the full mock: each check's way in is
// FOOTHOLD_CHECKS', who reports a check is its definition's, the detectors are DETECTORS with Keelson's own checks,
// a detector's check has findings and no evaluations, each account's detector counts are its latest scan's, the
// vendors' address lists are PUBLIC_LISTS, and builtin_ranges carries a vendor's ranges once Keelson has read them.

import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { scannedMock } from "./helpers/mock-repo.ts";
import { projectors as coreSet } from "../src/data/project/core.ts";
import { projectors as findingsSet } from "../src/data/project/findings.ts";
import { projectors as referenceSet } from "../src/data/project/reference.ts";
import type { AccountInput, AccountProjector, GlobalProjector, Row, TableOutput } from "../src/data/project/types.ts";
import { CHECKS, SC_CLASSES } from "../src/providers/catalog.ts";
import { TABLES } from "../src/shared/data/catalog.ts";
import { FOOTHOLD_CHECKS } from "../src/shared/attack.ts";
import { parseCidr } from "../src/shared/cidr.ts";
import { DETECTORS, type DetectorId, sourceLabel } from "../src/shared/detectors.ts";
import { BUILT_IN_LABELS } from "../src/shared/known-addresses.ts";
import { listStatus, PUBLIC_LISTS, type PublishedList } from "../src/shared/public-ranges.ts";
import { isoDate } from "../src/shared/time.ts";
import type { Account, Repo } from "../src/store/repo.ts";

type Mock = Awaited<ReturnType<typeof scannedMock>>;

const GLOBAL: GlobalProjector[] = [...(coreSet.global ?? []), ...(referenceSet.global ?? [])];
const ACCOUNT: AccountProjector[] = [...(coreSet.account ?? []), ...(findingsSet.account ?? [])];

/** Every global table, as the writer would write it now. */
function globalTables(repo: Repo): Map<string, Row[]> {
  const input = { repo, settings: repo.settings.get(), overrides: repo.settings.overrides(), today: isoDate() };
  const out = new Map<string, Row[]>();
  for (const p of GLOBAL) for (const o of p.project(input)) out.set(o.table, [...o.rows]);
  return out;
}

/** The account's core and findings tables, as the writer would write them for its latest scan. */
function accountTables(
  repo: Repo,
  account: Account,
  scan: AccountInput["scan"] = repo.scans.latest(account.id),
): Map<string, { rows: Row[]; status?: TableOutput["status"] }> {
  const settings = repo.settings.get();
  const input: AccountInput = {
    repo,
    account,
    entity: repo.entities.get(account.entityId)!,
    entityAccounts: repo.accounts.list().filter((a) => a.entityId === account.entityId),
    scan,
    findings: scan ? repo.findings.forScan(scan.id, settings.slaDays) : [],
    previous: null,
    previousUse: new Map(),
    book: repo.addresses.book(account.entityId),
    settings,
    today: isoDate(),
    now: Date.now(),
  };
  const out = new Map<string, { rows: Row[]; status?: TableOutput["status"] }>();
  for (const p of ACCOUNT) for (const o of p.project(input)) out.set(o.table, { rows: [...o.rows], ...(o.status ? { status: o.status } : {}) });
  return out;
}

const byId = (rows: Row[], column: string) => new Map(rows.map((r) => [String(r[column]), r]));

describe("the reference tables and detector counts, projected", () => {
  let full: Mock;
  before(async () => {
    full = await scannedMock({ entities: "full" });
  });
  after(() => full?.cleanup());

  test("a check's way in is the kind FOOTHOLD_CHECKS gives it, and NULL for any other", () => {
    const checks = byId(globalTables(full.repo).get("checks")!, "check_id");
    assert.equal(checks.get("AIM-001")?.way_in, "exploited");
    assert.equal(checks.get("AEC-001")?.way_in, "metadata");
    const other = CHECKS.find((d) => !Object.hasOwn(FOOTHOLD_CHECKS, d.id));
    assert.ok(other);
    assert.equal(checks.get(other.id)?.way_in, null, other.id);
    for (const id of Object.keys(FOOTHOLD_CHECKS)) assert.equal(checks.get(id)?.way_in, FOOTHOLD_CHECKS[id], id);
    for (const c of Object.keys(SC_CLASSES)) assert.equal(checks.get(`SC:${c}`)?.way_in, null);
  });

  test("who reports a check is its detector, security_center for an insight, else custom", () => {
    const checks = byId(globalTables(full.repo).get("checks")!, "check_id");
    assert.equal(checks.get("AMO-008")?.reported_by, "guardduty");
    assert.equal(checks.get("GCT-001")?.reported_by, "security_command_center");
    assert.equal(checks.get("LMO-004")?.reported_by, "alibaba_security_center");
    assert.equal(checks.get(`SC:${Object.keys(SC_CLASSES)[0]}`)?.reported_by, "security_center");
    assert.equal(checks.get("AIM-001")?.reported_by, "custom");
  });

  test("detectors are Keelson's own checks and every detector, zizmor included", () => {
    const rows = globalTables(full.repo).get("detectors")!;
    assert.deepEqual(rows, [
      { detector: "custom", label: "Keelson checks", platform: null, kind: "keelson" },
      ...(Object.keys(DETECTORS) as DetectorId[]).map((id) => {
        const d = DETECTORS[id];
        return { detector: id, label: sourceLabel(id), platform: "provider" in d ? d.provider : null, kind: "provider" in d ? "platform" : "tool" };
      }),
    ]);
    assert.deepEqual(rows.at(-1), { detector: "zizmor", label: "zizmor", platform: null, kind: "tool" });
  });

  test("AMO-008 has findings rows and no check_stats row: a detector isn't scored", () => {
    const aws = full.repo.accounts.list().filter((a) => a.provider === "aws");
    let found = 0;
    for (const a of aws) {
      const tables = accountTables(full.repo, a);
      const findings = tables.get("findings")!.rows.filter((r) => r.check_id === "AMO-008");
      found += findings.length;
      for (const f of findings) assert.equal(f.reported_by, "guardduty");
      assert.ok(!tables.get("check_stats")!.rows.some((r) => r.check_id === "AMO-008"), `${a.id} has no evaluations of AMO-008`);
    }
    assert.ok(found > 0, "the mock's GuardDuty reports something");
  });

  test("each account's detector counts are its latest scan's", () => {
    let some = 0;
    for (const a of full.repo.accounts.list()) {
      const [row] = accountTables(full.repo, a).get("accounts")!.rows;
      const sc = full.repo.scans.latest(a.id)?.snap.securityCenter;
      if (!sc) {
        assert.deepEqual([row.detector_reported, row.detector_listed, row.detector_confirmed], [null, null, null], a.id);
        continue;
      }
      some++;
      assert.deepEqual([row.detector_reported, row.detector_listed, row.detector_confirmed], [sc.total, sc.imported, sc.corroborated], a.id);
    }
    assert.ok(some > 1, "several of the mock's accounts have detector counts");
  });

  test("a scan whose detector block lacks a count: listed and confirmed are 0, reported NULL, as the catalog says", () => {
    const a = full.repo.accounts.list().find((x) => full.repo.scans.latest(x.id)?.snap.securityCenter)!;
    const latest = full.repo.scans.latest(a.id)!;
    // A copy: the kept snapshot is shared and frozen in tests.
    const scan = { ...latest, snap: { ...latest.snap, securityCenter: {} as typeof latest.snap.securityCenter } };
    const [row] = accountTables(full.repo, a, scan).get("accounts")!.rows;
    assert.deepEqual([row.detector_reported, row.detector_listed, row.detector_confirmed], [null, 0, 0]);
    const columns = TABLES.find((t) => t.name === "accounts")!.columns;
    for (const name of ["detector_listed", "detector_confirmed"]) {
      const description = columns.find((c) => c.name === name)!.description;
      assert.match(description, /NULL: no scan yet, or a scan without that block; 0 when the block doesn't give the count\./, name);
    }
  });

  test("address_lists are PUBLIC_LISTS, with the hosts each is read from", () => {
    assert.deepEqual(
      globalTables(full.repo).get("address_lists"),
      PUBLIC_LISTS.map((l) => ({
        list_id: l.id,
        label: l.label,
        list_group: l.group,
        parent_list_id: l.parent ?? null,
        description: l.description,
        docs: l.docs,
        source_hosts: listStatus(l.id, { count: 0, updatedAt: null, error: null }).hosts,
      })),
    );
    const aws = globalTables(full.repo)
      .get("address_lists")!
      .find((r) => r.list_id === "aws");
    assert.deepEqual(aws?.source_hosts, ["ip-ranges.amazonaws.com"]);
  });

  test("builtin_ranges holds a vendor's ranges only once Keelson has read its list", () => {
    const before = globalTables(full.repo).get("builtin_ranges")!;
    assert.deepEqual([...new Set(before.map((r) => r.label))], ["Internet", "Cloudflare", "Private"]);
    assert.ok(before.every((r) => r.list_id === null));
    const builtIn = BUILT_IN_LABELS.flatMap((b) => [...new Set(b.ranges.map((r) => parseCidr(r)!.text))].map((cidr) => ({ label: b.label, cidr })));
    assert.deepEqual(
      before.map((r) => ({ label: r.label, cidr: r.cidr })),
      builtIn,
    );

    const status = full.repo.addresses.publishedStatus();
    const lists: PublishedList[] = [
      { id: "aws", ranges: ["198.51.100.0/24", "2001:db8::/32"] },
      { id: "cloudfront", ranges: ["198.51.100.0/25"] },
      { id: "github-hooks", ranges: ["203.0.113.0/26"] },
    ];
    full.repo.addresses.setPublished(lists, []);
    try {
      const after = globalTables(full.repo).get("builtin_ranges")!;
      const vendors = after.filter((r) => r.list_id !== null);
      assert.deepEqual(vendors, [
        { label: "AWS", cidr: "198.51.100.0/24", list_id: "aws" },
        { label: "AWS", cidr: "2001:db8::/32", list_id: "aws" },
        { label: "Amazon CloudFront", cidr: "198.51.100.0/25", list_id: "cloudfront" },
        { label: "GitHub webhooks", cidr: "203.0.113.0/26", list_id: "github-hooks" },
      ]);
      assert.equal(after.length, before.length + vendors.length);
    } finally {
      full.repo.addresses.setPublished([], status);
    }
  });
});
