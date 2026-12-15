// The projectors of what the Findings page shows beside a finding (src/data/project/findings.ts),
// on the scanned mock: who last changed its resource (finding_last_change) is what changesFor
// joins and the CSV writes, and keeps nothing of the event but the call, when, who and how;
// what Sonar saw (finding_sightings, finding_sighting_addresses) is what sightingsFor joins,
// from the entity's own Sonar scan and never another entity's; and the detectors a finding's
// evidence names (finding_detectors) are that evidence, once each. Every value is the mock's,
// which is fictional.

import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { scannedMock } from "./helpers/mock-repo.ts";
import { type DataApp, fullMockApp, rows } from "./helpers/data.ts";
import { changesFor } from "../src/server/changes.ts";
import { sightingsFor, sonarIndexOf } from "../src/server/sightings.ts";
import { changeLine, type LastChange, personOf, type ResourceChange } from "../src/shared/changes.ts";
import { matchesSeen, sightingsLine } from "../src/shared/sightings.ts";
import { accountIdForEntity } from "../src/shared/providers.ts";
import { TABLE_BY_NAME } from "../src/shared/data/catalog.ts";
import { isoDate } from "../src/shared/time.ts";
import { NOT_KEPT, NOT_SCANNED, timestamp, timestampOr } from "../src/data/project/core.ts";
import { detectorsOf, NO_SONAR, projectors as findingsSet, SONAR_NOT_SCANNED } from "../src/data/project/findings.ts";
import type { AccountInput, AccountProjector, EntityInput, EntityProjector, Row, TableOutput } from "../src/data/project/types.ts";
import type { Account, DoneScan, Repo } from "../src/store/repo.ts";
import type { Evidence } from "../src/shared/api.ts";
import { MOCK_AWS_ACCOUNT } from "../dev/mock/aws.ts";
import { MOCK_ALIBABA_ACCOUNT } from "../dev/mock/alibaba.ts";

type Mock = Awaited<ReturnType<typeof scannedMock>>;

const projectorOf = (table: string): AccountProjector => {
  const p = (findingsSet.account ?? []).find((x) => x.tables.includes(table));
  assert.ok(p, `an account projector writes ${table}`);
  return p;
};
const entityProjectorOf = (table: string): EntityProjector => {
  const p = (findingsSet.entity ?? []).find((x) => x.tables.includes(table));
  assert.ok(p, `an entity projector writes ${table}`);
  return p;
};

/** What the writer gives an account's projectors. */
function accountInput(repo: Repo, account: Account, scan: DoneScan | null = repo.scans.latest(account.id)): AccountInput {
  const settings = repo.settings.get();
  return {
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
}

/** What the writer gives an entity's pass, leaving out the scans of `skip`. */
function entityInput(repo: Repo, entityId: number, o: { skip?: string[]; accounts?: Account[]; scans?: Map<string, DoneScan> } = {}): EntityInput {
  const accounts = o.accounts ?? repo.accounts.list().filter((a) => a.entityId === entityId);
  const scans = o.scans ?? new Map<string, DoneScan>();
  if (!o.scans)
    for (const a of accounts) {
      const scan = o.skip?.includes(a.id) ? null : repo.scans.latest(a.id);
      if (scan) scans.set(a.id, scan);
    }
  return {
    repo,
    entity: repo.entities.get(entityId)!,
    accounts,
    scans,
    book: repo.addresses.book(entityId),
    settings: repo.settings.get(),
    today: isoDate(),
    now: Date.now(),
  };
}

function only(outputs: Iterable<TableOutput>, table: string): { rows: Row[]; status?: TableOutput["status"] } {
  const mine = [...outputs].filter((o) => o.table === table);
  assert.equal(mine.length, 1, `${table} is given once`);
  return { rows: [...mine[0].rows], ...(mine[0].status ? { status: mine[0].status } : {}) };
}

/** Each entity table's output, by account. */
function byAccount(outputs: Iterable<TableOutput & { accountId: string }>): Map<string, Map<string, { rows: Row[]; status?: TableOutput["status"] }>> {
  const out = new Map<string, Map<string, { rows: Row[]; status?: TableOutput["status"] }>>();
  for (const o of outputs) {
    if (!out.has(o.accountId)) out.set(o.accountId, new Map());
    const mine = out.get(o.accountId)!;
    assert.ok(!mine.has(o.table), `${o.table} is given once for ${o.accountId}`);
    mine.set(o.table, { rows: [...o.rows], ...(o.status ? { status: o.status } : {}) });
  }
  return out;
}

const byFingerprint = (rows: readonly Row[]) => new Map(rows.map((r) => [String(r.fingerprint), r]));

/** The text a CloudTrail event holds that the scan drops: source addresses, user agents, request and response bodies, whole key IDs. */
const EVENT_MARKERS = [
  "192.0.2.209",
  "192.0.2.231",
  "192.0.2.177",
  "AWS Internal",
  "HashiCorp",
  "aws-sdk-go-v2",
  "ipPermissions",
  "cidrIp",
  "bucketPolicy",
  "responseElements",
  "ASIAMOCK",
];

let full: Mock;

before(async () => {
  full = await scannedMock({ entities: "full" });
});

after(() => {
  full?.cleanup();
});

describe("finding_last_change", () => {
  const project = (input: AccountInput) => only(projectorOf("finding_last_change").project(input), "finding_last_change");

  test("each row is what changesFor joins onto the finding, and its summary the findings CSV's lastChange cell", () => {
    const { repo } = full;
    const account = repo.accounts.get(MOCK_AWS_ACCOUNT)!;
    const input = accountInput(repo, account);
    const got = byFingerprint(project(input).rows);
    const join = changesFor(repo, account, input.scan);
    assert.ok(join, "the mock's AWS scan looked changes up");
    let expected = 0;
    for (const f of input.findings) {
      const c: LastChange | undefined = join(f);
      const row = got.get(f.fingerprint);
      if (!c) {
        assert.equal(row, undefined, `${f.fingerprint} has no answer, so no row`);
        continue;
      }
      expected++;
      assert.ok(row, `${f.checkId} ${f.resource} has a row`);
      const l: ResourceChange | null = c.last;
      assert.deepEqual(row, {
        fingerprint: f.fingerprint,
        activity_log: c.log,
        log_days: c.days,
        looked_up_name: c.name,
        region: c.region,
        looked_up_at: timestampOr(c.lookedUpAt),
        complete: c.complete,
        history_link: c.history || null,
        event: l?.event || null,
        changed_at: timestamp(l?.at),
        identity_kind: l?.kind ?? null,
        user_name: l?.user || null,
        role_name: l?.role || null,
        session_name: l?.session || null,
        access_key_last4: l?.key || null,
        how: l?.how ?? null,
        via_service: l?.service || null,
        event_link: l?.link || null,
        person: (l && personOf(l)) || null,
        summary: changeLine(c, (iso) => iso.slice(0, 10)),
      });
    }
    assert.equal(got.size, expected, "a row for each finding with an answer, and no other");
    assert.ok(expected > 0);
    const rows = [...got.values()];
    assert.ok(
      rows.some((r) => r.person !== null && r.event !== null),
      "the mock has a change made by a person",
    );
    assert.ok(
      rows.some((r) => r.event === null),
      "and a resource with no write among the events read",
    );
    for (const r of rows) if (r.access_key_last4 !== null) assert.equal(String(r.access_key_last4).length, 4, "only the key's last four");
  });

  test("is partial while resources wait for the next scan, read when none wait, and unknown for a scan from before Keelson kept it", () => {
    const { repo } = full;
    const account = repo.accounts.get(MOCK_AWS_ACCOUNT)!;
    const scan = repo.scans.latest(account.id)!;
    assert.ok((scan.snap.changes?.waiting ?? 0) > 0, "the mock leaves some resources waiting");
    assert.equal(project(accountInput(repo, account, scan)).status?.state, "partial");

    const none: DoneScan = { ...scan, snap: { ...scan.snap, changes: { ...scan.snap.changes!, waiting: 0 } } };
    const read = project(accountInput(repo, account, none));
    assert.equal(read.status, undefined);
    assert.ok(read.rows.length > 0);

    const old: DoneScan = { ...scan, id: scan.id + 900_000, snap: { ...scan.snap, changes: undefined } };
    assert.deepEqual(project(accountInput(repo, account, old)), { rows: [], status: NOT_KEPT });
    assert.deepEqual(project(accountInput(repo, account, null)), { rows: [], status: NOT_SCANNED });
  });

  test("the Alibaba Cloud account gets the table with no rows, and the writer says it isn't read there yet", () => {
    const { repo } = full;
    const account = repo.accounts.get(MOCK_ALIBABA_ACCOUNT)!;
    const out = project(accountInput(repo, account));
    assert.deepEqual(out.rows, []);
    // The projector leaves the status to the writer, whose filledBy rule names the platform.
    assert.equal(out.status, undefined);
    const t = TABLE_BY_NAME.get("finding_last_change")!;
    assert.deepEqual(t.platforms, ["aws", "alibaba"]);
    assert.deepEqual(t.filledBy, ["aws"]);
  });

  test("person's description names every kind of identity personOf leaves without a person", () => {
    const { description } = TABLE_BY_NAME.get("finding_last_change")!.columns.find((c) => c.name === "person")!;
    const change = (over: Partial<ResourceChange>): ResourceChange => ({
      event: "AuthorizeSecurityGroupIngress",
      at: "2026-12-01T00:00:00Z",
      region: "us-east-1",
      kind: "other",
      user: null,
      role: null,
      session: null,
      key: null,
      how: "unknown",
      service: null,
      link: null,
      ...over,
    });
    const said: [ResourceChange, string][] = [
      [change({ kind: "root" }), "the root user"],
      [change({ kind: "role", role: "deployer", session: "run-42" }), "a role's machine session"],
      [change({ kind: "service", service: "cloudformation.amazonaws.com" }), "a service"],
      [change({ kind: "other" }), "another kind of identity"],
    ];
    for (const [c, words] of said) {
      assert.equal(personOf(c), null, `${c.kind} has no person`);
      assert.ok(description.includes(words), `person's NULL meaning names ${words}`);
    }
  });

  test("holds no source address, user agent, request, response or whole key, even when a snapshot carries them", () => {
    const { repo } = full;
    const account = repo.accounts.get(MOCK_AWS_ACCOUNT)!;
    const scan = repo.scans.latest(account.id)!;
    const clean = JSON.stringify(project(accountInput(repo, account, scan)).rows);
    for (const m of EVENT_MARKERS) assert.ok(!clean.includes(m), `the rows hold ${m}`);

    // A snapshot written by a scan that kept more than it should: the projector still takes only its columns.
    const view = scan.snap.changes!;
    const marked: DoneScan = {
      ...scan,
      id: scan.id + 800_000,
      snap: {
        ...scan.snap,
        changes: {
          ...view,
          resources: view.resources.map((r) => ({
            ...r,
            sourceIPAddress: "192.0.2.231",
            userAgent: "HashiCorp marker",
            last: r.last ? { ...r.last, requestParameters: { ipPermissions: "marker" }, responseElements: { cidrIp: "marker" } } : null,
          })),
        },
      },
    };
    // The findings are the real scan's: the marked copy is only a snapshot under another ID.
    const rows = project({ ...accountInput(repo, account, marked), findings: accountInput(repo, account, scan).findings }).rows;
    assert.ok(rows.length > 0);
    const text = JSON.stringify(rows);
    for (const m of EVENT_MARKERS) assert.ok(!text.includes(m), `the rows hold ${m}`);
  });
});

describe("finding_sightings and finding_sighting_addresses", () => {
  const sightings = () => entityProjectorOf("finding_sightings");

  test("are what sightingsFor joins onto every finding, with seen following the Findings page's filter", () => {
    const { repo } = full;
    let total = 0;
    const seen = new Set<unknown>();
    for (const e of repo.entities.list()) {
      const out = byAccount(sightings().project(entityInput(repo, e.id)));
      for (const a of repo.accounts.list().filter((x) => x.entityId === e.id)) {
        const mine = out.get(a.id);
        if (a.provider === "internet") {
          assert.equal(mine, undefined, "Sonar's own account has no sightings");
          continue;
        }
        assert.ok(mine, `${a.provider} has the tables`);
        const scan = repo.scans.latest(a.id)!;
        const join = sightingsFor(repo, a, scan);
        const rows = byFingerprint(mine.get("finding_sightings")!.rows);
        const addresses = mine.get("finding_sighting_addresses")!.rows;
        let expected = 0;
        for (const f of repo.findings.forScan(scan.id, repo.settings.get().slaDays)) {
          const view = join?.(f);
          const row = rows.get(f.fingerprint);
          if (!view) {
            assert.equal(row, undefined, `${f.checkId}: nothing to say, no row`);
            continue;
          }
          expected++;
          assert.deepEqual(row, {
            fingerprint: f.fingerprint,
            asked_at: timestampOr(view.askedAt),
            about_ports: view.about,
            seen: matchesSeen(view, "yes") ? true : matchesSeen(view, "no") ? false : null,
            summary: sightingsLine(view),
          });
          seen.add(row.seen);
          assert.deepEqual(
            addresses.filter((x) => x.fingerprint === f.fingerprint),
            view.items.map((i) => ({
              fingerprint: f.fingerprint,
              ip: i.ip,
              status: i.status,
              ports: i.ports,
              shodan_via: i.via,
              shodan_last_seen: timestamp(i.lastSeen),
            })),
          );
        }
        assert.equal(rows.size, expected, `${a.provider}: a row for each finding Sonar speaks to, and no other`);
        total += expected;
      }
    }
    assert.ok(total > 0, "the mock has findings Sonar speaks to");
    assert.deepEqual([...seen].sort(), [false, null, true].sort(), "the mock has seen, not reported and neither");
  });

  test("are unknown for every account of an entity Sonar doesn't watch, and of one whose Sonar hasn't scanned", () => {
    const { repo } = full;
    const sonarAccount = repo.accounts.list().find((a) => a.provider === "internet")!;
    const watched = sonarAccount.entityId;
    const cases = [
      // An entity with no Sonar account: Sonar doesn't watch it.
      ...repo.entities
        .list()
        .filter((e) => !repo.accounts.get(accountIdForEntity(e.id)))
        .map((e) => ({ input: entityInput(repo, e.id), why: NO_SONAR })),
      // The watched entity, with Sonar not scanned yet: it does watch it, and hasn't looked yet.
      { input: entityInput(repo, watched, { skip: [sonarAccount.id] }), why: SONAR_NOT_SCANNED },
    ];
    assert.ok(cases.length >= 2);
    assert.ok(
      cases[cases.length - 1].input.accounts.some((a) => a.id === sonarAccount.id),
      "the watched entity's pass holds its Sonar account",
    );
    for (const { input, why } of cases) {
      const out = byAccount(sightings().project(input));
      for (const a of input.accounts) {
        if (a.provider === "internet") continue;
        const mine = out.get(a.id)!;
        for (const table of ["finding_sightings", "finding_sighting_addresses"])
          assert.deepEqual(mine.get(table), { rows: [], status: input.scans.has(a.id) ? why : NOT_SCANNED }, `${a.provider}: ${table}`);
      }
    }
  });

  test("shodan_via and shodan_last_seen name every status whose rows leave them NULL", () => {
    const { repo } = full;
    const sonarAccount = repo.accounts.list().find((a) => a.provider === "internet")!;
    const sonarScan = repo.scans.latest(sonarAccount.id)!;
    // The same scan with no answer from Shodan for any address: Sonar asked, Shodan said nothing.
    const silent: DoneScan = {
      ...sonarScan,
      snap: {
        ...sonarScan.snap,
        surface: { ...sonarScan.snap.surface!, addresses: sonarScan.snap.surface!.addresses.map((a) => ({ ...a, shodan: null })) },
      },
    };
    const columns = TABLE_BY_NAME.get("finding_sighting_addresses")!.columns;
    const describes = (name: string) => columns.find((c) => c.name === name)!.description;
    const nulls = { shodan_via: new Set<string>(), shodan_last_seen: new Set<string>() };
    for (const scan of [sonarScan, silent]) {
      const accounts = repo.accounts.list().filter((a) => a.entityId === sonarAccount.entityId);
      const scans = new Map<string, DoneScan>(accounts.flatMap((a) => (repo.scans.latest(a.id) ? [[a.id, repo.scans.latest(a.id)!] as const] : [])));
      scans.set(sonarAccount.id, scan);
      for (const o of sightings().project(entityInput(repo, sonarAccount.entityId, { accounts, scans })))
        if (o.table === "finding_sighting_addresses")
          for (const r of o.rows) {
            // An InternetDB answer has no last-seen time, which the description says first.
            if (r.shodan_via === null) nulls.shodan_via.add(String(r.status));
            if (r.shodan_last_seen === null && r.shodan_via !== "internetdb") nulls.shodan_last_seen.add(String(r.status));
          }
    }
    assert.ok(nulls.shodan_via.has("unanswered"), "the silent scan gives unanswered rows");
    for (const [name, statuses] of Object.entries(nulls))
      for (const status of statuses) assert.ok(describes(name).includes(`(${status})`), `${name}'s NULL meaning names ${status}`);
  });

  test("never read another entity's Sonar scan, even when the pass is handed one", () => {
    const { repo } = full;
    const sonarAccount = repo.accounts.list().find((a) => a.provider === "internet")!;
    const sonarScan = repo.scans.latest(sonarAccount.id)!;
    const other = repo.entities.list().find((e) => e.id !== sonarAccount.entityId && !repo.accounts.get(accountIdForEntity(e.id)))!;
    assert.ok(other, "the mock has an entity Sonar doesn't watch");

    // sonarIndexOf checks the scan's own account, whoever calls it.
    assert.ok(sonarIndexOf(sonarScan, sonarAccount.entityId));
    assert.equal(sonarIndexOf(sonarScan, other.id), null);

    // A pass for the other entity, given the watched entity's Sonar scan under the other entity's Sonar ID.
    const mine = repo.accounts.list().filter((a) => a.entityId === other.id);
    const forged: Account = { ...sonarAccount, id: accountIdForEntity(other.id), entityId: other.id };
    const scans = new Map<string, DoneScan>(mine.flatMap((a) => (repo.scans.latest(a.id) ? [[a.id, repo.scans.latest(a.id)!] as const] : [])));
    scans.set(forged.id, sonarScan);
    // And the watched entity's own Sonar account too, which isn't the other entity's.
    scans.set(sonarAccount.id, sonarScan);
    const input = entityInput(repo, other.id, { accounts: [...mine, forged], scans });
    const out = byAccount(sightings().project(input));
    for (const a of mine) {
      for (const table of ["finding_sightings", "finding_sighting_addresses"])
        assert.deepEqual(out.get(a.id)?.get(table), { rows: [], status: NO_SONAR }, `${a.provider}: ${table}`);
    }

    // Nor a Sonar scan the pass holds for an account that isn't among its own.
    const watched = repo.accounts.list().filter((a) => a.entityId === sonarAccount.entityId && a.id !== sonarAccount.id);
    const held = new Map<string, DoneScan>(watched.flatMap((a) => (repo.scans.latest(a.id) ? [[a.id, repo.scans.latest(a.id)!] as const] : [])));
    held.set(sonarAccount.id, sonarScan);
    const without = byAccount(sightings().project(entityInput(repo, sonarAccount.entityId, { accounts: watched, scans: held })));
    for (const a of watched)
      for (const table of ["finding_sightings", "finding_sighting_addresses"])
        assert.deepEqual(without.get(a.id)?.get(table), { rows: [], status: held.has(a.id) ? NO_SONAR : NOT_SCANNED }, `${a.provider}: ${table}`);
  });
});

describe("finding_detectors", () => {
  /** The detectors a finding's evidence names, read here on their own: once each, alsoReported, insights, notReported. */
  function expectedOf(evidence: Evidence | null): string[] {
    const out = new Set<string>();
    for (const a of evidence?.alsoReported ?? []) out.add(`${a.by}|true|${a.what}`);
    for (const c of evidence?.securityCenter ?? []) out.add(`security_center|true|${c}`);
    for (const n of evidence?.notReported ?? []) out.add(`${n.by}|false|${n.where}`);
    return [...out].sort();
  }
  const keyOf = (r: Row) => `${r.detector}|${r.reports}|${r.detail}`;

  test("are the detectors each finding's evidence names, on every account", () => {
    const { repo } = full;
    const project = projectorOf("finding_detectors");
    let total = 0;
    const kinds = new Set<string>();
    for (const a of repo.accounts.list()) {
      const input = accountInput(repo, a);
      const rows = only(project.project(input), "finding_detectors").rows;
      for (const f of input.findings) {
        const mine = rows
          .filter((r) => r.fingerprint === f.fingerprint)
          .map(keyOf)
          .sort();
        assert.deepEqual(mine, expectedOf(f.evidence), `${a.provider} ${f.checkId}`);
      }
      assert.equal(
        rows.length,
        input.findings.reduce((n, f) => n + expectedOf(f.evidence).length, 0),
      );
      total += rows.length;
      for (const r of rows) kinds.add(`${r.detector}|${r.reports}`);
    }
    assert.ok(total > 0);
    for (const k of ["guardduty|true", "access_analyzer|true", "access_analyzer|false", "security_command_center|true", "zizmor|true"])
      assert.ok(kinds.has(k), `the mock has ${k}`);
  });

  test("reads Security Center's insight classes, drops what isn't a detector, and keeps each once", () => {
    const evidence = {
      alsoReported: [
        { by: "guardduty", what: "Recon:EC2/PortProbeUnprotectedPort" },
        { by: "guardduty", what: "Recon:EC2/PortProbeUnprotectedPort" },
        { by: "nobody", what: "made up" },
        { by: "zizmor", what: "" },
      ],
      securityCenter: ["exposed_infrastructure", "exposed_infrastructure"],
      notReported: [{ by: "access_analyzer", where: "the analyzer main in eu-west-1" }],
    } as unknown as Evidence;
    const rows = detectorsOf(evidence);
    assert.deepEqual(
      rows.map((r) => `${r.detector}|${r.reports}|${r.detail}`),
      [
        "guardduty|true|Recon:EC2/PortProbeUnprotectedPort",
        "guardduty|true|Recon:EC2/PortProbeUnprotectedPort",
        "security_center|true|exposed_infrastructure",
        "security_center|true|exposed_infrastructure",
        "access_analyzer|false|the analyzer main in eu-west-1",
      ],
    );
    // The projector keeps the first of each key.
    const { repo } = full;
    const account = repo.accounts.get(MOCK_AWS_ACCOUNT)!;
    const input = accountInput(repo, account);
    const [first] = input.findings;
    const out = only(projectorOf("finding_detectors").project({ ...input, findings: [{ ...first, evidence }] }), "finding_detectors");
    assert.deepEqual(out.rows.map(keyOf), [
      "guardduty|true|Recon:EC2/PortProbeUnprotectedPort",
      "security_center|true|exposed_infrastructure",
      "access_analyzer|false|the analyzer main in eu-west-1",
    ]);
  });
});

describe("what the writer records for them", () => {
  let app: DataApp;
  before(async () => {
    app = await fullMockApp();
  });
  after(async () => {
    await app?.cleanup();
  });

  /** The table's status for every account, each read in its own entity's view (some entities are kept out of All accounts). */
  const statusOf = async (table: string) => {
    const out = new Map<string, string>();
    for (const e of app.repo.entities.list())
      for (const [a, state, reason] of (await rows(app, `SELECT account_id, state, reason FROM table_status WHERE table_name = '${table}'`, `e:${e.id}`)).rows)
        out.set(String(a), `${state}|${reason ?? ""}`);
    return out;
  };

  test("finding_last_change is partial on AWS while resources wait, and not read yet on Alibaba Cloud", async () => {
    const status = await statusOf("finding_last_change");
    assert.match(status.get(MOCK_AWS_ACCOUNT) ?? "", /^partial\|/);
    assert.equal(status.get(MOCK_ALIBABA_ACCOUNT), "unknown|Keelson doesn't read this on Alibaba Cloud yet");
    assert.deepEqual([...status.keys()].map((a) => app.repo.accounts.get(a)?.provider).sort(), ["alibaba", "aws"], "only the platforms it is for");
    const [[n]] = (await rows(app, "SELECT count(*) FROM finding_last_change", "all")).rows;
    assert.ok(Number(n) > 0);
  });

  test("the sightings are unknown in an entity Sonar doesn't watch, and read in the one it does", async () => {
    const status = await statusOf("finding_sightings");
    for (const a of app.repo.accounts.list()) {
      if (a.provider === "internet") {
        assert.equal(status.get(a.id), undefined, "Sonar's own account has no sightings table");
        continue;
      }
      const watched = !!app.repo.accounts.get(accountIdForEntity(a.entityId));
      if (watched) assert.equal(status.get(a.id), "read|", `${a.provider} in a watched entity`);
      else assert.equal(status.get(a.id), `unknown|${NO_SONAR.reason}`, `${a.provider} in an entity Sonar doesn't watch`);
    }
    const [[n]] = (await rows(app, "SELECT count(*) FROM finding_sighting_addresses", "all")).rows;
    assert.ok(Number(n) > 0);
  });
});
