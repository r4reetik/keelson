// The vendors' address lists in the SQL data: builtin_ranges holds every list's ranges as
// Keelson last read them, and the ranges findings and resources let in are labelled with
// them as the pages label them. A refresh that read the same ranges again tells the writer
// nothing; a list that changed relabels; and a writer that restarts is given the lists in
// its init message, so it doesn't relabel everything without them.

import { spawn } from "node:child_process";
import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { BACKENDS, type DataApp, fullMockApp, rows, scoped } from "./helpers/data.ts";
import { formatCidr, parseCidr } from "../src/shared/cidr.ts";
import { BUILT_IN, PRIVATE_RANGES } from "../src/shared/known-addresses.ts";
import { PUBLIC_LIST_BY_ID, type PublicListId, type PublishedList } from "../src/shared/public-ranges.ts";
import type { Change } from "../src/store/changes.ts";
import type { FindingsResponse, ResourcesResponse } from "../src/shared/api.ts";

/** A label list as either backend returns it: JSON text or an array. */
const labelsOf = (v: unknown): string[] => (typeof v === "string" ? (JSON.parse(v) as string[]) : (v as string[]));
const sortedLines = (lines: Iterable<string>) => [...lines].sort();

/** Every range a finding lets in, as /api/findings labels it and as finding_ranges holds it, for one view. */
async function findingRanges(app: DataApp, scope: string): Promise<{ api: string[]; sql: string[] }> {
  const res = (await app.json(scoped("/api/findings", scope))) as FindingsResponse;
  const api = res.findings.flatMap((f) => (f.admits?.ranges ?? []).map((r) => `${f.fingerprint} ${r.range} ${JSON.stringify(r.labels)} ${r.whole}`));
  const sql = (await rows(app, "SELECT fingerprint, cidr, labels, whole FROM finding_ranges", scope)).rows.map(
    ([fp, cidr, labels, whole]) => `${fp} ${cidr} ${JSON.stringify(labelsOf(labels))} ${Boolean(whole)}`,
  );
  return { api: sortedLines(api), sql: sortedLines(sql) };
}

/** Every range a resource lets in, as /api/resources labels it and as resource_ranges holds it, for one view. */
async function resourceRanges(app: DataApp, scope: string): Promise<{ api: string[]; sql: string[] }> {
  const res = (await app.json(scoped("/api/resources", scope))) as ResourcesResponse;
  const api = (res.resources?.rows ?? []).flatMap((r) =>
    (r.admits?.ranges ?? []).map((x) => `${r.accountId} ${r.region} ${r.kind} ${r.id} ${x.range} ${JSON.stringify(x.labels)} ${x.whole}`),
  );
  const sql = (
    await rows(
      app,
      [
        "SELECT r.account_id, r.location, r.kind, r.resource_id, x.cidr, x.labels, x.whole",
        "FROM resource_ranges x JOIN resources r ON r.account_id = x.account_id AND r.resource_key = x.resource_key",
      ].join("\n"),
      scope,
    )
  ).rows.map(
    ([account, location, kind, id, cidr, labels, whole]) =>
      `${account} ${location} ${kind} ${id} ${cidr} ${JSON.stringify(labelsOf(labels))} ${Boolean(whole)}`,
  );
  return { api: sortedLines(api), sql: sortedLines(sql) };
}

/** The writer process this test process started: a child whose command runs the writer's entry. */
async function writerPid(): Promise<number> {
  const ps = spawn("ps", ["-A", "-o", "pid=,ppid=,command="], { stdio: ["ignore", "pipe", "ignore"] });
  let out = "";
  ps.stdout.setEncoding("utf8");
  ps.stdout.on("data", (c: string) => {
    out += c;
  });
  await new Promise((r) => ps.once("close", r));
  const found = out
    .split("\n")
    .map((line) => line.trim().match(/^(\d+)\s+(\d+)\s+(.*)$/))
    .filter((m): m is RegExpMatchArray => !!m && Number(m[2]) === process.pid && /writer[/\\]main\.ts/.test(m[3]))
    .map((m) => Number(m[1]));
  assert.equal(found.length, 1, "one writer process");
  return found[0];
}

const private4 = PRIVATE_RANGES.map((r) => parseCidr(r)!).filter((c) => !c.v6);

for (const backend of BACKENDS) {
  describe(`the vendors' lists in the SQL data on ${backend.name}`, { skip: backend.skip }, () => {
    let app: DataApp;
    /** Every entity's view, since an entity may be kept out of All accounts. */
    let scopes: string[];
    /** A public range a mock finding lets in, and the half of it the fixture list holds. */
    let admitted: { fingerprint: string; scope: string; cidr: string };
    let half: string;
    const FIXTURE: PublicListId = "fastly";
    const OTHER: PublicListId = "stripe-webhooks";
    const label = PUBLIC_LIST_BY_ID[FIXTURE].label;
    let lists: PublishedList[];
    const published: Change[] = [];

    /** Labels in the SQL data are the pages' labels, findings and resources, in every view. */
    const agrees = async (why: string) => {
      for (const scope of scopes) {
        const f = await findingRanges(app, scope);
        assert.deepEqual(f.sql, f.api, `${why}: finding_ranges in ${scope}`);
        const r = await resourceRanges(app, scope);
        assert.deepEqual(r.sql, r.api, `${why}: resource_ranges in ${scope}`);
      }
    };
    /** The labels finding_ranges holds for the admitted range. */
    const admittedLabels = async () =>
      labelsOf(
        (
          await rows(app, "SELECT labels FROM finding_ranges WHERE fingerprint = :fp AND cidr = :cidr", admitted.scope, {
            fp: admitted.fingerprint,
            cidr: admitted.cidr,
          })
        ).rows[0]?.[0],
      );
    /** builtin_ranges' vendor rows, as "list cidr". */
    const listRows = async () =>
      sortedLines((await rows(app, "SELECT list_id, cidr FROM builtin_ranges WHERE list_id IS NOT NULL", scopes[0])).rows.map(([id, cidr]) => `${id} ${cidr}`));

    before(async () => {
      app = await fullMockApp({ backend: await backend.target() });
      scopes = app.repo.entities.list().map((e) => `e:${e.id}`);
      app.repo.changes.on((c) => {
        if (c.kind === "published") published.push(c);
      });
      // A public IPv4 range a finding lets in that nobody named (Unknown), neither private nor the internet, wide enough to halve.
      let found: { fingerprint: string; scope: string; cidr: string; half: string } | undefined;
      for (const scope of scopes) {
        const res = (await app.json(scoped("/api/findings", scope))) as FindingsResponse;
        for (const f of res.findings)
          for (const r of f.admits?.ranges ?? []) {
            const c = parseCidr(r.range);
            if (!c || c.v6 || c.bits < 8 || c.bits > 30 || !r.labels.includes(BUILT_IN.unknown)) continue;
            if (private4.some((p) => c.start >= p.start && c.end <= p.end)) continue;
            found ??= {
              fingerprint: f.fingerprint,
              scope,
              cidr: r.range,
              half: formatCidr({ ...c, bits: c.bits + 1, end: c.start + (c.end - c.start + 1n) / 2n - 1n }),
            };
          }
      }
      assert.ok(found, "a mock finding lets in a public range nobody named");
      admitted = found;
      half = found.half;
      lists = [
        { id: FIXTURE, ranges: [half, "192.0.2.0/25"] },
        { id: OTHER, ranges: ["198.51.100.0/26"] },
      ];
    });
    after(async () => {
      await app?.cleanup();
    });

    test("before any list is read, builtin_ranges holds no vendor's ranges and nothing is labelled by one", async () => {
      assert.deepEqual(await listRows(), []);
      assert.ok(!(await admittedLabels()).includes(label));
      await agrees("without lists");
    });

    test("the lists read are written to builtin_ranges with their list, and label what findings and resources let in", async () => {
      app.repo.addresses.setPublished(lists, []);
      assert.equal(published.length, 1);
      await app.idle(120_000);
      assert.deepEqual(await listRows(), sortedLines(lists.flatMap((l) => l.ranges.map((r) => `${l.id} ${r}`))));
      // The fixture's range is inside what the finding lets in, so the finding's range reads as the vendor's, and part Unknown.
      const labels = await admittedLabels();
      assert.ok(labels.includes(label), `${admitted.cidr} carries ${label}: ${labels.join(", ")}`);
      assert.ok(labels.includes(BUILT_IN.unknown), "the other half is nobody's");
      await agrees("with the lists");
    });

    test("each list's count is the count its own page gives", async () => {
      const counts = new Map(
        (await rows(app, "SELECT list_id, count(*) FROM builtin_ranges WHERE list_id IS NOT NULL GROUP BY list_id", scopes[0])).rows.map(([id, n]) => [
          String(id),
          Number(n),
        ]),
      );
      for (const id of [FIXTURE, OTHER]) {
        const page = await app.json(`/api/addresses/published/${id}`);
        assert.equal(counts.get(id), page.ranges.length, id);
      }
    });

    test("the same ranges again, in a new array, tell the writer nothing and change nothing", async () => {
      const before = { rows: await listRows(), labels: await admittedLabels() };
      app.repo.addresses.setPublished(
        lists.map((l) => ({ id: l.id, ranges: [...l.ranges] })),
        [],
      );
      assert.equal(published.length, 1, "no change is sent");
      await app.idle(120_000);
      assert.deepEqual({ rows: await listRows(), labels: await admittedLabels() }, before);
    });

    test("a list that changed relabels", async () => {
      lists = [
        { id: FIXTURE, ranges: ["192.0.2.0/25"] },
        { id: OTHER, ranges: ["198.51.100.0/26", "203.0.113.0/27"] },
      ];
      app.repo.addresses.setPublished(lists, []);
      assert.equal(published.length, 2);
      await app.idle(120_000);
      assert.deepEqual(await listRows(), sortedLines(lists.flatMap((l) => l.ranges.map((r) => `${l.id} ${r}`))));
      assert.ok(!(await admittedLabels()).includes(label), "the vendor's range left the list, and its label the finding");
      await agrees("after a list changed");
      // Back again, for the restart below.
      lists = [
        { id: FIXTURE, ranges: [half, "192.0.2.0/25"] },
        { id: OTHER, ranges: ["198.51.100.0/26"] },
      ];
      app.repo.addresses.setPublished(lists, []);
      await app.idle(120_000);
      assert.ok((await admittedLabels()).includes(label));
    });

    test("a writer that restarts is given the lists, so their ranges and labels stay", async () => {
      const before = { rows: await listRows(), labels: await admittedLabels() };
      const restarts = async () => (await app.json("/api/data/status?scope=all")).admin?.writer.restarts as number;
      const was = await restarts();
      process.kill(await writerPid(), "SIGKILL");
      const until = Date.now() + 60_000;
      while ((await restarts()) === was) {
        assert.ok(Date.now() < until, "the writer restarts");
        await new Promise((r) => setTimeout(r, 25));
      }
      while ((await app.json("/api/data/status?scope=all")).admin?.writer.state !== "running") {
        assert.ok(Date.now() < until, "the writer runs again");
        await new Promise((r) => setTimeout(r, 25));
      }
      // The writer catches up with the control store as it starts; a change sent after that is applied only once the
      // catching up is done, so waiting for it waits for that too.
      app.repo.changes.emit({ kind: "accounts" });
      await app.idle(120_000);
      assert.deepEqual({ rows: await listRows(), labels: await admittedLabels() }, before);
      await agrees("after the writer restarted");
    });
  });
}
