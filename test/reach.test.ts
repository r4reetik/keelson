// How a thing is reached (GET /api/reach) and the Resource finder (GET /api/finder),
// against the mock Cloudflare and AWS accounts: paths for a finding, a zone, a name,
// an address and a resource, the inventory counted by kind, a lookup of an address,
// a range and a hostname, and entities kept apart for someone limited to theirs.

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { makeApp } from "./helpers/app.ts";
import { installMockCloudflare, MOCK_ACCOUNT, MOCK_ACCOUNT_2, MOCK_TOKEN, MOCK_TOKEN_2 } from "../dev/mock/cloudflare.ts";
import { installMockAws, MOCK_AWS_ACCOUNT, MOCK_AWS_TOKEN } from "../dev/mock/aws.ts";
import { seedAccount, seedAws } from "../dev/mock/accounts.ts";
import { seedKnownAddresses } from "../dev/mock/addresses.ts";
import { FINDER_PAGE, lookupKind, type FinderResponse, type FinderRow } from "../src/shared/finder.ts";
import type { ReachResponse } from "../src/shared/reach.ts";
import type { MapResponse } from "../src/shared/map.ts";

/** Mock Group (a Cloudflare and an AWS account) and Other Ltd (a Cloudflare account), all scanned. */
async function twoEntities() {
  const restore = [installMockCloudflare(), installMockAws()];
  const t = makeApp({ configured: true });
  const other = seedAccount(t.repo, t.vault, { id: MOCK_ACCOUNT_2, token: MOCK_TOKEN_2, name: "Other Ltd", entity: "Other Ltd" });
  seedAws(t.repo, t.vault, { entity: "Mock Group" });
  await t.scanner.start("manual").done;
  const own = t.repo.accounts.get(MOCK_ACCOUNT)!.entityId;
  const done = () => {
    t.cleanup();
    for (const r of restore) r();
  };
  return { t, own, other: other.entityId, done };
}
const OTHER = /Other Ltd|other\.example/;
const SECRETS = [MOCK_TOKEN, MOCK_TOKEN_2, ...MOCK_AWS_TOKEN.split(":")];

describe("GET /api/reach", () => {
  test("a thing on the entity's map is answered with every path to it and what it leads to, from its own account", async () => {
    const { t, done } = await twoEntities();
    try {
      const map = ((await t.json("/api/map?scope=all")) as MapResponse).map!;
      // A thing behind a load balancer: its paths go through it.
      const behind = map.nodes.find((n) => n.accountId === MOCK_AWS_ACCOUNT && map.edges.some((e) => e.kind === "route" && e.to === n.id))!;
      assert.ok(behind, "the mock forwards to something");
      const res = await t.call(`/api/reach?account=${MOCK_AWS_ACCOUNT}&node=${encodeURIComponent(behind.id)}`);
      assert.equal(res.status, 200);
      const body = await res.text();
      for (const secret of SECRETS) assert.ok(!body.includes(secret));
      const r = JSON.parse(body) as ReachResponse;
      assert.equal(r.things.length, 1);
      const [thing] = r.things;
      assert.equal(thing.thing.id, behind.id);
      assert.ok(
        thing.paths.some((p) => p.hops.length > 1 && p.hops.at(-1)!.id === behind.id),
        "a path through what forwards to it",
      );
      assert.ok(
        thing.paths.every((p) => p.hops.at(-1)!.id === behind.id),
        "every path ends at it",
      );
      assert.ok(thing.summary.length > 0);

      // A zone's names, each with where it leads; the ones anyone can follow first.
      const zone = map.nodes.find((n) => n.column === "names" && n.accountId === MOCK_ACCOUNT)!.sectionLabel;
      const names = (await t.json(`/api/reach?account=${MOCK_ACCOUNT}&zone=${encodeURIComponent(zone)}`)) as ReachResponse;
      assert.ok(names.things.length > 1);
      assert.ok(names.things.every((x) => x.thing.column === "names"));
      const ranks = names.things.map((x) => ["internet", "restricted", "internal", "none"].indexOf(x.verdict));
      assert.deepEqual(
        ranks,
        [...ranks].sort((a, b) => a - b),
      );
      const host = names.things.find((x) => x.leadsTo.length)!;
      const one = (await t.json(`/api/reach?account=${MOCK_ACCOUNT}&host=${encodeURIComponent(host.thing.name)}`)) as ReachResponse;
      assert.equal(one.things[0].thing.id, host.thing.id);

      // A resource by its row, and an address by what holds it.
      const row = map.nodes.find((n) => n.id.startsWith(`res:${MOCK_AWS_ACCOUNT}:`) && n.reach.length)!;
      const [, , region, kind, ...id] = row.id.split(":");
      const byRow = (await t.json(
        `/api/reach?account=${MOCK_AWS_ACCOUNT}&region=${encodeURIComponent(region)}&kind=${encodeURIComponent(kind)}&id=${encodeURIComponent(id.join(":"))}`,
      )) as ReachResponse;
      assert.equal(byRow.things[0].thing.id, row.id);
      assert.notEqual(byRow.things[0].verdict, "internal", "it lets someone in");

      // Nothing to follow is said, not an error.
      const nothing = (await t.json(`/api/reach?account=${MOCK_AWS_ACCOUNT}&address=192.0.2.250`)) as ReachResponse;
      assert.deepEqual(nothing.things, []);
      assert.match(nothing.note ?? "", /holds this address/);
      assert.equal((await t.call(`/api/reach?account=${MOCK_AWS_ACCOUNT}`)).status, 404, "nothing named to follow");
      assert.equal((await t.call(`/api/reach?account=${MOCK_AWS_ACCOUNT}&image=${MOCK_ACCOUNT}~img`)).status, 404, "an image of another account");
    } finally {
      done();
    }
  });

  test("a finding is answered with the things it names, and one about a setting with why there is nothing", async () => {
    const { t, done } = await twoEntities();
    try {
      const map = ((await t.json("/api/map?scope=all")) as MapResponse).map!;
      const flagged = map.nodes.find((n) => n.top.length > 0 && n.column !== "names")!;
      const r = (await t.json(`/api/reach?finding=${flagged.top[0].fingerprint}`)) as ReachResponse;
      assert.ok(
        r.things.some((x) => x.thing.id === flagged.id),
        "the finding's thing",
      );
      const findings = (await t.json("/api/findings?scope=all")).findings as { fingerprint: string; resource: string; accountId: string }[];
      const placed = new Set(map.nodes.flatMap((n) => n.top.map((f) => f.fingerprint)));
      const setting = findings.find((f) => !placed.has(f.fingerprint) && f.accountId === MOCK_ACCOUNT);
      if (setting) {
        const none = (await t.json(`/api/reach?finding=${setting.fingerprint}`)) as ReachResponse;
        if (!none.things.length) assert.match(none.note ?? "", /setting, an identity or a rule/);
      }
      assert.equal((await t.call("/api/reach?finding=nope")).status, 404);
      assert.equal((await t.call(`/api/reach?finding=${"0".repeat(20)}`)).status, 404);
    } finally {
      done();
    }
  });

  test("entities stay apart: another entity's account, zone or finding is unknown to someone limited to theirs", async () => {
    const { t, own, done } = await twoEntities();
    try {
      const otherFinding = ((await t.json(`/api/findings?scope=a:${MOCK_ACCOUNT_2}`)).findings as { fingerprint: string }[])[0];
      const as = t.limitedAs("viewer", [own]);
      assert.equal((await as.call(`/api/reach?account=${MOCK_ACCOUNT_2}&zone=other.example`)).status, 404);
      assert.equal((await as.call(`/api/reach?finding=${otherFinding.fingerprint}`)).status, 404);
      const mine = await as.call(`/api/reach?account=${MOCK_ACCOUNT}&zone=mock.example`);
      assert.equal(mine.status, 200);
      assert.doesNotMatch(await mine.text(), OTHER);
      // The admin's answer for the other entity holds only its own things.
      const theirs = await t.call(`/api/reach?account=${MOCK_ACCOUNT_2}&zone=other.example`);
      assert.doesNotMatch(await theirs.text(), /mock\.example|mock-aws/);
      assert.equal((await t.call(`/api/reach?account=${MOCK_ACCOUNT}&zone=mock.example`, { anonymous: true })).status, 401);
    } finally {
      done();
    }
  });
});

describe("GET /api/finder", () => {
  test("everything in view is counted by kind and listed fifty at a time, most findings first, with paths where a request reaches it", async () => {
    const { t, done } = await twoEntities();
    try {
      const res = await t.call("/api/finder?scope=all");
      assert.equal(res.status, 200);
      const body = await res.text();
      for (const secret of SECRETS) assert.ok(!body.includes(secret));
      const f = JSON.parse(body) as FinderResponse;
      const kinds = new Map(f.kinds.map((k) => [`${k.provider}|${k.kind}`, k]));
      for (const k of ["aws|EC2 instance", "aws|S3 bucket", "aws|Application load balancer", "aws|Container image", "cloudflare|Zone", "cloudflare|Hostname"])
        assert.ok(kinds.has(k), k);
      assert.equal(
        f.kinds.reduce((s, k) => s + k.total, 0),
        f.all,
      );
      assert.ok(kinds.get("aws|S3 bucket")!.exposed >= 1, "the mock has a public bucket");
      assert.equal(f.rows.length, Math.min(FINDER_PAGE, f.all));
      assert.ok(f.all > FINDER_PAGE, "the mock has more than a page");
      assert.ok(f.scan && f.coverage.length);
      // A name in two DNS services is one row.
      const every = ((await t.json("/api/finder?scope=all&every=1")) as FinderResponse).rows;
      assert.equal(every.length, f.all);
      const hostnames = every.filter((r) => r.kind === "Hostname").map((r) => `${r.entityId}|${r.name}`);
      assert.equal(new Set(hostnames).size, hostnames.length);
      // Rows a request reaches say how to ask for their paths; identities don't.
      assert.ok(every.some((r) => r.category === "Compute" && r.reach));
      assert.ok(every.filter((r) => r.category === "Identity").every((r) => !r.reach));

      // Filters: a kind, what the internet reaches, what has findings; the counts stay the inventory.
      const buckets = (await t.json(`/api/finder?scope=all&kind=${encodeURIComponent("aws|S3 bucket")}`)) as FinderResponse;
      assert.equal(buckets.total, kinds.get("aws|S3 bucket")!.total);
      assert.ok(buckets.rows.every((r) => r.kind === "S3 bucket"));
      assert.deepEqual(buckets.kinds, f.kinds);
      const exposed = (await t.json("/api/finder?scope=all&exposed=1&every=1")) as FinderResponse;
      assert.ok(exposed.rows.length && exposed.rows.every((r) => r.exposure));
      const issues = (await t.json("/api/finder?scope=all&issues=1&every=1")) as FinderResponse;
      assert.ok(issues.rows.length && issues.rows.every((r) => r.findings.critical + r.findings.high + r.findings.medium + r.findings.low > 0));
      const paged = (await t.json(`/api/finder?scope=all&offset=${FINDER_PAGE}`)) as FinderResponse;
      assert.equal(paged.offset, FINDER_PAGE);
      assert.ok(!paged.rows.some((r) => f.rows.some((x) => x.key === r.key)));
      // Words.
      const named = (await t.json("/api/finder?scope=all&q=web-1")) as FinderResponse;
      assert.ok(named.rows.some((r) => r.name === "web-1"));
      assert.equal(named.lookup, null, "a word isn't looked up");
    } finally {
      done();
    }
  });

  test("an address, a range or a hostname is looked up across the entity: what holds it, what forwards to it, what points at it, whose it is", async () => {
    const { t, done } = await twoEntities();
    try {
      seedKnownAddresses(t.repo);
      const every = ((await t.json("/api/finder?scope=all&every=1")) as FinderResponse).rows;
      const server = every.find((r) => r.kind === "EC2 instance" && r.addresses.length) as FinderRow;
      const ip = server.addresses[0];
      const found = (await t.json(`/api/finder?scope=all&q=${ip}`)) as FinderResponse;
      assert.equal(found.lookup?.kind, "address");
      const [mine] = found.lookup!.entities;
      assert.equal(mine.entity, "Mock Group");
      assert.equal(mine.status, "found");
      assert.equal(mine.relations[0].kind, "holds", "what holds it comes first");
      assert.equal(mine.relations[0].row?.key, server.key);
      assert.ok(mine.relations[0].row?.reach, "its paths can be opened from the lookup");
      assert.ok(
        mine.relations.some((r) => r.kind === "target" && /target group/.test(r.text)),
        "the load balancer that forwards to it, and through which target group",
      );
      assert.ok(
        mine.relations.some((r) => r.kind === "points" && r.row?.kind === "Hostname"),
        "the names that point at it",
      );
      assert.ok(!mine.relations.some((r) => r.kind === "holds" && r.row?.kind === "Hostname"), "a name points at an address, it doesn't hold it");
      assert.ok(
        found.rows.some((r) => r.key === server.key),
        "and the list holds it",
      );

      // A range finds what holds part of it.
      const range = `${ip.split(".").slice(0, 3).join(".")}.0/24`;
      const ranged = (await t.json(`/api/finder?scope=all&q=${encodeURIComponent(range)}`)) as FinderResponse;
      assert.equal(ranged.lookup?.kind, "range");
      assert.ok(ranged.rows.some((r) => r.key === server.key));

      // A hostname: what answers to it and what its records say.
      const host = every.find((r) => r.kind === "Hostname" && r.addresses.length)!;
      const byName = (await t.json(`/api/finder?scope=all&q=${host.name}`)) as FinderResponse;
      assert.equal(byName.lookup?.kind, "hostname");
      assert.ok(byName.lookup!.entities[0].relations.some((r) => r.kind === "points" && r.text.startsWith(host.name)));

      // Whose an address is, by the known addresses.
      const known = (await t.json("/api/finder?scope=all&q=198.18.0.5")) as FinderResponse;
      assert.ok(known.lookup!.entities[0].relations.some((r) => r.kind === "known" && r.text.includes("Netskope")));
      // An address no account holds is said to be outside, or unknown.
      const stranger = (await t.json("/api/finder?scope=all&q=192.0.2.250")) as FinderResponse;
      assert.ok(["outside", "unknown"].includes(stranger.lookup!.entities[0].status));
      assert.deepEqual(stranger.rows, []);
    } finally {
      done();
    }
  });

  test("entities stay apart, in the list and the lookup", async () => {
    const { t, own, other, done } = await twoEntities();
    try {
      const as = t.limitedAs("viewer", [own]);
      assert.equal((await as.call(`/api/finder?scope=e:${other}`)).status, 404);
      assert.equal((await as.call(`/api/finder?scope=a:${MOCK_ACCOUNT_2}`)).status, 404);
      for (const path of [
        "/api/finder?scope=all",
        "/api/finder?scope=all&every=1",
        "/api/finder?scope=all&q=other.example",
        "/api/finder?scope=all&q=203.0.113.1",
      ]) {
        // What was typed is said back; nothing else may name the other entity.
        const typed = new URLSearchParams(path.split("?")[1]).get("q");
        const text = await (await as.call(path)).text();
        assert.doesNotMatch(typed ? text.replaceAll(typed, "") : text, OTHER, path);
      }
      // One entity's lookup is answered only from its own accounts.
      const mine = (await t.json(`/api/finder?scope=e:${own}&q=203.0.113.1`)) as FinderResponse;
      assert.deepEqual(
        mine.lookup!.entities.map((e) => e.entityId),
        [own],
      );
      const both = (await t.json("/api/finder?scope=all&q=203.0.113.1")) as FinderResponse;
      assert.deepEqual(both.lookup!.entities.map((e) => e.entityId).sort(), [own, other].sort());
      assert.equal((await t.call("/api/finder?scope=all", { anonymous: true })).status, 401);
    } finally {
      done();
    }
  });
});

test("what is looked up is told from what is searched for", () => {
  assert.equal(lookupKind("203.0.113.7"), "address");
  assert.equal(lookupKind("2001:db8::1"), "address");
  assert.equal(lookupKind("10.0.0.0/16"), "range");
  assert.equal(lookupKind("api.example.com"), "hostname");
  assert.equal(lookupKind("*.example.com"), "hostname");
  assert.equal(lookupKind("web-1"), null);
  assert.equal(lookupKind("api example"), null);
  assert.equal(lookupKind(""), null);
});
