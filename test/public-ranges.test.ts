// The vendors' published address lists (src/core/public-ranges.ts): every file is
// read in its own format, checked before use, kept on disk and read again only when
// due; a broken, short or failed file keeps its last good copy. And how their labels
// join the known addresses: the narrowest list says whose a range is, a list inside
// another is said rather than both, and people's own entries still come first.

import { test, describe, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PublicRanges, readSource, validRanges } from "../src/core/public-ranges.ts";
import { PUBLIC_LIST_BY_ID, PUBLIC_LISTS, PUBLIC_SOURCES, type PublicListStatus, type PublishedList } from "../src/shared/public-ranges.ts";
import { AddressBook, admitsText, isBuiltInLabel, publishedEntries, sortLabels } from "../src/shared/known-addresses.ts";
import { installMockRanges, MOCK_VENDOR, mockRanges } from "../dev/mock/ranges.ts";
import { makeApp } from "./helpers/app.ts";

const DAY = 24 * 3_600_000;

function reset() {
  for (const s of [mockRanges.down, mockRanges.broken, mockRanges.short, mockRanges.bad]) s.clear();
  mockRanges.asked.length = 0;
  mockRanges.notModified = 0;
  mockRanges.edition = 1;
}

/** A refresher over the mock, with a clock the test moves. */
function ranges(dir: string | null) {
  const clock = { now: Date.parse("2026-12-09T08:00:00Z") };
  const applied: { lists: PublishedList[]; status: PublicListStatus[] }[] = [];
  const logs: string[] = [];
  const r = new PublicRanges({ dir, apply: (lists, status) => applied.push({ lists, status }), log: (m) => logs.push(m), now: () => clock.now });
  return { r, clock, applied, logs, last: () => applied.at(-1)! };
}

const byId = (lists: PublishedList[]) => new Map(lists.map((l) => [l.id, l.ranges]));

describe("vendors' address lists", () => {
  let restore: () => void;
  let dir: string;
  beforeEach(() => {
    reset();
    restore = installMockRanges();
    dir = mkdtempSync(join(tmpdir(), "keelson-ranges-"));
  });
  afterEach(() => {
    restore();
    rmSync(dir, { recursive: true, force: true });
  });

  test("every file is read in its vendor's format, with GETs to the addresses the catalog names and nothing else", async () => {
    const { r, last, logs } = ranges(dir);
    await r.load();
    await r.refresh();
    const urls = new Set(PUBLIC_SOURCES.map((s) => new URL(s.url).href));
    assert.equal(mockRanges.asked.length, PUBLIC_SOURCES.length);
    for (const u of mockRanges.asked) assert.ok(urls.has(u), u);
    assert.deepEqual(logs, []);
    const lists = byId(last().lists);
    for (const l of PUBLIC_LISTS) {
      const got = lists.get(l.id) ?? [];
      const fewest = PUBLIC_SOURCES.reduce((n, s) => n + (s.gives[l.id] ?? 0), 0);
      assert.ok(got.length >= fewest, `${l.id}: ${got.length} of at least ${fewest}`);
    }
    for (const st of last().status) {
      assert.equal(st.error, null, st.id);
      assert.ok(st.updatedAt, st.id);
      assert.ok(st.count > 0, st.id);
    }
    // What each reader picks out of its file: AWS's services, GitHub's webhooks apart from its other keys.
    assert.ok(lists.get("aws")!.includes(MOCK_VENDOR.aws));
    assert.ok(lists.get("github-hooks")!.includes(MOCK_VENDOR.githubHooks));
    assert.ok(!lists.get("github")!.includes(MOCK_VENDOR.githubHooks));
    assert.ok(!lists.get("github")!.includes("3fff:fff::/48"), "Actions' ranges are Azure's, not GitHub's");
    assert.ok(lists.get("zscaler")!.includes(MOCK_VENDOR.zscaler));
    // Netskope's documentation page: NewEdge's table, not the menu before it, the next product's table or the page's search data.
    assert.ok(lists.get("netskope")!.includes(MOCK_VENDOR.netskope));
    assert.ok(!lists.get("netskope")!.includes(MOCK_VENDOR.netskopeRedTeam));
    assert.ok(!lists.get("netskope")!.includes("192.0.2.0/24"));
    assert.ok(lists.get("stripe-webhooks")!.includes(`${MOCK_VENDOR.stripe}/32`), "a bare address is a /32");
    assert.ok(!lists.get("datadog")!.includes("192.0.2.200/32"), "where customers send logs isn't Datadog's requests");
    assert.ok(
      lists.get("cloudfront")!.every((c) => lists.get("aws")!.includes(c)),
      "CloudFront's ranges are inside AWS's",
    );
  });

  test("ranges that aren't a vendor's own are dropped: private, wider than a /8 or /16, or not a range at all", () => {
    assert.deepEqual(validRanges(["10.1.0.0/16", "172.20.0.0/24", "100.64.1.0/24", "fd00::/8", "40.0.0.0/6", "2000::/12", "nonsense", ""]), []);
    assert.deepEqual(validRanges(["203.0.113.7", "203.0.113.0/24", "203.0.113.5/24", "52.0.0.0/8", "2600:1f00::/24", "2001:DB8::/32"]), [
      "203.0.113.7/32",
      "203.0.113.0/24",
      "52.0.0.0/8",
      "2600:1f00::/24",
      "2001:db8::/32",
    ]);
    const src = PUBLIC_SOURCES.find((s) => s.id === "stripe-webhooks")!;
    mockRanges.bad.add(src.id);
    const ok = readSource(
      src,
      JSON.stringify({ WEBHOOKS: ["10.0.0.1", "40.0.0.0/6", "x", "203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.5"] }),
    );
    assert.deepEqual(ok["stripe-webhooks"], ["203.0.113.1/32", "203.0.113.2/32", "203.0.113.3/32", "203.0.113.4/32", "203.0.113.5/32"]);
  });

  test("a file that fails, isn't its list or is too short keeps its last good copy, and is tried again an hour later", async () => {
    const { r, clock, last, logs } = ranges(dir);
    await r.load();
    await r.refresh();
    const before = byId(last().lists);
    clock.now += DAY;
    mockRanges.edition = 2;
    mockRanges.down.add("fastly");
    mockRanges.broken.add("okta");
    mockRanges.short.add("github");
    mockRanges.bad.add("atlassian");
    await r.refresh();
    const after = byId(last().lists);
    for (const id of ["fastly", "okta", "github", "github-hooks"] as const) assert.deepEqual(after.get(id), before.get(id), id);
    // A file with a few bad entries among good ones is still read, without them.
    assert.notDeepEqual(after.get("atlassian"), before.get("atlassian"));
    assert.ok(!after.get("atlassian")!.some((c) => c.startsWith("10.") || c === "40.0.0.0/6"));
    // The rest moved on to the new edition.
    assert.notDeepEqual(after.get("google-cloud"), before.get("google-cloud"));
    const status = new Map(last().status.map((s) => [s.id, s]));
    assert.match(status.get("fastly")!.error!, /api\.fastly\.com answered 503/);
    assert.match(status.get("okta")!.error!, /something other than its list/);
    assert.match(status.get("github")!.error!, /fewer than a whole list holds/);
    assert.match(status.get("github-hooks")!.error!, /fewer than a whole list holds/);
    assert.equal(status.get("atlassian")!.error, null);
    assert.ok(status.get("fastly")!.count > 0, "the last copy is still counted");
    assert.equal(logs.length, 1);
    assert.match(logs[0], /Couldn't read 3 of the vendors' published address lists/);

    // Not again within the hour; then only the files that failed.
    mockRanges.asked.length = 0;
    assert.deepEqual(r.due(), []);
    clock.now += 3_600_000;
    assert.deepEqual(
      r
        .due()
        .map((s) => s.id)
        .sort(),
      ["fastly", "github", "okta"],
    );
    reset();
    mockRanges.edition = 2;
    await r.refresh();
    assert.equal(mockRanges.asked.length, 3);
    assert.ok(last().status.every((s) => s.error === null));
  });

  test("copies are kept on disk, read back at start, and asked for again with the vendor's ETag a day later", async () => {
    const first = ranges(dir);
    await first.r.load();
    await first.r.refresh();
    const file = join(dir, "public-ranges.json");
    assert.equal(statSync(file).mode & 0o777, 0o600);
    assert.ok(!readFileSync(file, "utf8").includes("10.1.0.0/16"));

    // A restart: the lists are in use before anything is asked for.
    mockRanges.asked.length = 0;
    const second = ranges(dir);
    await second.r.load();
    assert.equal(mockRanges.asked.length, 0);
    assert.deepEqual(byId(second.last().lists), byId(first.last().lists));
    assert.deepEqual(second.r.due(), []);
    const applied = second.applied.length;

    // A day later every file is asked whether it changed; none did, so the books aren't made again.
    second.clock.now += DAY;
    await second.r.refresh();
    assert.equal(mockRanges.notModified, PUBLIC_SOURCES.length);
    assert.equal(second.applied.length, applied + 1);
    assert.equal(second.last().lists, second.applied[applied - 1].lists, "the same lists, so the address books stay");
    assert.ok(second.last().status.every((s) => s.updatedAt === new Date(second.clock.now).toISOString()));
  });

  test("loading twice reads the stored copies once", async () => {
    const first = ranges(dir);
    await first.r.load();
    await first.r.refresh();
    const second = ranges(dir);
    // The app loads before it starts the data plane, and start() loads again: the second is the first.
    await Promise.all([second.r.load(), second.r.load()]);
    await second.r.load();
    assert.equal(second.applied.length, 1);
  });

  test("a stored copy is checked again as it is read", async () => {
    const { writeFileSync } = await import("node:fs");
    writeFileSync(
      join(dir, "public-ranges.json"),
      JSON.stringify({
        version: 1,
        copies: { fastly: { fetchedAt: Date.parse("2026-12-09T07:00:00Z"), lists: { fastly: ["10.0.0.0/8", "1.0.0.0/4", "203.0.113.0/24"] } } },
      }),
    );
    const { r, last } = ranges(dir);
    await r.load();
    assert.deepEqual(byId(last().lists).get("fastly"), ["203.0.113.0/24"]);
  });
});

describe("vendor labels on known addresses", () => {
  const published: PublishedList[] = [
    { id: "aws", ranges: ["52.0.0.0/11", "54.230.0.0/16"] },
    { id: "cloudfront", ranges: ["54.230.0.0/16"] },
    { id: "github", ranges: ["192.30.252.0/22", "140.82.112.0/20"] },
    { id: "github-hooks", ranges: ["192.30.252.0/22", "140.82.115.0/24"] },
    { id: "zscaler", ranges: ["165.225.0.0/17"] },
    { id: "okta", ranges: ["52.1.2.0/24"] },
  ];
  const book = new AddressBook([{ cidr: "165.225.10.0/24", tags: ["Head office"] }], publishedEntries(published));
  const labels = (r: string) => book.match(r)!.labels;

  test("a range reads as the narrowest list that holds it", () => {
    assert.deepEqual(labels("52.1.2.3"), ["Okta"]);
    assert.deepEqual(labels("52.2.0.0/16"), ["AWS"]);
    assert.deepEqual(labels("140.82.115.4"), ["GitHub webhooks"]);
    assert.deepEqual(labels("140.82.112.10"), ["GitHub"]);
    assert.deepEqual(book.tagsOf("54.230.1.1"), ["Amazon CloudFront"]);
  });

  test("a list inside another is said, not both: the narrower when it holds the range, the wider when the range holds parts of both", () => {
    assert.deepEqual(labels("192.30.252.0/22"), ["GitHub webhooks"]);
    assert.deepEqual(labels("140.82.112.0/20"), ["GitHub"]);
    assert.deepEqual(labels("54.230.0.0/16"), ["Amazon CloudFront"]);
    // A range that holds parts of AWS's and Okta's (which is inside AWS's, but not one of AWS's own lists) says both.
    assert.deepEqual(labels("52.0.0.0/8"), ["AWS", "Okta", "Unknown"]);
    assert.equal(admitsText(book.admits(["140.82.0.0/16", "0.0.0.0/0"])!.labels), "GitHub, other addresses and the internet");
  });

  test("people's entries come first, and a range wholly inside one reads as theirs alone", () => {
    assert.deepEqual(labels("165.225.10.7"), ["Head office"]);
    assert.deepEqual(labels("165.225.0.0/16"), ["Head office", "Zscaler", "Unknown"]);
    // People's tags and vendors' labels by name (a name doesn't say which gave it), then the built-in labels.
    assert.deepEqual(sortLabels(["Internet", "Unknown", "Cloudflare", "Zscaler", "Payments", "AWS", "Private"]), [
      "AWS",
      "Payments",
      "Zscaler",
      "Cloudflare",
      "Private",
      "Unknown",
      "Internet",
    ]);
  });

  test("vendor labels are built in, so they aren't among the tags an address carries, though a tag of the same name is", () => {
    for (const l of PUBLIC_LISTS) assert.ok(isBuiltInLabel(l.label), l.label);
    assert.ok(!isBuiltInLabel("Head office"));
    const withNetskope = new AddressBook(
      [
        { cidr: "198.18.0.0/23", tags: ["Netskope"] },
        { cidr: "165.225.10.0/24", tags: ["Head office"] },
      ],
      publishedEntries([...published, { id: "netskope", ranges: ["163.116.128.0/17"] }]),
    );
    // Whose an address is in the entity: people's tags only, even one that shares a vendor's name.
    assert.deepEqual(withNetskope.ownTagsOf("198.18.1.9"), ["Netskope"]);
    assert.deepEqual(withNetskope.ownTagsOf("165.225.10.7"), ["Head office"]);
    assert.deepEqual(withNetskope.ownTagsOf("163.116.130.1"), []);
    assert.deepEqual(withNetskope.ownTagsOf("140.82.115.4"), []);
    assert.deepEqual(withNetskope.tagsOf("163.116.130.1"), ["Netskope"]);
    // The vendor's label and a tag of the same name read as one.
    assert.equal(admitsText(withNetskope.admits(["198.18.0.0/23", "163.116.128.0/17", "0.0.0.0/0"])!.labels), "Netskope and the internet");
  });

  test("without the lists, nothing is labelled by them", () => {
    assert.deepEqual(new AddressBook([]).match("140.82.115.4")!.labels, ["Unknown"]);
  });
});

describe("vendors' lists through the app", () => {
  test("the page reads every list's status, any signed-in user can open a list's ranges, and a name it doesn't read is 404", async () => {
    const t = makeApp();
    try {
      const before = await t.json("/api/addresses");
      assert.equal(before.published.length, PUBLIC_LISTS.length);
      assert.ok(before.published.every((s: PublicListStatus) => s.count === 0 && s.updatedAt === null && s.hosts.length));

      const lists: PublishedList[] = [{ id: "github-hooks", ranges: ["192.30.252.0/22"] }];
      const status = PUBLIC_LISTS.map((l) => ({
        ...before.published.find((s: PublicListStatus) => s.id === l.id),
        count: l.id === "github-hooks" ? 1 : 0,
        updatedAt: "2026-12-09T08:00:00.000Z",
      }));
      t.repo.addresses.setPublished(lists, status);
      const after = await t.as("viewer").json("/api/addresses");
      assert.equal(after.published.find((s: PublicListStatus) => s.id === "github-hooks").count, 1);
      assert.deepEqual(await t.as("viewer").json("/api/addresses/published/github-hooks"), {
        id: "github-hooks",
        label: PUBLIC_LIST_BY_ID["github-hooks"].label,
        ranges: ["192.30.252.0/22"],
      });
      assert.equal((await t.call("/api/addresses/published/__proto__")).status, 404);
      assert.equal((await t.call("/api/addresses/published/azure")).status, 404);
      assert.equal((await t.call("/api/addresses/published/github-hooks", { anonymous: true })).status, 401);

      // Every entity's book labels with them, and an entry people keep still comes first.
      const entity = t.repo.entities.create("Mock Group").id;
      assert.deepEqual(t.repo.addresses.book(entity).tagsOf("192.30.252.7"), ["GitHub webhooks"]);
      t.repo.addresses.put({ cidr: "192.30.252.7/32", entityId: entity, tags: ["Deploy hook"], note: null }, "admin");
      assert.deepEqual(t.repo.addresses.book(entity).tagsOf("192.30.252.7"), ["Deploy hook"]);
      assert.deepEqual(t.repo.addresses.book(null).tagsOf("192.30.252.7"), ["GitHub webhooks"]);
    } finally {
      t.cleanup();
    }
  });
});
