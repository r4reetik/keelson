// The search across the app: the one rule every list and the palette share (every
// word typed, in any column), the server's index over each account's latest scan,
// triage joined when a search is made, and entities staying apart.

import { test, describe, before, after } from "node:test";
import assert from "node:assert/strict";
import { installMockCloudflare, MOCK_ACCOUNT, MOCK_ACCOUNT_2, MOCK_TOKEN, MOCK_TOKEN_2 } from "../dev/mock/cloudflare.ts";
import { seedAccount } from "../dev/mock/accounts.ts";
import { makeApp } from "./helpers/app.ts";
import { filterFindings, statusCounts, STATUS_VIEWS } from "../src/shared/filters.ts";
import { keepSame } from "../src/shared/fetched.ts";
import {
  haystack,
  holdsWords,
  matchRank,
  matchRanges,
  MIN_SEARCH,
  SEARCH_KINDS,
  SEARCH_KIND_INFO,
  SEARCH_MORE,
  SEARCH_PART_KINDS,
  searchRows,
  searchWords,
  type SearchGroup,
  type SearchResponse,
} from "../src/shared/search.ts";
import type { Finding } from "../src/shared/api.ts";

let restore: () => void;
before(() => {
  restore = installMockCloudflare();
});
after(() => restore());

describe("one rule for every search", () => {
  test("a row matches when its text holds every word typed, in any order and any column", () => {
    const rows = [
      { name: "api.shop.example", owner: "Payments" },
      { name: "www.shop.example", owner: "Web" },
      { name: "api.blog.example", owner: null },
    ];
    const text = (r: (typeof rows)[number]) => [r.name, r.owner];
    assert.deepEqual(searchWords("  API   Shop "), ["api", "shop"]);
    assert.deepEqual(
      searchRows(rows, "shop API", text).map((r) => r.name),
      ["api.shop.example"],
    );
    assert.deepEqual(
      searchRows(rows, "payments", text).map((r) => r.name),
      ["api.shop.example"],
      "found by another column",
    );
    assert.equal(searchRows(rows, "   ", text), rows, "nothing typed leaves the list as it is, the same array");
    assert.equal(haystack(["Web", null, undefined, "", "Shop"]), "web shop", "empty parts leave no gap for a word to sit in");
    assert.equal(holdsWords("web shop", ["b s"]), true, "a word is what was typed between spaces, so this can't be asked; the text is plain");
  });

  test("the best answer comes first: the name typed in full, then a name that starts with it, then a word of it", () => {
    const words = searchWords("shop");
    assert.equal(matchRank("shop", words), 3);
    assert.equal(matchRank("Shop-prod", words), 2);
    assert.equal(matchRank("api.shop.example", words), 1, "a word of the name starts with it");
    assert.equal(matchRank("workshop", words), 0, "only somewhere inside");
    assert.equal(matchRank("anything", []), 0);
    assert.deepEqual(matchRanges("api.Shop.example", searchWords("shop api")), [
      [0, 2],
      [4, 7],
    ]);
  });

  test("the Findings page's tab counts are counted in one pass and agree with its filter", () => {
    const f = (o: Partial<Finding>): Finding =>
      ({
        fingerprint: Math.random().toString(36).slice(2),
        accountId: "a",
        provider: "cloudflare",
        spans: [],
        account: "Mock Co",
        entity: null,
        checkId: "X-1",
        source: "custom",
        severity: "high",
        category: "DNS",
        zone: "mock.example",
        resource: "www.mock.example",
        title: "Something is open",
        detail: "",
        link: null,
        evidence: null,
        firstSeen: null,
        why: null,
        fix: null,
        docs: null,
        triage: null,
        confidence: null,
        reopened: false,
        status: "open",
        settled: false,
        overdue: false,
        due: null,
        admits: null,
        ...o,
      }) as Finding;
    const findings = [
      f({ title: "SSH open to anyone", overdue: true }),
      f({ severity: "low", triage: { status: "open", owner: "sam@mock.example", note: "ssh bastion", dueDate: null, acceptUntil: null } as Finding["triage"] }),
      f({ status: "accepted", settled: true, title: "SSH key without a passphrase" }),
      f({ status: "false_positive", settled: true }),
      f({ zone: null, resource: "account" }),
    ];
    const isNew = (fp: string) => fp === findings[0].fingerprint;
    for (const filters of [{}, { q: "ssh" }, { q: "SSH sam" }, { severity: "low,high", q: "open" }, { zone: "account" }]) {
      const counts = statusCounts(findings, filters, isNew);
      for (const status of STATUS_VIEWS)
        assert.equal(counts[status], filterFindings(findings, { ...filters, status }, isNew).length, `${JSON.stringify(filters)} ${status}`);
    }
    assert.equal(filterFindings(findings, { status: "all", q: "ssh bastion sam" }).length, 1, "a finding is found by its owner and note too");
  });

  test("an answer that is the same as the last keeps the object the app already has", () => {
    const status = { running: false, queued: [], lastScanAt: "2026-11-30T00:00:00Z" };
    assert.equal(keepSame(status, { ...status, queued: [] }), status, "so nothing that reads it is drawn again");
    const moved = { ...status, running: true };
    assert.equal(keepSame(status, moved), moved);
    assert.equal(keepSame<typeof status | null>(null, status), status);
    assert.equal(keepSame<typeof status | null>(status, null), null);
  });

  test("every kind has a name, a page that lists all of it, and a part of the search that finds it", () => {
    const inParts = [...SEARCH_PART_KINDS.quick, ...SEARCH_PART_KINDS.deep];
    assert.deepEqual([...inParts].sort(), [...SEARCH_KINDS].sort(), "each kind is found by exactly one part");
    for (const kind of SEARCH_KINDS) {
      assert.ok(SEARCH_KIND_INFO[kind].label);
      assert.match(SEARCH_MORE[kind]("a b&c"), /^\/[a-z]+\?.*q=a%20b%26c/, `${kind} links to its list with the search in the address`);
    }
    assert.match(SEARCH_MORE.finding("x"), /status=all/, "the Findings page opens on what is still open; the search counted every status");
  });
});

/** Two companies, both scanned: Mock Group (mock.example) and Other Ltd (other.example). */
async function twoEntities() {
  const t = makeApp({ configured: true });
  const other = seedAccount(t.repo, t.vault, { id: MOCK_ACCOUNT_2, token: MOCK_TOKEN_2, name: "Other Ltd", entity: "Other Ltd" });
  const own = t.repo.accounts.get(MOCK_ACCOUNT)!.entityId;
  await t.scanner.start("manual").done;
  return { t, own, other: other.entityId };
}

const group = (r: SearchResponse, kind: SearchGroup["kind"]) => r.groups.find((g) => g.kind === kind);

describe("GET /api/search", () => {
  test("finds findings and inventory in the view, with the count its own page shows", async () => {
    const { t } = await twoEntities();
    const scope = `a:${MOCK_ACCOUNT}`;
    const r = (await t.json(`/api/search?q=mock.example&scope=${scope}`)) as SearchResponse;
    assert.equal(r.part, "quick");

    const zones = group(r, "zone");
    assert.ok(zones, "the zone is found by its name");
    assert.equal(zones.hits[0].title, "mock.example");
    assert.match(zones.hits[0].href, /^\/zones\?q=mock\.example$/);
    assert.equal(r.groups[0].hits[0].title, "mock.example", "a name typed in full is the first answer");

    // The same findings, counted the same way, as the Findings page lists for the same words.
    const all = (await t.json(`/api/findings?scope=${scope}`)).findings as Finding[];
    const findings = group(r, "finding");
    assert.ok(findings && findings.total > 0);
    assert.equal(findings.total, filterFindings(all, { status: "all", q: "mock.example" }).length);
    assert.ok(findings.hits.length <= 5, "a group lists its best few");
    assert.equal(findings.more, "/findings?q=mock.example&status=all");
    for (const h of findings.hits) {
      assert.match(h.href, /^\/findings\/[0-9a-f]+$/);
      assert.ok(all.some((f) => f.fingerprint === h.key && f.severity === h.severity));
      assert.equal(h.status, "open");
    }
    const more = (await t.json(`/api/search?q=mock.example&limit=2&scope=${scope}`)) as SearchResponse;
    assert.equal(group(more, "finding")!.hits.length, 2);
    assert.equal(group(more, "finding")!.total, findings.total, "fewer listed, the same number found");
    t.cleanup();
  });

  test("too little to search for finds nothing, and what is typed is cut to a sane length", async () => {
    const { t } = await twoEntities();
    assert.equal(MIN_SEARCH, 2);
    assert.deepEqual(((await t.json("/api/search?q=m&scope=all")) as SearchResponse).groups, []);
    assert.deepEqual(((await t.json("/api/search?q=%20%20&scope=all")) as SearchResponse).groups, []);
    const long = (await t.json(`/api/search?q=${"x".repeat(500)}&scope=all`)) as SearchResponse;
    assert.equal(long.q.length, 200);
    assert.deepEqual(long.groups, []);
    t.cleanup();
  });

  test("triage is read when the search is made: an owner set a moment ago finds the finding, with where it stands", async () => {
    const { t } = await twoEntities();
    const scope = `a:${MOCK_ACCOUNT}`;
    // The index is made by this first search, before the owner exists.
    assert.equal(group((await t.json(`/api/search?q=zed-owner&scope=${scope}`)) as SearchResponse, "finding"), undefined);
    const fp = ((await t.json(`/api/findings?scope=${scope}`)).findings as Finding[])[0].fingerprint;
    await t.json(`/api/triage/${fp}`, "PUT", { status: "in_progress", owner: "zed-owner@mock.example", note: "ticket OPS-4711" });
    for (const q of ["zed-owner", "OPS-4711", "ops-4711 zed-owner"]) {
      const found = group((await t.json(`/api/search?q=${encodeURIComponent(q)}&scope=${scope}`)) as SearchResponse, "finding");
      assert.deepEqual(
        found?.hits.map((h) => [h.key, h.status]),
        [[fp, "in_progress"]],
        q,
      );
    }
    t.cleanup();
  });

  test("checks are found by ID and known addresses by what they hold", async () => {
    const { t, own } = await twoEntities();
    const check = ((await t.json("/api/checks?scope=all")).checks as { id: string; title: string }[])[0];
    const byId = group((await t.json(`/api/search?q=${check.id}&scope=all`)) as SearchResponse, "check");
    assert.ok(byId?.hits.some((h) => h.title === check.title && h.href === `/checks?q=${encodeURIComponent(check.id)}`));

    await t.json("/api/addresses", "POST", {
      entries: [
        { cidr: "198.51.100.0/24", tags: ["Netskope"], entityId: null },
        { cidr: "203.0.113.64/26", tags: ["Head office"], note: "Fibre line", entityId: own },
      ],
    });
    const inside = group((await t.json("/api/search?q=198.51.100.7&scope=all")) as SearchResponse, "knownAddress");
    assert.deepEqual(
      inside?.hits.map((h) => h.title),
      ["198.51.100.0/24"],
      "an address typed finds the entry that holds it",
    );
    const byTag = group((await t.json("/api/search?q=head%20fibre&scope=all")) as SearchResponse, "knownAddress");
    assert.deepEqual(
      byTag?.hits.map((h) => h.title),
      ["203.0.113.64/26"],
    );
    t.cleanup();
  });

  test("the part read from scanners' results answers too, with nothing where no scanner ran", async () => {
    const { t } = await twoEntities();
    const res = await t.call("/api/search?part=deep&q=mock&scope=all");
    assert.equal(res.status, 200);
    const r = (await res.json()) as SearchResponse;
    assert.equal(r.part, "deep");
    assert.ok(
      r.groups.every((g) => SEARCH_PART_KINDS.deep.includes(g.kind)),
      "only its own kinds",
    );
    t.cleanup();
  });

  test("entities stay apart: a search never leaves the view, and another entity is unknown to someone limited to theirs", async () => {
    const { t, own, other } = await twoEntities();
    const text = async (call: typeof t.call, path: string) => (await call(path)).text();
    const OTHER = new RegExp(`${MOCK_ACCOUNT_2}|Other Ltd|other\\.example`);

    // The admin sees both, each in its own view.
    assert.match(await text(t.call, "/api/search?q=other&scope=all"), /other\.example/);
    assert.doesNotMatch(await text(t.call, `/api/search?q=other&scope=a:${MOCK_ACCOUNT}`), OTHER, "one account's view finds only what is in it");
    assert.doesNotMatch(await text(t.call, `/api/search?q=example&scope=e:${own}`), OTHER);
    // The other way round, told by fingerprint: the mock gives both companies the same member list, so names repeat.
    const fps = async (account: string) => new Set(((await t.json(`/api/findings?scope=a:${account}`)).findings as Finding[]).map((f) => f.fingerprint));
    const [mine, theirs] = [await fps(MOCK_ACCOUNT), await fps(MOCK_ACCOUNT_2)];
    const inOther = (await t.json(`/api/search?q=example&limit=20&scope=e:${other}`)) as SearchResponse;
    assert.ok(group(inOther, "finding")!.hits.every((h) => theirs.has(h.key) && !mine.has(h.key)));
    assert.equal(
      group(inOther, "finding")!.total,
      theirs.size > 0 ? filterFindings([...(await t.json(`/api/findings?scope=e:${other}`)).findings], { status: "all", q: "example" }).length : 0,
    );
    assert.deepEqual(
      group(inOther, "zone")!.hits.map((h) => h.title),
      ["other.example"],
    );

    // A known address of one entity isn't found from the other's view.
    await t.json("/api/addresses", "POST", { entries: [{ cidr: "192.0.2.0/24", tags: ["Other HQ"], entityId: other }] });
    assert.match(await text(t.call, `/api/search?q=192.0.2.9&scope=e:${other}`), /192\.0\.2\.0\/24/);
    assert.doesNotMatch(await text(t.call, `/api/search?q=192.0.2.9&scope=e:${own}`), /192\.0\.2\.0\/24|Other HQ/);

    const as = t.limitedAs("viewer", [own]);
    // What was found, not the whole answer: it repeats what was typed.
    const foundBy = async (path: string) => JSON.stringify(((await as.json(path)) as SearchResponse).groups);
    for (const q of ["other", "example", "ltd", "192.0.2.9", "other%20hq"])
      for (const part of ["quick", "deep"])
        assert.doesNotMatch(await foundBy(`/api/search?part=${part}&q=${q}&scope=all`), /Other|other\.example|192\.0\.2/, q);
    assert.equal((await as.call(`/api/search?q=other&scope=e:${other}`)).status, 404, "the other entity's key is unknown to them");
    assert.equal((await as.call(`/api/search?q=other&scope=a:${MOCK_ACCOUNT_2}`)).status, 404);
    assert.match(await text(as.call, "/api/search?q=mock.example&scope=all"), /mock\.example/, "their own is found");

    // Nobody signed in searches nothing, and no credential is ever in an answer.
    assert.equal((await t.call("/api/search?q=mock&scope=all", { anonymous: true })).status, 401);
    for (const q of ["mock", "token", "secret"]) {
      const body = await text(t.call, `/api/search?q=${q}&scope=all`);
      assert.ok(!body.includes(MOCK_TOKEN) && !body.includes(MOCK_TOKEN_2), q);
    }
    t.cleanup();
  });

  test("a new scan, or a new name for the account, is what a search finds next", async () => {
    const { t } = await twoEntities();
    const scope = `a:${MOCK_ACCOUNT}`;
    const before = (await t.json(`/api/search?q=mock.example&scope=all`)) as SearchResponse;
    assert.match(group(before, "zone")!.hits[0].detail, /Mock Co$/, "with several accounts in view a result says whose it is");
    assert.doesNotMatch(group((await t.json(`/api/search?q=mock.example&scope=${scope}`)) as SearchResponse, "zone")!.hits[0].detail, /Mock Co/);
    const total = group(before, "finding")!.total;
    await t.scanner.start("manual", [MOCK_ACCOUNT]).done;
    const after = (await t.json(`/api/search?q=mock.example&scope=all`)) as SearchResponse;
    assert.equal(group(after, "finding")!.total, total, "the same scan results, read from the new scan");
    t.cleanup();
  });
});
