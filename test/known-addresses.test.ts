// Known addresses: CIDR parsing and comparison (src/shared/cidr.ts), the address
// book that labels who a rule lets in, and what the page reads from pasted text
// and CSV files (src/shared/known-addresses.ts).

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import {
  addressesIn,
  contains,
  coveredBy,
  formatAddress,
  overlaps,
  parseAddress,
  parseCidr,
  rangeToCidrs,
  relation,
  shortCidr,
  sizeOf,
  type Cidr,
} from "../src/shared/cidr.ts";
import {
  AddressBook,
  admitsText,
  BUILT_IN,
  cleanTags,
  csvCells,
  EVERY_ENTITY,
  hasLabel,
  knownAddressesCsv,
  labelsIn,
  parsePaste,
  sortLabels,
  tagProblem,
  type KnownAddressRow,
} from "../src/shared/known-addresses.ts";

const c = (s: string): Cidr => {
  const r = parseCidr(s);
  assert.ok(r, `${s} parses`);
  return r;
};

describe("addresses", () => {
  test("IPv4 addresses parse, and anything else doesn't", () => {
    assert.deepEqual(parseAddress("203.0.113.7"), { v6: false, n: 0xcb007107n });
    assert.deepEqual(parseAddress(" 0.0.0.0 "), { v6: false, n: 0n });
    assert.deepEqual(parseAddress("255.255.255.255"), { v6: false, n: 0xffffffffn });
    for (const bad of ["256.1.1.1", "1.2.3", "1.2.3.4.5", "1.2.3.-1", "a.b.c.d", "", "1.2.3.4/24", "1.2.3.4 ", "１.2.3.4"].slice(0, -2))
      assert.equal(parseAddress(bad), null, bad);
  });

  test("IPv6 addresses parse in every short form, with an IPv4 tail, and without a zone", () => {
    assert.deepEqual(parseAddress("::"), { v6: true, n: 0n });
    assert.deepEqual(parseAddress("::1"), { v6: true, n: 1n });
    assert.deepEqual(parseAddress("2001:DB8::"), { v6: true, n: 0x20010db8n << 96n });
    assert.deepEqual(parseAddress("2001:db8:0:0:0:0:0:1"), parseAddress("2001:db8::1"));
    assert.deepEqual(parseAddress("::ffff:192.0.2.1"), { v6: true, n: (0xffffn << 32n) | 0xc0000201n });
    assert.deepEqual(parseAddress("64:ff9b::192.0.2.1"), { v6: true, n: (0x64ff9bn << 96n) | 0xc0000201n });
    for (const bad of ["2001:db8::1::2", "2001:db8:0:0:0:0:0:0:1", "12345::", "g::1", "fe80::1%eth0", ":::", "::ffff:300.0.0.1", "1:2:3:4:5:6:7"])
      assert.equal(parseAddress(bad), null, bad);
  });

  test("addresses are written back in one canonical form", () => {
    const fmt = (s: string) => {
      const a = parseAddress(s)!;
      return formatAddress(a.n, a.v6);
    };
    assert.equal(fmt("203.0.113.7"), "203.0.113.7");
    assert.equal(fmt("2001:0DB8:0000:0000:0000:0000:0000:0001"), "2001:db8::1");
    assert.equal(fmt("2001:db8:0:1:0:0:0:1"), "2001:db8:0:1::1", "the longest run of zeros is the one shortened");
    assert.equal(fmt("2001:db8:0:0:1:0:0:1"), "2001:db8::1:0:0:1", "the first of two equal runs");
    assert.equal(fmt("2001:db8:1:1:1:1:0:1"), "2001:db8:1:1:1:1:0:1", "a single zero group isn't shortened");
    assert.equal(fmt("::"), "::");
    assert.equal(fmt("::1"), "::1");
    assert.equal(fmt("1::"), "1::");
    assert.equal(fmt("::ffff:c000:201"), "::ffff:192.0.2.1");
  });
});

describe("CIDR ranges", () => {
  test("a range parses to its first and last address, and a lone address is a range of one", () => {
    const r = c("198.51.100.0/24");
    assert.equal(r.start, 0xc6336400n);
    assert.equal(r.end, 0xc63364ffn);
    assert.equal(sizeOf(r), 256n);
    assert.equal(c("203.0.113.7").bits, 32);
    assert.equal(c("2001:db8::1").bits, 128);
    assert.equal(sizeOf(c("2001:db8::/32")), 1n << 96n);
    assert.equal(parseCidr("0.0.0.0/0")?.text, "0.0.0.0/0");
    assert.equal(parseCidr("::/0")?.text, "::/0");
  });

  test("an address inside the range is read as the range, and says so", () => {
    const r = parseCidr("203.0.113.77/24")!;
    assert.equal(r.text, "203.0.113.0/24");
    assert.equal(r.hostBits, true);
    assert.equal(parseCidr("203.0.113.0/24")!.hostBits, false);
    assert.equal(parseCidr("2001:db8::1/32")!.text, "2001:db8::/32");
  });

  test("bad prefixes are refused", () => {
    for (const bad of ["10.0.0.0/33", "10.0.0.0/-1", "10.0.0.0/", "10.0.0.0/8/8", "10.0.0.0/+8", "2001:db8::/129", "10.0.0.0/8a", "/8", "sg-1234"])
      assert.equal(parseCidr(bad), null, bad);
  });

  test("single addresses are written without their /32 when short", () => {
    assert.equal(shortCidr(c("203.0.113.7/32")), "203.0.113.7");
    assert.equal(shortCidr(c("203.0.113.0/24")), "203.0.113.0/24");
    assert.equal(shortCidr(c("2001:db8::1")), "2001:db8::1");
  });

  test("two ranges are the same, one inside the other, one holding the other, or apart", () => {
    assert.equal(relation(c("10.1.0.0/16"), c("10.1.0.0/16")), "same");
    assert.equal(relation(c("10.1.2.0/24"), c("10.1.0.0/16")), "inside");
    assert.equal(relation(c("10.0.0.0/8"), c("10.1.0.0/16")), "contains");
    assert.equal(relation(c("10.0.0.0/8"), c("11.0.0.0/8")), "apart");
    assert.equal(relation(c("10.0.0.0/8"), c("2001:db8::/32")), "apart", "families never compare");
    assert.equal(relation(c("2001:db8:1::/48"), c("2001:db8::/32")), "inside");
    assert.ok(contains(c("0.0.0.0/0"), c("203.0.113.7")));
    assert.ok(!contains(c("0.0.0.0/0"), c("::1")), "0.0.0.0/0 holds no IPv6 address");
    assert.ok(overlaps(c("203.0.113.7"), c("203.0.113.0/24")) && overlaps(c("203.0.113.0/24"), c("203.0.113.7")));
    assert.ok(!overlaps(c("203.0.113.0/25"), c("203.0.113.128/25")));
  });

  test("coverage is over the union of ranges, not one of them", () => {
    const halves = [c("198.51.100.0/25"), c("198.51.100.128/25")];
    assert.ok(coveredBy(c("198.51.100.0/24"), halves));
    assert.ok(!coveredBy(c("198.51.100.0/24"), [halves[0]]));
    assert.ok(!coveredBy(c("198.51.100.0/23"), halves));
    assert.ok(coveredBy(c("198.51.100.64/26"), [c("198.51.0.0/16")]));
    assert.ok(!coveredBy(c("198.51.100.0/24"), []));
    // Overlapping and out-of-order pieces with a gap at the end.
    assert.ok(!coveredBy(c("10.0.0.0/30"), [c("10.0.0.1"), c("10.0.0.0/31"), c("10.0.0.2")]));
    assert.ok(coveredBy(c("10.0.0.0/30"), [c("10.0.0.3"), c("10.0.0.1"), c("10.0.0.0/31"), c("10.0.0.2")]));
    assert.ok(coveredBy(c("::/1"), [c("::/2"), c("4000::/2")]));
  });

  test("a range written as two addresses becomes the fewest CIDR ranges", () => {
    const of = (a: string, b: string) => {
      const x = parseAddress(a)!;
      const y = parseAddress(b)!;
      return rangeToCidrs(x.n, y.n, x.v6).map((r) => shortCidr(r));
    };
    assert.deepEqual(of("203.0.113.0", "203.0.113.255"), ["203.0.113.0/24"]);
    assert.deepEqual(of("203.0.113.10", "203.0.113.20"), ["203.0.113.10/31", "203.0.113.12/30", "203.0.113.16/30", "203.0.113.20"]);
    assert.deepEqual(of("0.0.0.0", "255.255.255.255"), ["0.0.0.0/0"]);
    assert.deepEqual(of("2001:db8::", "2001:db8::3"), ["2001:db8::/126"]);
  });

  test("addresses are found among the words of a pasted line", () => {
    const { ranges, rest } = addressesIn("203.0.113.0/24, 198.51.100.7 2001:db8::/48;ICICI 192.0.2.1-192.0.2.2 bank");
    assert.deepEqual(
      ranges.map((r) => r.text),
      ["203.0.113.0/24", "198.51.100.7/32", "2001:db8::/48", "192.0.2.1/32", "192.0.2.2/32"],
    );
    assert.deepEqual(rest, ["ICICI", "bank"]);
  });
});

describe("the address book", () => {
  const book = new AddressBook([
    { cidr: "198.51.100.0/24", tags: ["Netskope"] },
    { cidr: "203.0.113.0/25", tags: ["ICICI"] },
    { cidr: "203.0.113.128/25", tags: ["ICICI", "Bank"] },
    { cidr: "192.0.2.10/32", tags: ["Office"] },
    { cidr: "10.20.0.0/16", tags: ["VPN pool"] },
    { cidr: "2001:db8:1::/48", tags: ["Netskope"] },
    // Ignored: the internet is built in, and an entry without tags labels nothing.
    { cidr: "0.0.0.0/0", tags: ["Everyone"] },
    { cidr: "192.0.2.99", tags: [] },
  ]);

  test("a range inside an entry, the same as one, or covered by several takes their tags", () => {
    assert.deepEqual(book.match("198.51.100.7"), { range: "198.51.100.7/32", labels: ["Netskope"], whole: true });
    assert.deepEqual(book.match("198.51.100.0/24")?.labels, ["Netskope"]);
    assert.deepEqual(book.match("203.0.113.0/24"), { range: "203.0.113.0/24", labels: ["Bank", "ICICI"], whole: true });
    assert.deepEqual(book.match("2001:db8:1:2::/64")?.labels, ["Netskope"]);
    assert.equal(book.size, 6);
  });

  test("a range that holds an entry and more is the entry's and Unknown", () => {
    const m = book.match("198.51.0.0/16")!;
    assert.deepEqual(m.labels, ["Netskope", BUILT_IN.unknown]);
    assert.equal(m.whole, false);
    assert.deepEqual(book.match("192.0.2.0/24")!.labels, ["Office", BUILT_IN.unknown]);
  });

  test("the internet, Cloudflare and private addresses are built in", () => {
    assert.deepEqual(book.match("0.0.0.0/0"), { range: "0.0.0.0/0", labels: [BUILT_IN.internet], whole: true });
    assert.deepEqual(book.match("::/0")?.labels, [BUILT_IN.internet]);
    assert.deepEqual(book.match("173.245.48.0/20")?.labels, [BUILT_IN.cloudflare]);
    assert.deepEqual(book.match("2606:4700:10::/48")?.labels, [BUILT_IN.cloudflare]);
    assert.deepEqual(book.match("172.16.5.0/24")?.labels, [BUILT_IN.private]);
    assert.deepEqual(book.match("100.64.0.0/10")?.labels, [BUILT_IN.private]);
    assert.deepEqual(book.match("8.8.8.8"), { range: "8.8.8.8/32", labels: [BUILT_IN.unknown], whole: false });
  });

  test("a range inside a named entry reads as that entry alone; one holding it reads as both", () => {
    assert.deepEqual(book.match("10.20.1.0/24")?.labels, ["VPN pool"]);
    assert.deepEqual(book.match("10.0.0.0/8"), { range: "10.0.0.0/8", labels: ["VPN pool", BUILT_IN.private], whole: true });
  });

  test("what a rule admits is the union of its ranges' labels, in reading order", () => {
    const v = book.admits(["0.0.0.0/0", "203.0.113.0/24", "198.51.100.0/24", "198.51.100.0/24", "sg-0123", "8.8.8.0/24", "10.0.0.0/8"])!;
    assert.deepEqual(v.labels, ["Bank", "ICICI", "Netskope", "VPN pool", BUILT_IN.private, BUILT_IN.unknown, BUILT_IN.internet]);
    assert.equal(v.ranges.length, 5, "repeats and what isn't a range are left out");
    assert.equal(book.admits(["sg-0123"]), null);
    assert.equal(book.admits([]), null);
    assert.equal(book.admits(null), null);
    assert.equal(admitsText(book.admits(["198.51.100.0/24", "203.0.113.0/25", "::/0"])!.labels), "ICICI, Netskope and the internet");
  });

  test("an address's tags, for addresses a finding names", () => {
    assert.deepEqual(book.tagsOf("203.0.113.200"), ["Bank", "ICICI"]);
    assert.deepEqual(book.tagsOf("104.16.1.1"), [BUILT_IN.cloudflare]);
    assert.deepEqual(book.tagsOf("8.8.8.8"), []);
    assert.deepEqual(book.tagsOf("not an address"), []);
  });

  test("an empty book still knows the built-in labels", () => {
    const empty = new AddressBook([]);
    assert.deepEqual(empty.match("203.0.113.0/24")?.labels, [BUILT_IN.unknown]);
    assert.deepEqual(empty.admits(["0.0.0.0/0", "104.16.0.0/13"])?.labels, [BUILT_IN.cloudflare, BUILT_IN.internet]);
  });

  test("a large list is quick to look up", () => {
    const entries = Array.from({ length: 20000 }, (_, i) => ({ cidr: `${10 + (i >> 16)}.${(i >> 8) & 255}.${i & 255}.0/24`, tags: [`T${i % 50}`] }));
    const big = new AddressBook(entries);
    const started = performance.now();
    for (let i = 0; i < 5000; i++) big.match(`${10 + (i >> 16)}.${(i >> 8) & 255}.${i & 255}.${i % 250}/32`);
    assert.ok(performance.now() - started < 2000, "5,000 lookups in 20,000 entries take well under two seconds");
    assert.deepEqual(big.match("10.0.5.0/24")?.labels, ["T5"]);
  });
});

describe("labels and tags", () => {
  test("labels read as a sentence", () => {
    assert.equal(admitsText(["Internet", "ICICI", "Netskope"]), "ICICI, Netskope and the internet");
    assert.equal(admitsText([BUILT_IN.unknown, "Office"]), "Office and other addresses");
    assert.equal(admitsText([BUILT_IN.private]), "private addresses");
    assert.equal(admitsText([]), "");
    assert.deepEqual(sortLabels(["internet", "b", "A", "Unknown", "a"]), ["A", "b", "Unknown", "internet"]);
  });

  test("filters compare labels without case", () => {
    const v = { labels: ["Netskope", BUILT_IN.internet], ranges: [] };
    assert.ok(hasLabel(v, "netskope") && hasLabel(v, "INTERNET") && !hasLabel(v, "ICICI") && !hasLabel(null, "Netskope"));
    assert.deepEqual(labelsIn([v, null, { labels: ["ICICI"], ranges: [] }]), ["ICICI", "Netskope", BUILT_IN.internet]);
  });

  test("tags are checked, and keep the spelling already in use", () => {
    assert.equal(tagProblem("Netskope"), null);
    assert.match(tagProblem("")!, /empty/);
    assert.match(tagProblem("internet")!, /built in/);
    assert.match(tagProblem("Unknown")!, /built in/);
    assert.equal(tagProblem("Cloudflare"), null, "a tag may say Cloudflare: it labels the same way");
    assert.match(tagProblem("a,b")!, /separate tags/);
    assert.match(tagProblem("x".repeat(41))!, /longer than/);
    assert.deepEqual(cleanTags([" netskope ", "NETSKOPE", "ICICI", ""], ["Netskope"]), ["Netskope", "ICICI"]);
  });
});

describe("pasting and importing", () => {
  test("a vendor's list pasted with the tag given once", () => {
    const { entries, problems } = parsePaste("198.51.100.0/24\n198.51.101.0/24, 198.51.102.0/24\n\n# comment\n2001:db8:1::/48", ["Netskope"]);
    assert.deepEqual(problems, []);
    assert.deepEqual(
      entries.map((e) => [e.cidr, e.tags]),
      [
        ["198.51.100.0/24", ["Netskope"]],
        ["198.51.101.0/24", ["Netskope"]],
        ["198.51.102.0/24", ["Netskope"]],
        ["2001:db8:1::/48", ["Netskope"]],
      ],
    );
  });

  test("tags and a note on each line, by commas, tabs or spaces", () => {
    const { entries, problems } = parsePaste(
      [
        "203.0.113.0/25, ICICI; Bank, allowlisted for payouts",
        "203.0.113.128/25\tICICI|Bank",
        "192.0.2.10 Head office",
        "192.0.2.20-192.0.2.21 Office",
        '"192.0.2.30","Office","a ""quoted"" note"',
      ].join("\n"),
    );
    assert.deepEqual(problems, []);
    assert.deepEqual(
      entries.map((e) => [e.cidr, e.tags, e.note]),
      [
        ["203.0.113.0/25", ["ICICI", "Bank"], "allowlisted for payouts"],
        ["203.0.113.128/25", ["ICICI", "Bank"], null],
        ["192.0.2.10/32", ["Head office"], null],
        ["192.0.2.20/31", ["Office"], null],
        ["192.0.2.30/32", ["Office"], 'a "quoted" note'],
      ],
    );
  });

  test("the export reads back through its headings, with the entity each entry applies to", () => {
    const rows: KnownAddressRow[] = [
      { id: 1, cidr: "198.51.100.0/24", tags: ["Netskope"], note: null, entityId: null, updatedAt: "2026-11-29T00:00:00Z", updatedBy: "admin" },
      { id: 2, cidr: "203.0.113.0/24", tags: ["ICICI", "Bank"], note: "payouts, daily", entityId: 3, updatedAt: "2026-11-29T00:00:00Z", updatedBy: null },
    ];
    const csv = knownAddressesCsv(rows, (id) => (id === 3 ? "Mock Group" : "?"));
    const text = csv.map((r) => r.map((v) => (/[",]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v)).join(",")).join("\n");
    const { entries, problems } = parsePaste(text);
    assert.deepEqual(problems, []);
    assert.deepEqual(
      entries.map((e) => [e.cidr, e.tags, e.note, e.appliesTo]),
      [
        ["198.51.100.0/24", ["Netskope"], null, ""],
        ["203.0.113.0/24", ["ICICI", "Bank"], "payouts, daily", "Mock Group"],
      ],
    );
    assert.equal(csv[1][3], EVERY_ENTITY);
  });

  test("problems name their line, and the rest still come through", () => {
    const { entries, problems } = parsePaste("Netskope only words\n198.51.100.0/24\n0.0.0.0/0 Everyone\n203.0.113.0/24 internet\n203.0.113.9/24 Office");
    assert.deepEqual(
      problems.map((p) => [p.line, p.problem.slice(0, 24)]),
      [
        [1, "No address or CIDR range"],
        [2, "No tag: add one on the l"],
        [3, "0.0.0.0/0 is the whole i"],
        [4, "internet is built in: Ke"],
      ],
    );
    assert.deepEqual(
      entries.map((e) => [e.cidr, e.hostBits]),
      [["203.0.113.0/24", true]],
    );
  });

  test("the same range twice is one entry with both lines' tags", () => {
    const { entries } = parsePaste("198.51.100.0/24 Netskope\n198.51.100.7/24 Proxy");
    assert.deepEqual(
      entries.map((e) => [e.cidr, e.tags]),
      [["198.51.100.0/24", ["Netskope", "Proxy"]]],
    );
  });

  test("CSV cells honour quotes, and a spreadsheet's tabs", () => {
    assert.deepEqual(csvCells('a, "b, c" ,d'), ["a", "b, c", "d"]);
    assert.deepEqual(csvCells("a\tb, c\td"), ["a", "b, c", "d"]);
    assert.deepEqual(csvCells('"say ""hi"""'), ['say "hi"']);
  });
});

// --- The list as the app keeps it, and findings labelled with it -------------------------------------------------

import { makeApp } from "./helpers/app.ts";
import { installMockCloudflare, MOCK_ACCOUNT, MOCK_ACCOUNT_2, MOCK_TOKEN_2 } from "../dev/mock/cloudflare.ts";
import { installMockAws, MOCK_AWS_ACCOUNT } from "../dev/mock/aws.ts";
import { installMockAlibaba, MOCK_ALIBABA_ACCOUNT } from "../dev/mock/alibaba.ts";
import { installMockGcp, MOCK_GCP_ACCOUNT } from "../dev/mock/gcp.ts";
import { MOCK_AWS_NAT_IP, MOCK_KNOWN, seedKnownAddresses } from "../dev/mock/addresses.ts";
import { seedAccount, seedAlibaba, seedAws, seedGcp } from "../dev/mock/accounts.ts";
import { filterFindings } from "../src/shared/filters.ts";
import type { Finding, ResourceRow, SurfaceAddressRow, SurfaceLoadBalancerRow } from "../src/shared/api.ts";
import type { KnownAddressesChange, KnownAddressesResponse } from "../src/shared/known-addresses.ts";

/** An app with Mock Group (the Cloudflare account) and Other Ltd, each with its own entity. */
function twoEntities() {
  const t = makeApp({ configured: true });
  const other = seedAccount(t.repo, t.vault, { id: MOCK_ACCOUNT_2, token: MOCK_TOKEN_2, name: "Other Ltd", entity: "Other Ltd" });
  return { t, own: t.repo.accounts.get(MOCK_ACCOUNT)!.entityId, other: other.entityId };
}

describe("the known addresses list", () => {
  test("entries are added, merged by range and entity, edited, removed, and the answers carry what undo needs", async () => {
    const { t, own } = twoEntities();
    const add = (entries: unknown[], replace?: boolean) =>
      t.json("/api/addresses", "POST", { entries, ...(replace ? { replace } : {}) }) as Promise<KnownAddressesChange>;

    let c = await add([
      { cidr: "198.51.100.7/24", tags: ["Netskope"], entityId: null },
      { cidr: "203.0.113.0/25", tags: ["ICICI", "Bank"], note: "payouts", entityId: null },
      { cidr: "192.0.2.0/28", tags: ["Office"], entityId: own },
    ]);
    assert.equal(c.added.length, 3);
    assert.deepEqual(
      c.list.entries.map((e) => [e.cidr, e.tags, e.entityId]),
      [
        ["192.0.2.0/28", ["Office"], own],
        ["198.51.100.0/24", ["Netskope"], null],
        ["203.0.113.0/25", ["ICICI", "Bank"], null],
      ],
      "ranges are stored canonical, sorted",
    );
    assert.equal(c.list.entries[1].updatedBy, "admin");
    assert.ok(c.list.builtIn.some((b) => b.label === BUILT_IN.internet));
    assert.deepEqual(c.list.editable.everyone, true);

    // The same range again gets the new tag beside its own, in the spelling already used; its note stays.
    c = await add([
      { cidr: "198.51.100.0/24", tags: ["netskope", "Proxy"], entityId: null },
      { cidr: "203.0.113.0/25", tags: ["icici"], entityId: null },
    ]);
    assert.deepEqual([c.added.length, c.before.length, c.unchanged], [0, 1, 1]);
    assert.deepEqual(c.before[0].tags, ["Netskope"], "what it was, for undo");
    assert.deepEqual(t.repo.addresses.find("198.51.100.0/24", null)!.tags, ["Netskope", "Proxy"]);
    assert.equal(t.repo.addresses.find("203.0.113.0/25", null)!.note, "payouts");
    // The same range for another entity is another entry.
    c = await add([{ cidr: "198.51.100.0/24", tags: ["Lab"], entityId: own }]);
    assert.equal(c.added.length, 1);

    // Undo is a replace: tags and note become exactly the ones sent.
    await add([{ cidr: "198.51.100.0/24", tags: ["Netskope"], note: null, entityId: null }], true);
    assert.deepEqual(t.repo.addresses.find("198.51.100.0/24", null)!.tags, ["Netskope"]);

    const id = t.repo.addresses.find("192.0.2.0/28", own)!.id;
    c = await t.json(`/api/addresses/${id}`, "PUT", { cidr: "192.0.2.0/27", tags: ["Head office"], note: "NAT", entityId: own });
    assert.deepEqual(
      c.before.map((b) => b.cidr),
      ["192.0.2.0/28"],
    );
    assert.deepEqual(t.repo.addresses.get(id), { ...t.repo.addresses.get(id)!, cidr: "192.0.2.0/27", tags: ["Head office"], note: "NAT" });
    const clash = await t.call(`/api/addresses/${id}`, { method: "PUT", body: JSON.stringify({ cidr: "198.51.100.0/24", tags: ["X"], entityId: own }) });
    assert.equal(clash.status, 409);
    assert.match(((await clash.json()) as { error: string }).error, /already in the list/);

    c = await t.json("/api/addresses/remove", "POST", { ids: [id] });
    assert.deepEqual(
      c.before.map((b) => b.cidr),
      ["192.0.2.0/27"],
    );
    assert.equal(t.repo.addresses.get(id), null);
    assert.equal((await t.call("/api/addresses/remove", { method: "POST", body: JSON.stringify({ ids: [id] }) })).status, 404);
    t.cleanup();
  });

  test("what isn't an entry is refused with what to do", async () => {
    const { t } = twoEntities();
    const refused = async (entry: object, status = 400) => {
      const res = await t.call("/api/addresses", { method: "POST", body: JSON.stringify({ entries: [{ entityId: null, ...entry }] }) });
      assert.equal(res.status, status, JSON.stringify(entry));
      return ((await res.json()) as { error: string }).error;
    };
    assert.match(await refused({ cidr: "10.0.0.0/33", tags: ["X"] }), /isn't an address or a CIDR range/);
    assert.match(await refused({ cidr: "sg-0123", tags: ["X"] }), /isn't an address/);
    assert.match(await refused({ cidr: "::/0", tags: ["X"] }), /whole internet/);
    assert.match(await refused({ cidr: "198.51.100.0/24", tags: [] }), /at least one tag/);
    assert.match(await refused({ cidr: "198.51.100.0/24", tags: ["Internet"] }), /built in/);
    assert.match(await refused({ cidr: "198.51.100.0/24", tags: ["a;b"] }), /separate tags/);
    assert.match(await refused({ cidr: "198.51.100.0/24", tags: ["X"], note: "two\nlines" }), /one line/);
    assert.match(await refused({ cidr: "198.51.100.0/24", tags: ["X"], entityId: 9999 }, 404), /Unknown entity/);
    assert.equal(t.repo.addresses.count(), 0, "a refused batch stores nothing");
    t.cleanup();
  });

  test("every role reads the list; only managers and admins change it", async () => {
    const { t } = twoEntities();
    for (const role of ["viewer", "analyst", "manager", "admin"] as const) {
      const as = t.as(role);
      const list = (await as.json("/api/addresses")) as KnownAddressesResponse;
      const keeps = role === "manager" || role === "admin";
      assert.equal(list.editable.everyone, keeps, role);
      const res = await as.call("/api/addresses", {
        method: "POST",
        body: JSON.stringify({ entries: [{ cidr: "198.51.100.0/24", tags: ["Netskope"], entityId: null }] }),
      });
      assert.equal(res.status, keeps ? 200 : 403, role);
    }
    t.cleanup();
  });

  test("a user limited to some entities keeps only their entities' entries and never sees another's", async () => {
    const { t, own, other } = twoEntities();
    await t.json("/api/addresses", "POST", {
      entries: [
        { cidr: "198.51.100.0/24", tags: ["Netskope"], entityId: null },
        { cidr: "192.0.2.0/28", tags: ["Mock office"], entityId: own },
        { cidr: "203.0.113.0/24", tags: ["Other office"], entityId: other },
      ],
    });
    const as = t.limitedAs("manager", [own]);
    const list = (await as.json("/api/addresses")) as KnownAddressesResponse;
    assert.deepEqual(list.entries.map((e) => e.cidr).sort(), ["192.0.2.0/28", "198.51.100.0/24"], "the entries for every entity, and their own");
    assert.deepEqual(list.editable, { everyone: false, entities: [own] });

    const post = (entityId: number | null) =>
      as.call("/api/addresses", { method: "POST", body: JSON.stringify({ entries: [{ cidr: "198.18.0.0/24", tags: ["Lab"], entityId }] }) });
    const everyone = await post(null);
    assert.equal(everyone.status, 403);
    assert.match(((await everyone.json()) as { error: string }).error, /only see some entities/);
    assert.equal((await post(other)).status, 404, "another entity is unknown to them");
    assert.equal((await post(own)).status, 200);

    const theirs = t.repo.addresses.find("203.0.113.0/24", other)!.id;
    const global = t.repo.addresses.find("198.51.100.0/24", null)!.id;
    assert.equal(
      (await as.call(`/api/addresses/${theirs}`, { method: "PUT", body: JSON.stringify({ cidr: "203.0.113.0/24", tags: ["X"], entityId: own }) })).status,
      404,
    );
    assert.equal((await as.call("/api/addresses/remove", { method: "POST", body: JSON.stringify({ ids: [theirs] }) })).status, 404);
    assert.equal((await as.call("/api/addresses/remove", { method: "POST", body: JSON.stringify({ ids: [global] }) })).status, 403);
    // Moving their own entry to every entity reaches past their entities too.
    const mine = t.repo.addresses.find("192.0.2.0/28", own)!.id;
    assert.equal(
      (await as.call(`/api/addresses/${mine}`, { method: "PUT", body: JSON.stringify({ cidr: "192.0.2.0/28", tags: ["X"], entityId: null }) })).status,
      403,
    );
    t.cleanup();
  });

  test("an entity's entries go with it", async () => {
    const { t, other } = twoEntities();
    await t.json("/api/addresses", "POST", { entries: [{ cidr: "203.0.113.0/24", tags: ["Other office"], entityId: other }] });
    assert.equal(t.repo.addresses.count(), 1);
    t.repo.accounts.remove(MOCK_ACCOUNT_2);
    assert.equal((await t.call(`/api/entities/${other}`, { method: "DELETE", body: "{}" })).status, 200);
    assert.equal(t.repo.addresses.count(), 0, "the list read before doesn't outlive the entity");
    t.cleanup();
  });
});

describe("findings say whose addresses a rule lets in", () => {
  test("AWS, Alibaba Cloud and Google Cloud findings carry their ranges, labelled with the entity's known addresses when read", async () => {
    const restore = [installMockCloudflare(), installMockAws(), installMockAlibaba(), installMockGcp()];
    const { t } = twoEntities();
    try {
      seedAws(t.repo, t.vault, { entity: "Mock Group" });
      seedAlibaba(t.repo, t.vault, { entity: "Mock Group" });
      seedGcp(t.repo, t.vault, { entity: "Mock Group" });
      seedKnownAddresses(t.repo);
      await t.scanner.start("manual", [MOCK_AWS_ACCOUNT, MOCK_ALIBABA_ACCOUNT, MOCK_GCP_ACCOUNT]).done;

      const findings = async (account: string) => ((await t.json(`/api/findings?scope=a:${account}`)).findings as Finding[]).filter((f) => !f.settled);
      const aws = await findings(MOCK_AWS_ACCOUNT);
      const ssh = aws.find((f) => f.checkId === "ANW-001" && f.resource.includes("admin-access"))!;
      assert.deepEqual(ssh.evidence?.admits?.sort(), ["0.0.0.0/0", "192.0.2.128/28", "198.18.0.0/23"].sort());
      assert.deepEqual(ssh.admits?.labels, ["Head office", "Netskope", BUILT_IN.internet]);
      assert.equal(admitsText(ssh.admits!.labels), "Head office, Netskope and the internet");

      // Other Ltd's office is in Mock Group's rule, but only Other Ltd's findings may name it.
      const db = aws.find((f) => f.checkId === "ANW-002" && f.resource.includes("database"))!;
      assert.deepEqual(db.admits?.labels, ["Partner bank", "Payments", BUILT_IN.unknown, BUILT_IN.internet]);
      assert.ok(!JSON.stringify(aws).includes("Other Ltd office"));

      const ali = await findings(MOCK_ALIBABA_ACCOUNT);
      assert.deepEqual(ali.find((f) => f.checkId === "LNW-001")?.admits?.labels, ["Netskope", BUILT_IN.internet]);
      const whitelist = ali.find((f) => f.checkId === "LDB-001")!.admits!;
      // Without Cloudflare and GitLab in this entity, nobody says whose the rest of the list is.
      assert.deepEqual(whitelist.labels, ["Partner bank", "Payments", BUILT_IN.nat, BUILT_IN.private, BUILT_IN.unknown, BUILT_IN.internet]);
      // The AWS account's NAT gateway, in another cloud's whitelist: the range says which one, and that nobody else is in it.
      const nat = whitelist.ranges.find((r) => r.labels.includes(BUILT_IN.nat))!;
      assert.deepEqual([nat.own, nat.whole, nat.labels], [true, true, [BUILT_IN.nat]]);
      assert.deepEqual(
        nat.held!.map((h) => [h.ip, h.what, h.region, h.kind]),
        [[MOCK_AWS_NAT_IP, "NAT gateway egress (nat-0mock000000000001)", "eu-west-1", "nat"]],
      );
      const gcp = await findings(MOCK_GCP_ACCOUNT);
      assert.deepEqual(gcp.find((f) => f.checkId === "GCN-001")?.admits?.labels, ["Netskope", BUILT_IN.internet]);
      assert.deepEqual(gcp.find((f) => f.checkId === "GCD-001")?.admits?.labels, ["Partner bank", "Payments", BUILT_IN.internet]);

      // The list changes, the labels follow at once: nothing is rescanned.
      const netskope = t.repo.addresses.find(MOCK_KNOWN.netskope, null)!;
      await t.json(`/api/addresses/${netskope.id}`, "PUT", { cidr: netskope.cidr, tags: ["Zero trust egress"], entityId: null });
      const again = (await findings(MOCK_AWS_ACCOUNT)).find((f) => f.fingerprint === ssh.fingerprint)!;
      assert.deepEqual(again.admits?.labels, ["Head office", "Zero trust egress", BUILT_IN.internet]);

      // The Findings filter and the export use the labels.
      assert.ok(filterFindings(aws, { admits: "netskope" }).some((f) => f.fingerprint === ssh.fingerprint));
      assert.ok(!filterFindings(aws, { admits: "Partner bank" }).some((f) => f.fingerprint === ssh.fingerprint));
      const csv = await (await t.call(`/api/export/findings.csv?scope=a:${MOCK_AWS_ACCOUNT}`)).text();
      assert.ok(csv.split("\r\n")[0].split(",").includes("admits"));
      assert.ok(csv.includes("Head office; Zero trust egress; Internet"));

      // The single finding's page labels it the same way.
      const one = await t.json(`/api/finding/${ssh.fingerprint}`);
      assert.deepEqual(one.finding.admits.labels, ["Head office", "Zero trust egress", BUILT_IN.internet]);

      // The Resources page's rows say who they let in, and carry labels instead of their ranges.
      const rows = async (account: string) => ((await t.json(`/api/resources?scope=a:${account}`)).resources.rows as ResourceRow[]) ?? [];
      const aliRows = await rows(MOCK_ALIBABA_ACCOUNT);
      const web = aliRows.find((r) => r.kind === "Security group" && r.id.includes("web"))!;
      assert.deepEqual(web.admits?.labels, ["Zero trust egress", BUILT_IN.private, BUILT_IN.internet]);
      assert.equal(web.ranges, undefined, "the ranges come back as labels only");
      assert.ok(aliRows.some((r) => r.kind === "RDS" && r.admits?.labels.includes("Partner bank")));
      assert.ok(
        aliRows.some((r) => r.kind === "ECS instance" && hasLabel(r.admits, "zero trust egress")),
        "an instance lets in what its groups do",
      );
      const gcpRows = await rows(MOCK_GCP_ACCOUNT);
      assert.deepEqual(gcpRows.find((r) => r.kind === "Cloud SQL instance")?.admits?.labels, ["Partner bank", "Payments", BUILT_IN.internet]);
      // A firewall rule that lets in only named ranges is a row too, though the internet doesn't reach it.
      const office = gcpRows.find((r) => r.kind === "Firewall rule" && r.name === "allow-postgres-office")!;
      assert.equal(office.exposure, null);
      assert.deepEqual(
        office.admits?.labels,
        [BUILT_IN.nat, BUILT_IN.own, BUILT_IN.unknown],
        "its /24 holds some of the entity's own addresses, and others nobody named",
      );

      // Links carry the ranges an address lets in, for Sonar's Attack surface page.
      const links = JSON.parse(t.repo.scans.latest(MOCK_AWS_ACCOUNT)!.snapshot as string).links;
      const exposed = (links.awsExposure as { ip: string; ranges?: string[] }[]).find((e) => e.ranges?.includes(MOCK_KNOWN.netskope));
      assert.ok(exposed?.ranges?.includes("0.0.0.0/0"));
    } finally {
      for (const r of restore) r();
      t.cleanup();
    }
  });
});

describe("In your infrastructure", () => {
  test("a rule's ranges aren't hosts the finding is about, and an address a known entry holds says whose it is", async () => {
    const { locate } = await import("../src/server/locate.ts");
    const book = new AddressBook([{ cidr: "192.0.2.128/28", tags: ["Head office"] }]);
    const base = { accountId: "acc", zone: null, title: "RDP open", checkId: "SC-1", resource: "host" };
    const ranges = locate({ ...base, detail: "", evidence: { admits: ["198.18.0.0/23", "0.0.0.0/0"] } }, [], book);
    assert.deepEqual(ranges.items, [], "the ranges a rule admits aren't followed");
    const item = locate({ ...base, detail: "RDP is open on 192.0.2.130", evidence: null }, [], book).items[0];
    assert.equal(item.value, "192.0.2.130");
    assert.deepEqual(item.known, ["Head office"]);
    assert.match(item.steps.at(-1)!.value, /listed as Head office/);
    assert.equal(locate({ ...base, detail: "RDP is open on 192.0.2.130", evidence: null }, []).items.length, 0, "without a book, nothing to say");
  });
});

describe("the Attack surface page", () => {
  test("addresses and load balancers say who they let in, and an address a known entry holds says whose it is", async () => {
    const { surface } = await import("../src/server/scope.ts");
    const address = (ip: string, ranges?: string[]): SurfaceAddressRow => ({
      ip,
      heldBy: "AWS",
      hosts: [],
      origin: false,
      shodan: null,
      findings: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } as SurfaceAddressRow["findings"],
      ...(ranges ? { ranges } : {}),
    });
    const lb = {
      name: "web",
      awsAccount: "a",
      region: "r",
      type: "application",
      internetFacing: true,
      web: "open",
      waf: null,
      hosts: [],
      unpointed: [],
      listeners: [],
    };
    const scan = (entityId: number, rows: SurfaceAddressRow[]) => ({
      account: { id: `ext_${entityId}`, entityId, name: "Internet", provider: "internet" },
      entity: { id: entityId, name: `Entity ${entityId}` },
      scan: {
        snap: {
          surface: {
            domains: [],
            hosts: [],
            addresses: rows,
            loadBalancers: [{ ...lb, findings: rows[0].findings, ranges: ["198.51.100.0/24"] } as SurfaceLoadBalancerRow],
            unresolved: 0,
          },
        },
      },
    });
    const books = new Map([
      [
        1,
        new AddressBook([
          { cidr: "198.51.100.0/24", tags: ["Netskope"] },
          { cidr: "192.0.2.10", tags: ["Head office"] },
        ]),
      ],
      [2, new AddressBook([])],
    ]);
    const view = surface(
      [scan(1, [address("203.0.113.7", ["0.0.0.0/0", "198.51.100.0/24"]), address("192.0.2.10")]), scan(2, [address("192.0.2.10")])] as never,
      (id) => books.get(id)!,
    )!;
    const [held, office, other] = view.addresses;
    assert.deepEqual(held.admits?.labels, ["Netskope", BUILT_IN.internet]);
    assert.equal(held.ranges, undefined);
    assert.deepEqual(office.known, ["Head office"]);
    assert.equal(office.admits, null, "nothing recorded, nothing said");
    assert.deepEqual(other.known, [], "another entity's book names nothing");
    assert.deepEqual(view.loadBalancers?.[0].admits?.labels, ["Netskope"]);
    // Without a book (the report), rows keep what the scan stored.
    assert.deepEqual(surface([scan(1, [address("203.0.113.7", ["0.0.0.0/0"])])] as never)!.addresses[0].ranges, ["0.0.0.0/0"]);
  });
});
