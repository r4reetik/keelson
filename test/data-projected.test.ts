// Where each part of a scan reaches the SQL data (src/shared/data/projected.ts): every table
// it names is in the catalog and applies to the platform whose scans publish the part,
// every table whose columns the catalog says come from a list or a snapshot part is named
// for it, and every part no table holds says why in a sentence, which docs/data.md prints.

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { LINK_KEYS, LINK_PROVIDER, type LinkKey } from "../src/shared/api.ts";
import { columnsOf, TABLE_BY_NAME, TABLES } from "../src/shared/data/catalog.ts";
import { LINKS_PROJECTED, type Projected, SNAPSHOT_PROJECTED } from "../src/shared/data/projected.ts";
import type { TableDef } from "../src/shared/data/types.ts";
import { PROVIDERS, type ProviderId } from "../src/shared/providers.ts";
import { dataDoc } from "../scripts/data-doc.ts";
import { CLOUD_LISTS, DNS_LISTS, LB_LISTS } from "../src/data/project/network.ts";
import { WORKLOADS } from "../src/data/project/images.ts";
import { readFileSync } from "node:fs";

/** A sentence: a capital first, a full stop last, words between, and nothing left over around it. */
const SENTENCE = /^[A-Z][^\n]*[a-z0-9)'"]\.$/;

const entries = (map: Readonly<Record<string, Projected>>) => Object.entries(map) as [string, Projected][];

/** The table fills rows for accounts of this platform today. */
const filledOn = (t: TableDef, p: ProviderId) => (t.platforms === "all" || t.platforms.includes(p)) && (!t.filledBy || t.filledBy.includes(p));

/** The link keys a column's source names: each by its own name, or by a pattern such as *Exposure for every list ending so. */
function linkKeysIn(source: string): LinkKey[] {
  if (!/\blinks:/.test(source)) return [];
  const named = LINK_KEYS.filter((k) => new RegExp(`(^|[^A-Za-z0-9])${k}([^A-Za-z0-9]|$)`).test(source));
  const patterns = [...source.matchAll(/\*([A-Z][A-Za-z0-9]*)/g)].map((m) => m[1]);
  return [...new Set([...named, ...LINK_KEYS.filter((k) => patterns.some((p) => k.endsWith(p)))])];
}

/**
 * The projectors that look up, by the account's platform, where it publishes the list they read, with the tables each
 * fills from it. A table that applies to a platform the lookup doesn't name reads no list there: its rows never come.
 */
const PER_PLATFORM: readonly { name: string; lists: Readonly<Partial<Record<ProviderId, unknown>>>; tables: readonly string[] }[] = [
  { name: "DNS_LISTS", lists: DNS_LISTS, tables: ["dns_zones", "dns_records"] },
  {
    name: "CLOUD_LISTS",
    lists: CLOUD_LISTS,
    tables: ["public_addresses", "address_open_rules", "address_ranges", "released_addresses", "origins", "origin_ranges", "endpoints"],
  },
  { name: "LB_LISTS", lists: LB_LISTS, tables: ["load_balancers", "lb_listeners", "lb_routes", "lb_targets", "lb_ranges"] },
  { name: "WORKLOADS", lists: WORKLOADS, tables: ["workloads", "workload_load_balancers", "workload_target_groups"] },
];

/** Each table and platform a lookup leaves out, as "table on platform". */
function unnamed(lookup: (typeof PER_PLATFORM)[number], table: (name: string) => TableDef | undefined): string[] {
  const out: string[] = [];
  for (const name of lookup.tables) {
    const t = table(name);
    if (!t) {
      out.push(`${name}, which isn't in the catalog`);
      continue;
    }
    for (const p of t.platforms === "all" ? PROVIDERS : t.platforms) if (!(p in lookup.lists)) out.push(`${name} on ${p}`);
  }
  return out;
}

/** CONTRIBUTING.md's section on adding a provider. */
function addingAProvider(): string {
  const text = readFileSync(new URL("../CONTRIBUTING.md", import.meta.url), "utf8");
  const start = text.indexOf("## Adding a provider");
  assert.ok(start >= 0, "CONTRIBUTING.md has no section on adding a provider");
  const end = text.indexOf("\n## ", start + 1);
  return text.slice(start, end < 0 ? undefined : end);
}

describe("where each part of a scan reaches the SQL data", () => {
  test("a projector's lookup of where each platform publishes names every platform its tables apply to", () => {
    for (const lookup of PER_PLATFORM)
      assert.deepEqual(
        unnamed(lookup, (n) => TABLE_BY_NAME.get(n)),
        [],
        `${lookup.name} doesn't name where these publish: add them, or leave the platform out of the table`,
      );
  });

  test("the lookup rule refuses a table for a platform its lookup doesn't name", () => {
    const shared = TABLE_BY_NAME.get("load_balancers")!;
    const widened = { ...shared, platforms: [...(shared.platforms as ProviderId[]), "gcp"] } as TableDef;
    const lookup = PER_PLATFORM.find((l) => l.name === "LB_LISTS")!;
    assert.deepEqual(
      unnamed({ ...lookup, tables: ["load_balancers"] }, () => widened),
      ["load_balancers on gcp"],
    );
  });

  test("CONTRIBUTING.md says a new platform joins a shared table through its platforms and these lookups", () => {
    const section = addingAProvider();
    assert.match(section, /`platforms`/, "the section doesn't say a shared table names its platforms");
    assert.match(section, /`filledBy`/, "the section doesn't say to add the platform to filledBy");
    for (const lookup of PER_PLATFORM) assert.ok(section.includes(`\`${lookup.name}\``), `the section doesn't name ${lookup.name}`);
  });

  test("every table named is in the catalog, and every reason is a sentence", () => {
    for (const [what, map] of [
      ["LINKS_PROJECTED", LINKS_PROJECTED],
      ["SNAPSHOT_PROJECTED", SNAPSHOT_PROJECTED],
    ] as const)
      for (const [key, p] of entries(map)) {
        if ("tables" in p) {
          assert.ok(p.tables.length > 0, `${what}.${key} names no table: give a reason instead`);
          for (const name of p.tables) assert.ok(TABLE_BY_NAME.has(name), `${what}.${key} names ${name}, which isn't in the catalog`);
        } else {
          assert.match(p.leftOut, SENTENCE, `${what}.${key}'s reason isn't a sentence`);
          assert.ok(p.leftOut.split(" ").length >= 8, `${what}.${key}'s reason is too short to say why`);
        }
      }
  });

  test("a list's tables are filled on the platform whose scans publish it", () => {
    for (const key of LINK_KEYS) {
      const p = LINKS_PROJECTED[key];
      if (!("tables" in p)) continue;
      for (const name of p.tables) {
        const t = TABLE_BY_NAME.get(name);
        if (t) assert.ok(filledOn(t, LINK_PROVIDER[key]), `${key} is ${LINK_PROVIDER[key]}'s, but ${name} isn't filled on ${LINK_PROVIDER[key]}`);
      }
    }
  });

  test("every table whose columns come from a list or a snapshot part is named for it", () => {
    for (const t of TABLES)
      for (const c of columnsOf(t)) {
        for (const key of linkKeysIn(c.source)) {
          // A table filled for other platforms' accounts reads the list across the entity (Sonar's from the clouds'): the list is the table it is published into.
          if (!filledOn(t, LINK_PROVIDER[key])) continue;
          const p = LINKS_PROJECTED[key];
          assert.ok("tables" in p && p.tables.includes(t.name), `${t.name}.${c.name} comes from ${key}: name ${t.name} in LINKS_PROJECTED.${key}`);
        }
        for (const m of c.source.matchAll(/\bsnap:([A-Za-z]+)/g)) {
          const key = m[1];
          assert.ok(key in SNAPSHOT_PROJECTED, `${t.name}.${c.name} names snap:${key}, which isn't a part of ScanSnapshot`);
          const p = SNAPSHOT_PROJECTED[key as keyof typeof SNAPSHOT_PROJECTED];
          assert.ok("tables" in p && p.tables.includes(t.name), `${t.name}.${c.name} comes from snap:${key}: name ${t.name} in SNAPSHOT_PROJECTED.${key}`);
        }
      }
  });

  test("the reasons are in docs/data.md", () => {
    const doc = dataDoc();
    assert.match(doc, /## What the catalog leaves out, and why/);
    for (const map of [LINKS_PROJECTED, SNAPSHOT_PROJECTED])
      for (const [key, p] of entries(map)) if ("leftOut" in p) assert.ok(doc.includes(`\`${key}\``), `docs/data.md doesn't name ${key}`);
  });

  test("the sentence rule refuses what isn't one", () => {
    for (const bad of ["lowercase start.", "No full stop", "Two lines.\nHere.", "Trailing space. ", "Ends twice.."]) assert.doesNotMatch(bad, SENTENCE, bad);
    assert.match("It is shown only through findings, which are in findings.", SENTENCE);
  });
});
