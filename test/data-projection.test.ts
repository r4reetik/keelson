// Projection parity: every catalog table is written by exactly one projector, or
// by the writer itself, and each projector writes exactly its tables' columns, on the full
// mock.

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { PROJECTORS } from "../src/data/project/index.ts";
import { projectors as code } from "../src/data/project/code.ts";
import { projectors as core } from "../src/data/project/core.ts";
import { projectors as exposure } from "../src/data/project/exposure.ts";
import { projectors as findings } from "../src/data/project/findings.ts";
import { projectors as images } from "../src/data/project/images.ts";
import { projectors as inventory } from "../src/data/project/inventory.ts";
import { projectors as network } from "../src/data/project/network.ts";
import { projectors as reference } from "../src/data/project/reference.ts";
import type { ProjectorSet, Row, TableOutput } from "../src/data/project/types.ts";
import { ownColumns } from "../src/data/sqlite/ddl.ts";
import { WRITER_TABLES } from "../src/data/writer/writer.ts";
import { TABLES } from "../src/shared/data/catalog.ts";
import type { TableDef, TableGroup } from "../src/shared/data/types.ts";
import { isoDate } from "../src/shared/time.ts";
import { scannedMock } from "./helpers/mock-repo.ts";

const byName = new Map(TABLES.map((t) => [t.name, t]));

/** The module that owns each group's tables. History's tables are the writer's. */
const MODULES: Record<Exclude<TableGroup, "history">, ProjectorSet> = { core, findings, reference, inventory, network, code, images, exposure };

/** Who writes each table: "writer", or the kind and index of the projector. */
function writersOf(name: string): string[] {
  const out: string[] = [];
  if (WRITER_TABLES.has(name)) out.push("writer");
  PROJECTORS.account.forEach((p, i) => p.tables.includes(name) && out.push(`account[${i}]`));
  PROJECTORS.unit.forEach((p, i) => p.tables.includes(name) && out.push(`unit[${i}]`));
  PROJECTORS.entity.forEach((p, i) => p.tables.includes(name) && out.push(`entity[${i}]`));
  PROJECTORS.global.forEach((p, i) => p.tables.includes(name) && out.push(`global[${i}]`));
  return out;
}

describe("every catalog table has one writer", () => {
  test("every table the writer keeps itself, and every table a projector names, is in the catalog", () => {
    for (const name of WRITER_TABLES) assert.ok(byName.has(name), `the writer keeps ${name}, which the catalog doesn't have`);
    const named = [...PROJECTORS.account, ...PROJECTORS.unit, ...PROJECTORS.entity, ...PROJECTORS.global].flatMap((p) => p.tables);
    for (const name of named) assert.ok(byName.has(name), `a projector writes ${name}, which the catalog doesn't have`);
    for (const p of PROJECTORS.entity)
      for (const [name, columns] of Object.entries(p.columns ?? {})) {
        const t = byName.get(name);
        assert.ok(t, `an entity projector updates ${name}, which the catalog doesn't have`);
        for (const c of columns)
          assert.ok(
            ownColumns(t).some((x) => x.name === c),
            `${name} has no column ${c}`,
          );
        assert.ok(!p.tables.includes(name), `an entity projector both owns and updates ${name}`);
      }
  });

  test("each projector writes tables of its own kind and group", () => {
    for (const p of PROJECTORS.account)
      for (const name of p.tables) {
        const t = byName.get(name) as TableDef;
        assert.equal(t.scope, "account", `${name}: account projectors write account tables`);
        assert.equal(t.group, p.group, `${name} is in ${t.group}, its projector says ${p.group}`);
        assert.equal(t.unit, undefined, `${name} is a unit table, written per unit`);
      }
    for (const p of PROJECTORS.unit)
      for (const name of p.tables) {
        const t = byName.get(name) as TableDef;
        assert.equal(t.unit, p.kind, `${name} is written per ${p.kind}`);
        assert.equal(t.group, p.group);
      }
    for (const p of PROJECTORS.entity)
      for (const name of p.tables) assert.equal((byName.get(name) as TableDef).scope, "account", `${name}: an entity pass replaces account tables`);
    for (const p of PROJECTORS.global)
      for (const name of p.tables) assert.notEqual((byName.get(name) as TableDef).scope, "account", `${name}: global projectors don't write account tables`);
  });

  test("every module has projectors, and every table is written exactly once", () => {
    for (const [group, set] of Object.entries(MODULES))
      assert.ok(set.account?.length || set.unit?.length || set.entity?.length || set.global?.length, `the ${group} module has no projectors`);
    for (const table of TABLES) {
      const writers = writersOf(table.name);
      assert.equal(writers.length, 1, `${table.name} is written by ${writers.length ? writers.join(", ") : "nobody"}`);
    }
  });
});

describe("each projector writes exactly its tables' columns", () => {
  test("on the full mock", async () => {
    const mock = await scannedMock({ entities: "full" });
    try {
      const { repo } = mock;
      const settings = repo.settings.get();
      const overrides = repo.settings.overrides();
      const today = isoDate();
      const now = Date.now();
      const seen = new Set<string>();

      const check = (who: string, declared: readonly string[], out: TableOutput): void => {
        assert.ok(declared.includes(out.table), `${who} gave rows of ${out.table}, which it doesn't declare`);
        const t = byName.get(out.table) as TableDef;
        const own = new Set(ownColumns(t).map((c) => c.name));
        // An entity table's rows name their entity, which the writer routes them by.
        if (t.scope === "entity") own.add("entity_id");
        for (const row of out.rows as Iterable<Row>) {
          const keys = Object.keys(row);
          for (const k of keys) assert.ok(own.has(k), `${who}: ${out.table} has no column ${k}`);
          // Its declared columns, each one; a stored copy under an old name is the sink's to fill.
          for (const c of t.columns) {
            assert.ok(c.name in row, `${who}: ${out.table} rows leave out ${c.name}`);
            if (!c.nullable) assert.ok(row[c.name] !== null && row[c.name] !== undefined, `${who}: ${out.table}.${c.name} can't be NULL`);
          }
          seen.add(out.table);
        }
      };

      for (const [i, p] of PROJECTORS.global.entries()) for (const out of p.project({ repo, settings, overrides, today })) check(`global[${i}]`, p.tables, out);

      const accounts = repo.accounts.list();
      const entities = repo.entities.list();
      for (const account of accounts) {
        const entity = entities.find((e) => e.id === account.entityId);
        if (!entity) continue;
        const scan = repo.scans.latest(account.id);
        const previousId = scan ? repo.scans.previous(account.id, scan.id)?.id : undefined;
        const input = {
          repo,
          account,
          entity,
          entityAccounts: accounts.filter((a) => a.entityId === entity.id),
          scan,
          findings: scan ? repo.findings.forScan(scan.id, settings.slaDays) : [],
          previous: previousId ? new Set(repo.scans.fingerprints(previousId).map((f) => f.fingerprint)) : null,
          previousUse: new Map<string, string>(),
          book: repo.addresses.book(entity.id),
          settings,
          today,
          now,
        };
        for (const [i, p] of PROJECTORS.account.entries()) for (const out of p.project(input)) check(`account[${i}]`, p.tables, out);
        if (!scan) continue;
        for (const [i, p] of PROJECTORS.unit.entries())
          for (const unit of p.units(scan).slice(0, 25)) {
            const got = p.project({ repo, account, scan, unit, today, now });
            assert.equal(got.unit, unit);
            for (const out of got.outputs) check(`unit[${i}]`, p.tables, out);
          }
      }
      for (const entity of entities) {
        const mine = accounts.filter((a) => a.entityId === entity.id);
        const scans = new Map(
          mine.flatMap((a) => {
            const s = repo.scans.latest(a.id);
            return s ? [[a.id, s] as const] : [];
          }),
        );
        for (const [i, p] of PROJECTORS.entity.entries())
          for (const out of p.project({
            repo,
            entity,
            accounts: mine,
            scans,
            book: repo.addresses.book(entity.id),
            settings: repo.settings.get(),
            today,
            now,
          })) {
            assert.ok(
              mine.some((a) => a.id === out.accountId),
              `entity[${i}] gave rows of an account outside its entity`,
            );
            if (!p.tables.includes(out.table)) {
              // Columns it updates in a table it doesn't own: only those and the key.
              const columns = p.columns?.[out.table];
              assert.ok(columns, `entity[${i}] gave rows of ${out.table}, which it neither owns nor updates`);
              const t = byName.get(out.table) as TableDef;
              for (const row of out.rows as Iterable<Row>)
                for (const k of Object.keys(row)) assert.ok(columns.includes(k) || t.key.includes(k), `entity[${i}]: ${out.table}.${k} isn't one it updates`);
              continue;
            }
            check(`entity[${i}]`, p.tables, out);
          }
      }
      assert.ok(seen.size > 0, "the projectors wrote rows on the full mock");
    } finally {
      mock.cleanup();
    }
  });
});
