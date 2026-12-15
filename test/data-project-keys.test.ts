// The resource keys (src/data/project/keys.ts): resourceKeys gives every row the key the resources table writes for
// it, on every account of the full mock, and resourceKeyFinder finds a row's key by its location, kind and ID, or by
// location and ID when one row alone has them, and never guesses between two.

import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { scannedMock } from "./helpers/mock-repo.ts";
import { projectors as inventorySet } from "../src/data/project/inventory.ts";
import { KeyMaker, resourceKeyBase, resourceKeyFinder, resourceKeys } from "../src/data/project/keys.ts";
import type { AccountInput } from "../src/data/project/types.ts";
import { isoDate } from "../src/shared/time.ts";

type Mock = Awaited<ReturnType<typeof scannedMock>>;

describe("resource keys", () => {
  let full: Mock;
  before(async () => {
    full = await scannedMock({ entities: "full" });
  });
  after(() => full?.cleanup());

  /** The resources table's resource_key for the account, as its projector writes it. */
  function tableKeys(accountId: string): string[] | null {
    const { repo } = full;
    const account = repo.accounts.get(accountId)!;
    const scan = repo.scans.latest(accountId);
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
    const projector = inventorySet.account!.find((p) => p.tables.includes("resources"))!;
    for (const o of projector.project(input)) if (o.table === "resources") return [...o.rows].map((r) => String(r.resource_key));
    return null;
  }

  test("resourceKeys is the resources table's resource_key, row by row, on every account", () => {
    let compared = 0;
    for (const a of full.repo.accounts.list()) {
      const rows = full.repo.scans.latest(a.id)?.snap.resources?.rows;
      const keys = tableKeys(a.id);
      if (!rows || !keys) continue;
      assert.deepEqual(resourceKeys(rows), keys, a.id);
      compared += rows.length;
    }
    assert.ok(compared > 50, "the mock has resource rows to key");
  });

  test("resourceKeyFinder finds each row's key", () => {
    for (const a of full.repo.accounts.list()) {
      const rows = full.repo.scans.latest(a.id)?.snap.resources?.rows;
      if (!rows) continue;
      const keys = resourceKeys(rows);
      const finder = resourceKeyFinder(rows);
      rows.forEach((r, i) => {
        const same = rows.filter((x) => x.region === r.region && x.kind === r.kind && x.id === r.id).length;
        assert.equal(finder.find(r.region, r.id, r.kind), same === 1 ? keys[i] : null, `${a.id}: ${keys[i]}`);
        const sameId = rows.filter((x) => x.region === r.region && x.id === r.id).length;
        assert.equal(finder.find(r.region, r.id), sameId === 1 ? keys[i] : null, `${a.id}: ${keys[i]} by ID`);
      });
    }
  });

  test("two rows of one ID in one place: by kind each is found, by ID alone neither", () => {
    const rows = [
      { region: "eu-west-1", kind: "Security group", id: "web" },
      { region: "eu-west-1", kind: "ECS service", id: "web" },
      { region: "eu-west-1", kind: "Lambda function", id: "worker" },
      { region: "eu-west-1", kind: "Lambda function", id: "worker" },
    ];
    assert.deepEqual(resourceKeys(rows), [
      "eu-west-1|Security group|web",
      "eu-west-1|ECS service|web",
      "eu-west-1|Lambda function|worker",
      "eu-west-1|Lambda function|worker#2",
    ]);
    const finder = resourceKeyFinder(rows);
    assert.equal(finder.find("eu-west-1", "web"), null);
    assert.equal(finder.find("eu-west-1", "web", "Security group"), "eu-west-1|Security group|web");
    assert.equal(finder.find("eu-west-1", "web", "ECS service"), "eu-west-1|ECS service|web");
    assert.equal(finder.find("eu-west-1", "worker", "Lambda function"), null);
    assert.equal(finder.find("eu-west-1", "worker"), null);
    assert.equal(finder.find("us-east-1", "web"), null);
    assert.equal(resourceKeyBase(rows[0]), "eu-west-1|Security group|web");
  });

  test("KeyMaker numbers a later duplicate, skipping a key already issued", () => {
    const keys = new KeyMaker();
    assert.deepEqual(
      ["a", "a#2", "a", "a"].map((k) => keys.key(k)),
      ["a", "a#2", "a#3", "a#4"],
    );
  });
});
