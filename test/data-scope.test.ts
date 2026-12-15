// What a query may read: queryScope for every kind of scope key, an entity named by
// its key that holds no account, narrowing by a:, s: and @provider, a signature that
// doesn't depend on order, an account ID the SQLite views couldn't write refused without
// being named, an entity left out of All accounts, and the placement check that refuses a
// query while the writer's host reports a move or a removal touching the closure.

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import type { PlacementRow } from "../src/data/child/ipc.ts";
import { dataConfig } from "../src/data/config.ts";
import { DataUnavailable, toHttp } from "../src/data/errors.ts";
import { ACCOUNT_ID, closureOf, isMoving, queryScope, UnreadableScope } from "../src/data/scope.ts";
import { WriterHost } from "../src/data/writer/host.ts";
import { MSG } from "../src/shared/data/messages.ts";
import type { ProviderId } from "../src/shared/providers.ts";
import { resolveScope } from "../src/shared/scope.ts";
import { Store } from "../src/store/db.ts";
import { type Account, type Entity, Repo, type Scope } from "../src/store/repo.ts";

/** Three entities: Acme (two Cloudflare accounts and an AWS one), Beta (one Vercel account), Gamma (none), and Hidden, left out of All accounts. */
function world() {
  const repo = new Repo(new Store(":memory:"));
  const acme = repo.entities.create("Acme");
  const beta = repo.entities.create("Beta");
  const gamma = repo.entities.create("Gamma");
  const hidden = repo.entities.create("Hidden", { includeInAll: false });
  const add = (id: string, entityId: number, provider: ProviderId) =>
    repo.accounts.add({ id, name: `${id} name`, entityId, tokenId: `t-${id}`, tokenKind: null, provider });
  add("cf-2", acme.id, "cloudflare");
  add("cf-1", acme.id, "cloudflare");
  add("123456789012", acme.id, "aws");
  add("team_beta", beta.id, "vercel");
  add("cf-hidden", hidden.id, "cloudflare");
  const scope = (key: string, limit: number[] | null = null): Scope => {
    const s = repo.resolveScope(key, limit);
    assert.ok(s, `${key} resolves`);
    return s;
  };
  const qs = (key: string, limit: number[] | null = null) => queryScope(scope(key, limit), repo.entities.list(), repo.accounts.list());
  return { repo, acme, beta, gamma, hidden, scope, qs };
}

describe("queryScope", () => {
  test("all: the entities shown in All accounts, every account of each, nothing narrowed", () => {
    const w = world();
    const s = w.qs("all");
    assert.equal(s.key, "all");
    assert.deepEqual(s.entities, [
      { entityId: w.acme.id, accounts: ["123456789012", "cf-1", "cf-2"] },
      { entityId: w.beta.id, accounts: ["team_beta"] },
    ]);
    assert.deepEqual(s.accounts, ["123456789012", "cf-1", "cf-2", "team_beta"]);
    assert.equal(s.narrowed, false);
    assert.match(s.signature, /^[0-9a-f]{64}$/);
  });

  test("an entity left out of All accounts is never in the closure of all", () => {
    const w = world();
    const s = w.qs("all");
    assert.ok(!s.entities.some((e) => e.entityId === w.hidden.id));
    assert.ok(!s.accounts.includes("cf-hidden"));
    // Its own view still reads it, alone.
    const own = w.qs(`e:${w.hidden.id}`);
    assert.deepEqual(own.entities, [{ entityId: w.hidden.id, accounts: ["cf-hidden"] }]);
    // A set mixing it with another entity doesn't resolve, as for pages.
    assert.equal(w.repo.resolveScope("s:cf-hidden,cf-1", null), null);
  });

  test("e: the entity and all its accounts", () => {
    const w = world();
    const s = w.qs(`e:${w.acme.id}`);
    assert.deepEqual(s.entities, [{ entityId: w.acme.id, accounts: ["123456789012", "cf-1", "cf-2"] }]);
    assert.deepEqual(s.accounts, ["123456789012", "cf-1", "cf-2"]);
    assert.equal(s.narrowed, false);
  });

  test("e: an entity that holds no account is still the closure, with no accounts", () => {
    const w = world();
    const s = w.qs(`e:${w.gamma.id}`);
    assert.deepEqual(s.entities, [{ entityId: w.gamma.id, accounts: [] }]);
    assert.deepEqual(s.accounts, []);
    assert.equal(s.narrowed, false);
  });

  test("a: one account narrows its entity", () => {
    const w = world();
    const s = w.qs("a:cf-1");
    assert.deepEqual(s.entities, [{ entityId: w.acme.id, accounts: ["123456789012", "cf-1", "cf-2"] }]);
    assert.deepEqual(s.accounts, ["cf-1"]);
    assert.equal(s.narrowed, true);
  });

  test("s: a set of accounts across entities, narrowed when it leaves one out", () => {
    const w = world();
    const s = w.qs("s:cf-1,team_beta");
    assert.deepEqual(
      s.entities.map((e) => e.entityId),
      [w.acme.id, w.beta.id],
    );
    assert.deepEqual(s.accounts, ["cf-1", "team_beta"]);
    assert.equal(s.narrowed, true);
    // A set that is every account of its entity isn't narrowed.
    const whole = w.qs("s:cf-1,cf-2,123456789012");
    assert.equal(whole.narrowed, false);
  });

  test("@provider narrows to one platform", () => {
    const w = world();
    const s = w.qs(`e:${w.acme.id}@aws`);
    assert.equal(s.key, `e:${w.acme.id}@aws`);
    assert.deepEqual(s.entities, [{ entityId: w.acme.id, accounts: ["123456789012", "cf-1", "cf-2"] }]);
    assert.deepEqual(s.accounts, ["123456789012"]);
    assert.equal(s.narrowed, true);
    const all = w.qs("all@cloudflare");
    assert.deepEqual(all.accounts, ["cf-1", "cf-2"]);
    assert.deepEqual(
      all.entities.map((e) => e.entityId),
      [w.acme.id],
    );
    assert.equal(all.narrowed, true);
  });

  test("a limited user's scope never reaches another entity", () => {
    const w = world();
    assert.equal(w.repo.resolveScope(`e:${w.acme.id}`, [w.beta.id]), null);
    const s = w.qs("all", [w.beta.id]);
    assert.deepEqual(s.entities, [{ entityId: w.beta.id, accounts: ["team_beta"] }]);
  });

  test("the signature doesn't depend on the order the lists come in", () => {
    const w = world();
    const scope = w.scope("s:cf-2,cf-1,team_beta");
    const entities = w.repo.entities.list();
    const accounts = w.repo.accounts.list();
    const a = queryScope(scope, entities, accounts);
    const reordered: Scope = { ...scope, accounts: [...scope.accounts].reverse() };
    const b = queryScope(reordered, [...entities].reverse(), [...accounts].reverse());
    assert.deepEqual(b, a);
    assert.equal(w.qs("s:team_beta,cf-1,cf-2").signature, a.signature);
    // A different scope signs differently.
    assert.notEqual(w.qs("a:cf-1").signature, a.signature);
    assert.notEqual(w.qs(`e:${w.acme.id}`).signature, w.qs(`e:${w.acme.id}@aws`).signature);
  });

  test("an entity removed since the scope was resolved leaves the closure", () => {
    const w = world();
    const scope = w.scope(`e:${w.beta.id}`);
    const s = queryScope(
      scope,
      w.repo.entities.list().filter((e) => e.id !== w.beta.id),
      w.repo.accounts.list().filter((a) => a.entityId !== w.beta.id),
    );
    assert.deepEqual(s.entities, []);
  });

  test("account IDs follow the pattern every provider's IDs follow today", () => {
    for (const ok of ["123456789012", "gh_42", "gl_1a2b3c4d_7", "gcp_123", "ext_3", "a.b-c:d@e/f", "x".repeat(128)]) assert.ok(ACCOUNT_ID.test(ok), ok);
    for (const bad of ["", "x".repeat(129), "it's", 'a"b', "a b", "a;b", "a\nb", "a\\b", "ünï"]) assert.ok(!ACCOUNT_ID.test(bad), JSON.stringify(bad));
  });

  test("an account ID outside the pattern is refused with MSG.unreadable, by its position, never its ID", () => {
    const entities: Entity[] = [
      { id: 1, name: "One", includeInAll: true, orgDomains: [], notifications: {} as Entity["notifications"], position: 0 },
      { id: 2, name: "Two", includeInAll: true, orgDomains: [], notifications: {} as Entity["notifications"], position: 1 },
    ];
    const account = (id: string, entityId: number): Account => ({
      id,
      provider: "cloudflare",
      name: id,
      alias: null,
      entityId,
      tokenId: "t",
      tokenKind: null,
      scheduled: true,
      position: 0,
      addedAt: "2026-01-01T00:00:00.000Z",
    });
    const accounts = [account("good-1", 1), account("good-2", 2), account("bad'); DROP", 2)];
    // The bad account is only in the closure, not in the scope's own accounts: it is still refused, since the views write every closure account.
    const scope = resolveScope(accounts, entities, "a:good-2");
    assert.ok(scope);
    try {
      queryScope(scope, entities, accounts);
      assert.fail("refused");
    } catch (e) {
      assert.ok(e instanceof UnreadableScope);
      assert.ok(e instanceof DataUnavailable);
      assert.equal(e.message, MSG.unreadable);
      // Entities in order, then their accounts, sorted: the bad one sorts before good-2.
      assert.equal(e.position, 1);
      assert.deepEqual(toHttp(e), { status: 503, code: "data", message: MSG.unreadable });
      assert.ok(!JSON.stringify(e).includes("DROP"));
    }
    // A scope whose closure doesn't hold it is fine.
    const other = resolveScope(accounts, entities, "a:good-1");
    assert.ok(other);
    assert.deepEqual(queryScope(other, entities, accounts).accounts, ["good-1"]);
  });

  test("closureOf keeps the entity of an e: key even when the control store lists it no more", () => {
    const w = world();
    const c = closureOf(w.scope(`e:${w.gamma.id}`), w.repo.accounts.list());
    assert.deepEqual(c.entities, [{ entityId: w.gamma.id, accounts: [] }]);
  });
});

describe("placement", () => {
  const config = dataConfig({}, null).config;

  /** A host told the data store's placement, as the writer reports it. */
  function hostWith(repo: Repo, rows: PlacementRow[]): WriterHost {
    const host = new WriterHost({ config, controlPath: ":memory:", repo, log: () => {} });
    host.handle({ t: "placement", accounts: rows });
    return host;
  }
  const placed = (w: ReturnType<typeof world>): PlacementRow[] =>
    w.repo.accounts.list().map((a) => ({ accountId: a.id, entityId: a.entityId, platform: a.provider, movingFrom: null }));

  test("nothing moving: no refusal", () => {
    const w = world();
    const host = hostWith(w.repo, placed(w));
    for (const key of ["all", `e:${w.acme.id}`, "a:team_beta", `e:${w.gamma.id}`])
      assert.equal(isMoving(w.qs(key), host.placement, w.repo.accounts.list()), false, key);
  });

  test("a move under way refuses every closure that holds its old or new entity, and no other", () => {
    const w = world();
    // cf-2 is moving from Acme to Beta: the control store already says Beta, the data store holds it under Beta with moving_from Acme.
    w.repo.accounts.setEntity("cf-2", w.beta.id);
    const rows = placed(w).map((r) => (r.accountId === "cf-2" ? { ...r, entityId: w.beta.id, movingFrom: w.acme.id } : r));
    const host = hostWith(w.repo, rows);
    const accounts = w.repo.accounts.list();
    assert.equal(isMoving(w.qs(`e:${w.acme.id}`), host.placement, accounts), true, "the old entity");
    assert.equal(isMoving(w.qs(`e:${w.beta.id}`), host.placement, accounts), true, "the new entity");
    assert.equal(isMoving(w.qs("a:cf-1"), host.placement, accounts), true, "a narrowed view of the old entity");
    assert.equal(isMoving(w.qs("all"), host.placement, accounts), true);
    assert.equal(isMoving(w.qs(`e:${w.gamma.id}`), host.placement, accounts), false, "an entity the move doesn't touch");
    assert.equal(isMoving(w.qs(`e:${w.hidden.id}`), host.placement, accounts), false);
    // Once the writer clears moving_from, nothing is refused.
    host.handle({ t: "placement", accounts: placed(w) });
    assert.equal(isMoving(w.qs(`e:${w.acme.id}`), host.placement, accounts), false);
  });

  test("a move the writer hasn't started yet (stored under the old entity) refuses both entities", () => {
    const w = world();
    const before = placed(w);
    w.repo.accounts.setEntity("cf-2", w.beta.id);
    const host = hostWith(w.repo, before);
    const accounts = w.repo.accounts.list();
    assert.equal(isMoving(w.qs(`e:${w.acme.id}`), host.placement, accounts), true);
    assert.equal(isMoving(w.qs(`e:${w.beta.id}`), host.placement, accounts), true);
    assert.equal(isMoving(w.qs(`e:${w.gamma.id}`), host.placement, accounts), false);
  });

  test("a removed account whose rows are still stored refuses its entity until the writer drops them", () => {
    const w = world();
    const before = placed(w);
    w.repo.accounts.remove("team_beta");
    const host = hostWith(w.repo, before);
    const accounts = w.repo.accounts.list();
    assert.equal(isMoving(w.qs(`e:${w.beta.id}`), host.placement, accounts), true);
    assert.equal(isMoving(w.qs(`e:${w.acme.id}`), host.placement, accounts), false);
  });

  test("an account the data store hasn't placed yet isn't refused: it has no rows, and counts as behind", () => {
    const w = world();
    const rows = placed(w).filter((r) => r.accountId !== "cf-1");
    const host = hostWith(w.repo, rows);
    assert.equal(isMoving(w.qs(`e:${w.acme.id}`), host.placement, w.repo.accounts.list()), false);
  });
});
