// Parity of how things are reached and the attack paths into them: in each view, what "How it is reached" says of a
// resource row or a hostname is thing_reach's verdict and sentence, every page of the Attack paths page is
// attack_paths, the Overview's counts by rating are SQL's, and the paths a finding's view says it is a way in on are
// attack_path_ways_in's. Run by test/data-parity.test.ts, on each backend.

import { test } from "node:test";
import assert from "node:assert/strict";
import { rows, scoped } from "../helpers/data.ts";
import { type ParitySuite, sorted } from "../helpers/parity.ts";
import { ATTACK_PAGE, ATTACK_RATINGS, type AttackChain, type AttackRating } from "../../src/shared/attack.ts";
import type { ReachResponse } from "../../src/shared/reach.ts";

/** Resource rows asked about one by one: enough to cover every kind the mock's map draws, few enough to stay quick. */
const RESOURCES = 40;

export const exposure: ParitySuite = (ctx) => {
  test("what the reach dialog says of a resource row or a hostname is thing_reach's verdict and sentence", async () => {
    const app = ctx.app();
    const scope = `e:${app.mockGroup}`;
    const reach = (path: string) => app.json(path) as Promise<ReachResponse>;
    const said = (await rows(app, "SELECT account_id, resource_key, hostname, verdict, summary FROM thing_reach", scope)).rows;
    const byResource = new Map(said.filter(([, key]) => key !== null).map(([a, key, , verdict, summary]) => [`${a}|${key}`, [verdict, summary]]));
    const byHost = new Map(said.filter(([, , host]) => host !== null).map(([a, , host, verdict, summary]) => [String(host), [a, verdict, summary]]));

    const listed = (
      await rows(app, "SELECT account_id, location, kind, resource_id, resource_key FROM resources ORDER BY account_id, resource_key", scope)
    ).rows.slice(0, RESOURCES);
    assert.equal(listed.length, RESOURCES, "the mock has enough resource rows");
    let drawn = 0;
    for (const [account, region, kind, id, key] of listed) {
      const q = new URLSearchParams({ account: String(account), kind: String(kind), id: String(id), region: String(region) });
      const page = await reach(`/api/reach?${q}`);
      const row = byResource.get(`${account}|${key}`);
      if (!page.things.length) {
        assert.equal(row, undefined, `${key}: the map doesn't draw it, and no thing names it`);
        continue;
      }
      assert.deepEqual(row, [page.things[0].verdict, page.things[0].summary], String(key));
      drawn++;
    }
    assert.ok(drawn > 0, "some of the resource rows are on the map");

    assert.ok(byHost.size > 0, "Mock Group has hostnames");
    for (const [host, [account, verdict, summary]] of byHost) {
      const page = await reach(`/api/reach?${new URLSearchParams({ account: String(account), host })}`);
      assert.equal(page.things.length, 1, host);
      assert.deepEqual([verdict, summary], [page.things[0].verdict, page.things[0].summary], host);
    }
  });

  test("every page of the Attack paths page is attack_paths, and the Overview counts them by rating", async () => {
    const app = ctx.app();
    let paths = 0;
    for (const scope of ctx.scopes()) {
      const page: AttackChain[] = [];
      for (let offset = 0; ; offset += ATTACK_PAGE) {
        const got = await app.json(scoped(`/api/attack-paths?offset=${offset}`, scope));
        page.push(...(got.paths as AttackChain[]));
        if (!got.paths.length || page.length >= got.total) break;
      }
      const sql = (await rows(app, "SELECT account_id, thing_key, rating, confidence, title, route FROM attack_paths", scope)).rows;
      assert.deepEqual(
        sorted(sql.map((r) => r.map(String).join("|"))),
        sorted(page.map((p) => [p.accountId, p.key, p.rating, p.confidence, p.title, p.route].join("|"))),
        scope,
      );
      const counts = (await app.json(scoped("/api/overview", scope))).attackPathCounts as Record<AttackRating, number>;
      const byRating = (await rows(app, "SELECT rating, count(*) AS paths FROM attack_paths GROUP BY rating", scope)).rows;
      const want = Object.fromEntries(ATTACK_RATINGS.map((r) => [r, 0]));
      for (const [rating, n] of byRating) want[String(rating)] = Number(n);
      assert.deepEqual(counts, want, `${scope}'s counts`);
      paths += page.length;
    }
    assert.ok(paths > 0, "the mock has attack paths");
  });

  test("the paths a finding's view says it is a way in on are attack_path_ways_in's", async () => {
    const app = ctx.app();
    const scope = `e:${app.mockGroup}`;
    const ways = (await rows(app, "SELECT account_id, thing_key, fingerprint FROM attack_path_ways_in", scope)).rows;
    const fps = [...new Set(ways.map(([, , fp]) => String(fp)))];
    assert.ok(fps.length > 0, "Mock Group has ways in");
    for (const fp of fps.slice(0, 10)) {
      const page = (await app.json(`/api/attack-paths/finding?fp=${fp}`)).paths as AttackChain[];
      assert.deepEqual(sorted(ways.filter(([, , f]) => f === fp).map(([a, key]) => `${a}|${key}`)), sorted(page.map((p) => `${p.accountId}|${p.key}`)), fp);
    }
  });
};
