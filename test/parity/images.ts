// Parity of what the image and workload tables gained: the Images page's likelihood filters list the vulnerabilities SQL
// finds with the same rule, an image's commit is the one its page shows, the Resource finder lists a workload on its own
// exactly when no resource row lists it, and the tables only some platforms fill say so on the others. Run by
// test/data-parity.test.ts, on each backend.

import { test } from "node:test";
import assert from "node:assert/strict";
import { imageKeyOf } from "../../src/data/project/images.ts";
import { EPSS_HIGH, EPSS_NOTABLE, LIKELIHOOD_FILTERS, type LikelihoodFilter } from "../../src/shared/exploitation.ts";
import type { FinderResponse } from "../../src/shared/finder.ts";
import type { ImageDetailResponse, ImageRow } from "../../src/shared/images.ts";
import { PROVIDER_INFO, type ProviderId } from "../../src/shared/providers.ts";
import { type DataApp, rows, scoped } from "../helpers/data.ts";
import { allPages, type ParitySuite, sorted } from "../helpers/parity.ts";

/** Each filter's rule, on the rows of one vulnerability ID: the page merges them into one before it asks. */
const WHERE: Record<LikelihoodFilter, string> = {
  likely: "likely_exploited",
  exploit: "public_exploits IS NOT NULL",
  epss10: `epss >= ${EPSS_HIGH}`,
  epss1: `epss >= ${EPSS_NOTABLE}`,
};

/** Every row of a paged list under a filter, 200 at a time (allPages takes a path without a query). */
async function filtered<T>(app: DataApp, path: string, filter: string, scope: string): Promise<T[]> {
  const out: T[] = [];
  for (let offset = 0; ; offset += 200) {
    const page = await app.json(scoped(`${path}?${filter}&offset=${offset}&limit=200`, scope));
    out.push(...page.rows);
    if (!page.rows.length || out.length >= page.total) return out;
  }
}

export const images: ParitySuite = (ctx) => {
  test("each likelihood filter lists the vulnerabilities SQL finds with the same rule", async () => {
    const app = ctx.app();
    let found = 0;
    for (const scope of ctx.scopes())
      for (const f of Object.keys(LIKELIHOOD_FILTERS) as LikelihoodFilter[]) {
        const page = await filtered<{ id: string }>(app, "/api/images/vulnerabilities", `likely=${f}`, scope);
        const all = await allPages<{ id: string }>(app, "/api/images/vulnerabilities", scope);
        if (scope === "all") assert.ok(page.length < all.length, `${f} leaves some vulnerabilities out`);
        const got = (await rows(app, `SELECT DISTINCT vuln_id FROM image_vulnerabilities WHERE ${WHERE[f]}`, scope)).rows.map(([v]) => String(v));
        assert.deepEqual(sorted(got), sorted(page.map((v) => v.id)), `${scope}: ${f}`);
        found += got.length;
      }
    assert.ok(found > 0, "the mock's vulnerabilities match the filters");
  });

  test("an image's commit is its page's: the build attestation's, else its label's", async () => {
    const app = ctx.app();
    const listed = await allPages<ImageRow>(app, "/api/images/list", "all");
    const commits = new Map(
      (await rows(app, "SELECT account_id, image_key, COALESCE(attested_revision, revision) AS commit_id FROM images", "all")).rows.map(([a, k, c]) => [
        `${a}|${k}`,
        c,
      ]),
    );
    let attested = 0;
    for (const image of listed) {
      const detail = (await app.json(`/api/images/detail?id=${encodeURIComponent(image.id)}`)) as ImageDetailResponse;
      const commit = detail.image.provenance?.revision ?? detail.scan?.revision ?? null;
      const key = `${image.accountId}|${imageKeyOf(image.key)}`;
      assert.ok(commits.has(key), `${image.id} is an images row`);
      assert.equal(commits.get(key) ?? null, commit, image.id);
      if (detail.image.provenance?.revision) attested++;
    }
    assert.ok(attested > 0, "the mock has images with a build attestation");
  });

  test("the Resource finder lists a workload on its own exactly when no resource row lists it", async () => {
    const app = ctx.app();
    for (const scope of ctx.scopes()) {
      const finder = (await app.json(scoped("/api/finder?every=1", scope))) as FinderResponse;
      const listed = finder.rows
        .filter((r) => r.reach && decodeURIComponent(r.reach).startsWith("node=wl:"))
        .map((r) => `${r.accountId}|${r.kind}|${r.place}|${r.name}`);
      const own = (await rows(app, "SELECT account_id, kind, location, name FROM workloads WHERE resource_key IS NULL", scope)).rows.map((r) => r.join("|"));
      assert.deepEqual(sorted(listed), sorted(own), scope);
      if (scope === "all") {
        const [[rowed]] = (await rows(app, "SELECT count(*) FROM workloads WHERE resource_key IS NOT NULL", scope)).rows;
        assert.ok(own.length > 0 && Number(rowed) > 0, "the mock has workloads of both kinds");
      }
    }
  });

  test("a resource_key joins the resource row the Resources page lists", async () => {
    const app = ctx.app();
    const joined = (
      await rows(
        app,
        "SELECT w.name, r.resource_group FROM workloads w JOIN resources r ON r.account_id = w.account_id AND r.resource_key = w.resource_key",
        "all",
      )
    ).rows;
    const [[keyed]] = (await rows(app, "SELECT count(*) FROM workloads WHERE resource_key IS NOT NULL", "all")).rows;
    assert.equal(joined.length, Number(keyed));
    for (const [, group] of joined) assert.equal(group, "Compute");
  });

  test("image_build_inputs and workload_target_groups say they aren't read on the platforms that don't fill them", async () => {
    const app = ctx.app();
    const status = (await rows(app, "SELECT platform, table_name, state, reason FROM table_status", "all")).rows;
    const of = (table: string, platform: string) => status.filter(([p, t]) => p === platform && t === table);
    for (const [table, others] of [
      ["image_build_inputs", ["alibaba", "gcp", "gitlab"]],
      ["workload_target_groups", ["alibaba", "gcp"]],
    ] as const) {
      for (const platform of others) {
        const found = of(table, platform);
        assert.ok(found.length > 0, `${table} has a status on ${platform}`);
        for (const [, , state, reason] of found)
          assert.deepEqual([state, reason], ["unknown", `Keelson doesn't read this on ${PROVIDER_INFO[platform as ProviderId].label} yet`]);
      }
      const [[n]] = (await rows(app, `SELECT count(*) FROM ${table} WHERE platform = 'aws'`, "all")).rows;
      assert.ok(Number(n) > 0, `${table} has rows on AWS`);
    }
  });
};
