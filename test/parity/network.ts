// Parity of the network tables with the pages that draw them: Sonar's addresses carry the Attack surface
// page's tags, services and which Shodan answered; each line the Map draws from an API Gateway custom
// domain to its API is a mapping api_domains holds, at its base path; each line from an API to what serves
// it carries routes api_routes holds; and Alibaba Cloud and Google Cloud accounts have the API tables as
// not read yet, never as empty. Run by test/data-parity.test.ts, on each backend.

import { test } from "node:test";
import assert from "node:assert/strict";
import { rows, scoped } from "../helpers/data.ts";
import { type ParitySuite, sorted, truth } from "../helpers/parity.ts";
import type { SurfaceAddressRow } from "../../src/shared/api.ts";
import type { QueryValue } from "../../src/shared/data/api.ts";
import type { MapNode, MapResponse } from "../../src/shared/map.ts";

/** A JSON column as either backend gives it: text on SQLite, parsed on PostgreSQL. */
const json = (v: QueryValue): unknown => (typeof v === "string" ? JSON.parse(v) : v);

/** The kinds of node an API is on the Map (AwsApiLink.kind). */
const API_KINDS = new Set(["REST API", "HTTP API", "WebSocket API"]);
const CUSTOM_DOMAIN = "API Gateway custom domain";
/** How the Map writes a route that only callers it authorizes can use. */
const AUTHORIZED = " (callers authorized first)";

/** An API node's ID at the platform: the last part of its node ID, which ends with it whether the node is a resource row or the API's own. */
const apiIdOf = (node: MapNode): string => node.id.slice(node.id.lastIndexOf(":") + 1);

export const network: ParitySuite = (ctx) => {
  test("Sonar's addresses carry the Attack surface page's tags, services and which Shodan answered", async () => {
    const app = ctx.app();
    for (const scope of ctx.scopes()) {
      const surface = (await app.json(scoped("/api/surface", scope))).surface;
      const addresses = (surface?.addresses ?? []) as (SurfaceAddressRow & { accountId: string })[];

      const got = (await rows(app, "SELECT account_id, ip, known_tags, shodan_via FROM surface_addresses", scope)).rows.map(([a, ip, tags, via]) =>
        JSON.stringify([a, ip, json(tags), via ?? null]),
      );
      assert.deepEqual(
        sorted(got),
        sorted(addresses.map((a) => JSON.stringify([a.accountId, a.ip, a.known ?? [], a.shodan?.via ?? null]))),
        `${scope}: tags and via`,
      );

      const services = (await rows(app, "SELECT account_id, ip, port, transport, product FROM surface_address_services", scope)).rows.map(
        ([a, ip, port, transport, product]) => `${a}|${ip}|${Number(port)}|${transport}|${product ?? ""}`,
      );
      const expected = addresses.flatMap((a) =>
        (a.shodan?.services ?? []).map((s) => {
          const transport = s.transport?.toLowerCase();
          return `${a.accountId}|${a.ip}|${s.port}|${transport === "tcp" || transport === "udp" ? transport : "unknown"}|${s.product ?? ""}`;
        }),
      );
      assert.deepEqual(sorted(services), sorted(expected), `${scope}: services`);
      if (scope === "all") assert.ok(services.length > 0 && addresses.some((a) => a.shodan?.via), "the mock's Shodan named services");
    }
  });

  test("each line the Map draws from an API Gateway custom domain to its API is a mapping in api_domains, at its base path", async () => {
    const app = ctx.app();
    const entity = app.mockGroup;
    const view = (await app.json(scoped(`/api/map?entity=${entity}`, `e:${entity}`))) as MapResponse;
    assert.ok(view.map, "the Map draws Mock Group");
    const nodes = new Map(view.map.nodes.map((n) => [n.id, n]));
    const mapped = new Set((await rows(app, "SELECT account_id, api_id, domain, base_path FROM api_domains", `e:${entity}`)).rows.map((r) => r.join("|")));
    let lines = 0;
    for (const e of view.map.edges) {
      const from = nodes.get(e.from);
      const to = nodes.get(e.to);
      if (e.kind !== "route" || from?.kind !== CUSTOM_DOMAIN || !to || !API_KINDS.has(to.kind)) continue;
      lines++;
      const at = `${to.accountId}|${apiIdOf(to)}|${from.name.toLowerCase()}`;
      // A mapping at the root draws no rule; one at a base path draws "/<path>/*".
      const paths = e.rules?.length ? e.rules.map((r) => r.replace(/^\//, "").replace(/\/\*$/, "")) : [""];
      for (const p of paths) assert.ok(mapped.has(`${at}|${p}`), `${from.name} maps ${to.name} at "${p}"`);
    }
    assert.ok(lines > 0, "the Map draws a custom domain to its API");
  });

  test("each line the Map draws from an API to what serves it carries routes api_routes holds", async () => {
    const app = ctx.app();
    const entity = app.mockGroup;
    const view = (await app.json(scoped(`/api/map?entity=${entity}`, `e:${entity}`))) as MapResponse;
    const nodes = new Map(view.map!.nodes.map((n) => [n.id, n]));
    const routes = new Set(
      (await rows(app, "SELECT account_id, api_id, route, open FROM api_routes", `e:${entity}`)).rows.map(
        ([a, id, route, open]) => `${a}|${id}|${route}|${truth(open)}`,
      ),
    );
    let lines = 0;
    for (const e of view.map!.edges) {
      const from = nodes.get(e.from);
      if (e.kind !== "route" || !from || !API_KINDS.has(from.kind)) continue;
      lines++;
      assert.ok(e.rules?.length, `the line from ${from.name} names its routes`);
      for (const r of e.rules!) {
        const open = !r.endsWith(AUTHORIZED);
        const route = open ? r : r.slice(0, -AUTHORIZED.length);
        assert.ok(routes.has(`${from.accountId}|${apiIdOf(from)}|${route}|${open}`), `${from.name}: ${r}`);
      }
    }
    assert.ok(lines > 0, "the Map draws an API to what serves it");
  });

  test("Alibaba Cloud and Google Cloud accounts have the API tables as not read yet, and AWS's as read", async () => {
    const app = ctx.app();
    const states = (
      await rows(app, "SELECT platform, table_name, state, reason FROM table_status WHERE table_name IN ('apis', 'api_domains', 'api_routes')", "all")
    ).rows;
    assert.ok(states.length > 0);
    for (const [platform, table, state, reason] of states) {
      if (platform === "aws") assert.equal(state, "read", `${table} on AWS`);
      else {
        assert.equal(state, "unknown", `${table} on ${platform}`);
        assert.match(String(reason), /^Keelson doesn't read this on .+ yet$/);
      }
    }
    assert.deepEqual(sorted([...new Set(states.map(([p]) => String(p)))]), ["alibaba", "aws", "gcp"]);
  });
};
