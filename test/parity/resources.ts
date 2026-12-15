// Parity of what a resource runs as and what guards it: in each view, the identity and the guarding security groups
// of every row the Resources page lists are SQL's, and a table only AWS fills today says so for an Alibaba Cloud
// account rather than reading as empty. Run by test/data-parity.test.ts, on each backend.

import { test } from "node:test";
import assert from "node:assert/strict";
import { rows, scoped } from "../helpers/data.ts";
import { type ParitySuite, sorted, truth } from "../helpers/parity.ts";
import type { QueryValue } from "../../src/shared/data/api.ts";
import type { ResourceRow } from "../../src/shared/api.ts";
import { PROVIDER_INFO } from "../../src/shared/providers.ts";

/** A json cell as either backend gives it: text on SQLite, parsed on PostgreSQL. */
const json = (v: QueryValue): unknown => (typeof v === "string" ? JSON.parse(v) : v);
const bool = (v: QueryValue): boolean | null => (v === null ? null : truth(v));

export const resources: ParitySuite = (ctx) => {
  test("each resource's identity and guards are the Resources page's", async () => {
    const app = ctx.app();
    let identities = 0;
    let guarded = 0;
    for (const scope of ctx.scopes()) {
      const page = ((await app.json(scoped("/api/resources", scope))).resources?.rows ?? []) as ResourceRow[];
      const place = (r: { accountId?: string; region: string; kind: string; id: string }) => `${r.accountId}|${r.region}|${r.kind}|${r.id}`;

      const expected = page.map((r) =>
        JSON.stringify([
          place(r),
          r.identity?.kind ?? null,
          r.identity?.name ?? null,
          r.identity ? r.identity.admin : null,
          r.identity ? r.identity.escalates : null,
          r.identity ? r.identity.limit : null,
          sorted((r.identity?.data ?? []).map((d) => JSON.stringify([d.kind, d.all, d.names, d.more]))),
          sorted([...new Set(r.guardedBy ?? [])]),
        ]),
      );
      const own = (
        await rows(
          app,
          "SELECT account_id, location, kind, resource_id, resource_key, identity_kind, identity_name, identity_admin, identity_escalates, identity_limited_by FROM resources",
          scope,
        )
      ).rows;
      const data = (await rows(app, "SELECT account_id, resource_key, data_kind, every_one, names, more_names FROM resource_identity_data", scope)).rows;
      const guards = (await rows(app, "SELECT account_id, resource_key, guard_id FROM resource_guards", scope)).rows;
      const got = own.map(([a, location, kind, id, key, ik, name, admin, escalates, limit]) =>
        JSON.stringify([
          `${a}|${location}|${kind}|${id}`,
          ik,
          name,
          bool(admin),
          bool(escalates),
          limit,
          sorted(
            data
              .filter(([da, dk]) => da === a && dk === key)
              .map(([, , kind, every, names, more]) => JSON.stringify([kind, truth(every), json(names), Number(more)])),
          ),
          sorted(guards.filter(([ga, gk]) => ga === a && gk === key).map(([, , g]) => String(g))),
        ]),
      );
      assert.deepEqual(sorted(got), sorted(expected), scope);
      identities += page.filter((r) => r.identity).length;
      guarded += page.filter((r) => r.guardedBy?.length).length;
    }
    assert.ok(identities > 0 && guarded > 0, "the mock's resources run as identities and are guarded");
  });

  test("each resource's findings by severity are the Resources page's counts, on every platform", async () => {
    const app = ctx.app();
    let counted = 0;
    for (const scope of ctx.scopes()) {
      const page = ((await app.json(scoped("/api/resources", scope))).resources?.rows ?? []) as ResourceRow[];
      const expected = page.flatMap((r) =>
        Object.entries(r.findings)
          .filter(([, n]) => n > 0)
          .map(([severity, n]) => `${r.accountId}|${r.region}|${r.kind}|${r.id}|${severity}|${n}`),
      );
      const got = (
        await rows(
          app,
          `SELECT r.account_id, r.location, r.kind, r.resource_id, f.severity, count(*)
             FROM resources r
             JOIN resource_findings rf ON rf.account_id = r.account_id AND rf.resource_key = r.resource_key
             JOIN findings f ON f.fingerprint = rf.fingerprint
            GROUP BY r.account_id, r.location, r.kind, r.resource_id, f.severity`,
          scope,
        )
      ).rows.map(([a, location, kind, id, severity, n]) => `${a}|${location}|${kind}|${id}|${severity}|${Number(n)}`);
      assert.deepEqual(sorted(got), sorted(expected), scope);
      counted += page.filter((r) => Object.values(r.findings).some((n) => n > 0)).length;
    }
    assert.ok(counted > 0, "the mock's resources have findings");
  });

  test("a table only AWS fills today is unknown for an Alibaba Cloud account, never empty", async () => {
    const app = ctx.app();
    const alibaba = app.repo.accounts.list().find((a) => a.provider === "alibaba" && app.repo.scans.latest(a.id));
    assert.ok(alibaba, "the mock has a scanned Alibaba Cloud account");
    const status = (
      await rows(
        app,
        "SELECT table_name, state, reason FROM table_status WHERE account_id = :account AND table_name IN ('servers', 'server_vulnerabilities', 'resource_guards')",
        "all",
        { account: alibaba.id },
      )
    ).rows.map((r) => r.join("|"));
    const reason = `Keelson doesn't read this on ${PROVIDER_INFO.alibaba.label} yet`;
    assert.deepEqual(sorted(status), sorted(["servers", "server_vulnerabilities", "resource_guards"].map((t) => `${t}|unknown|${reason}`)));
  });
};
