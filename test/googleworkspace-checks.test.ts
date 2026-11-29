// The rules every Google Workspace check follows, as the other providers' checks
// do: each fails on its case, the well-configured fixture passes everything, and an
// unreadable source skips its checks instead of passing them. Then how settings are
// resolved: the policy with the greatest sort order wins for a target, and an
// organizational unit or group that sets a setting differently is judged on its own.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { evaluateWorkspace } from "../src/providers/googleworkspace/engine.ts";
import { WORKSPACE_CHECKS } from "../src/providers/googleworkspace/catalog.ts";
import { WORKSPACE_MODULES } from "../src/providers/googleworkspace/checks/index.ts";
import { WORKSPACE_SOURCES } from "../src/providers/googleworkspace/sources.ts";
import { effective } from "../src/providers/googleworkspace/checks/define.ts";
import { workspaceLinks } from "../src/providers/googleworkspace/views.ts";
import { RISKY_SCOPE } from "../src/providers/googleworkspace/inventory.ts";
import { parseCredential } from "../src/providers/googleworkspace/client.ts";
import { CATEGORIES } from "../src/core/categories.ts";
import { CHECKS } from "../src/providers/catalog.ts";
import { WORKSPACE_SCOPES } from "../src/shared/googleworkspace.ts";
import { setting, user, WORKSPACE_CASES, workspaceInventory } from "./googleworkspace-cases.ts";
import { opts } from "./fixtures/inventory.ts";

const run = (inv = workspaceInventory(), o = {}) => evaluateWorkspace(inv, opts(o));
const by = (r: ReturnType<typeof run>, id: string) => r.results.filter((x) => x.checkId === id);

test("every Google Workspace check fails on its case", () => {
  const silent = WORKSPACE_CHECKS.filter((c) => !run(WORKSPACE_CASES[c.id]()).findings.some((f) => f.checkId === c.id)).map((c) => c.id);
  assert.deepEqual(silent, [], "these cases don't make their check fail");
});

test("the well-configured Workspace organization passes every check it evaluates, and each has something to pass", () => {
  const ev = run();
  assert.deepEqual(
    ev.findings.map((f) => `${f.checkId} ${f.zone} ${f.resource}: ${f.detail}`),
    [],
  );
  const evaluated = new Set(ev.results.map((r) => r.checkId));
  assert.deepEqual(
    WORKSPACE_CHECKS.filter((c) => !evaluated.has(c.id)).map((c) => c.id),
    [],
  );
});

test("a Workspace check whose source was unreadable reports nothing, even on its failing case", () => {
  const leaked: string[] = [];
  for (const c of WORKSPACE_CHECKS)
    for (const source of c.requires ?? []) {
      const inv = { ...WORKSPACE_CASES[c.id](), unreadable: [source] };
      if (run(inv).results.some((r) => r.checkId === c.id)) leaked.push(`${c.id} (${source})`);
    }
  assert.deepEqual(leaked, []);
});

test("Workspace check metadata: GW… IDs no other platform uses, shared categories, Google's docs, known sources, every module registered", () => {
  const others = new Set(CHECKS.filter((c) => c.provider !== "googleworkspace").map((c) => c.id.slice(0, 2)));
  for (const c of WORKSPACE_CHECKS) {
    assert.match(c.id, /^GW[A-Z]-\d{3}$/, c.id);
    assert.ok(!others.has(c.id.slice(0, 2)), `${c.id}: another platform's checks start the same way`);
    assert.ok((CATEGORIES as readonly string[]).includes(c.category), c.id);
    assert.ok(c.title && c.why && c.fix, c.id);
    assert.ok(c.docs?.startsWith("https://support.google.com/a/"), `${c.id} links Google Workspace's help`);
    for (const s of c.requires ?? []) assert.ok(s in WORKSPACE_SOURCES, `${c.id} requires a known source: ${s}`);
  }
  const dir = new URL("../src/providers/googleworkspace/checks/", import.meta.url);
  const files = readdirSync(dir).filter((f) => /^export default defineChecks\(/m.test(readFileSync(new URL(f, dir), "utf8")));
  assert.equal(files.length, WORKSPACE_MODULES.length, `modules on disk: ${files.join(", ")}`);
});

test("a setting resolves to its highest sort order per target, and a unit that loosens it is a finding of its own", () => {
  const type = "security.less_secure_apps";
  const inv = workspaceInventory({
    settings: [
      setting(type, { allowLessSecureApps: true }, "/", { sortOrder: 1, origin: "SYSTEM" }),
      setting(type, { allowLessSecureApps: false }, "/", { sortOrder: 2 }),
      setting(type, { allowLessSecureApps: true }, "/Sales", { sortOrder: 1 }),
      setting(type, { allowLessSecureApps: false }, "/Admins", { sortOrder: 1 }),
      setting(type, { allowLessSecureApps: true }, "contractors@example.com", { group: true }),
    ],
  });
  assert.deepEqual(
    effective(inv, type).map((e) => e.target),
    ["/", "/Sales", "contractors@example.com"],
    "a unit with the organization's own value changes nothing",
  );
  const r = by(run(inv), "GWA-005");
  assert.deepEqual(
    r.map((x) => [x.zone, x.pass]),
    [
      ["/", true],
      ["/Sales", false],
      ["contractors@example.com", false],
    ],
  );
  assert.match(r[1].detail, /in \/Sales$/);
  assert.match(r[2].resource, /group contractors@example\.com/);
});

test("2-Step Verification: an administrator who will be asked to enroll is one step lower, and ordinary users are counted per unit", () => {
  const enforced = run(workspaceInventory({ users: [user({ twoSv: false, enforced: true }), user({ id: "u2", email: "bob@example.com" })] }));
  assert.equal(by(enforced, "GWU-001").find((x) => !x.pass)!.severity, "high");
  const users = run(
    workspaceInventory({
      users: [
        user(),
        user({ id: "u2", email: "bob@example.com" }),
        ...["a", "b", "c"].map((n, i) => user({ id: `s${i}`, email: `${n}@example.com`, ou: "/Sales", admin: null, twoSv: i > 0, enforced: false })),
      ],
    }),
  );
  const sales = by(users, "GWU-003").find((x) => x.zone === "/Sales")!;
  assert.equal(sales.pass, false);
  assert.match(sales.detail, /1 of 3 not enrolled/);
});

test("Workspace shares its users and groups for Google Cloud's checks, and leaves groups out when members weren't all read", () => {
  const links = workspaceLinks(workspaceInventory());
  assert.deepEqual(links.workspaceCustomers, ["C01abc23d"]);
  assert.deepEqual(links.workspaceUsers?.[0], {
    email: "alice@example.com",
    admin: "super",
    twoSv: true,
    enforced: true,
    suspended: false,
    lastLogin: "2026-05-31T00:00:00.000Z",
  });
  const partial = workspaceLinks(
    workspaceInventory({ groups: [{ id: "g", email: "big@example.com", name: "", members: 900, outsiders: 0, outsideDomains: [], partial: true }] }),
  );
  assert.equal(partial.workspaceGroups, undefined);
});

test("only scopes that read are asked for, and a risky app scope is told from a harmless one", () => {
  for (const s of Object.values(WORKSPACE_SCOPES)) assert.match(s, /\.readonly$/, s);
  assert.ok(RISKY_SCOPE.test("https://mail.google.com/"));
  assert.ok(RISKY_SCOPE.test("https://www.googleapis.com/auth/drive"));
  assert.ok(RISKY_SCOPE.test("https://www.googleapis.com/auth/admin.directory.user"));
  assert.ok(!RISKY_SCOPE.test("https://www.googleapis.com/auth/drive.file"));
  assert.ok(!RISKY_SCOPE.test("https://www.googleapis.com/auth/userinfo.email"));
});

test("the credential is the administrator's email and the key, split at the email's end", () => {
  assert.equal(parseCredential("not a credential"), null);
  assert.equal(parseCredential('admin@example.com:{"type":"authorized_user"}'), null, "only a service account's key");
});
