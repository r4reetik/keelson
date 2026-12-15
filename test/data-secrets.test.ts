// Secrets and personal data: what docs/data.md lists under "What is never in the data store"
// stays out of it. The control store is seeded with a unique marker in every such place
// (the vault's credentials, token and secret IDs, networks and the platforms that use
// them, single sign-on and the identities linked through it, alert URLs, external IDs,
// the password sign-in setting, users with an entity limit, password hashes, sessions,
// cache entries kept for scanners, and a field of a snapshot that no table reads), and a
// full build then reads it all; no table (read to its last row), CSV export, log line or
// (on SQLite) byte of the store's files holds one. The schema marks exactly the
// personal-data columns PII lists.
//
// Not checked here: the setup code, which Auth holds only in memory and drops once a user
// exists (makeApp makes one at once), so it can't reach the store; and the writer's init
// message, which the plane doesn't show outside itself.

import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { BACKENDS, dataApp, query, rebuilt, seeding } from "./helpers/data.ts";
import type { TestApp } from "./helpers/app.ts";
import { seedTwoEntities } from "../dev/mock/seed.ts";
import { externalIdOf } from "../src/server/external-ids.ts";
import { hashPasswordSync } from "../src/server/passwords.ts";
import { columnsOf, TABLES } from "../src/shared/data/catalog.ts";
import type { DataPlane } from "../src/data/plane.ts";

/** Rows a page of the table sweep reads: few enough that no page is cut for its size. */
const PAGE = 1000;

/** The columns that hold personal data, as table.column: the ones docs/data.md marks Personal data. */
const PII = [
  "accounts.display_name",
  "accounts.name",
  "coverage.message",
  "scans.error",
  "attack_paths.steps",
  "attack_paths.title",
  "attack_paths.why",
  "cloudflare_audit_events.actor",
  "cloudflare_audit_events.ip",
  "finding_last_change.history_link",
  "finding_last_change.looked_up_name",
  "finding_last_change.person",
  "finding_last_change.session_name",
  "finding_last_change.summary",
  "finding_last_change.user_name",
  "findings.detail",
  "findings.evidence",
  "findings.link",
  "findings.note",
  "findings.owner",
  "findings.resource",
  "findings.title",
  "findings.triaged_by",
  "images.error",
  "known_addresses.note",
  "known_addresses.updated_by",
  "resolved_findings.owner",
  "resolved_findings.resource",
  "resolved_findings.title",
  "resolved_findings.triaged_by",
  "resource_identity_data.names",
  "resource_findings.resource_key",
  "resources.facts",
  "resources.link",
  "resources.name",
  "resources.resource_id",
  "resources.resource_key",
  "triage_events.changed_by",
  "triage_events.new_value",
  "triage_events.old_value",
  "workspace_users.email",
  "workspace_users.last_login_at",
].sort();

/**
 * The long secret-looking pieces of a credential (a token, a secret key, a private key's lines), each a marker of its
 * own, and the credential whole. An instance's address in it is left out: repositories' addresses are stored on purpose.
 */
function secretPieces(secret: string): string[] {
  return [secret, ...secret.split(/[\s:"{},]+/).filter((p) => /^[A-Za-z0-9+=_-][A-Za-z0-9+/=_-]{19,}$/.test(p))];
}

/** Every file under a folder, read whole. */
function filesUnder(dir: string): { path: string; bytes: Buffer }[] {
  const out: { path: string; bytes: Buffer }[] = [];
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) out.push(...filesUnder(path));
    else out.push({ path, bytes: readFileSync(path) });
  }
  return out;
}

/** Seeds a marker into every place nothing in the data store may hold, and returns them by where they are. */
function seedMarkers(app: TestApp): Record<string, string[]> {
  const { repo, vault } = app;
  const unique = (what: string) => `zq${what}${Math.random().toString(36).slice(2, 10)}zq`;
  const markers: Record<string, string[]> = {};
  const add = (where: string, ...values: string[]) => {
    markers[where] = [...(markers[where] ?? []), ...values.filter((v) => v.length >= 8)];
  };
  // Every connected account's credential, whole and in pieces, and its ID in the vault.
  for (const a of repo.accounts.list()) {
    add("accounts.token_id", a.tokenId);
    const stored = vault.get(a.tokenId);
    if (stored) add(`the vault (${a.provider})`, ...secretPieces(stored.token));
  }
  // A network with a proxy password, and a single sign-on provider with a client secret.
  const proxyPassword = unique("proxypassword");
  const network = repo.networks.create({
    name: unique("network"),
    kind: "proxy",
    proxy: { protocol: "http", host: `${unique("proxyhost")}.example`, port: 3128, username: unique("proxyuser") },
    secretId: vault.put(proxyPassword, null),
    ca: null,
  });
  add("networks", network.name, network.proxy!.host, network.proxy!.username!, network.secretId!, proxyPassword);
  // Platforms sent through it (network_use).
  repo.networks.setUse("aws", network.id);
  const clientSecret = unique("ssosecret");
  const sso = repo.sso.create({
    name: unique("ssoname"),
    kind: "okta",
    issuer: `https://${unique("issuer")}.example`,
    clientId: unique("clientid"),
    secretId: vault.put(clientSecret, null),
    enabled: true,
    scopes: "openid",
    domains: [],
    access: "invited",
    role: "viewer",
    entities: null,
    groupsClaim: "groups",
    rules: [],
  });
  add("sso_providers", sso.name, sso.issuer, sso.clientId, sso.secretId!, clientSecret);
  // Alert URLs, and each entity's external ID for AWS roles.
  for (const e of repo.entities.list()) {
    const slack = `https://hooks.slack.com/services/${unique("slack")}`;
    const webhook = `https://${unique("webhook")}.example/hook`;
    repo.entities.update(e.id, { ...e, notifications: { ...e.notifications, slackWebhookUrl: slack, webhookUrl: webhook } });
    add("entities.notifications", slack, webhook);
    add("externalIds", externalIdOf(repo, e.id));
  }
  // A person limited to an entity (user_entities) who never triaged anything (every column of users is kept out), their
  // password hash, a session, and who they are at the single sign-on provider (user_identities).
  const user = repo.users.create({
    username: unique("username"),
    name: unique("fullname"),
    role: "viewer",
    passwordHash: hashPasswordSync(unique("password")),
    mustChangePassword: false,
    createdBy: null,
    entities: [repo.entities.list()[0].id],
  });
  add("users", user.username, user.name!, repo.users.passwordHash(user.id)!, app.auth.startSession(user.id));
  const subject = unique("subject");
  const email = `${unique("email")}@sso.example`;
  repo.sso.link(sso.id, subject, user.id, email);
  add("user_identities", subject, email);
  // The password sign-in setting, written as a value of its own so it can be told apart.
  const signIn = unique("passwordsignin");
  repo.store.run(
    "INSERT INTO settings (key, value) VALUES ('passwordSignIn', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    JSON.stringify(signIn),
  );
  add("passwordSignIn", signIn);
  add("the admin's password hash", repo.users.passwordHash(repo.users.byUsername("admin")!.id)!);
  // Cache entries kept for scanners, and a field of a snapshot no projector reads.
  const account = repo.accounts.list()[0].id;
  for (const prefix of ["sbom:", "imgsbom:", "ghcrman:", "extid:"]) {
    const value = unique(prefix.slice(0, -1));
    repo.cache.put(account, `${prefix}${unique("key")}`, { marker: value });
    add(`the ${prefix} cache`, value);
  }
  const snapMarker = unique("snapshot");
  const latest = repo.scans.latest(account)!;
  repo.store.run("UPDATE scans SET snapshot = json_set(snapshot, '$.zzUnreadField', ?) WHERE id = ?", snapMarker, latest.id);
  // The snapshot was rewritten behind the store, so its kept parsed copy is stale: drop it, as AGENTS.md asks.
  repo.scans.forget();
  add("scans.snapshot", snapMarker);
  return markers;
}

for (const backend of BACKENDS) {
  describe(`secrets and personal data on ${backend.name}`, { skip: backend.skip }, () => {
    let app: TestApp & { data: DataPlane };
    let markers: Record<string, string[]>;
    const findIn = (text: string): string[] => Object.entries(markers).flatMap(([where, values]) => values.filter((v) => text.includes(v)).map(() => where));

    before(async () => {
      app = dataApp(await backend.target());
      await app.idle(180_000);
      await seeding(() => seedTwoEntities(app.repo, app.vault, app.scanner, { withOther: true }));
      markers = seedMarkers(app);
      // Some markers (cache entries, a snapshot's field) are written where no change tells the plane: a full build
      // made after every marker is in place reads them all.
      await rebuilt(app);
    });
    after(async () => {
      await app?.cleanup();
    });

    test("no table holds a marker, read as an unlimited admin in All accounts", async () => {
      for (const t of TABLES) {
        // Page by page, so a table longer than one answer is read to its last row.
        for (let offset = 0; ; offset += PAGE) {
          const r = await query(app, { sql: `SELECT * FROM ${t.name} LIMIT ${PAGE} OFFSET ${offset}`, scope: "all", limit: PAGE });
          assert.equal(r.status, 200, `${t.name}: ${r.raw.slice(0, 300)}`);
          assert.equal(r.body.truncated, false, `${t.name} from row ${offset} fits one answer`);
          assert.deepEqual(findIn(r.raw), [], `${t.name} holds what is never stored`);
          if (r.body.rows.length < PAGE) break;
        }
      }
    });

    test("no CSV export holds a marker", async () => {
      for (const t of TABLES) {
        const res = await app.call("/api/data/export", { method: "POST", body: JSON.stringify({ sql: `SELECT * FROM ${t.name}`, scope: "all" }) });
        assert.equal(res.status, 200, t.name);
        assert.deepEqual(findIn(await res.text()), [], `the export of ${t.name}`);
      }
    });

    test("no line the plane logged holds a marker", () => {
      assert.ok(app.logs.length > 0, "the plane logged its build and queries");
      assert.deepEqual(findIn(app.logs.join("\n")), []);
    });

    if (backend.name === "SQLite")
      test("no byte of the store's files holds a marker", () => {
        const files = filesUnder(join(app.dataDir, "datastore"));
        assert.ok(
          files.some((f) => f.path.endsWith(".db")),
          "the store has a generation file",
        );
        for (const f of files)
          for (const [where, values] of Object.entries(markers))
            for (const v of values) assert.equal(f.bytes.includes(Buffer.from(v)), false, `${f.path} holds ${where}`);
      });

    test("every column that holds an email address on the mock is marked personal data", async () => {
      const email = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/;
      const holding = new Set<string>();
      for (const t of TABLES) {
        const columns = columnsOf(t).filter((c) => c.type === "text" || c.type === "json");
        if (!columns.length) continue;
        for (let offset = 0; ; offset += PAGE) {
          const r = await query(app, { sql: `SELECT * FROM ${t.name} LIMIT ${PAGE} OFFSET ${offset}`, scope: "all", limit: PAGE });
          assert.equal(r.status, 200, t.name);
          const names: string[] = r.body.columns.map((c: { name: string }) => c.name);
          for (const row of r.body.rows as unknown[][])
            for (const [i, v] of row.entries())
              if (v !== null && email.test(typeof v === "string" ? v : JSON.stringify(v))) holding.add(`${t.name}.${names[i]}`);
          if (r.body.rows.length < PAGE) break;
        }
      }
      assert.ok(holding.size > 0, "the mock names people by email somewhere");
      assert.deepEqual([...holding].filter((c) => !PII.includes(c)).sort(), [], "columns that hold an email and aren't marked personal data");
    });

    test("every column that holds a console link to a person's page on the mock is marked personal data", async () => {
      // The checks link a user's console page by the user's name or ID (AWS's IAM, Alibaba Cloud's RAM, Google
      // Workspace's users): an email sweep misses them when a name isn't an email, as the mock's IAM users' aren't.
      const person = /\/users\/details\/|\/users\/detail\?userId=|admin\.google\.com\/[^"\s]*\/users\//;
      const holding = new Set<string>();
      for (const t of TABLES) {
        const columns = columnsOf(t).filter((c) => c.type === "text" || c.type === "json");
        if (!columns.length) continue;
        for (let offset = 0; ; offset += PAGE) {
          const r = await query(app, { sql: `SELECT * FROM ${t.name} LIMIT ${PAGE} OFFSET ${offset}`, scope: "all", limit: PAGE });
          assert.equal(r.status, 200, t.name);
          const names: string[] = r.body.columns.map((c: { name: string }) => c.name);
          for (const row of r.body.rows as unknown[][])
            for (const [i, v] of row.entries())
              if (v !== null && person.test(typeof v === "string" ? v : JSON.stringify(v))) holding.add(`${t.name}.${names[i]}`);
          if (r.body.rows.length < PAGE) break;
        }
      }
      assert.ok(holding.has("findings.link"), "the mock links a finding to a user's console page");
      assert.deepEqual([...holding].filter((c) => !PII.includes(c)).sort(), [], "columns that link a person's page and aren't marked personal data");
    });

    test("the schema marks exactly the personal-data columns", async () => {
      const schema = await app.json("/api/data/schema?scope=all");
      const marked = schema.tables.flatMap((t: { name: string; columns: { name: string; pii: boolean }[] }) =>
        t.columns.filter((c) => c.pii).map((c) => `${t.name}.${c.name}`),
      );
      assert.deepEqual(marked.sort(), PII);
    });
  });
}
