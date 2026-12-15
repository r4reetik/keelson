// SQLite storage (node:sqlite, no native dependencies). Migrations are applied
// in order on open and recorded in `schema_migrations`.
//
// Upgrades are safe to skip versions: every migration since the database's
// version runs in order. Before any run, the database is copied to
// <data-dir>/backups/, so an upgrade can be undone by restoring that copy.
// A database from a newer Keelson is refused rather than misread.
//
// Shipped migrations are never edited, only appended to: test/migrations.test.ts
// fails if one changes.

import { DatabaseSync } from "node:sqlite";
import { mkdirSync, existsSync, chmodSync, readdirSync, rmSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { log } from "../log.ts";

/** Backups kept in <data-dir>/backups; older ones are deleted. */
const BACKUPS_KEPT = 3;

/** The database was written by a newer Keelson than this one. */
export class NewerDatabaseError extends Error {
  constructor(path: string, found: number, known: number) {
    const dir = join(dirname(path), "backups");
    // The newest backup at or below this version's schema is the one from before that upgrade.
    const backup = existsSync(dir)
      ? readdirSync(dir)
          .filter((f) => Number(/-schema(\d+)\.db$/.exec(f)?.[1] ?? Number.NaN) <= known)
          .sort()
          .at(-1)
      : undefined;
    super(
      `${path} was last opened by a newer Keelson (database schema ${found}; this version knows up to ${known}). ` +
        (backup
          ? `Run that version or newer, or stop Keelson and restore ${join(dir, backup)} over ${path} (see docs/upgrading.md).`
          : "Run that version or newer."),
    );
  }
}

export const MIGRATIONS: string[] = [
  `
  CREATE TABLE scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    trigger TEXT NOT NULL,
    status TEXT NOT NULL,                -- running | done | failed
    score REAL,
    counts TEXT,                         -- JSON: open findings by severity at scan time
    category_totals TEXT,                -- JSON: per-category weight totals for re-scoring
    snapshot TEXT,                       -- JSON: ScanSnapshot (src/shared/api.ts)
    api_calls INTEGER,
    error TEXT
  );
  CREATE INDEX scans_account ON scans(account_id, id);

  CREATE TABLE findings (
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    check_id TEXT NOT NULL,
    source TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    zone TEXT,
    resource TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT,
    evidence TEXT,
    link TEXT,
    PRIMARY KEY (scan_id, fingerprint)
  );
  CREATE INDEX findings_fp ON findings(fingerprint);

  CREATE TABLE finding_history (
    fingerprint TEXT PRIMARY KEY,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    resolved_at TEXT
  );

  CREATE TABLE triage (
    fingerprint TEXT PRIMARY KEY,
    status TEXT NOT NULL,                -- open | in_progress | accepted | false_positive
    owner TEXT,
    note TEXT,
    due_date TEXT,
    accept_until TEXT,                   -- accepted risk lapses back to open after this date
    updated_at TEXT NOT NULL,
    updated_by TEXT
  );

  CREATE TABLE check_overrides (
    check_id TEXT PRIMARY KEY,
    disabled INTEGER NOT NULL DEFAULT 0,
    severity TEXT
  );

  CREATE TABLE settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );
  `,
  `
  ALTER TABLE findings ADD COLUMN confidence TEXT;
  ALTER TABLE finding_history ADD COLUMN reopen_count INTEGER NOT NULL DEFAULT 0;
  ALTER TABLE finding_history ADD COLUMN reopened_at TEXT;
  `,
  `
  -- An entity is a legal entity or team that owns accounts. It decides whether its
  -- accounts appear in combined views, and holds its own email domains and alerts.
  CREATE TABLE entities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    include_in_all INTEGER NOT NULL DEFAULT 1,
    org_domains TEXT NOT NULL DEFAULT '[]',   -- JSON list
    notifications TEXT NOT NULL DEFAULT '{}', -- JSON: slackWebhookUrl, webhookUrl, minSeverity
    position INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
  );

  CREATE TABLE accounts (
    id TEXT PRIMARY KEY,                 -- Cloudflare account ID
    name TEXT,                           -- name in Cloudflare
    alias TEXT,                          -- display name set in Edgewatch
    entity_id INTEGER NOT NULL REFERENCES entities(id),
    token_id TEXT NOT NULL,              -- key into credentials.json, never the token
    token_kind TEXT,
    scheduled INTEGER NOT NULL DEFAULT 1,
    position INTEGER NOT NULL DEFAULT 0,
    added_at TEXT NOT NULL
  );
  CREATE INDEX accounts_entity ON accounts(entity_id, position);
  `,
  `
  -- Every triage change, for each finding's timeline.
  CREATE TABLE triage_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL,
    at TEXT NOT NULL,
    by TEXT,
    changes TEXT NOT NULL                -- JSON: { field: { from, to } }
  );
  CREATE INDEX triage_events_fp ON triage_events(fingerprint, id);
  `,
  `
  -- The platform an account is on. Accounts added before Vercel support are Cloudflare's.
  ALTER TABLE accounts ADD COLUMN provider TEXT NOT NULL DEFAULT 'cloudflare';
  `,
  `
  -- The people who sign in. The first one, created when Keelson is first opened, is an admin.
  CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,       -- lowercase
    name TEXT,
    role TEXT NOT NULL,                  -- viewer | analyst | manager | admin (src/shared/roles.ts)
    password_hash TEXT NOT NULL,         -- scrypt with its salt (src/server/passwords.ts), never the password
    must_change_password INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    created_by TEXT,
    last_login_at TEXT
  );
  `,
  `
  -- Users an admin limited to some entities. A limited user sees and changes only
  -- the accounts of the entities listed for them; everyone else sees every entity.
  -- The flag is separate from the list, so removing a limited user's last entity
  -- leaves them seeing nothing rather than everything.
  ALTER TABLE users ADD COLUMN limited INTEGER NOT NULL DEFAULT 0;
  CREATE TABLE user_entities (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    entity_id INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, entity_id)
  );
  `,
  `
  -- What a provider keeps for an account between scans besides the scans
  -- themselves: a GitHub repository's software bill of materials, rebuilt only
  -- when its manifest and lock files change, and the dependency view the
  -- Repositories page shows. Removed with the account.
  CREATE TABLE provider_cache (
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    key TEXT NOT NULL,
    data BLOB NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (account_id, key)
  );
  `,
  `
  -- Networks: the ways Keelson's requests can leave the machine it runs on
  -- (src/shared/networks.ts). Each is a proxy into a VPN or zero trust network,
  -- the certificates to trust when it inspects TLS, or both. The proxy's
  -- password is in the vault; only its ID is here.
  CREATE TABLE networks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,                  -- netskope | warp | openvpn | … (NETWORK_KINDS)
    proxy_protocol TEXT,                 -- http | https | socks5; null when the network needs no proxy
    proxy_host TEXT,
    proxy_port INTEGER,
    proxy_username TEXT,
    secret_id TEXT,                      -- the proxy password's ID in the vault
    ca TEXT,                             -- PEM certificates trusted for requests through it
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );
  -- Which network each platform's requests use. A target is a provider's ID, or
  -- 'default' for everything without a choice of its own. No row follows the
  -- default (for 'default': the machine's own connection); a row with no
  -- network is the machine's own connection whatever the default is.
  CREATE TABLE network_use (
    target TEXT PRIMARY KEY,
    network_id INTEGER REFERENCES networks(id) ON DELETE CASCADE
  );
  `,
  `
  -- Known addresses (src/shared/known-addresses.ts): address ranges people name
  -- with tags, so evaluations say whose addresses a rule lets in. An entry is for
  -- every entity (no entity) or for one, and is removed with it. One range is one
  -- entry per entity; tags are a JSON array of strings.
  CREATE TABLE known_addresses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cidr TEXT NOT NULL,                  -- canonical (src/shared/cidr.ts): "203.0.113.0/24", "2001:db8::/32"
    entity_id INTEGER REFERENCES entities(id) ON DELETE CASCADE,
    tags TEXT NOT NULL,
    note TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    updated_by TEXT
  );
  CREATE UNIQUE INDEX known_addresses_range ON known_addresses(cidr, IFNULL(entity_id, 0));
  `,
  `
  -- Single sign-on (src/shared/sso.ts): the OpenID Connect providers people can
  -- sign in through. The client secret is in the vault; only its ID is here. A
  -- user who signs in only through a provider has an empty password_hash, which
  -- no password matches.
  CREATE TABLE sso_providers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,                  -- okta | entra | google | … (SSO_KINDS)
    issuer TEXT NOT NULL,
    client_id TEXT NOT NULL,
    secret_id TEXT,                      -- the client secret's ID in the vault
    enabled INTEGER NOT NULL DEFAULT 1,  -- shown on the sign-in page
    config TEXT NOT NULL,                -- JSON: scopes, domains, access, role, entities, groups claim, rules
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );
  -- A person at a provider (its subject for them, which never changes) and the
  -- user they sign in as: linked by email the first time, by subject after that.
  -- A user has at most one identity per provider.
  CREATE TABLE user_identities (
    provider_id INTEGER NOT NULL REFERENCES sso_providers(id) ON DELETE CASCADE,
    subject TEXT NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    email TEXT,
    created_at TEXT NOT NULL,
    last_used_at TEXT,
    PRIMARY KEY (provider_id, subject)
  );
  CREATE UNIQUE INDEX user_identities_user ON user_identities(user_id, provider_id);
  `,
  `
  -- Saved SQL queries and dashboards (src/shared/data/api.ts). Definitions only: never results, never a scope.
  -- Each run uses the viewer's own access. A private item is its owner's alone; an entity item is for everyone who
  -- may see that entity; an instance item is for every user not limited to some entities.
  CREATE TABLE saved_queries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    sql TEXT NOT NULL,
    params TEXT NOT NULL DEFAULT '[]',                -- JSON ParamDef[]
    visibility TEXT NOT NULL DEFAULT 'private' CHECK (visibility IN ('private', 'entity', 'instance')),
    entity_id INTEGER REFERENCES entities(id) ON DELETE CASCADE,
    previous TEXT,                                    -- JSON of the definition before the last save, for Undo
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    updated_by TEXT,
    deleted_at TEXT,                                  -- set by Delete; purged 30 days later
    CHECK ((visibility = 'entity') = (entity_id IS NOT NULL)),
    CHECK (visibility <> 'private' OR owner_id IS NOT NULL)
  );
  CREATE INDEX saved_queries_owner ON saved_queries(owner_id);
  CREATE INDEX saved_queries_entity ON saved_queries(entity_id);
  CREATE INDEX saved_queries_deleted ON saved_queries(deleted_at) WHERE deleted_at IS NOT NULL;
  CREATE TABLE dashboards (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    definition TEXT NOT NULL,                         -- JSON DashboardDefinition (format 1)
    visibility TEXT NOT NULL DEFAULT 'private' CHECK (visibility IN ('private', 'entity', 'instance')),
    entity_id INTEGER REFERENCES entities(id) ON DELETE CASCADE,
    previous TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    updated_by TEXT,
    deleted_at TEXT,
    CHECK ((visibility = 'entity') = (entity_id IS NOT NULL)),
    CHECK (visibility <> 'private' OR owner_id IS NOT NULL)
  );
  CREATE INDEX dashboards_owner ON dashboards(owner_id);
  CREATE INDEX dashboards_entity ON dashboards(entity_id);
  CREATE INDEX dashboards_deleted ON dashboards(deleted_at) WHERE deleted_at IS NOT NULL;
  -- A removed user's private items go with them; their shared items stay, without an owner.
  CREATE TRIGGER saved_items_user_gone BEFORE DELETE ON users BEGIN
    DELETE FROM saved_queries WHERE owner_id = OLD.id AND visibility = 'private';
    DELETE FROM dashboards WHERE owner_id = OLD.id AND visibility = 'private';
  END;
  `,
];

/** Opens a Store read-only (Store.openReadOnly); only this module can pass it. */
const READ_ONLY: unique symbol = Symbol("read-only");

export class Store {
  readonly db: DatabaseSync;

  readonly #path: string;
  readonly #log: (msg: string) => void;
  readonly #readOnly: boolean;

  constructor(path: string, opts: { log?: (msg: string) => void; [READ_ONLY]?: true } = {}) {
    this.#path = path;
    this.#log = opts.log ?? (() => {});
    this.#readOnly = opts[READ_ONLY] === true;
    if (this.#readOnly) {
      // Another process's view of a database this one keeps: nothing here may write, migrate or change its mode.
      this.db = new DatabaseSync(path, { readOnly: true });
      this.db.exec("PRAGMA busy_timeout = 5000;");
      this.#checkSchema();
      return;
    }
    // The database holds member emails and account configuration: owner-only access.
    if (path !== ":memory:") mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    this.db = new DatabaseSync(path);
    this.db.exec("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;");
    if (path !== ":memory:") for (const f of [path, `${path}-wal`, `${path}-shm`]) if (existsSync(f)) chmodSync(f, 0o600);
    this.#migrate();
  }

  /**
   * A connection for another process (the data store's writer): read-only, no migrations, busy_timeout 5000.
   * Refuses a database whose schema is newer or older than this code's, since that process would misread it.
   */
  static openReadOnly(path: string): Store {
    return new Store(path, { [READ_ONLY]: true });
  }

  #checkSchema(): void {
    const known = this.db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'").get();
    const found = known ? ((this.db.prepare("SELECT MAX(version) AS v FROM schema_migrations").get() as { v: number | null }).v ?? 0) : 0;
    if (found === MIGRATIONS.length) return;
    this.db.close();
    throw new Error(`${this.#path} has database schema ${found}, and this Keelson's code expects schema ${MIGRATIONS.length}.`);
  }

  #migrate(): void {
    this.db.exec("CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)");
    const row = this.db.prepare("SELECT MAX(version) AS v FROM schema_migrations").get() as { v: number | null };
    const current = row.v ?? 0;
    if (current > MIGRATIONS.length) {
      this.db.close();
      throw new NewerDatabaseError(this.#path, current, MIGRATIONS.length);
    }
    // A brand-new database has nothing to lose; an existing one is copied before it changes.
    if (current > 0 && current < MIGRATIONS.length) this.#backup(current);
    for (let v = current + 1; v <= MIGRATIONS.length; v++) {
      this.tx(() => {
        this.db.exec(MIGRATIONS[v - 1]);
        this.db.prepare("INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)").run(v, new Date().toISOString());
      });
    }
  }

  /** Copies the database to <dir>/backups before migrating it, keeping the newest few copies. */
  #backup(schema: number): void {
    if (this.#path === ":memory:") return;
    const dir = join(dirname(this.#path), "backups");
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const stamp = new Date().toISOString().replace(/[-:]/g, "").replace(/\..+/, "");
    const file = join(dir, `${basename(this.#path, ".db")}-${stamp}-schema${schema}.db`);
    this.db.prepare("VACUUM INTO ?").run(file);
    chmodSync(file, 0o600);
    for (const old of readdirSync(dir)
      .filter((f) => f.endsWith(".db"))
      .sort()
      .slice(0, -BACKUPS_KEPT))
      rmSync(join(dir, old));
    this.#log(`Database schema ${schema} → ${MIGRATIONS.length}; backed up to ${file}`);
  }

  all<T>(sql: string, ...params: (string | number | null)[]): T[] {
    return this.db.prepare(sql).all(...params) as T[];
  }

  get<T>(sql: string, ...params: (string | number | null)[]): T | undefined {
    return this.db.prepare(sql).get(...params) as T | undefined;
  }

  run(sql: string, ...params: (string | number | null)[]) {
    return this.db.prepare(sql).run(...params);
  }

  #depth = 0;
  /** What afterCommit was given inside the outermost transaction, run once it commits. */
  #pending: (() => void)[] = [];

  /** Runs `fn` in a transaction. A call inside another transaction joins it, so repositories can compose. */
  tx<T>(fn: () => T): T {
    if (this.#depth > 0) {
      this.#depth++;
      try {
        return fn();
      } finally {
        this.#depth--;
      }
    }
    this.#depth = 1;
    let out: T;
    try {
      out = this.#outerTx(fn);
    } catch (e) {
      // Nothing was written, so nothing is told.
      this.#pending = [];
      throw e;
    } finally {
      this.#depth = 0;
    }
    const after = this.#pending;
    this.#pending = [];
    for (const step of after) this.#runAfter(step);
    return out;
  }

  /** Runs fn after the outermost transaction commits, or at once outside a transaction. Dropped on rollback. */
  afterCommit(fn: () => void): void {
    if (this.#depth > 0) this.#pending.push(fn);
    else this.#runAfter(fn);
  }

  /** The write has committed whatever fn does, so its failure is logged rather than thrown at the caller. */
  #runAfter(fn: () => void): void {
    try {
      fn();
    } catch (e) {
      // The error's class only: its message could hold what was written.
      log.error(`A step after a database write failed (${e instanceof Error ? e.name : typeof e}).`);
    }
  }

  #outerTx<T>(fn: () => T): T {
    // A read-only connection can't take the write lock BEGIN IMMEDIATE asks for; its transactions only read.
    this.db.exec(this.#readOnly ? "BEGIN" : "BEGIN IMMEDIATE");
    try {
      const out = fn();
      this.db.exec("COMMIT");
      return out;
    } catch (e) {
      this.db.exec("ROLLBACK");
      throw e;
    }
  }

  close(): void {
    this.db.close();
  }
}
