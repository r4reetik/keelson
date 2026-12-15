// A PostgreSQL server of its own for each test that needs one: a new database, owner
// role and role prefix on the throwaway server KEELSON_TEST_POSTGRES_URL names, made with
// the same SQL docs/postgres.md shows, so the doc's steps are what the tests run. Tests
// that need it skip with PG_SKIP when there is none.
//
// Names carry the time they were made (PostgreSQL records none for roles or databases), so
// a sandbox left by a test that was killed is dropped by a later one once it is an hour
// old, and two test files running at once never drop each other's.

import { randomBytes, randomInt } from "node:crypto";
import { hardeningSql } from "../../src/data/postgres/checks.ts";
import { PgConnection, quoteIdent } from "../../src/data/postgres/client.ts";
import { pgNames } from "../../src/data/postgres/ddl.ts";
import { ensureRoles, operatorSql } from "../../src/data/postgres/roles.ts";
import { scramVerifier } from "../../src/data/postgres/scram.ts";
import { type PgConfig, parsePgUrl } from "../../src/data/postgres/url.ts";
import { env } from "../../src/env.ts";

export interface PgTarget {
  owner: PgConfig;
  prefix: string;
  database: string;
  drop(): Promise<void>;
}

const NAME = /^keelson_t_([0-9a-z]+)_[0-9a-z]{6}$/;
const HOUR_MS = 60 * 60_000;

/** The superuser's configuration from KEELSON_TEST_POSTGRES_URL, or null. */
export function superConfig(): PgConfig | null {
  const url = env("TEST_POSTGRES_URL");
  if (!url) return null;
  const parsed = parsePgUrl(url, null);
  if ("problem" in parsed) throw new Error(`KEELSON_TEST_POSTGRES_URL can't be read: ${parsed.problem}`);
  return parsed.config;
}

/** A superuser's connection to a database of the test server: the sandbox's, or the URL's own. */
export async function superConnection(database?: string): Promise<PgConnection> {
  const config = superConfig();
  if (!config) throw new Error("KEELSON_TEST_POSTGRES_URL isn't set.");
  return PgConnection.connect(database ? { ...config, database } : config, { applicationName: "keelson-test" });
}

const randomName = (): string => {
  const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
  let rest = "";
  for (let i = 0; i < 6; i++) rest += alphabet[randomInt(alphabet.length)];
  return `keelson_t_${Math.floor(Date.now() / 1000).toString(36)}_${rest}`;
};

/** Drops a sandbox's database, then every role its name starts. */
async function dropSandbox(su: PgConnection, name: string): Promise<void> {
  await su.simple(`DROP DATABASE IF EXISTS ${quoteIdent(name)} WITH (FORCE)`);
  const roles = await su.query("SELECT rolname FROM pg_catalog.pg_roles WHERE pg_catalog.left(rolname, pg_catalog.length($1) + 1) = $1 || '_'", [name]);
  const names = roles.rows.map((r) => String(r[0]));
  if (names.length) await su.simple(`DROP ROLE IF EXISTS ${names.map(quoteIdent).join(", ")}`);
}

/** Sandboxes made over an hour ago, by a test that didn't get to drop them. */
async function dropLeftovers(su: PgConnection): Promise<void> {
  const found = await su.query(
    `SELECT datname FROM pg_catalog.pg_database WHERE datname LIKE 'keelson\\_t\\_%'
     UNION SELECT substring(rolname FROM '^(keelson_t_[0-9a-z]+_[0-9a-z]{6})_') FROM pg_catalog.pg_roles WHERE rolname LIKE 'keelson\\_t\\_%'`,
  );
  const now = Date.now();
  for (const [value] of found.rows) {
    const name = value === null ? "" : String(value);
    const m = NAME.exec(name);
    if (!m) continue;
    const made = Number.parseInt(m[1], 36) * 1000;
    if (now - made > HOUR_MS) await dropSandbox(su, name).catch(() => {});
  }
}

/** null without KEELSON_TEST_POSTGRES_URL. Otherwise a new database and owner role made with operatorSql(); hardened runs hardeningSql() too.
 *  `tempMb` is the temporary-space limit the hardening gives each query role (2,048 MB by default). `icu` makes the
 *  database again with ICU's en-US collation, which sorts "apple" before "Banana", unlike byte order. */
export async function pgSandbox(o?: { hardened?: boolean; connections?: number; tempMb?: number; icu?: boolean }): Promise<PgTarget | null> {
  const config = superConfig();
  if (!config) return null;
  const name = randomName();
  const owner = `${name}_owner`;
  const password = randomBytes(24).toString("base64url");
  const su = await PgConnection.connect(config, { applicationName: "keelson-test" });
  try {
    await dropLeftovers(su);
    // The operator's SQL as docs/postgres.md shows it, one statement at a time (CREATE DATABASE can't share a
    // transaction), with the password as a SCRAM verifier.
    const sql = operatorSql({ owner, database: name }).replace("'<owner password>'", `'${scramVerifier(password)}'`);
    for (const line of sql.split("\n")) {
      const statement = line.replace(/;\s*--.*$/, ";").trim();
      if (statement) await su.simple(statement);
    }
    if (o?.icu) {
      await su.simple(`DROP DATABASE ${quoteIdent(name)}`);
      await su.simple(
        `CREATE DATABASE ${quoteIdent(name)} OWNER ${quoteIdent(owner)} TEMPLATE template0 ENCODING 'UTF8' LOCALE_PROVIDER icu ICU_LOCALE 'en-US' LOCALE 'C.UTF-8'`,
      );
    }
  } finally {
    await su.close();
  }
  const target: PgTarget = {
    owner: { ...config, database: name, user: owner, password },
    prefix: name,
    database: name,
    drop: async () => {
      const c = await PgConnection.connect(config, { applicationName: "keelson-test" });
      try {
        await dropSandbox(c, name);
      } finally {
        await c.close();
      }
    },
  };
  if (o?.hardened) {
    // The hardening names the query roles, which Keelson makes at its first start: made here as it would.
    const connections = o.connections ?? 2;
    const names = pgNames(target.owner, target.prefix);
    const own = await PgConnection.connect(target.owner, { applicationName: "keelson-test" });
    try {
      await ensureRoles(own, { names, connections, exportTimeoutMs: 60_000 });
    } finally {
      await own.close();
    }
    const db = await superConnection(name);
    try {
      await db.simple(hardeningSql({ names, connections, tempMb: o.tempMb ?? 2048 }));
    } finally {
      await db.close();
    }
  }
  return target;
}

/** Why the tests that need PostgreSQL are skipped, for `test(name, { skip: PG_SKIP }, …)`; false when they run. */
export const PG_SKIP: string | false = env("TEST_POSTGRES_URL") ? false : "KEELSON_TEST_POSTGRES_URL isn't set";
