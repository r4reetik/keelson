// The roles Keelson makes in PostgreSQL and the SQL an operator runs once. The
// reader holds every grant on what users may read; each query slot signs in as its own
// query role, which inherits the reader and nothing else, with a password made at every
// start and sent only as a SCRAM verifier, so it never reaches the server or its logs.

import { randomBytes } from "node:crypto";
import { RESERVED } from "../../shared/data/catalog.ts";
import { type PgConnection, quoteIdent } from "./client.ts";
import type { PgNames } from "./ddl.ts";
import { scramVerifier } from "./scram.ts";

/** A name as an operator would type it: bare when PostgreSQL reads it unchanged, quoted otherwise. */
export function sqlName(name: string): string {
  return /^[a-z_][a-z0-9_$]*$/.test(name) && !RESERVED.has(name) ? name : quoteIdent(name);
}

/** A string literal for Keelson's own SQL. */
const literal = (text: string): string => `'${text.replaceAll("'", "''")}'`;

const notOurs = (role: string) => `The PostgreSQL role ${role} already exists and isn't Keelson's. Set KEELSON_POSTGRES_ROLE_PREFIX to another name.`;

/** Makes or updates the reader and the query roles; returns each query role's new password, slot 1 first. */
export async function ensureRoles(c: PgConnection, o: { names: PgNames; connections: number; exportTimeoutMs: number }): Promise<string[]> {
  const { names } = o;
  const wanted = [names.reader, ...Array.from({ length: o.connections }, (_, k) => names.query(k + 1))];
  await c.simple("BEGIN");
  try {
    const me = await c.query("SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname = current_user");
    const superuser = me.rows[0]?.[0] === true;
    // Every role whose name starts with the prefix's query roles, to find those beyond N.
    const prefix = names.query(1).slice(0, -1);
    const existing = await c.query(
      `SELECT r.rolname,
              EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m
                      WHERE m.roleid = r.oid AND m.member = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = current_user)
                        AND m.admin_option) AS ours
       FROM pg_catalog.pg_roles r
       WHERE r.rolname = $1 OR pg_catalog.left(r.rolname, pg_catalog.length($2)) = $2`,
      [names.reader, prefix],
    );
    const ours = new Map<string, boolean>();
    for (const [name, mine] of existing.rows) ours.set(String(name), mine === true);
    for (const role of wanted) if (ours.has(role) && !ours.get(role)) throw new Error(notOurs(role));

    const statements: string[] = [];
    const made: string[] = [];
    if (!ours.has(names.reader)) {
      statements.push(`CREATE ROLE ${quoteIdent(names.reader)} NOLOGIN NOINHERIT`);
      made.push(names.reader);
    }
    const passwords: string[] = [];
    for (let i = 1; i <= o.connections; i++) {
      const role = quoteIdent(names.query(i));
      if (!ours.has(names.query(i))) {
        statements.push(`CREATE ROLE ${role} LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 2`);
        made.push(names.query(i));
      }
    }
    // A superuser that makes a role isn't recorded as holding it with ADMIN OPTION (only CREATEROLE roles are), so it is
    // recorded here: that record is how the next start tells Keelson's roles from anyone else's.
    if (superuser) for (const role of made) statements.push(`GRANT ${quoteIdent(role)} TO CURRENT_USER WITH ADMIN OPTION, INHERIT FALSE, SET FALSE`);
    for (let i = 1; i <= o.connections; i++) {
      const role = quoteIdent(names.query(i));
      const password = randomBytes(32).toString("base64url");
      passwords.push(password);
      statements.push(`GRANT ${quoteIdent(names.reader)} TO ${role} WITH INHERIT TRUE, SET FALSE`);
      // NOSUPERUSER, NOCREATEDB, NOREPLICATION and NOBYPASSRLS can't be repeated here: PostgreSQL 16 lets a role with only
      // CREATEROLE change none of them, even to off. They were set when the role was made, and checkRoles refuses a role
      // that has any of them.
      statements.push(`ALTER ROLE ${role} WITH LOGIN INHERIT NOCREATEROLE CONNECTION LIMIT 2 PASSWORD ${literal(scramVerifier(password))}`);
      statements.push(`ALTER ROLE ${role} SET default_transaction_read_only = on`);
      statements.push(`ALTER ROLE ${role} SET statement_timeout = ${literal(String(o.exportTimeoutMs))}`);
      statements.push(`ALTER ROLE ${role} SET idle_in_transaction_session_timeout = '60s'`);
      statements.push(`ALTER ROLE ${role} SET lock_timeout = '5s'`);
      statements.push(`ALTER ROLE ${role} SET search_path = keelson`);
      statements.push(`ALTER ROLE ${role} SET work_mem = '32MB'`);
      statements.push(`ALTER ROLE ${role} SET row_security = on`);
      statements.push(`ALTER ROLE ${role} SET log_parameter_max_length_on_error = 0`);
    }
    for (const [name, mine] of ours) {
      const rest = name.slice(prefix.length);
      if (!mine || !/^[1-9][0-9]*$/.test(rest) || Number(rest) <= o.connections) continue;
      statements.push(`ALTER ROLE ${quoteIdent(name)} WITH NOLOGIN PASSWORD NULL`);
    }
    for (const sql of statements) await c.query(sql);
    await c.simple("COMMIT");
    return passwords;
  } catch (e) {
    if (!c.broken) await c.simple("ROLLBACK").catch(() => {});
    throw e;
  }
}

/** The one-time administrator SQL, for these names. docs/postgres.md shows it for keelson_owner and keelson. */
export function operatorSql(o: { owner: string; database: string }): string {
  return [
    `CREATE ROLE ${sqlName(o.owner)} LOGIN CREATEROLE PASSWORD '<owner password>';   -- with password_encryption = 'scram-sha-256', the default since 14`,
    `CREATE DATABASE ${sqlName(o.database)} OWNER ${sqlName(o.owner)};`,
  ].join("\n");
}
