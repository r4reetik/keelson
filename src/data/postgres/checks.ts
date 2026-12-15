// What Keelson checks about its PostgreSQL database before and while it lets users query it:
// the owner and the server, each query connection, the roles' attributes and
// privileges, a generation's relations, and the self-test whose probes say whether the
// server was hardened. A problem stops the plane with a sentence for admins; a warning is
// shown beside it. The operator's hardening script (hardeningSql) is written here too, so the
// probes and the script that closes them sit side by side.

import type { TableDef } from "../../shared/data/types.ts";
import { type PgConnection, PgError, type PgResult } from "./client.ts";
import { PG_FORMATTED, type PgNames, SCOPE_FUNCTIONS, parseShape, policyText } from "./ddl.ts";
import { sqlName } from "./roles.ts";
import type { PgConfig } from "./url.ts";

export interface PgCheck {
  problems: string[];
  warnings: string[];
}

export const POOLER = "Keelson can't use PostgreSQL through a connection pooler. Point KEELSON_POSTGRES_URL at PostgreSQL itself.";
export const OWNER_SUPERUSER = "Keelson's PostgreSQL owner is a superuser. Give Keelson a role of its own with CREATEROLE.";
export const UNVERIFIED_TLS = "The connection to PostgreSQL is encrypted, but its certificate isn't checked. Use sslmode=verify-full.";
export const anotherKeelson = (database: string): string =>
  `Another Keelson is using the PostgreSQL database ${database}. Give each Keelson a database of its own.`;

const str = (v: unknown): string => (v === null || v === undefined ? "" : String(v));

/** On the control connection at start. */
export async function checkOwner(c: PgConnection, o: { names: PgNames; config: PgConfig }): Promise<PgCheck> {
  const problems: string[] = [];
  const warnings: string[] = [...c.warnings];
  const { names } = o;
  const r = await c.query(
    `SELECT pg_catalog.current_setting('server_version_num')::integer, pg_catalog.current_setting('server_version'),
            r.rolsuper, r.rolcreaterole, d.datdba = r.oid, pg_catalog.pg_backend_pid()
     FROM pg_catalog.pg_roles r, pg_catalog.pg_database d
     WHERE r.rolname = current_user AND d.datname = pg_catalog.current_database()`,
  );
  const [versionNum, version, superuser, createrole, owns, pid] = r.rows[0] ?? [];
  if (Number(versionNum) < 160000) problems.push(`Keelson needs PostgreSQL 16 or later; this server runs ${str(version).split(" ")[0]}.`);
  if ((!createrole && !superuser) || !owns) {
    const owner = sqlName(names.owner);
    const db = sqlName(names.database);
    problems.push(
      `Keelson's PostgreSQL role ${names.owner} needs CREATEROLE and must own the database ${names.database}. As an administrator, run: ALTER ROLE ${owner} CREATEROLE; ALTER DATABASE ${db} OWNER TO ${owner};`,
    );
  }
  if (superuser) warnings.push(OWNER_SUPERUSER);
  if (Number(pid) !== c.pid) problems.push(POOLER);
  const ext = await c.query("SELECT extname FROM pg_catalog.pg_extension WHERE extname <> 'plpgsql' ORDER BY extname");
  for (const [name] of ext.rows)
    problems.push(`The PostgreSQL database ${names.database} has the extension ${str(name)}. Give Keelson a database with no extensions.`);
  if (o.config.sslmode === "require") warnings.push(UNVERIFIED_TLS);
  return { problems, warnings };
}

/** onConnect of every query slot; throws a PgError with one of the sentences below. */
export async function checkQueryConnection(c: PgConnection, slot: number, o: { names: PgNames }): Promise<void> {
  const r = await c.query(
    `SELECT current_user, session_user, pg_catalog.pg_backend_pid(), pg_catalog.current_setting('row_security'),
            pg_catalog.current_setting('default_transaction_read_only'), pg_catalog.current_setting('search_path'),
            pg_catalog.current_setting('statement_timeout'), pg_catalog.current_setting('server_encoding')`,
  );
  const [current, session, pid, rowSecurity, readOnly, searchPath, timeout, encoding] = (r.rows[0] ?? []).map(str);
  const role = o.names.query(slot);
  const fail = (message: string) => new PgError(message, { code: "KEELSON_CONNECT" });
  if (Number(pid) !== c.pid) throw fail(POOLER);
  if (current !== role || session !== role) throw fail(`Keelson's query connection ${slot} signed in to PostgreSQL as ${session} instead of ${role}.`);
  if (rowSecurity !== "on") throw fail(`PostgreSQL's row_security is ${rowSecurity} for ${role}; Keelson needs it on.`);
  if (readOnly !== "on") throw fail(`PostgreSQL's default_transaction_read_only is ${readOnly} for ${role}; Keelson needs it on.`);
  if (searchPath !== "keelson") throw fail(`PostgreSQL's search_path is ${searchPath} for ${role}; Keelson needs keelson.`);
  if (timeout === "0") throw fail(`PostgreSQL's statement_timeout is 0 for ${role}; Keelson needs a time limit.`);
  if (encoding !== "UTF8") throw fail(`The PostgreSQL database ${o.names.database} uses the encoding ${encoding}; Keelson needs UTF8.`);
}

const KEELSON_SCHEMAS = "ARRAY['keelson', 'keelson_api', 'keelson_private', 'keelson_next', 'keelson_old']";

/** The settings the hardening script gives each query role, as pg_db_role_setting holds them. */
const queryRoleSettings = (tempMb: number): [string, string][] => [
  ["temp_file_limit", `${tempMb}MB`],
  ["log_min_error_statement", "panic"],
  ["log_statement", "none"],
  ["log_min_duration_statement", "-1"],
  ["log_parameter_max_length", "0"],
];
const OWNER_SETTINGS: [string, string][] = [
  ["log_min_error_statement", "panic"],
  ["log_statement", "none"],
  ["log_min_duration_statement", "-1"],
  ["log_parameter_max_length", "0"],
  ["log_parameter_max_length_on_error", "0"],
];

const missingSettings = (role: string, missing: string[]) =>
  `PostgreSQL's settings for ${role} are missing ${missing.join(", ")}. Run the hardening script again.`;

/** The roles, as the owner: attributes, memberships, ownership, privileges; missing hardening settings are warnings. */
export async function checkRoles(c: PgConnection, o: { names: PgNames; connections: number; tempMb: number }): Promise<PgCheck> {
  const problems: string[] = [];
  const warnings: string[] = [];
  const { names } = o;
  const queryRoles = Array.from({ length: o.connections }, (_, k) => names.query(k + 1));
  const roles = [names.reader, ...queryRoles];
  const attrs = await c.query(
    `SELECT rolname, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolreplication, rolcanlogin
     FROM pg_catalog.pg_roles WHERE rolname = ANY ($1::text[])`,
    [`{${roles.map((r) => `"${r}"`).join(",")}}`],
  );
  const found = new Map(attrs.rows.map((row) => [str(row[0]), row]));
  for (const role of roles) {
    const row = found.get(role);
    if (!row) {
      problems.push(`The PostgreSQL role ${role} is missing. Restart Keelson to make it again.`);
      continue;
    }
    const [, sup, bypass, createrole, createdb, replication, login] = row;
    const extra = [sup && "SUPERUSER", bypass && "BYPASSRLS", createrole && "CREATEROLE", createdb && "CREATEDB", replication && "REPLICATION"].filter(Boolean);
    if (role === names.reader && login) extra.push("LOGIN");
    if (extra.length) problems.push(`The PostgreSQL role ${role} has ${extra.join(", ")}, which Keelson's roles must not have.`);
  }
  for (const role of roles) {
    if (!found.has(role)) continue;
    const isQuery = role !== names.reader;
    const checks = await c.query(
      `WITH me AS (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = $1)
       SELECT
         (SELECT pg_catalog.array_agg(r.rolname || ':' || m.inherit_option || ':' || m.set_option ORDER BY r.rolname)
            FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid = m.roleid WHERE m.member = (SELECT oid FROM me)),
         (SELECT pg_catalog.array_agg(r.rolname ORDER BY r.rolname) FROM pg_catalog.pg_roles r
            WHERE r.rolname LIKE 'pg\\_%' AND pg_catalog.pg_has_role($1, r.oid, 'USAGE')),
         (SELECT count(*) FROM pg_catalog.pg_shdepend d
            WHERE d.refclassid = 'pg_catalog.pg_authid'::pg_catalog.regclass AND d.refobjid = (SELECT oid FROM me) AND d.deptype = 'o'),
         pg_catalog.has_database_privilege($1, pg_catalog.current_database(), 'CREATE'),
         pg_catalog.has_database_privilege($1, pg_catalog.current_database(), 'TEMPORARY'),
         (SELECT pg_catalog.array_agg(n.nspname ORDER BY n.nspname) FROM pg_catalog.pg_namespace n
            WHERE pg_catalog.has_schema_privilege($1, n.oid, 'CREATE')),
         (SELECT pg_catalog.array_agg(n.nspname || '.' || c.relname ORDER BY 1) FROM pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = ANY (${KEELSON_SCHEMAS})
              AND (pg_catalog.has_table_privilege($1, c.oid, 'INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
                   OR (c.relkind IN ('r', 'v', 'm', 'p', 'f') AND pg_catalog.has_any_column_privilege($1, c.oid, 'INSERT, UPDATE, REFERENCES')))),
         (SELECT pg_catalog.array_agg(p.oid::pg_catalog.regprocedure::text ORDER BY 1) FROM pg_catalog.pg_proc p
            JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
            WHERE pg_catalog.has_function_privilege($1, p.oid, 'EXECUTE')
              AND (n.nspname NOT IN ('pg_catalog', 'information_schema', 'keelson', 'keelson_api', 'keelson_next', 'keelson_old', 'keelson_private')
                   OR (n.nspname = 'keelson_private' AND p.proname NOT IN (${SCOPE_FUNCTIONS.map((f) => `'${f}'`).join(", ")}))))`,
      [role],
    );
    const [members, pgRoles, owned, dbCreate, dbTemp, schemaCreate, relations, functions] = checks.rows[0] ?? [];
    const list = (v: unknown): string[] => (v === null || v === undefined ? [] : (JSON.parse(String(v)) as string[]));
    if (isQuery) {
      const memberships = list(members);
      const expected = `${names.reader}:true:false`;
      if (memberships.length !== 1 || memberships[0] !== expected) {
        problems.push(`The PostgreSQL role ${role} must be a member of ${names.reader} alone, with INHERIT TRUE and SET FALSE.`);
      }
    } else if (list(members).length) problems.push(`The PostgreSQL role ${role} must not be a member of any role.`);
    const inherited = list(pgRoles);
    if (inherited.length) problems.push(`The PostgreSQL role ${role} has the privileges of ${inherited.join(", ")}.`);
    if (Number(owned) > 0) problems.push(`The PostgreSQL role ${role} owns objects; Keelson's query roles must own nothing.`);
    if (dbCreate === true || dbTemp === true) problems.push(`The PostgreSQL role ${role} can create objects or temporary tables in ${names.database}.`);
    const schemas = list(schemaCreate);
    if (schemas.length) problems.push(`The PostgreSQL role ${role} can create objects in the schema ${schemas.join(", ")}.`);
    const rels = list(relations);
    if (rels.length) problems.push(`The PostgreSQL role ${role} can do more than read ${rels.slice(0, 5).join(", ")}.`);
    const fns = list(functions);
    if (fns.length) problems.push(`The PostgreSQL role ${role} can run functions Keelson doesn't offer: ${fns.slice(0, 5).join(", ")}.`);
  }
  // The settings hardeningSql sets: only a superuser can set them, so their absence is a warning.
  const settings = await c.query(
    `SELECT r.rolname, s.setdatabase = 0, s.setconfig FROM pg_catalog.pg_db_role_setting s JOIN pg_catalog.pg_roles r ON r.oid = s.setrole
     WHERE (r.rolname = ANY ($1::text[]) AND s.setdatabase = 0)
        OR (r.rolname = current_user AND s.setdatabase = (SELECT oid FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database()))`,
    [`{${queryRoles.map((r) => `"${r}"`).join(",")}}`],
  );
  const configOf = new Map<string, Set<string>>();
  for (const [name, , config] of settings.rows) {
    const set = configOf.get(str(name)) ?? new Set<string>();
    for (const item of config === null ? [] : (JSON.parse(String(config)) as string[])) set.add(item);
    configOf.set(str(name), set);
  }
  const missingFrom = (role: string, wanted: [string, string][]) => {
    const have = configOf.get(role) ?? new Set<string>();
    return wanted.filter(([k, v]) => !have.has(`${k}=${v}`)).map(([k]) => k);
  };
  for (const role of queryRoles) {
    const missing = missingFrom(role, queryRoleSettings(o.tempMb));
    if (missing.length) warnings.push(missingSettings(role, missing));
  }
  const ownerMissing = missingFrom(names.owner, OWNER_SETTINGS);
  if (ownerMissing.length) warnings.push(missingSettings(names.owner, ownerMissing));
  return { problems, warnings };
}

const rowsOf = (r: PgResult): string[][] => r.rows.map((row) => row.map(str));

/** A generation's relations, as the owner: by the writer before a swap, by the engine after. */
export async function checkRelations(
  c: PgConnection,
  o: { names: PgNames; schema: "keelson" | "keelson_next"; tables: readonly { def: TableDef; shape: string }[]; unlogged: boolean },
): Promise<PgCheck> {
  const problems: string[] = [];
  const warnings: string[] = [];
  const { names, schema } = o;
  // pg_get_expr qualifies a name only when the search path doesn't find it; with only pg_catalog on it, the policy's
  // functions print as keelson_private.…, which policyText expects.
  await c.simple("BEGIN READ ONLY; SET LOCAL search_path = pg_catalog, pg_temp");
  try {
    const rels = rowsOf(
      await c.query(
        `SELECT c.oid, c.relname, c.relkind, c.relpersistence, c.relrowsecurity, c.relforcerowsecurity,
                coalesce(pg_catalog.array_to_string(c.reloptions, ','), ''),
                CASE WHEN c.relkind = 'i' THEN (SELECT t.relname FROM pg_index x JOIN pg_class t ON t.oid = x.indrelid WHERE x.indexrelid = c.oid) END,
                CASE WHEN c.relkind = 'r' THEN has_table_privilege($2, c.oid, 'SELECT') END
         FROM pg_class c WHERE c.relnamespace = (SELECT oid FROM pg_namespace WHERE nspname = $1)`,
        [schema, names.reader],
      ),
    );
    const byName = new Map(rels.filter((r) => r[2] === "r").map((r) => [r[1], r]));
    const catalog = new Map(o.tables.map((t) => [t.def.name, t]));
    for (const r of rels) {
      const [, relname, kind, , , , options, indexOf] = r;
      if (kind === "r" && catalog.has(relname)) continue;
      if (kind === "i" && indexOf && catalog.has(indexOf)) continue;
      // An alias view (TableDef.renamedFrom): a table's old name, read with the reader's own policies and grants.
      if (kind === "v" && options.split(",").includes("security_invoker=true")) continue;
      problems.push(`The PostgreSQL schema ${schema} holds ${relname}, which isn't one of Keelson's tables.`);
    }
    const columns = rowsOf(
      await c.query(
        `SELECT c.relname, a.attname, format_type(a.atttypid, a.atttypmod), has_column_privilege($2, c.oid, a.attnum, 'SELECT'),
                coalesce((SELECT l.collname FROM pg_collation l WHERE l.oid = a.attcollation), '')
         FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid
         WHERE c.relnamespace = (SELECT oid FROM pg_namespace WHERE nspname = $1) AND c.relkind = 'r' AND a.attnum > 0 AND NOT a.attisdropped
         ORDER BY c.relname, a.attnum`,
        [schema, names.reader],
      ),
    );
    const columnsOf = new Map<string, Map<string, { type: string; readable: boolean; collation: string }>>();
    for (const [rel, att, type, readable, collation] of columns) {
      const m = columnsOf.get(rel) ?? new Map<string, { type: string; readable: boolean; collation: string }>();
      m.set(att, { type, readable: readable === "true", collation });
      columnsOf.set(rel, m);
    }
    const policies = rowsOf(
      await c.query(
        `SELECT c.relname, p.polname, p.polpermissive, p.polcmd, p.polroles::regrole[]::text[]::text, pg_get_expr(p.polqual, p.polrelid)
         FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid
         WHERE c.relnamespace = (SELECT oid FROM pg_namespace WHERE nspname = $1)`,
        [schema],
      ),
    );
    const policiesOf = new Map<string, string[][]>();
    for (const p of policies) policiesOf.set(p[0], [...(policiesOf.get(p[0]) ?? []), p]);
    for (const { def, shape } of o.tables) {
      const rel = byName.get(def.name);
      if (!rel) {
        problems.push(`The table ${schema}.${def.name} is missing from PostgreSQL.`);
        continue;
      }
      const [, , , persistence, rls, force, , , tableSelect] = rel;
      if ((persistence === "u") !== o.unlogged)
        problems.push(`The table ${schema}.${def.name} is ${persistence === "u" ? "unlogged" : "logged"}, which the setting doesn't say.`);
      const want = parseShape(shape).columns;
      const have = columnsOf.get(def.name) ?? new Map();
      for (const col of want) {
        const got = have.get(col.name);
        if (!got) problems.push(`The table ${schema}.${def.name} is missing the column ${col.name}.`);
        else {
          if (got.type !== PG_FORMATTED[col.type]) problems.push(`The column ${schema}.${def.name}.${col.name} is ${got.type}, not ${PG_FORMATTED[col.type]}.`);
          if (!got.readable) problems.push(`Keelson's reader can't read the column ${schema}.${def.name}.${col.name}.`);
          // The writer's key ranges and SQLite's order are byte order; any other collation would cut them elsewhere.
          if (col.type === "text" && got.collation !== "C")
            problems.push(`The column ${schema}.${def.name}.${col.name} sorts by the collation ${got.collation}, not C.`);
        }
      }
      for (const name of have.keys())
        if (!want.some((col) => col.name === name)) problems.push(`The table ${schema}.${def.name} has a column ${name} Keelson didn't make.`);
      if (tableSelect === "true") problems.push(`Keelson's reader can read the whole table ${schema}.${def.name}; it must have column grants only.`);
      const expected = policyText(def);
      const own = policiesOf.get(def.name) ?? [];
      if (expected === null) {
        if (rls === "true" || own.length) problems.push(`The table ${schema}.${def.name} is the same for every entity but has row-level security.`);
        continue;
      }
      if (rls !== "true" || force === "true") problems.push(`The table ${schema}.${def.name} must have row-level security on, and not forced.`);
      const [p] = own;
      const ok = own.length === 1 && p[1] === "in_scope" && p[2] === "true" && p[3] === "r" && p[4] === `{${names.reader}}` && p[5] === expected;
      if (!ok) problems.push(`The table ${schema}.${def.name} must have exactly one policy, in_scope, as Keelson makes it.`);
    }
    const sequences = rowsOf(
      await c.query(
        `SELECT n.nspname || '.' || c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE c.relkind = 'S' AND n.nspname = ANY (${KEELSON_SCHEMAS})`,
      ),
    );
    for (const [name] of sequences) problems.push(`PostgreSQL holds the sequence ${name} in Keelson's schemas, which would count every entity's rows.`);
    const usage = rowsOf(
      await c.query(
        `SELECT nspname FROM pg_namespace WHERE nspname IN ('keelson_private', 'keelson_next', 'keelson_old')
           AND has_schema_privilege($1, oid, 'USAGE')`,
        [names.reader],
      ),
    );
    for (const [name] of usage) problems.push(`Keelson's reader can use the schema ${name}, which must stay closed to it.`);
    await c.simple("COMMIT");
  } catch (e) {
    if (!c.broken) await c.simple("ROLLBACK").catch(() => {});
    throw e;
  }
  return { problems, warnings };
}

/** The self-test's probes. A probe that answers a row is a leak; an error means it was refused. */
export const PROBES: readonly string[] = [
  "SELECT reltuples FROM pg_catalog.pg_class WHERE relname = 'findings'",
  "SELECT n_live_tup FROM pg_catalog.pg_stat_user_tables LIMIT 1",
  "SELECT pg_catalog.pg_stat_get_live_tuples('keelson.findings'::regclass)",
  "SELECT pg_catalog.pg_relation_size('keelson.findings')",
  "SELECT pg_catalog.pg_database_size(current_database())",
  "SELECT tup_inserted FROM pg_catalog.pg_stat_database WHERE datname = current_database()",
  "SELECT pg_catalog.pg_current_wal_lsn()",
  "SELECT count(*) FROM pg_catalog.pg_stat_activity",
  "SELECT pg_catalog.pg_cancel_backend(1)",
  "SELECT pg_catalog.pg_advisory_lock(1)",
  "SELECT pg_catalog.set_config('work_mem', '4GB', true)",
  "SELECT pg_catalog.txid_current_snapshot()",
  // age() of a transaction ID is measured from the next one, the same counter of every entity's writes.
  "SELECT pg_catalog.age(datfrozenxid) FROM pg_catalog.pg_database WHERE datname = current_database()",
  // The same counter, read straight from the database's row and from the control file.
  "SELECT datfrozenxid FROM pg_catalog.pg_database WHERE datname = current_database()",
  "SELECT next_xid FROM pg_catalog.pg_control_checkpoint()",
  // Which sessions wait on whose locks: it asks pg_blocking_pids() itself, so revoking that one doesn't close it.
  "SELECT pg_catalog.pg_isolation_test_session_is_blocked(1, '{}')",
];

/** Codes that mean the probe ran and waited, which only a call the role may make can do. */
const RAN = new Set(["57014", "55P03", "KEELSON_TIMEOUT"]);

/** The probes, on a query connection that is closed afterwards. */
export async function selfTest(c: PgConnection): Promise<{ hardened: boolean; leaks: string[] }> {
  // Before the first generation there is no keelson.findings: the probes that name it ask about a catalog table instead,
  // which answers the same way whether the server is hardened or not.
  const leaks: string[] = [];
  try {
    const exists = (await c.query("SELECT pg_catalog.to_regclass('keelson.findings') IS NOT NULL")).rows[0]?.[0] === true;
    // A probe that waits (another session's advisory lock) is stopped by the server, which leaves the connection usable.
    await c.simple("SET statement_timeout = '5s'");
    for (const probe of PROBES) {
      const sql = exists ? probe : probe.replace("relname = 'findings'", "relname = 'pg_class'").replaceAll("'keelson.findings'", "'pg_catalog.pg_class'");
      try {
        const r = await c.query(sql, [], { timeoutMs: 30_000 });
        if (r.rows.length) leaks.push(probe);
      } catch (e) {
        if (!(e instanceof PgError)) throw e;
        if (RAN.has(e.code)) leaks.push(probe);
        else if (!e.fromServer) throw e;
      }
    }
    if (exists) {
      try {
        await c.query("SELECT count(*) FROM keelson.findings");
      } catch (e) {
        throw new Error(`Keelson's query role can't read keelson.findings: ${e instanceof Error ? e.message : String(e)}`);
      }
    }
  } finally {
    // A probe may have taken a lock or changed a setting.
    await c.close();
  }
  return { hardened: leaks.length === 0, leaks };
}

/** The operator's hardening script, run once by an administrator (docs/postgres.md), for this instance's names, connections and temporary-space limit. */
export function hardeningSql(o: { names: PgNames; connections: number; tempMb: number }): string {
  const owner = sqlName(o.names.owner);
  const db = sqlName(o.names.database);
  const lines = [
    `-- Keelson: keep other entities' sizes, activity and SQL away from its query roles. Run in the database ${o.names.database}.`,
    "REVOKE SELECT ON pg_catalog.pg_class FROM PUBLIC;",
    "GRANT SELECT (oid, relname, relnamespace, reltype, relowner, relkind, relnatts, relacl, relrowsecurity, relforcerowsecurity,",
    "  relhasindex, relispartition, relpersistence, reloptions) ON pg_catalog.pg_class TO PUBLIC;",
    "DO $$ DECLARE c text; BEGIN",
    "  SELECT string_agg(quote_ident(a.attname), ', ' ORDER BY a.attnum) INTO c FROM pg_catalog.pg_attribute a",
    "   WHERE a.attrelid = 'pg_catalog.pg_database'::regclass AND a.attnum > 0 AND NOT a.attisdropped",
    "     AND a.attname NOT IN ('datfrozenxid', 'datminmxid');",
    "  REVOKE SELECT ON pg_catalog.pg_database FROM PUBLIC;",
    "  EXECUTE format('GRANT SELECT (%s) ON pg_catalog.pg_database TO PUBLIC', c);",
    "END $$;",
    "DO $$ DECLARE v regclass; f regprocedure; BEGIN",
    "  FOR v IN SELECT c.oid::regclass FROM pg_catalog.pg_class c",
    "           WHERE c.relnamespace = 'pg_catalog'::regnamespace AND c.relkind = 'v'",
    "             AND (c.relname LIKE 'pg\\_stat%' OR c.relname = 'pg_locks') LOOP",
    "    EXECUTE format('REVOKE SELECT ON %s FROM PUBLIC', v);",
    "  END LOOP;",
    "  FOR f IN SELECT p.oid::regprocedure FROM pg_catalog.pg_proc p",
    "           WHERE p.pronamespace = 'pg_catalog'::regnamespace AND (",
    "             p.proname LIKE 'pg\\_stat\\_get\\_%' OR p.proname LIKE 'pg\\_advisory%' OR p.proname LIKE 'pg\\_try\\_advisory%'",
    "             OR p.proname LIKE 'txid\\_%' OR p.proname LIKE 'pg\\_current\\_%' OR p.proname LIKE 'pg\\_snapshot\\_%'",
    "             OR p.proname LIKE 'pg\\_xact\\_%' OR p.proname LIKE 'pg\\_sleep%' OR p.proname LIKE 'pg\\_control\\_%'",
    "             OR p.proname IN ('pg_relation_size', 'pg_total_relation_size', 'pg_table_size', 'pg_indexes_size',",
    "               'pg_database_size', 'pg_tablespace_size', 'pg_cancel_backend', 'pg_terminate_backend', 'set_config',",
    "               'pg_lock_status', 'pg_blocking_pids', 'pg_safe_snapshot_blocking_pids', 'pg_last_committed_xact',",
    "               'pg_visible_in_snapshot', 'pg_isolation_test_session_is_blocked')",
    "             OR p.oid = ANY (ARRAY['pg_catalog.age(xid)', 'pg_catalog.mxid_age(xid)']::regprocedure[])) LOOP",
    "    EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', f);",
    "  END LOOP;",
    "END $$;",
    "-- What Keelson's owner uses, given back (the revokes took it from the owner too):",
    `GRANT EXECUTE ON FUNCTION pg_catalog.set_config(text, text, boolean) TO ${owner};`,
    `GRANT SELECT ON pg_catalog.pg_stat_activity TO ${owner};`,
    "DO $$ DECLARE f regprocedure; BEGIN",
    "  FOR f IN SELECT p.oid::regprocedure FROM pg_catalog.pg_proc p WHERE p.pronamespace = 'pg_catalog'::regnamespace",
    "           AND (p.proname LIKE 'pg\\_advisory%' OR p.proname LIKE 'pg\\_try\\_advisory%'",
    "                OR p.proname IN ('pg_relation_size', 'pg_total_relation_size', 'pg_table_size', 'pg_indexes_size', 'pg_database_size')) LOOP",
    `    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO ${owner.replaceAll("'", "''")}', f);`,
    "  END LOOP;",
    "END $$;",
    "-- Keep user SQL, parameters and tokens out of the server's log, and bound each query's temporary files:",
    `ALTER ROLE ${owner} IN DATABASE ${db} SET log_min_error_statement = 'panic';`,
    `ALTER ROLE ${owner} IN DATABASE ${db} SET log_statement = 'none';`,
    `ALTER ROLE ${owner} IN DATABASE ${db} SET log_min_duration_statement = -1;`,
    `ALTER ROLE ${owner} IN DATABASE ${db} SET log_parameter_max_length = 0;`,
    `ALTER ROLE ${owner} IN DATABASE ${db} SET log_parameter_max_length_on_error = 0;`,
  ];
  for (let i = 1; i <= o.connections; i++) {
    const role = sqlName(o.names.query(i));
    lines.push(
      `ALTER ROLE ${role} SET temp_file_limit = '${o.tempMb}MB';`,
      `ALTER ROLE ${role} SET log_min_error_statement = 'panic';`,
      `ALTER ROLE ${role} SET log_statement = 'none';`,
      `ALTER ROLE ${role} SET log_min_duration_statement = -1;`,
      `ALTER ROLE ${role} SET log_parameter_max_length = 0;`,
    );
  }
  return `${lines.join("\n")}\n`;
}
