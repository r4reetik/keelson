// The identifier deny-list: defence in depth on PostgreSQL for what row-level
// security, column grants, the cursor and the hardening don't cover on a server that
// isn't hardened: statistics and sizes, other sessions' activity, session state that
// outlives a transaction, functions that run SQL text Keelson never sees, object IDs, and
// calls that only exhaust the server. It reads tokenize()'s output, so a name is found
// however it is spaced, quoted or commented.
//
// Object IDs come from one counter for the whole server, which every value stored out of
// line (TOAST) also takes from. The writer makes its tables, fills them, then indexes them,
// so the IDs of its own objects count every entity's large values, and two readings a build
// apart count every write between. So nothing that reads an object's ID, or tells whether
// an object of a given ID exists, is offered: the oid and reg* types and their arrays, aclitem
// (whose input turns a role's name into its ID), every catalog that holds IDs, every function
// that takes one and looks it up, and the functions that take a type's name as text. The lists
// come from the catalogs of PostgreSQL 16, 18 and 19 (their relations with oid or reg* columns, information_schema's
// views that write an ID into a text column, and the functions PUBLIC may run that take or return an oid, a reg*
// type, an array of either or an aclitem); a new major version can add one, as 17 added pg_basetype() and 19 the
// oid8 type.
// test/postgres-backend.test.ts asks a real server for them again and fails on one that isn't refused, and CI
// runs it on the oldest and the newest version Keelson supports.

import type { Token } from "../../shared/data/sql-text.ts";

/** The types that hold an object ID, each the start of its name (regproc covers regprocedure, regoper regoperator). */
const ID_TYPES: readonly string[] = [
  "regclass",
  "regtype",
  "regproc",
  "regoper",
  "regnamespace",
  "regrole",
  "regcollation",
  "regconfig",
  "regdictionary",
  "oidvector",
];

/** Any word or quoted name starting with one of these is refused. */
export const DENIED_PREFIXES: readonly string[] = [
  "pg_stat",
  "pg_ls_",
  "pg_read_",
  "pg_file",
  "pg_advisory",
  "pg_try_advisory",
  "pg_cancel",
  "pg_terminate",
  "pg_sleep",
  "pg_reload",
  "pg_rotate",
  "pg_promote",
  "pg_create",
  "pg_drop",
  "pg_replication",
  "pg_logical",
  "pg_backup",
  "pg_start",
  "pg_stop",
  "pg_switch",
  "pg_wal",
  "pg_notify",
  "pg_listening",
  "pg_import",
  "pg_export",
  "pg_get_",
  "pg_current_",
  "pg_snapshot_",
  "pg_xact_",
  // The control file: the next transaction ID and the WAL positions, which count every entity's writes.
  "pg_control",
  // Object IDs, read straight or by casting a name: the types, their arrays (_regclass and the rest, which cast to
  // oid[]), their input and output functions, and to_reg…().
  ...ID_TYPES,
  ...ID_TYPES.map((t) => `_${t}`),
  "to_reg",
  // aclitem's input turns a role's name into its ID, and its hash (hash_aclitem(), or hash_array() and hash_record() of
  // one) is grantee + grantor + privileges summed. Nothing gives an aclitem but its input, a catalog or a refused function.
  "aclitem",
  "_aclitem",
  "hash_aclitem",
  // pg_input_is_valid() and pg_input_error_info() take a type's name as text, which the deny-list never reads: an
  // existence test by name for any reg… type (whether keelson_next.findings exists, so a build is running).
  "pg_input_",
  // Other sessions' locks: pg_isolation_test_session_is_blocked() asks pg_blocking_pids() on the caller's behalf.
  "pg_isolation",
  // Catalogs that hold object IDs, information_schema's own helpers, and functions that return an ID or tell
  // whether one exists (pg_typeof, pg_relation_filenode, pg_partition_tree, pg_index_has_property…).
  "_pg_",
  "pg_aggregate",
  "pg_am",
  "pg_attr",
  "pg_auth",
  "pg_cast",
  "pg_collation",
  "pg_column_is",
  "pg_column_toast",
  "pg_constraint",
  "pg_conversion",
  "pg_database",
  "pg_db_role",
  "pg_default_acl",
  "pg_depend",
  "pg_describe",
  "pg_description",
  "pg_enum",
  "pg_event_trigger",
  "pg_extension",
  "pg_filenode",
  "pg_foreign",
  "pg_group",
  "pg_has_role",
  "pg_identify",
  "pg_index",
  "pg_inherits",
  "pg_init_privs",
  "pg_is_other_temp",
  "pg_language",
  "pg_largeobject",
  "pg_my_temp",
  "pg_namespace",
  "pg_nextoid",
  "pg_opclass",
  "pg_operator",
  "pg_opfamily",
  "pg_parameter_acl",
  "pg_partition",
  "pg_polic",
  "pg_prepared_",
  "pg_proc",
  "pg_publication",
  "pg_range",
  "pg_relation",
  "pg_rewrite",
  "pg_seclabel",
  "pg_sequence",
  "pg_shdepend",
  "pg_shdescription",
  "pg_shseclabel",
  "pg_subscription",
  "pg_tablespace",
  "pg_transform",
  "pg_trigger",
  "pg_ts_",
  "pg_type",
  "pg_user",
  "binary_upgrade",
];

/** Any word or quoted name ending with one of these: has_table_privilege(), pg_table_is_visible(), fmgr_sql_validator()
 *  and the rest of each, which tell whether an object of a given ID exists. */
export const DENIED_SUFFIXES: readonly string[] = ["_privilege", "_is_visible", "_validator"];

/** These words, wherever they are. */
export const DENIED_NAMES: ReadonlySet<string> = new Set([
  "pg_class",
  "pg_locks",
  "pg_settings",
  "pg_hba_file_rules",
  "pg_ident_file_mappings",
  "pg_file_settings",
  "pg_config",
  "pg_shadow",
  "pg_authid",
  "pg_roles",
  "pg_user",
  "pg_user_mappings",
  "pg_largeobject",
  "pg_prepared_xacts",
  "pg_prepared_statements",
  "pg_cursors",
  "pg_relation_size",
  "pg_total_relation_size",
  "pg_table_size",
  "pg_indexes_size",
  "pg_database_size",
  "pg_tablespace_size",
  "pg_lock_status",
  "pg_blocking_pids",
  "pg_safe_snapshot_blocking_pids",
  "pg_last_committed_xact",
  "pg_visible_in_snapshot",
  // Transaction IDs and their age, which count every entity's writes.
  "mxid_age",
  "xid",
  "xid8",
  "_xid",
  "_xid8",
  "datfrozenxid",
  "datminmxid",
  "relfrozenxid",
  "relminmxid",
  // A catalog row's transaction IDs: the writer's builds and swaps change those rows, so they count its transactions.
  "xmin",
  "xmax",
  // A row's physical position, which ctid would give and column grants keep out: a sample with REPEATABLE picks blocks
  // (or block and offset) by a hash of the position and the seed, so which seeds return one of the entity's own rows
  // tells its block, and that counts every entity's rows written before it. Row-level security filters after the
  // sample, and revoking the sampling methods doesn't stop it, so only refusing the word closes it. SQLite has none.
  "tablesample",
  // Object IDs: the type and its array, and functions that look one up and answer differently when it exists.
  "oid",
  "_oid",
  // The eight-byte object ID and its array (PostgreSQL 19 and later). No catalog holds one yet, but it is an ID type.
  "oid8",
  "_oid8",
  "tableoid",
  "format_type",
  // A domain's base type, looked up by the type's ID (PostgreSQL 17 and later).
  "pg_basetype",
  "obj_description",
  "col_description",
  "shobj_description",
  "row_security_active",
  "satisfies_hash_partition",
  "amvalidate",
  "acldefault",
  "aclexplode",
  "makeaclitem",
  // Take an aclitem, which an untyped string becomes without the type's name: its roles are looked up by name.
  "aclcontains",
  "aclinsert",
  "aclremove",
  "currval",
  "nextval",
  "setval",
  "lastval",
  "gin_clean_pending_list",
  "btequalimage",
  "btvarstrequalimage",
  "array_in",
  "record_in",
  "domain_in",
  "enum_in",
  "range_in",
  "multirange_in",
  "anyrange_in",
  "anymultirange_in",
  "anycompatiblerange_in",
  "anycompatiblemultirange_in",
  "set_config",
  "current_setting",
  "repeat",
  "lpad",
  "rpad",
  "keelson_api",
  "keelson_private",
  "keelson_next",
  "keelson_old",
]);

/** information_schema's views that write an object's ID into a text column, refused only when qualified by
 *  information_schema (Keelson's query roles have only keelson on their search path, so that is the one way to them),
 *  so a column or alias of the same name still works. A function's specific_name (routines, parameters, the routine
 *  privileges and usages, element_types' and data_type_privileges' object_name) is <name>_<oid>, and the writer
 *  makes its helpers again on every full build. A NOT NULL constraint's name in table_constraints and
 *  check_constraints is <schema oid>_<table oid>_<column>_not_null, for tables the role owns or may change.
 *  The rest of information_schema (tables, columns, views…) says nothing of an ID and stays open. */
export const DENIED_INFORMATION_SCHEMA: ReadonlySet<string> = new Set([
  "check_constraint_routine_usage",
  "check_constraints",
  "data_type_privileges",
  "element_types",
  "parameters",
  "role_routine_grants",
  "routine_column_usage",
  "routine_privileges",
  "routine_routine_usage",
  "routine_sequence_usage",
  "routine_table_usage",
  "routines",
  "table_constraints",
  "transforms",
  "view_routine_usage",
]);

/** Calls starting with one of these: a name followed by "(", or after "." (attribute notation, where (x).ts_stat is
 *  ts_stat(x)); a column alias such as lo_count still works. */
export const DENIED_CALL_PREFIXES: readonly string[] = [
  "dblink",
  "lo_",
  "query_to_",
  "table_to_",
  "schema_to_",
  "database_to_",
  "cursor_to_",
  "xml",
  "xpath",
  "ts_stat",
  "ts_rewrite",
  "txid_",
  "brin_",
  // Like repeat and lpad, a value of up to 1 GB from a few characters: format('%1000000000s', 'x'), array_fill('x', ARRAY[…]).
  "format",
  "array_fill",
];

/** A quoted name's own text: the quotes taken off and a doubled quote made single. */
function unquote(text: string): string {
  const open = text[0];
  if (open === "[") return text.slice(1, text.endsWith("]") ? -1 : undefined);
  const inner = text.length >= 2 && text.endsWith(open) ? text.slice(1, -1) : text.slice(1);
  return inner.replaceAll(open + open, open);
}

const ignorable = (t: Token): boolean => t.kind === "space" || t.kind === "comment";

/** A word's or quoted name's own text, lower case; null for any other token. */
const nameOf = (t: Token | undefined): string | null =>
  t && (t.kind === "word" || t.kind === "quoted") ? (t.kind === "quoted" ? unquote(t.text) : t.text).toLowerCase() : null;

/** Whether the name at i is written as information_schema.<name>, with any spaces or comments around the dot. */
function inInformationSchema(tokens: readonly Token[], i: number): boolean {
  let k = i - 1;
  while (k >= 0 && ignorable(tokens[k])) k--;
  if (!(tokens[k]?.kind === "op" && tokens[k].text === ".")) return false;
  k--;
  while (k >= 0 && ignorable(tokens[k])) k--;
  return nameOf(tokens[k]) === "information_schema";
}

/** The first refused name and its token's start, or null. */
export function deniedIdentifier(tokens: readonly Token[]): { name: string; position: number } | null {
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    // U& directly before a string or a quoted name spells any name another way.
    if (t.kind === "word" && (t.text === "U" || t.text === "u")) {
      const amp = tokens[i + 1];
      const quoted = tokens[i + 2];
      if (
        amp?.kind === "op" &&
        amp.text === "&" &&
        amp.start === t.end &&
        quoted &&
        (quoted.kind === "string" || quoted.kind === "quoted") &&
        quoted.start === amp.end
      ) {
        return { name: "U&", position: t.start };
      }
    }
    if (t.kind !== "word" && t.kind !== "quoted") continue;
    const name = nameOf(t) as string;
    if (DENIED_INFORMATION_SCHEMA.has(name) && inInformationSchema(tokens, i)) return { name, position: t.start };
    if (DENIED_NAMES.has(name) || DENIED_PREFIXES.some((p) => name.startsWith(p)) || DENIED_SUFFIXES.some((x) => name.endsWith(x))) {
      return { name, position: t.start };
    }
    if (DENIED_CALL_PREFIXES.some((p) => name.startsWith(p))) {
      let j = i + 1;
      while (j < tokens.length && ignorable(tokens[j])) j++;
      if (tokens[j]?.kind === "op" && tokens[j].text === "(") return { name, position: t.start };
      let k = i - 1;
      while (k >= 0 && ignorable(tokens[k])) k--;
      if (tokens[k]?.kind === "op" && tokens[k].text === ".") return { name, position: t.start };
    }
  }
  return null;
}
