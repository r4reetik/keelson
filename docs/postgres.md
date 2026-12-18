# PostgreSQL for the SQL data

The **SQL** and **Dashboards** pages read a copy of Keelson's data: findings, triage, inventory, dependencies,
images and DNS, kept up to date as scans finish ([data.md](data.md) lists every table). By default that copy is a
SQLite file in Keelson's data folder, and there is nothing to set up. This page is for operators who want the copy
in a PostgreSQL they run instead.

Only the copy moves. Keelson's own database (`keelson.db`), its stored credentials and its scanners' files stay in
the data folder, and no credential is ever copied to PostgreSQL. The copy is Keelson's to remake: it can be dropped
and built again from `keelson.db` at any time, and nothing is ever written back from it.

Keelson connects to PostgreSQL directly from the machine it runs on. These connections don't go through the
**Networks** page: the database is part of your own infrastructure, like the data folder.

## When to choose PostgreSQL

Choose it when:

- **An instance has more than 500 entities.** The SQLite store can't query a view of more than 500 entities at once,
  and Settings recommends PostgreSQL beyond that.
- **You already run PostgreSQL** and would rather size, monitor and back up the SQL data with the rest of your
  databases. Queries then run on the database server, not in processes beside Keelson.

Keep the built-in SQLite store when:

- **People are limited to some entities and PostgreSQL is a managed service** (Amazon RDS and Aurora, Google Cloud
  SQL, Azure Database for PostgreSQL). Keelson only lets people limited to some entities use SQL on a PostgreSQL
  that has been hardened (below), and hardening needs a true superuser, which managed services don't give. Those
  people would lose SQL and dashboards; on SQLite they keep them.
- **The instance is small.** SQLite needs no server, no roles and no passwords.

Show plan on the SQL page works only with the SQLite store. Everything else works the same on both; the few
differences in SQL are in [data.md](data.md#sqlite-and-postgresql).

## What you need

- **PostgreSQL 16 or later, in a version PostgreSQL still supports** (16 to 19 today, by
  [PostgreSQL's versioning policy](https://www.postgresql.org/support/versioning/)), reached directly: not through a
  connection pooler such as PgBouncer or RDS Proxy. PostgreSQL 15 is still supported by PostgreSQL itself, but lacks
  the role options Keelson uses to keep each query role to the reader role alone.
- **A database of its own**, owned by a role Keelson signs in as. That role needs `CREATEROLE` and shouldn't be a
  superuser. The database must use UTF8 and have no extensions besides `plpgsql`. One Keelson per database.
- **Passwords checked with SCRAM-SHA-256.** Keelson never sends an MD5 or plain-text password.
- **Room for Keelson's connections** (below).
- **A superuser, once,** to harden the database, if people limited to some entities are to use SQL.

## Setting it up

1. As an administrator (on a managed service, its admin role), make the owner role and its database. Pick the
   owner's password, and set it with `password_encryption` at `scram-sha-256`, the default since PostgreSQL 14:

   ```sql
   CREATE ROLE keelson_owner LOGIN CREATEROLE PASSWORD '<owner password>';   -- with password_encryption = 'scram-sha-256', the default since 14
   CREATE DATABASE keelson OWNER keelson_owner;
   ```

   If `template1` has extensions or isn't UTF8, add `TEMPLATE template0 ENCODING 'UTF8'` to `CREATE DATABASE`. The
   names here are this page's examples: any names work, and Settings and the scripts below use yours.

2. Let the owner and Keelson's query roles in with `scram-sha-256` in `pg_hba.conf`. Keelson makes the query roles
   itself, named `<prefix>_query_1`, `<prefix>_query_2` and so on, where the prefix is `keelson_<database>` unless
   you set `KEELSON_POSTGRES_ROLE_PREFIX`: `keelson_keelson_query_1` for these examples. PostgreSQL 16 takes a
   regular expression for them:

   ```text
   # TYPE   DATABASE  USER                                           ADDRESS        METHOD
   hostssl  keelson   keelson_owner,/^keelson_keelson_query_[0-9]+$/  10.0.0.0/8     scram-sha-256
   ```

   Use `hostssl` over a network, with the address range Keelson connects from. On the same machine, a
   `local … scram-sha-256` line works too. A managed service lets everyone in with passwords already.

3. Leave room in `max_connections`. Keelson keeps `KEELSON_QUERY_CONNECTIONS` + 4 connections open: one per query
   slot (4 by default), and four of the owner's (one holds Keelson's lock, two run its checks and scope grants, one
   writes the data). It opens one more for a few seconds each time it checks the server. So, after
   `superuser_reserved_connections`, `reserved_connections` and your other clients, leave at least
   `KEELSON_QUERY_CONNECTIONS` + 5 free: 9 with the defaults.

4. Give Keelson its settings, the password in a file as a Docker or Kubernetes secret is mounted:

   ```sh
   KEELSON_DATA_BACKEND=postgres
   KEELSON_POSTGRES_URL=postgres://keelson_owner@db.internal:5432/keelson?sslmode=verify-full&sslrootcert=/run/secrets/pg-ca.pem
   KEELSON_POSTGRES_PASSWORD_FILE=/run/secrets/keelson-pg-password
   ```

5. Start Keelson. It makes its schemas and roles, checks them, and builds the SQL data from `keelson.db`. Until the
   first build is done, the SQL page says Keelson is preparing its SQL data. **Settings**, under **SQL data**, shows
   where the data is (the URL without its password), its state and size, and any problem.

6. If people limited to some entities are to use SQL, harden the database (below).

### Settings

| Variable | Default | Meaning |
|---|---|---|
| `KEELSON_DATA_BACKEND` | `sqlite` | `postgres` keeps the SQL data in PostgreSQL. `off` turns SQL and dashboards off. |
| `KEELSON_POSTGRES_URL` | none | The owner's connection URL (below). Required with `postgres`. |
| `KEELSON_POSTGRES_PASSWORD_FILE` | none | A file holding the owner's password; line breaks at its end are dropped. Give the password here or in the URL, not both. |
| `KEELSON_POSTGRES_ROLE_PREFIX` | `keelson_<database>` | The start of the names of the roles Keelson makes: `<prefix>_reader` and `<prefix>_query_1` onwards. Lowercase letters, digits and `_`, starting with a letter, at most 40 characters. The default is `keelson_` followed by the database's name in lowercase, with any character other than a letter, digit or `_` made `_`, cut to 40 characters. |
| `KEELSON_POSTGRES_UNLOGGED` | `true` | `false` makes Keelson's tables logged, so they survive a crash and reach replicas (see [What a crash means](#what-a-crash-means)). |
| `KEELSON_QUERY_CONNECTIONS` | `4` | How many queries run at once, from 1 to 32: one connection and one query role each. |
| `KEELSON_QUERY_TEMP_MB` | `2048` | MB of temporary files one query may write, from 256 to 65,536. The hardening script sets it on each query role. |

`KEELSON_QUERY_TIMEOUT`, `KEELSON_QUERY_ROWS`, `KEELSON_QUERY_RESULT_MB` and `KEELSON_QUERY_EXPORT_ROWS` limit
queries the same way on both stores. `KEELSON_DATA_STORE_DIR`, `KEELSON_QUERY_PROCESSES` and `KEELSON_QUERY_MEMORY`
are for the SQLite store only.

The owner's URL and password are configuration, like Keelson's other settings: they aren't kept in Keelson's vault,
and they are never logged or shown in the app. They are never put in the environment of the processes Keelson
starts either: the writer, which connects as the owner, gets them in a message from Keelson. Keelson reads the
password file when it starts, so restart Keelson after changing the owner's password.

### The URL and TLS

`postgres://user[:password]@host[:port]/database?option=value&…`, or `postgresql://`. Write a character that has a
meaning in a URL (`@`, `:`, `/`, `?`, `#`, `%`) as its %-escape in the user, password or database. A Unix socket is
`postgres://keelson_owner@/keelson?host=/var/run/postgresql`.

| Option | Values | Default |
|---|---|---|
| `sslmode` | `verify-full`, `verify-ca`, `require`, `disable` | `verify-full`; `disable` for a Unix socket, `localhost`, `127.0.0.1` and `::1` |
| `sslrootcert` | The path of a PEM file of authorities, or `system` | `system`: the authorities Node.js trusts |
| `channel_binding` | `require`, `prefer`, `disable` | `require` with `sslmode=require`, `prefer` with the two `verify-` modes, `disable` without TLS |
| `connect_timeout` | Seconds, from 1 to 120 | `10` |
| `host` | The folder of a Unix socket, with nothing between `@` and `/` | none |

- **`verify-full`** checks the certificate against `sslrootcert` and checks the host name. Use it. On a managed
  service, `sslrootcert` is the service's certificate bundle, downloaded from its documentation.
- **`verify-ca`** checks the certificate but not the name, and needs `sslrootcert` (with `system` it would accept
  any public certificate for any name).
- **`require`** encrypts without checking the certificate. Keelson then requires channel binding
  (SCRAM-SHA-256-PLUS), which ties the sign-in to the certificate Keelson saw, so a server in the middle can't pass
  it on, and Settings warns that the certificate isn't checked.
- **`disable`** sends everything in plain text. Use it only on a network you trust.
- libpq's `prefer` and `allow` aren't accepted: they fall back to plain text without saying so. Any other option
  is refused rather than ignored, so a mistyped one can't quietly weaken TLS. Name one host: several hosts and
  `target_session_attrs` aren't supported, so point the URL at the primary.
- `sslrootcert` is read again at every connection, so a renewed file is used without a restart.
- Keelson accepts a server that lets it in without a password only on a Unix socket or the machine's own address.
  Anywhere else that is refused, so a machine posing as the database can't take Keelson's queries.

## Hardening

Row-level security keeps each query to the rows of its view, so one entity's query never reads another entity's
rows. But PostgreSQL also gives every role some things about the whole database that row-level security doesn't
cover: how many rows a table has and how large it is, what other sessions are running, how busy the database is.
In a database that holds several entities, those say something about the other entities. And PostgreSQL writes the
text of a failing statement to its log by default, where queries and the hosts they name would stay.

Hardening takes those away from Keelson's roles in this database. Until it is done:

- People limited to some entities can't use SQL or dashboards. They see "SQL isn't available to people limited to
  some entities on this Keelson. Ask an admin."
- Admins see "PostgreSQL isn't hardened for Keelson: users limited to some entities can't use SQL." in Settings,
  with what Keelson's query roles could read.
- People who see every entity can still query: nothing these show is outside what they may see.

Run this as a superuser, in Keelson's database (`psql -d keelson`), once Keelson has started and made its roles.
Until the database is hardened, Settings shows it with your own names, connections and limit, under **SQL data**,
with a button to copy it. Here it is for this page's examples, with the default 4 connections and 2,048 MB:

```sql
-- Keelson: keep other entities' sizes, activity and SQL away from its query roles. Run in the database keelson.
REVOKE SELECT ON pg_catalog.pg_class FROM PUBLIC;
GRANT SELECT (oid, relname, relnamespace, reltype, relowner, relkind, relnatts, relacl, relrowsecurity, relforcerowsecurity,
  relhasindex, relispartition, relpersistence, reloptions) ON pg_catalog.pg_class TO PUBLIC;
DO $$ DECLARE c text; BEGIN
  SELECT string_agg(quote_ident(a.attname), ', ' ORDER BY a.attnum) INTO c FROM pg_catalog.pg_attribute a
   WHERE a.attrelid = 'pg_catalog.pg_database'::regclass AND a.attnum > 0 AND NOT a.attisdropped
     AND a.attname NOT IN ('datfrozenxid', 'datminmxid');
  REVOKE SELECT ON pg_catalog.pg_database FROM PUBLIC;
  EXECUTE format('GRANT SELECT (%s) ON pg_catalog.pg_database TO PUBLIC', c);
END $$;
DO $$ DECLARE v regclass; f regprocedure; BEGIN
  FOR v IN SELECT c.oid::regclass FROM pg_catalog.pg_class c
           WHERE c.relnamespace = 'pg_catalog'::regnamespace AND c.relkind = 'v'
             AND (c.relname LIKE 'pg\_stat%' OR c.relname = 'pg_locks') LOOP
    EXECUTE format('REVOKE SELECT ON %s FROM PUBLIC', v);
  END LOOP;
  FOR f IN SELECT p.oid::regprocedure FROM pg_catalog.pg_proc p
           WHERE p.pronamespace = 'pg_catalog'::regnamespace AND (
             p.proname LIKE 'pg\_stat\_get\_%' OR p.proname LIKE 'pg\_advisory%' OR p.proname LIKE 'pg\_try\_advisory%'
             OR p.proname LIKE 'txid\_%' OR p.proname LIKE 'pg\_current\_%' OR p.proname LIKE 'pg\_snapshot\_%'
             OR p.proname LIKE 'pg\_xact\_%' OR p.proname LIKE 'pg\_sleep%' OR p.proname LIKE 'pg\_control\_%'
             OR p.proname IN ('pg_relation_size', 'pg_total_relation_size', 'pg_table_size', 'pg_indexes_size',
               'pg_database_size', 'pg_tablespace_size', 'pg_cancel_backend', 'pg_terminate_backend', 'set_config',
               'pg_lock_status', 'pg_blocking_pids', 'pg_safe_snapshot_blocking_pids', 'pg_last_committed_xact',
               'pg_visible_in_snapshot', 'pg_isolation_test_session_is_blocked')
             OR p.oid = ANY (ARRAY['pg_catalog.age(xid)', 'pg_catalog.mxid_age(xid)']::regprocedure[])) LOOP
    EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', f);
  END LOOP;
END $$;
-- What Keelson's owner uses, given back (the revokes took it from the owner too):
GRANT EXECUTE ON FUNCTION pg_catalog.set_config(text, text, boolean) TO keelson_owner;
GRANT SELECT ON pg_catalog.pg_stat_activity TO keelson_owner;
DO $$ DECLARE f regprocedure; BEGIN
  FOR f IN SELECT p.oid::regprocedure FROM pg_catalog.pg_proc p WHERE p.pronamespace = 'pg_catalog'::regnamespace
           AND (p.proname LIKE 'pg\_advisory%' OR p.proname LIKE 'pg\_try\_advisory%'
                OR p.proname IN ('pg_relation_size', 'pg_total_relation_size', 'pg_table_size', 'pg_indexes_size', 'pg_database_size')) LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO keelson_owner', f);
  END LOOP;
END $$;
-- Keep user SQL, parameters and tokens out of the server's log, and bound each query's temporary files:
ALTER ROLE keelson_owner IN DATABASE keelson SET log_min_error_statement = 'panic';
ALTER ROLE keelson_owner IN DATABASE keelson SET log_statement = 'none';
ALTER ROLE keelson_owner IN DATABASE keelson SET log_min_duration_statement = -1;
ALTER ROLE keelson_owner IN DATABASE keelson SET log_parameter_max_length = 0;
ALTER ROLE keelson_owner IN DATABASE keelson SET log_parameter_max_length_on_error = 0;
ALTER ROLE keelson_keelson_query_1 SET temp_file_limit = '2048MB';
ALTER ROLE keelson_keelson_query_1 SET log_min_error_statement = 'panic';
ALTER ROLE keelson_keelson_query_1 SET log_statement = 'none';
ALTER ROLE keelson_keelson_query_1 SET log_min_duration_statement = -1;
ALTER ROLE keelson_keelson_query_1 SET log_parameter_max_length = 0;
ALTER ROLE keelson_keelson_query_2 SET temp_file_limit = '2048MB';
ALTER ROLE keelson_keelson_query_2 SET log_min_error_statement = 'panic';
ALTER ROLE keelson_keelson_query_2 SET log_statement = 'none';
ALTER ROLE keelson_keelson_query_2 SET log_min_duration_statement = -1;
ALTER ROLE keelson_keelson_query_2 SET log_parameter_max_length = 0;
ALTER ROLE keelson_keelson_query_3 SET temp_file_limit = '2048MB';
ALTER ROLE keelson_keelson_query_3 SET log_min_error_statement = 'panic';
ALTER ROLE keelson_keelson_query_3 SET log_statement = 'none';
ALTER ROLE keelson_keelson_query_3 SET log_min_duration_statement = -1;
ALTER ROLE keelson_keelson_query_3 SET log_parameter_max_length = 0;
ALTER ROLE keelson_keelson_query_4 SET temp_file_limit = '2048MB';
ALTER ROLE keelson_keelson_query_4 SET log_min_error_statement = 'panic';
ALTER ROLE keelson_keelson_query_4 SET log_statement = 'none';
ALTER ROLE keelson_keelson_query_4 SET log_min_duration_statement = -1;
ALTER ROLE keelson_keelson_query_4 SET log_parameter_max_length = 0;
```

What it does:

- **Row counts and sizes.** It takes away the columns of `pg_class` that hold estimated row counts and sizes,
  leaving the ones that name things, and the functions that measure tables and the database.
- **Activity.** It takes away the statistics views (`pg_stat_*`, `pg_locks`) and functions, the transaction and
  WAL counters (with the control file's, `pg_control_*`), the transaction age functions and the two columns of
  `pg_database` that hold transaction IDs, which all count every entity's writes, the advisory locks, which
  every session shares, and the functions that say which sessions wait on whose locks (`pg_blocking_pids` and
  `pg_isolation_test_session_is_blocked`, which asks the first itself).
- **Other sessions and settings.** It takes away cancelling or ending other sessions, sleeping, and `set_config`,
  so a query can't raise its own memory or time limits.
- **The owner gets back** what Keelson itself uses: setting its own limits, its lock, the session list, and table
  sizes for the Size line in Settings.
- **The log.** PostgreSQL's default `log_min_error_statement = error` writes every failing statement to the
  server's log, with whatever hosts and names a query held. The script turns statement logging off for Keelson's
  roles, whatever the server's own settings are, and sets each query role's `temp_file_limit` from
  `KEELSON_QUERY_TEMP_MB`. Until it is set, a query's temporary files are bounded only by the server.

It changes this database only. Other databases on the server keep their defaults. In this one, other roles lose the
statistics views and `pg_database`'s transaction IDs too, so point monitoring that reads them at another database.

One more count of every entity's writes is the server's counter of object IDs, which each value PostgreSQL stores
out of line (a large one) also takes a number from. No script can take it away, so Keelson's SQL refuses every way
to read an object's ID, hardened or not: the `oid` and `reg…` types and their arrays (`_oid`, `_regclass` and the
rest, since a name cast to an array of a `reg…` type and then to `oid[]` gives its ID), `aclitem` and the functions
that take one (its input turns a role's name into the role's ID, and `hash_aclitem` adds them up),
`pg_input_is_valid` and `pg_input_error_info` (which take a type's name as text, so they tell whether a table of a
given name exists), `to_reg…()`, `pg_typeof`, the catalogs that hold IDs (`pg_attribute`, `pg_type`,
`pg_namespace` and the rest) and the functions that look an ID up (`format_type`, `has_table_privilege`,
`pg_table_is_visible` and the like), and the views of `information_schema`
that write an ID into text (`routines`, `parameters` and the other views that name a function by its
`specific_name`, `element_types`, `data_type_privileges`, `table_constraints` and `check_constraints`). Keelson's
own tables are described in [data.md](data.md), and `information_schema.tables` and `information_schema.columns`
still list them and their columns.

A row's place on disk counts every entity's rows too: the rows written before it decide which block it lands in.
The script keeps `ctid` from Keelson's query roles by granting them columns only, but `TABLESAMPLE` gives the same
block away (which seeds of `REPEATABLE` return one of your own rows depends only on where it is), and no script can
take the sampling methods away. So Keelson's SQL refuses `TABLESAMPLE`, hardened or not. SQLite has no such clause,
so no query that runs on both loses anything.

Run it again after upgrading PostgreSQL to a new major version, which can add functions. After raising
`KEELSON_QUERY_CONNECTIONS` (the new query roles need their settings) or changing `KEELSON_QUERY_TEMP_MB`, run it
again too: Settings shows it, with your names, connections and limit, for as long as a query role is missing its
settings.

### Checking it

Keelson tests the database at every start, every 6 hours, and when an admin chooses **Check again** under **SQL
data** in Settings. It signs in as a query role and tries 16 reads the script takes away, then checks the roles'
settings. **Hardened** says **Yes** when every read was refused, and **No** with the list of what answered and the
script to run. No restart is needed after running the script: choose Check again.

A query role that lacks one of the log settings or `temp_file_limit` is a warning, such as "PostgreSQL's settings
for keelson_keelson_query_3 are missing temp_file_limit. Run the hardening script again.", and Settings shows the
script beside it.

### Managed services

On Amazon RDS and Aurora, Google Cloud SQL and Azure Database for PostgreSQL, the admin role can make the owner and
its database, and everything else works. But the admin role isn't a true superuser, so it can't take the catalog
reads away from `PUBLIC`: the database is never hardened, and people limited to some entities can't use SQL there.
If they need it, keep the built-in SQLite store.

A parameter group (database flags on Cloud SQL, server parameters on Azure) can set `log_min_error_statement`,
`log_statement` and `temp_file_limit` for the whole server, and should, to keep queries out of the log. Settings
still lists those settings as missing for Keelson's roles, because it reads each role's own settings.

## What Keelson makes

Keelson uses only the database the URL names. Every object in it belongs to the owner, and nothing is made in
`public`.

| Schema | Holds |
|---|---|
| `keelson` | One table per table in [data.md](data.md), holding every entity's rows; views under old table names for a release line; the helper functions. Queries see this one: `findings` is `keelson.findings`. |
| `keelson_api` | The two functions a query calls to enter its view. |
| `keelson_private` | Which accounts and entities each running query may see, and the data's own state. Queries can't read it. |
| `keelson_next` | A build in progress. |
| `keelson_old` | The previous copy, from the moment a build replaces it until no query reads it, usually seconds. |

Roles, besides the owner:

- **`<prefix>_reader`** can't sign in. It holds every read grant: column by column on each table, never more than
  `SELECT`.
- **`<prefix>_query_1`** to **`<prefix>_query_N`**, one per query connection (N is `KEELSON_QUERY_CONNECTIONS`), so
  two queries never share a role and can't see or cancel each other. Each inherits the reader and nothing else, is
  read-only, has a time limit, and can sign in at most twice at once. Keelson gives them new passwords at every
  start, set as SCRAM verifiers so the password itself never reaches the server; they are kept only in Keelson's
  memory. Lowering `KEELSON_QUERY_CONNECTIONS` leaves the roles beyond it unable to sign in.

Keelson also takes `CONNECT` and `TEMPORARY` on its database away from `PUBLIC`, and every privilege on its
`public` schema, `USAGE` included. Grant `CONNECT` back to a role that needs to read the database, such as a
monitoring role, and `USAGE` on any schema it reads. Row-level security on every table that holds an entity's rows
lets a query role see only the rows of the view its query was given, for that query only.

Each table's policy (`in_scope`) checks a row's account and entity against the query's scope grant: the grant for
this query's token, made for this connection's server process, and not expired. PostgreSQL reads the grant once, while
it plans the query, and puts the view's accounts and entities into the plan as constant lists, so it compares each row
with a hashed list and can read the account index for a view of a few accounts. A guard in the same policy reads the
grant again when the query runs, once, and a plan made for another grant, or before the grant was entered, sees no row.
Keelson never keeps a plan past the query it was made for: each query is planned in its own transaction, there is no
named prepared statement, and the connection is reset with `DISCARD ALL` after it. This is one reason Keelson refuses a
pooler in front of the database: one that kept sessions without resetting them would leave plans behind.
Keelson never replaces a role it didn't make, and it holds an advisory lock while it runs, so a second Keelson on
the same database is refused.

### What a crash means

Keelson's tables are **unlogged** by default: they write no WAL, so builds are two to three times faster and
replicas carry no traffic for them. PostgreSQL empties unlogged tables after a crash, and they are empty on a
replica that is promoted. Keelson notices at its next connection and builds the data again from `keelson.db`;
until it is done, the SQL page says Keelson is preparing its SQL data. Nothing is lost: the copy is only ever
rebuilt.

Set `KEELSON_POSTGRES_UNLOGGED=false` if you would rather the data survived a crash or a failover without a
rebuild. Changing it in either direction makes one full build.

## Sizing

- **Disk.** A full build writes a whole new copy beside the current one, which keeps answering queries until the
  new one takes its place, so leave room for twice the data. The **Size** line under SQL data in Settings shows how
  much it is now. Full builds happen the first time, after **Rebuild now** in Settings, after a crash emptied the
  unlogged tables, after changing `KEELSON_POSTGRES_UNLOGGED`, and after an upgrade that changes how the data is
  laid out; an upgrade that changes some tables rebuilds only those.
- **Temporary files.** Each running query may write up to `KEELSON_QUERY_TEMP_MB` once hardened, so up to
  `KEELSON_QUERY_CONNECTIONS` times that at once.
- **Memory.** Keelson's writer builds indexes with `maintenance_work_mem` at 512 MB for its own session, and each
  query role has `work_mem` at 32 MB. `work_mem` doesn't bound one value, which PostgreSQL lets grow to 1 GB:
  Keelson's SQL refuses the calls that make one from a few characters (`repeat`, `lpad`, `rpad`, `format`,
  `array_fill`), but a query can still build a large value within its time limit, so leave the server room for one
  such value per query connection.
- **WAL.** With unlogged tables, little. With logged tables, every build writes the whole copy to the WAL and to
  replicas.
- **Autovacuum.** Leave it on. Keelson sets lower thresholds than the defaults on the tables that hold accounts'
  rows, since scans replace those rows in place every day.

## Backups

Backups of this database are optional: Keelson can rebuild everything in it from `keelson.db`, which you back up
with the data folder ([deployment.md](deployment.md)). If you do back it up, or replicate it, keep access to those
copies as narrow as access to Keelson's data folder: it holds what the SQL page shows, including people's usernames
and email addresses where scans read them (the columns [data.md](data.md) marks as personal data). It never holds a
credential.

## Moving back to SQLite

Set `KEELSON_DATA_BACKEND=sqlite`, or remove it, and restart Keelson. It fills its SQLite store from `keelson.db`
and answers queries once it is ready. Saved queries and dashboards are in `keelson.db`, so they stay.

Then, as an administrator connected to another database, drop Keelson's database and its roles. List the roles
with `SELECT rolname FROM pg_roles WHERE rolname LIKE 'keelson\_keelson\_%';` (with your prefix) and drop each, for
example:

```sql
DROP DATABASE keelson;
DROP ROLE keelson_keelson_query_1, keelson_keelson_query_2, keelson_keelson_query_3, keelson_keelson_query_4, keelson_keelson_reader;
DROP ROLE keelson_owner;
```

## When Keelson refuses

When Keelson can't use the database, the SQL data's state in Settings is failed, with the reason, and people see
that SQL can't be reached right now. Keelson itself keeps running, scans included, and tries again. What each
reason means:

**Before connecting**

- "KEELSON_DATA_BACKEND must be sqlite, postgres or off." Keelson keeps the SQLite store until it is one of them.
- "KEELSON_POSTGRES_URL must be set to the PostgreSQL connection URL when KEELSON_DATA_BACKEND is postgres." Set
  it, or set `KEELSON_DATA_BACKEND=sqlite`.
- "Keelson doesn't support the PostgreSQL URL option …", "sslmode=prefer isn't supported …", "The PostgreSQL URL
  names several hosts …" and the other sentences about the URL say which part to change (see
  [The URL and TLS](#the-url-and-tls)). They never quote the URL, which may hold the password.
- "Give the PostgreSQL password in KEELSON_POSTGRES_URL or in KEELSON_POSTGRES_PASSWORD_FILE, not both." Remove the
  password from the URL.
- "KEELSON_POSTGRES_PASSWORD_FILE can't be read (ENOENT). Check that … exists and Keelson may read it." The code
  in brackets says why: `ENOENT` for no such file, `EACCES` for a file Keelson's user may not read. In Docker or
  Kubernetes, check that the secret is mounted at that path.
- "KEELSON_POSTGRES_PASSWORD_FILE is empty. Put the PostgreSQL password in it.", "KEELSON_POSTGRES_PASSWORD_FILE
  isn't UTF-8 text." or "KEELSON_POSTGRES_PASSWORD_FILE holds a NUL character, which a PostgreSQL password can't."
  Write the password into the file as plain text; a line break at its end is fine.
- "KEELSON_POSTGRES_ROLE_PREFIX must be lowercase letters, digits and _, start with a letter, and be at most 40
  characters."
- "KEELSON_POSTGRES_UNLOGGED must be true or false." Until it is, the tables stay unlogged.

**Connecting and signing in**

- "PostgreSQL asked for an MD5 password." or "PostgreSQL asked for a password in plain text." Keelson signs in only
  with SCRAM-SHA-256. Set `password_encryption = 'scram-sha-256'`, set the role's password again, and use
  `scram-sha-256` in `pg_hba.conf`.
- "PostgreSQL let Keelson in without checking a password. Keelson only uses a PostgreSQL that checks passwords,
  except on this machine." A `trust` line in `pg_hba.conf` matched: use `scram-sha-256`.
- "PostgreSQL refused the password for keelson_owner." Check the password file or URL. For a query role, check that
  `pg_hba.conf` lets the query roles in.
- "PostgreSQL's reply didn't prove it knows the password. The connection was closed." The server's side of the
  SCRAM exchange didn't hold the proof only a server with the role's password can make, so something other than
  your database answered. Check that the URL names the real server, and use `sslmode=verify-full`.
- "PostgreSQL at … presented a certificate that isn't signed by …" or "… for another name than …". Set
  `sslrootcert` to the authority that signed the server's certificate, and name the server as its certificate does.
- "PostgreSQL at … presented a certificate that has expired." or "… that isn't valid yet." Renew the server's
  certificate, or check the clock of the machine Keelson runs on or of the server.
- "PostgreSQL at … refused the connection.", "… has a name that doesn't resolve here." or "… can't be reached from
  here." Check the host and port in the URL, that PostgreSQL listens on that address (`listen_addresses`), and that
  firewalls and security groups let Keelson's machine reach it. For a Unix socket, "There's no PostgreSQL socket at
  …", "Keelson may not open the PostgreSQL socket at …" or "Nothing answers at the PostgreSQL socket …": check the
  `host` folder and that Keelson's user may open the socket.
- "PostgreSQL didn't offer channel binding, which sslmode=require needs." Use `sslmode=verify-full`, or set
  `channel_binding=disable` knowingly. "Channel binding isn't possible with this server's certificate." means the
  same for a certificate signed with Ed25519 or RSA-PSS; it refuses only with `sslmode=require` or
  `channel_binding=require`, and is a warning otherwise (below).
- "PostgreSQL at … doesn't accept TLS." The server has no certificate. Give it one, or set `sslmode=disable` only on
  a network you trust.

**Checking the server**

- "Keelson needs PostgreSQL 16 or later; this server runs 15.8." Upgrade PostgreSQL, or keep the SQLite store.
- "Keelson can't use PostgreSQL through a connection pooler. Point KEELSON_POSTGRES_URL at PostgreSQL itself."
  Keelson ties each query's view to the server process running it, which a pooler hands to other clients.
- "Keelson's PostgreSQL role keelson_owner needs CREATEROLE and must own the database keelson. As an administrator,
  run: …" Run the two statements it gives.
- "Another Keelson is using the PostgreSQL database keelson. Give each Keelson a database of its own." Two Keelsons
  can share a server, each with its own database; the default role prefix keeps their roles apart.
- "The PostgreSQL role keelson_keelson_reader already exists and isn't Keelson's. Set KEELSON_POSTGRES_ROLE_PREFIX
  to another name." Keelson never takes over a role another tool made. Roles are shared by every database on a
  server, so pick a prefix nothing else uses.
- "The PostgreSQL database keelson has the extension dblink. Give Keelson a database with no extensions." Some
  extensions let SQL connect out from the database server or run text as SQL. Drop the extension, or make the
  database from `template0`.
- "The PostgreSQL database keelson uses the encoding SQL_ASCII; Keelson needs UTF8." Make the database again with
  `TEMPLATE template0 ENCODING 'UTF8'`.
- "PostgreSQL didn't accept the connection settings Keelson needs: …", or a query connection's `row_security`,
  `default_transaction_read_only`, `search_path` or `statement_timeout` isn't what Keelson set. Something overrides
  them for the database or the role (`ALTER DATABASE … SET`, `ALTER ROLE … SET`): remove the override.
- "The PostgreSQL role … has …, which Keelson's roles must not have.", "… has the privileges of …", "… can create
  objects …", "… can do more than read …" or "… can run functions Keelson doesn't offer …". Someone granted
  Keelson's reader or query roles more than they should have, directly or through `PUBLIC`. Revoke it. "… is
  missing. Restart Keelson to make it again." means a role was dropped.
- "The PostgreSQL schema keelson holds …, which isn't one of Keelson's tables." Something was made in Keelson's
  schemas. Drop it; Keelson's schemas are its own.

**Warnings**, shown under SQL data in Settings while queries keep working:

- "Keelson's PostgreSQL owner is a superuser. Give Keelson a role of its own with CREATEROLE."
- "The connection to PostgreSQL is encrypted, but its certificate isn't checked. Use sslmode=verify-full."
- "Channel binding isn't possible with this server's certificate." With `sslmode=verify-full` or `verify-ca` and the
  default `channel_binding=prefer`, the server's certificate is signed with Ed25519 or RSA-PSS, which channel
  binding can't use. The certificate is still checked, so Keelson signs in without binding. A certificate signed
  with plain RSA or ECDSA makes it go.
- "PostgreSQL isn't hardened for Keelson: users limited to some entities can't use SQL." Run the hardening script.
- "An old copy of the SQL data is still in PostgreSQL (schema keelson_old). Keelson keeps trying to drop it." A long
  query, or a session you opened, still reads the old copy. It goes once that ends.
