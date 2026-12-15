// The SQL data layer's configuration: every KEELSON_* variable it reads, checked at
// once, with the resource budget (budget.ts). A problem names the variable and how to fix it,
// and puts the data plane in `failed`; it never stops Keelson. A value that is refused
// counts as not set, so the configuration stays usable while the plane reports why.

import { join, resolve } from "node:path";
import { env } from "../env.ts";
import { resourceBudget, wholeNumber } from "./budget.ts";
import { parsePgUrl, type PgConfig } from "./postgres/url.ts";
import type { DataConfig } from "./types.ts";

const MIB = 1024 * 1024;

/** <prefix>_reader and <prefix>_query_N must stay valid role names: PostgreSQL's limit is 63 bytes. */
const ROLE_PREFIX = /^[a-z][a-z0-9_]{0,39}$/;

/** keelson_<database>, with anything but lowercase letters, digits and _ replaced by _, at most 40 characters. */
export function defaultRolePrefix(database: string): string {
  return `keelson_${database.toLowerCase().replace(/[^a-z0-9_]/g, "_")}`.slice(0, 40);
}

export function dataConfig(vars: NodeJS.ProcessEnv, dataDir: string | null): { config: DataConfig; problems: string[] } {
  const problems: string[] = [];

  const named = env("DATA_BACKEND", vars)?.trim().toLowerCase();
  let backend: DataConfig["backend"] = "sqlite";
  if (named === "sqlite" || named === "postgres" || named === "off") backend = named;
  // A backend that isn't one of the three keeps the plane (as SQLite) so that admins see the problem in Settings.
  else if (named) problems.push("KEELSON_DATA_BACKEND must be sqlite, postgres or off.");

  const storeFolder = env("DATA_STORE_DIR", vars)?.trim();
  // Keelson takes over the store's folder (its mode, a CACHEDIR.TAG that backups skip, deleting old store-*.db), so
  // it is always a datastore folder of its own, inside the folder named, as it is inside the data folder: the folder
  // named may be a disk's mount point or shared with other files.
  const storeDir = storeFolder ? join(resolve(storeFolder), "datastore") : dataDir === null ? null : join(dataDir, "datastore");

  const seconds = wholeNumber(vars, "QUERY_TIMEOUT", { min: 1, max: 300, unit: "seconds" }, problems) ?? 30;
  const rows = wholeNumber(vars, "QUERY_ROWS", { min: 100, max: 50_000, unit: "rows" }, problems) ?? 10_000;
  const resultMb = wholeNumber(vars, "QUERY_RESULT_MB", { min: 1, max: 64, unit: "MB" }, problems) ?? 16;
  const exportRows = wholeNumber(vars, "QUERY_EXPORT_ROWS", { min: 1000, max: 2_000_000, unit: "rows" }, problems) ?? 200_000;
  const connections = wholeNumber(vars, "QUERY_CONNECTIONS", { min: 1, max: 32 }, problems) ?? 4;
  const tempMb = wholeNumber(vars, "QUERY_TEMP_MB", { min: 256, max: 65_536, unit: "MB" }, problems) ?? 2048;
  const budget = resourceBudget(vars);
  problems.push(...budget.problems);

  // PostgreSQL's variables are read only for PostgreSQL, so a leftover one can't fail a SQLite store.
  let owner: PgConfig | null = null;
  let rolePrefix: string | null = null;
  let unlogged = true;
  if (backend === "postgres") {
    const url = env("POSTGRES_URL", vars)?.trim();
    const passwordFile = env("POSTGRES_PASSWORD_FILE", vars)?.trim() || null;
    if (!url) problems.push("KEELSON_POSTGRES_URL must be set to the PostgreSQL connection URL when KEELSON_DATA_BACKEND is postgres.");
    else {
      const parsed = parsePgUrl(url, passwordFile);
      if ("problem" in parsed) problems.push(parsed.problem);
      else owner = parsed.config;
    }
    const prefix = env("POSTGRES_ROLE_PREFIX", vars)?.trim();
    if (prefix && ROLE_PREFIX.test(prefix)) rolePrefix = prefix;
    else {
      if (prefix) problems.push("KEELSON_POSTGRES_ROLE_PREFIX must be lowercase letters, digits and _, start with a letter, and be at most 40 characters.");
      rolePrefix = owner ? defaultRolePrefix(owner.database) : null;
    }
    const logged = env("POSTGRES_UNLOGGED", vars)?.trim().toLowerCase();
    if (logged === "false") unlogged = false;
    else if (logged && logged !== "true") problems.push("KEELSON_POSTGRES_UNLOGGED must be true or false.");
  }

  return {
    config: {
      backend,
      storeDir,
      owner,
      rolePrefix,
      unlogged,
      timeoutMs: seconds * 1000,
      // A download gets twice the query's time, at most 300 s.
      exportTimeoutMs: Math.min(2 * seconds, 300) * 1000,
      rows,
      resultBytes: resultMb * MIB,
      exportRows,
      exportBytes: 256 * MIB,
      connections,
      tempQuotaBytes: tempMb * MIB,
      diskFloorBytes: 512 * MIB,
      budget: budget.budget,
    },
    problems,
  };
}
