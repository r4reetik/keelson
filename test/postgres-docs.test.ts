// docs/postgres.md shows operators SQL to paste and settings to set, so it must say what
// the code does. This fails when the doc's SQL differs from operatorSql() and
// hardeningSql() for its example names and the default settings, when its example
// settings don't parse cleanly, when it names a KEELSON_* variable Keelson never reads
// (a renamed variable would otherwise leave operators setting one that does nothing), or
// when a refusal or warning it quotes is no longer what Keelson says, since operators
// search the page for the sentence Settings shows them.

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { dataConfig } from "../src/data/config.ts";
import { hardeningSql, OWNER_SUPERUSER, POOLER, UNVERIFIED_TLS } from "../src/data/postgres/checks.ts";
import { pgNames } from "../src/data/postgres/ddl.ts";
import { operatorSql } from "../src/data/postgres/roles.ts";
import { NOT_HARDENED, OLD_SCHEMA_WARNING } from "../src/data/postgres/runner.ts";
import { NOT_PROVEN } from "../src/data/postgres/scram.ts";

const root = new URL("..", import.meta.url).pathname;
const doc = readFileSync(join(root, "docs/postgres.md"), "utf8");

/** The bodies of the doc's fenced blocks in one language, in order. */
function blocks(lang: string): string[] {
  const found: string[] = [];
  const fence = /^( *)```(\w*)\n([\s\S]*?)^\1```$/gm;
  for (const m of doc.matchAll(fence)) {
    if (m[2] !== lang) continue;
    // A block inside a numbered step is indented with it; the indent isn't part of the text.
    const indent = m[1];
    found.push(
      m[3]
        .split("\n")
        .map((line) => (line.startsWith(indent) ? line.slice(indent.length) : line))
        .join("\n")
        .trimEnd(),
    );
  }
  return found;
}

/** The doc's example settings, without the password file, which names a file that only exists in a deployment. */
function exampleSettings(): NodeJS.ProcessEnv {
  const vars: NodeJS.ProcessEnv = {};
  for (const block of blocks("sh"))
    for (const line of block.split("\n")) {
      const m = /^(KEELSON_[A-Z_]+)=(.*)$/.exec(line.trim());
      if (m && m[1] !== "KEELSON_POSTGRES_PASSWORD_FILE") vars[m[1]] = m[2];
    }
  return vars;
}

/** Every KEELSON_* name the code reads: env("NAME") anywhere in src, and the whole numbers the data layer reads. */
function variablesRead(): Set<string> {
  const names = new Set<string>();
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) walk(path);
      else if (entry.name.endsWith(".ts")) {
        const text = readFileSync(path, "utf8");
        for (const m of text.matchAll(/\benv\(\s*"([A-Z0-9_]+)"/g)) names.add(`KEELSON_${m[1]}`);
        for (const m of text.matchAll(/\bwholeNumber\(\s*\w+,\s*"([A-Z0-9_]+)"/g)) names.add(`KEELSON_${m[1]}`);
      }
    }
  };
  walk(join(root, "src"));
  return names;
}

describe("docs/postgres.md", () => {
  const { config, problems } = dataConfig(exampleSettings(), null);

  test("its example settings are PostgreSQL's and parse without a problem", () => {
    assert.deepEqual(problems, []);
    assert.equal(config.backend, "postgres");
    assert.ok(config.owner && config.rolePrefix);
    assert.equal(config.owner.user, "keelson_owner");
    assert.equal(config.owner.database, "keelson");
    assert.equal(config.owner.sslmode, "verify-full");
  });

  const names = pgNames(config.owner!, config.rolePrefix!);
  const sql = blocks("sql");

  test("the administrator's SQL is operatorSql() for the example names", () => {
    assert.ok(sql.includes(operatorSql({ owner: names.owner, database: names.database })), "the doc has no block equal to operatorSql()");
  });

  test("the hardening script is hardeningSql() for the example names and the default connections and temporary space", () => {
    // The doc says the defaults are 4 connections and 2,048 MB; this ties that to the code as well.
    assert.equal(config.connections, 4);
    assert.equal(config.tempQuotaBytes, 2048 * 1024 * 1024);
    const script = hardeningSql({ names, connections: config.connections, tempMb: config.tempQuotaBytes / (1024 * 1024) }).trimEnd();
    assert.ok(sql.includes(script), "the doc has no block equal to hardeningSql()");
  });

  test("pg_hba.conf and the clean-up name the roles Keelson makes for the example", () => {
    const prefix = names.query(1).slice(0, -"_1".length);
    assert.match(doc, new RegExp(`/\\^${prefix}_\\[0-9\\]\\+\\$/`), "the pg_hba.conf line matches other names than the query roles");
    const roles = [1, 2, 3, 4].map((i) => names.query(i));
    assert.ok(sql.includes(`DROP DATABASE ${names.database};\nDROP ROLE ${[...roles, names.reader].join(", ")};\nDROP ROLE ${names.owner};`));
  });

  test("every KEELSON_* variable it names is one Keelson reads", () => {
    const read = variablesRead();
    const named = new Set(doc.match(/\bKEELSON_[A-Z0-9_]*[A-Z0-9]\b/g) ?? []);
    assert.ok(named.size > 0);
    const unknown = [...named].filter((name) => !read.has(name));
    assert.deepEqual(unknown, [], `docs/postgres.md names variables Keelson doesn't read: ${unknown.join(", ")}`);
  });

  test("the refusals and warnings it quotes are Keelson's own sentences", () => {
    // The doc wraps lines, so it is compared with its line breaks made spaces.
    const text = doc.replace(/\s*\n\s*/g, " ");
    const settingProblems = dataConfig(
      { KEELSON_DATA_BACKEND: "postgres", KEELSON_POSTGRES_ROLE_PREFIX: "Not-A-Prefix", KEELSON_POSTGRES_UNLOGGED: "maybe" },
      null,
    ).problems;
    const backendProblems = dataConfig({ KEELSON_DATA_BACKEND: "mysql" }, null).problems;
    const sentences = [OWNER_SUPERUSER, POOLER, UNVERIFIED_TLS, NOT_HARDENED, OLD_SCHEMA_WARNING, NOT_PROVEN, ...settingProblems, ...backendProblems];
    assert.equal(settingProblems.length, 3, "a URL, a role prefix and an unlogged problem");
    const missing = sentences.filter((s) => !text.includes(s));
    assert.deepEqual(missing, [], "docs/postgres.md doesn't quote these as Keelson says them");
  });
});
