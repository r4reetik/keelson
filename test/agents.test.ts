// AGENTS.md records the project's decisions for coding agents and people, and CLAUDE.md imports it.
// These tests catch it drifting from the code: a renamed file, a removed script, a new Node.js line.
// When one fails, update AGENTS.md (and its decision log) rather than loosening the test.

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { MIN_NODE, NODE_MAJOR } from "../src/node-check.ts";

const root = new URL("../", import.meta.url);
const read = (p: string) => readFileSync(new URL(p, root), "utf8");
const agents = read("AGENTS.md");

/** Repository paths named in `code` or in Markdown links. */
function namedPaths(md: string): string[] {
  const code = [...md.matchAll(/`([^`\s]+)`/g)].map((m) => m[1]);
  const links = [...md.matchAll(/\]\(([^)#\s]+)(?:#[^)]*)?\)/g)].map((m) => m[1]).filter((p) => !/^https?:/.test(p));
  const repoPath = /^(?:src|web|test|dev|scripts|docs|deploy|\.github)\/[\w./-]+$|^[\w.-]+\.(?:md|json)$|^Dockerfile$|^\.nvmrc$/;
  return [...new Set([...code, ...links])].filter((p) => repoPath.test(p) && !p.includes("*"));
}

test("every path AGENTS.md names exists", () => {
  const paths = namedPaths(agents);
  assert.ok(paths.length > 20, "found the paths");
  const missing = paths.filter((p) => !existsSync(new URL(p, root)) && !existsSync(new URL(p.replace(/\/$/, ""), root)));
  assert.deepEqual(missing, [], "AGENTS.md names files that don't exist: update it");
});

test("every npm script AGENTS.md mentions exists", () => {
  const scripts = Object.keys(JSON.parse(read("package.json")).scripts);
  const named = [...agents.matchAll(/npm run ([\w:-]+)/g)].map((m) => m[1]);
  assert.ok(named.length > 0);
  assert.deepEqual(
    named.filter((s) => !scripts.includes(s)),
    [],
  );
});

test("AGENTS.md states the Node.js version the code enforces", () => {
  assert.match(agents, new RegExp(`Node\\.js ${NODE_MAJOR} LTS only`));
  assert.ok(agents.includes(MIN_NODE), `AGENTS.md should name the minimum, ${MIN_NODE}`);
  assert.equal(read(".nvmrc").trim(), String(NODE_MAJOR));
  assert.match(read("Dockerfile"), new RegExp(`node:${NODE_MAJOR}-slim`));
});

test("CLAUDE.md imports AGENTS.md, and AGENTS.md keeps its rules and log", () => {
  assert.match(read("CLAUDE.md"), /^@AGENTS\.md$/m);
  for (const heading of ["## Keep this file current", "## Hard rules", "## Decision log"]) assert.ok(agents.includes(heading), heading);
  const dates = [...agents.slice(agents.indexOf("## Decision log")).matchAll(/^- (\d{4}-\d{2}-\d{2}):/gm)].map((m) => m[1]);
  assert.ok(dates.length > 0, "the decision log has entries");
  assert.deepEqual(dates, [...dates].sort().reverse(), "the decision log is newest first");
});

test("AGENTS.md's palette rule names every list the search palette asks the server for", () => {
  // The palette's server index is one source; lists it fetches itself (saved queries, dashboards) are another, and a
  // contributor adding a kind needs to know both exist.
  const palette = read("web/src/components/global-search.tsx");
  const routes = [...new Set([...palette.matchAll(/["`](\/api\/[\w/-]+)/g)].map((m) => m[1]))];
  assert.ok(routes.includes("/api/search"), "found the palette's requests");
  const rule = agents.split("\n").find((l) => l.startsWith("- **The search across the app is one palette**")) ?? "";
  assert.ok(rule, "found the palette rule");
  assert.deepEqual(
    routes.filter((r) => !rule.includes(r)),
    [],
    "the search palette asks for these and AGENTS.md's palette rule doesn't say so",
  );
});

test("SECURITY.md's threat model covers the SQL data, as AGENTS.md's hard rules do", () => {
  // The security policy is what reporters and reviewers read: a hard rule about where data or a secret lives, or what
  // user SQL may reach, needs its counterpart there.
  const security = read("SECURITY.md");
  const threat = security.slice(security.indexOf("## Threat model"));
  assert.match(agents, /\*\*User SQL only reads, and only its scope\.\*\*/);
  assert.match(agents, /\*\*The data store never holds a secret\.\*\*/);
  assert.match(threat, /\*\*Keep user SQL to what its user may see\.\*\*/, "user SQL's boundary");
  assert.match(threat, /SQL data never holds a credential/, "nothing from the vault in the data store");
  // The PostgreSQL owner's password is held outside the vault, in these settings.
  for (const setting of ["KEELSON_DATA_BACKEND", "KEELSON_POSTGRES_URL", "KEELSON_POSTGRES_PASSWORD_FILE"]) {
    assert.ok(threat.includes(`\`${setting}`), `SECURITY.md doesn't mention ${setting}`);
  }
  const outOfScope = threat.slice(threat.indexOf("Out of scope:"));
  assert.match(outOfScope, /PostgreSQL database/, "reading the operator's PostgreSQL is out of scope as reading the data directory is");
});

test("every file AGENTS.md lets open connections outside Networks is a decision in its log", () => {
  // An exception to "every request goes through src/core/net.ts" is a decision: the log says when it was made and why,
  // and no line of the log may still claim the rule has none.
  const rule = agents.split("\n").find((l) => l.startsWith("- **Every outbound request goes through `src/core/net.ts`**")) ?? "";
  assert.ok(rule, "found the networking rule");
  const exceptions = rule.slice(rule.indexOf("exception"));
  const files = [...exceptions.matchAll(/`(src\/[\w./-]+\.ts)`/g)].map((m) => m[1]);
  assert.ok(files.length > 0, "the networking rule names the files that are its exceptions");
  const log = agents.slice(agents.indexOf("## Decision log"));
  for (const file of files) assert.ok(log.includes(`\`${file}\``), `AGENTS.md's decision log doesn't record ${file}'s exception to Networks`);
  for (const line of log.split("\n").filter((l) => l.includes("every request in `src/` goes through `src/core/net.ts`")))
    assert.match(line, /except/, `a decision-log line still says every request goes through net.ts, without its exceptions: ${line.slice(0, 60)}`);
});

test("the decision log records each shared rule by which resource rows count their findings", () => {
  // The Resources page, the Map and the SQL data's resource_findings count a row's findings by one rule from
  // src/shared/api.ts, which the Map's matching rule names. A rule there without a decision behind it gets "restored"
  // to a narrower one by the next change, and the three numbers drift apart again.
  const api = read("src/shared/api.ts");
  const rule = agents.split("\n").find((l) => l.startsWith("- **Findings are matched to things, never guessed**")) ?? "";
  assert.ok(rule, "found the Map's matching rule");
  const shared = [...rule.matchAll(/`(\w+)`/g)].map((m) => m[1]).filter((name) => new RegExp(`^export (?:function|const) ${name}\\b`, "m").test(api));
  assert.ok(shared.includes("namedById") && shared.includes("namedCounts"), "found the shared counting rules");
  const log = agents.slice(agents.indexOf("## Decision log"));
  assert.deepEqual(
    shared.filter((name) => !log.includes(`\`${name}\``)),
    [],
    "the Map's matching rule names these shared rules and no decision-log line does",
  );
});
