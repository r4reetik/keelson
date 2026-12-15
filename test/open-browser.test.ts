// The browser Keelson opens at startup must not inherit the data store owner's URL and password
// (KEELSON_POSTGRES_URL), and no process Keelson starts may inherit the whole environment.

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { type spawn, spawnSync } from "node:child_process";
import { EventEmitter } from "node:events";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { openBrowser, openerEnv } from "../src/open-browser.ts";

const SECRET = "postgres://owner:not-a-real-password@localhost/keelson";

describe("opening the browser", () => {
  it("gives the opener an environment without KEELSON_ settings", () => {
    const saved = { ...process.env };
    process.env.KEELSON_POSTGRES_URL = SECRET;
    process.env.KEELSON_POSTGRES_PASSWORD_FILE = "/run/secrets/pg";
    try {
      for (const platform of ["darwin", "linux", "win32"] as const) {
        const calls: { cmd: string; options: { env?: NodeJS.ProcessEnv } }[] = [];
        const fake = ((cmd: string, _argv: string[], options: { env?: NodeJS.ProcessEnv }) => {
          calls.push({ cmd, options });
          const child = new EventEmitter() as EventEmitter & { unref(): void };
          child.unref = () => {};
          return child;
        }) as unknown as typeof spawn;
        openBrowser("http://127.0.0.1:4317", fake, platform);
        assert.equal(calls.length, 1);
        const env = calls[0]?.options.env;
        assert.ok(env, `${platform}: the opener gets an environment of its own`);
        assert.equal(env.KEELSON_POSTGRES_URL, undefined);
        assert.equal(env.KEELSON_POSTGRES_PASSWORD_FILE, undefined);
        assert.ok(!JSON.stringify(env).includes("not-a-real-password"));
        assert.equal(env.PATH, process.env.PATH, "it keeps what an opener needs");
      }
    } finally {
      for (const name of Object.keys(process.env)) if (!(name in saved)) delete process.env[name];
    }
  });

  it("a process started with that environment can't read the owner's password", () => {
    const out = spawnSync(process.execPath, ["-e", "process.stdout.write(JSON.stringify(process.env))"], {
      env: openerEnv({ ...process.env, KEELSON_POSTGRES_URL: SECRET, keelson_postgres_url: SECRET }),
      encoding: "utf8",
    });
    assert.equal(out.status, 0);
    assert.ok(!out.stdout.includes("not-a-real-password"));
  });

  it("every process src/ starts is given its own environment", () => {
    const files: string[] = [];
    const walk = (dir: string) => {
      for (const name of readdirSync(dir)) {
        const path = join(dir, name);
        if (statSync(path).isDirectory()) walk(path);
        else if (path.endsWith(".ts")) files.push(path);
      }
    };
    walk(join(import.meta.dirname, "..", "src"));
    const bare: string[] = [];
    let checked = 0;
    for (const file of files) {
      const text = readFileSync(file, "utf8");
      // Only files that take a value from node:child_process start processes.
      const named = /^import \{([^}]*)\} from "node:child_process";/m.exec(text)?.[1] ?? "";
      if (!named.split(",").some((n) => n.trim() && !n.trim().startsWith("type "))) continue;
      // A call to spawn, fork or exec…, not a method of the same name: its options, to the matching parenthesis, must name `env`.
      for (const m of text.matchAll(/(?<![.#\w])(spawn|fork|exec|execFile|spawnSync|execSync|execFileSync)\(/g)) {
        if (/(function|private|async)\s+$/.test(text.slice(Math.max(0, m.index - 12), m.index))) continue;
        let depth = 0,
          end = m.index + m[0].length - 1;
        for (; end < text.length; end++) {
          if (text[end] === "(") depth++;
          else if (text[end] === ")" && --depth === 0) break;
        }
        const call = text.slice(m.index, end + 1);
        checked++;
        if (!/\benv\b/.test(call)) bare.push(`${file}: ${call.split("\n")[0]}`);
      }
    }
    assert.ok(checked >= 4, "the calls were found");
    assert.deepEqual(bare, [], "a process Keelson starts must not inherit KEELSON_POSTGRES_URL with the rest of the environment");
  });
});
