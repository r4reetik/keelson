// An app instance over an in-memory store and a temporary data directory, with
// helpers to call it like the browser does. By default an admin is signed in;
// `as(role)` gives helpers signed in as a user with another role, and
// `{ user: null }` starts with nobody, for creating the first admin. `limitedAs`
// signs in a user limited to some entities.
//
// `{ data }` also starts the SQL data layer: the control store is then a file
// in the test's data folder, which the plane's writer reads, and the result has the
// plane, the lines it logged, and `idle()` to wait for it to catch up.

import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after } from "node:test";
import { Store } from "../../src/store/db.ts";
import { Repo } from "../../src/store/repo.ts";
import { scanSnapshots } from "../../src/store/scans.ts";
import { Scanner } from "../../src/scanner.ts";
import { createApp } from "../../src/server/app.ts";
import { Auth } from "../../src/server/security.ts";
import { hashPasswordSync } from "../../src/server/passwords.ts";
import { TokenVault } from "../../src/config.ts";
import { dataConfig } from "../../src/data/config.ts";
import { DataPlane } from "../../src/data/plane.ts";
import type { DataConfig, Tuning } from "../../src/data/types.ts";
import type { Role } from "../../src/shared/roles.ts";
import { seedAccount } from "../../dev/mock/accounts.ts";

export const PASSWORD = "correct horse battery staple";
// A scan's parsed snapshot is shared by every request until the next scan: frozen here, so code that changes one in place fails its test.
scanSnapshots.freeze = true;
const HASH = hashPasswordSync(PASSWORD);

type Init = RequestInit & { host?: string; anonymous?: boolean };

/** The SQL data layer for a test. */
export interface DataOptions {
  /** Default "sqlite". PostgreSQL needs `config.owner` and `config.rolePrefix`, from pgSandbox(). */
  backend?: "sqlite" | "postgres";
  /** Keep the lines the plane logs, in `logs`. */
  log?: boolean;
  /** Over the test defaults: one query process and a 5 s time limit. */
  config?: Partial<DataConfig>;
  /** Over the test defaults: 50 ms backoffs. */
  tuning?: Tuning;
}

export interface AppOptions {
  configured?: boolean;
  trustProxy?: boolean;
  /** Who is signed in; null: nobody. Default "admin". */
  user?: Role | null;
  loopback?: boolean;
  insecureNoAuth?: boolean;
  /** The scanner reads what scans leave once its queue is empty, as the app's does; tests that use it wait for `scanner.idle()`. */
  background?: boolean;
  data?: DataOptions;
}

/**
 * Planes a test didn't clean up are closed when its file's tests end, so a forgotten cleanup() can't keep the run's
 * child processes alive. Registered here, at the file's top level: an `after` hook made inside a `before` hook runs as
 * soon as that hook ends, which would close a plane made there before any test could use it.
 */
const open = new Set<() => Promise<void>>();
after(async () => {
  for (const cleanup of [...open]) await cleanup();
});

function build({
  configured = false,
  trustProxy = false,
  user = "admin",
  loopback = true,
  insecureNoAuth = false,
  background = false,
  data: dataOptions,
}: AppOptions) {
  const dataDir = mkdtempSync(join(tmpdir(), "keelson-test-"));
  const webDir = join(dataDir, "web");
  mkdirSync(join(webDir, "assets"), { recursive: true });
  writeFileSync(join(webDir, "index.html"), "<!doctype html><title>Keelson</title>");
  writeFileSync(join(webDir, "assets", "app.js"), "console.log(1)");
  writeFileSync(join(dataDir, "secret.txt"), "do not serve");
  // The plane's writer is another process, which reads the control store from its file.
  const controlPath = dataOptions ? join(dataDir, "keelson.db") : ":memory:";
  const repo = new Repo(new Store(controlPath));
  repo.settings.save({ ...repo.settings.get(), probes: { takeover: false } });
  const vault = new TokenVault(dataDir);
  if (configured) seedAccount(repo, vault);
  const scanner = new Scanner(repo, vault, () => {}, { background });
  const auth = new Auth({ insecureNoAuth, loopback, trustProxy, allowedHosts: [] }, repo.users);

  const logs: string[] = [];
  let data: DataPlane | null = null;
  if (dataOptions) {
    const defaults = dataConfig({}, dataDir).config;
    const config: DataConfig = {
      ...defaults,
      backend: dataOptions.backend ?? "sqlite",
      timeoutMs: 5000,
      budget: { ...defaults.budget, queryProcesses: 1 },
      ...dataOptions.config,
    };
    data = new DataPlane({
      repo,
      controlPath,
      config,
      problems: [],
      log: (line) => {
        if (dataOptions.log) logs.push(line);
      },
      tuning: { writerBackoffMs: 50, crashPauseMs: 50, ...dataOptions.tuning },
    });
    data.start();
  }
  const app = createApp({ repo, scanner, auth, vault, webDir, version: "test", data });

  /** A session cookie for a user with this role, named after it (created the first time). */
  const sessionFor = (role: Role) => {
    const u =
      repo.users.byUsername(role) ?? repo.users.create({ username: role, name: null, role, passwordHash: HASH, mustChangePassword: false, createdBy: null });
    return `keelson_session=${auth.startSession(u.id)}`;
  };
  const helpers = (cookie: string | null) => {
    const call = (path: string, init: Init = {}) =>
      app.request(path, {
        ...init,
        headers: {
          host: init.host || "127.0.0.1:4317",
          ...(init.body ? { "content-type": "application/json" } : {}),
          ...(cookie && !init.anonymous ? { cookie } : {}),
          ...(init.headers || {}),
        },
      });
    const json = async (path: string, method = "GET", body?: unknown) =>
      (await call(path, { method, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) })).json() as Promise<any>;
    return { call, json };
  };
  const { call, json } = helpers(user ? sessionFor(user) : null);

  let cleaned: Promise<void> | null = null;
  /**
   * Stops the scanner (the test's mocks go with it: nothing may be read for it afterwards) and the plane, and removes the
   * data folder. Idempotent. Without a plane it finishes before it returns, as it always has.
   */
  const cleanup = (): Promise<void> => {
    cleaned ??= (async () => {
      open.delete(cleanup);
      scanner.close();
      if (data) {
        await data.close();
        repo.store.close();
      }
      rmSync(dataDir, { recursive: true, force: true });
    })();
    return cleaned;
  };
  if (data) open.add(cleanup);

  return {
    app,
    call,
    json,
    /** call and json, signed in as a user with this role. */
    as: (role: Role) => helpers(sessionFor(role)),
    /** call and json, signed in as a new user with this role, limited to these entities. */
    limitedAs: (role: Role, entities: number[], username = `${role}-limited-${entities.join("-")}`) => {
      const u = repo.users.create({ username, name: null, role, passwordHash: HASH, mustChangePassword: false, createdBy: null, entities });
      return { ...helpers(`keelson_session=${auth.startSession(u.id)}`), id: u.id };
    },
    repo,
    vault,
    scanner,
    auth,
    dataDir,
    /** The SQL data layer; null without the `data` option. */
    data,
    /** The lines the plane logged, with `data.log`. */
    logs,
    /** Resolves once every change emitted so far is in the SQL data and the plane is ready (DataPlane.idle); at once without a plane. */
    idle: async (ms = 30_000): Promise<void> => {
      if (data) await data.idle(ms);
    },
    cleanup,
  };
}

export type TestApp = ReturnType<typeof build>;

export function makeApp(o: AppOptions & { data: DataOptions }): TestApp & { data: DataPlane };
export function makeApp(o?: AppOptions): TestApp;
export function makeApp(o: AppOptions = {}): TestApp {
  return build(o);
}
