// Starts Keelson: store, scanner, scheduler, the SQL data layer and HTTP server. The
// CLI parses options and calls this; the mock dev server calls it with seeded accounts.

import { existsSync, rmSync } from "node:fs";
import { networkInterfaces } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { serve } from "@hono/node-server";
import { Store } from "./store/db.ts";
import { Repo } from "./store/repo.ts";
import { Scanner } from "./scanner.ts";
import { startScheduler } from "./scheduler.ts";
import { createApp } from "./server/app.ts";
import { Auth } from "./server/security.ts";
import { TokenVault } from "./config.ts";
import { dropUnaskedParts, importLegacy } from "./store/legacy.ts";
import { log } from "./log.ts";
import { REPOSITORY, VERSION } from "./meta.ts";
import { UpdateChecker } from "./updates.ts";
import { env, installKind } from "./env.ts";
import { net } from "./core/net.ts";
import { routeFor } from "./networks.ts";
import { forgetTempRoot, chooseTempRoot, tempFolder } from "./core/temp.ts";
import { PublicRanges } from "./core/public-ranges.ts";
import { dataConfig } from "./data/config.ts";
import { DataPlane } from "./data/plane.ts";

export { VERSION } from "./meta.ts";

export interface StartOptions {
  host: string;
  port: number;
  /** Where the database and credentials live; null keeps everything in memory. */
  dataDir: string | null;
  /** No sign-in: an authenticating proxy sits in front and decides who gets in (KEELSON_AUTH=none). */
  insecureNoAuth: boolean;
  trustProxy: boolean;
  allowedHosts: string[];
  /** Run the daily scan schedule (off for the mock dev server). */
  schedule?: boolean;
  /** Check GitHub for newer releases, if Settings allow (off for the mock dev server). */
  updateCheck?: boolean;
  /** Check every 15 minutes for newer scanner databases and download them (on unless false; the mock dev server's are mocked). */
  databaseCheck?: boolean;
  /** Read the address ranges vendors publish, daily, as labels of known addresses (on unless false). */
  publicRanges?: boolean;
  /** Called with the URL once the server is listening. */
  onListening?: (url: string, ctx: Running) => void;
}

export interface Running {
  url: string;
  repo: Repo;
  vault: TokenVault;
  scanner: Scanner;
  auth: Auth;
  /** The SQL data layer; null when it is turned off. */
  data: DataPlane | null;
  /**
   * Without a data folder (the mock dev server), the folder that holds what the SQL data layer needs on disk: the
   * control store its writer reads, and the data store. close() removes it; null when there is none.
   */
  tempDir: string | null;
  /** The vendors' address lists, when they are read. */
  ranges: PublicRanges | null;
  close: () => Promise<void>;
}

export const isLoopback = (host: string) => ["127.0.0.1", "localhost", "::1"].includes(host);

const everyInterface = (host: string) => host === "0.0.0.0" || host === "::";

/**
 * Where other machines on the network open a server that listens on every interface: one URL per IPv4
 * address of this machine. IPv6 addresses are left out: the ones a laptop has are mostly link-local,
 * which a browser can't open. Empty for a server bound to one address, whose own URL already says it.
 */
export function networkUrls(host: string, port: number, interfaces: ReturnType<typeof networkInterfaces> = networkInterfaces()): string[] {
  if (!everyInterface(host)) return [];
  const addresses = Object.values(interfaces)
    .flatMap((list) => list || [])
    .filter((a) => a.family === "IPv4" && !a.internal)
    .map((a) => a.address);
  return [...new Set(addresses)].map((a) => `http://${a}:${port}`);
}

/** The built web UI, next to the compiled server or in dist/ when running from source. */
function findWebDir(): string | null {
  const here = fileURLToPath(new URL(".", import.meta.url));
  return [join(here, "web"), join(here, "..", "dist", "web")].find((d) => existsSync(join(d, "index.html"))) || null;
}

export async function start(o: StartOptions): Promise<Running> {
  // Scanners unpack images in the data folder's tmp/, not the system's /tmp, which in a container is often a small tmpfs.
  const temp = chooseTempRoot(o.dataDir);
  if (temp.removed) log.info(`Removed ${temp.removed} temporary folder${temp.removed === 1 ? "" : "s"} a stopped run left in ${temp.root}`);
  // The SQL data layer's settings (KEELSON_DATA_*, KEELSON_QUERY_*): a problem puts it in `failed`, and never stops Keelson.
  const { config, problems } = dataConfig(process.env, o.dataDir);
  // Its writer is another process, which reads the control store from a file, so without a data folder (the mock dev
  // server) the control store and the data store go in a temporary folder, removed when Keelson stops.
  const mockDir = !o.dataDir && config.backend !== "off" ? await tempFolder("mock") : null;
  if (mockDir) config.storeDir = join(mockDir, "datastore");
  const controlPath = o.dataDir ? join(o.dataDir, "keelson.db") : mockDir ? join(mockDir, "keelson.db") : ":memory:";
  const removeMockDir = () => {
    if (mockDir) rmSync(mockDir, { recursive: true, force: true });
  };
  const vault = new TokenVault(o.dataDir);
  const store = new Store(controlPath, { log: log.info });
  const repo = new Repo(store);

  // Outside a scan (update checks, alerts, vulnerability catalogs) requests take the Networks page's default route.
  net.defaultRoute = () => routeFor(repo, vault, null);
  const scanner = new Scanner(repo, vault, log.info, { toolDir: o.dataDir ? join(o.dataDir, "tools") : null, background: true });
  const auth = new Auth(
    {
      insecureNoAuth: o.insecureNoAuth,
      loopback: isLoopback(o.host),
      trustProxy: o.trustProxy,
      allowedHosts: o.allowedHosts,
    },
    repo.users,
  );
  const updates =
    o.updateCheck === false
      ? undefined
      : new UpdateChecker({
          version: VERSION,
          repository: REPOSITORY,
          install: installKind(),
          command: env("UPDATE_COMMAND"),
          lockedOff: env("UPDATE_CHECK") === "off",
          enabled: () => repo.settings.get().updates.check,
          log: log.info,
        });
  // The vendors' address lists, as kept from before, are in the repository before the SQL data's writer starts, which is
  // given them in its init: so SQL labels with the lists the pages do, and with none when they are off. load() reads only
  // the stored copies; ranges.start() reads what is due later.
  const ranges =
    o.publicRanges === false || env("ADDRESS_LISTS") === "off"
      ? null
      : new PublicRanges({
          dir: o.dataDir ? join(o.dataDir, "tools") : null,
          apply: (lists, status) => repo.addresses.setPublished(lists, status),
          log: log.info,
        });
  await ranges?.load();
  // Started before the control store's start-up repairs, so their changes reach it: the host holds them until the
  // writer is up. The writer's reconcile only compares each account's latest done scan, so it would never notice a
  // running scan marked failed. start() returns at once.
  const data = config.backend === "off" ? null : new DataPlane({ repo, controlPath, config, problems, log: log.info });
  data?.start();
  repo.scans.recoverInterrupted();
  if (o.dataDir) importLegacy(o.dataDir, repo, vault, log.info);
  dropUnaskedParts(repo, vault, log.info);
  // Each wait in DataPlane.close() races a timer, so stopping never hangs; a failure is logged by its class, since its message could hold a value.
  const closeData = async () => {
    try {
      await data?.close();
    } catch (e) {
      log.error(`The SQL data layer didn't stop cleanly (${e instanceof Error ? e.name : typeof e}).`);
    }
  };
  const app = createApp({ repo, scanner, auth, vault, webDir: findWebDir(), version: VERSION, updates, data });
  const stopScheduler = o.schedule === false ? () => {} : startScheduler(repo, scanner, log.info);
  const stopUpdates = updates ? updates.start() : () => {};
  const stopDatabases = o.databaseCheck === false ? () => {} : scanner.tools.start();
  const stopRanges = ranges ? ranges.start() : () => {};

  return new Promise((resolve, reject) => {
    const server = serve({ fetch: app.fetch, hostname: o.host, port: o.port }, () => {
      const shown = everyInterface(o.host) ? "localhost" : o.host.includes(":") ? `[${o.host}]` : o.host;
      const running: Running = {
        url: `http://${shown}:${o.port}`,
        repo,
        vault,
        scanner,
        auth,
        data,
        tempDir: mockDir,
        ranges,
        close: () =>
          new Promise<void>((done) => {
            stopScheduler();
            stopUpdates();
            stopDatabases();
            stopRanges();
            // Started at once, so running queries end while the server stops taking requests.
            const closing = closeData();
            server.close(async () => {
              await closing;
              net.defaultRoute = () => null;
              forgetTempRoot();
              store.close();
              removeMockDir();
              done();
            });
          }),
      };
      o.onListening?.(running.url, running);
      resolve(running);
    });
    server.on("error", (e: NodeJS.ErrnoException) => {
      stopScheduler();
      stopUpdates();
      stopDatabases();
      stopRanges();
      void closeData().then(removeMockDir);
      reject(e.code === "EADDRINUSE" ? new Error(`Port ${o.port} is already in use. Pick another with --port.`) : e);
    });
  });
}

/** True when the web UI build is missing (shown as a startup warning). */
export const webMissing = () => !findWebDir();
