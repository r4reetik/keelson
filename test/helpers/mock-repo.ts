// A control store with the mock's accounts scanned, and no SQL data layer: what the
// projectors and the writer read, for the tests of the projection and the backends. The
// store is a file in its own data folder, so a test can also open it read-only, as the
// writer does. The mocks answer only
// while it is seeded, so nothing a test does afterwards reaches them, and Sonar doesn't
// wait between requests meanwhile (unpaced).

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after } from "node:test";
import { Store } from "../../src/store/db.ts";
import { Repo } from "../../src/store/repo.ts";
import { Scanner } from "../../src/scanner.ts";
import { TokenVault } from "../../src/config.ts";
import { pacing } from "../../src/providers/internet/client.ts";
import { installMocks, seedFullMock, seedTwoEntities } from "../../dev/mock/seed.ts";
import { scanSnapshots } from "../../src/store/scans.ts";

// A scan's parsed snapshot is shared by every reader until the next scan: frozen here, as in app.ts, so a projector
// that changes one in place fails its test.
scanSnapshots.freeze = true;

/** Stores a test didn't clean up are closed and removed when its file's tests end. Registered at the file's top level, as in app.ts. */
const open = new Set<() => void>();
after(() => {
  for (const cleanup of [...open]) cleanup();
});

/**
 * Sets Sonar's waits between requests (`pacing` in src/providers/internet/client.ts) to 0 until the returned function
 * puts them back, as test/internet.test.ts does around its scans. For a test's seeding: the mock crt.sh and Shodan limit
 * no rate, and with the real waits a seeding of the full mock takes about half a minute instead of a fraction of a
 * second. The mock server doesn't call it, so its Sonar scans wait as they do against the real services.
 */
export function unpaced(): () => void {
  const paced = { ...pacing };
  for (const k of Object.keys(pacing) as (keyof typeof pacing)[]) pacing[k] = 0;
  return () => {
    Object.assign(pacing, paced);
  };
}

/**
 * The mock dev server's world ("full", seedFullMock) or the two entities of seedTwoEntities ("two", with Other Ltd),
 * scanned into `<dataDir>/keelson.db`. cleanup() closes the store and removes the folder; it is idempotent.
 */
export async function scannedMock(o: { entities: "full" | "two" }): Promise<{ repo: Repo; vault: TokenVault; dataDir: string; cleanup(): void }> {
  const dataDir = mkdtempSync(join(tmpdir(), "keelson-mock-"));
  const repo = new Repo(new Store(join(dataDir, "keelson.db")));
  const vault = new TokenVault(dataDir);
  let cleaned = false;
  const cleanup = (): void => {
    if (cleaned) return;
    cleaned = true;
    open.delete(cleanup);
    repo.store.close();
    rmSync(dataDir, { recursive: true, force: true });
  };
  open.add(cleanup);
  const scanner = new Scanner(repo, vault, () => {});
  const restore = installMocks();
  const restorePacing = unpaced();
  try {
    if (o.entities === "full") await seedFullMock(repo, vault, scanner);
    else await seedTwoEntities(repo, vault, scanner, { withOther: true });
  } catch (e) {
    cleanup();
    throw e;
  } finally {
    scanner.close();
    restorePacing();
    restore();
  }
  return { repo, vault, dataDir, cleanup };
}
