// Keelson started again over its data folder (src/main.ts): a scan the server stopped in the middle of is marked failed
// as it starts, and the SQL data's `scans` table says so too. The data plane listens for changes before the control
// store's start-up repairs make them, since the writer's reconcile only compares done scans and would never see it.
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, test } from "node:test";
import { forgetTempRoot } from "../src/core/temp.ts";
import { type Running, start } from "../src/main.ts";

async function freePort(): Promise<number> {
  const s = createServer();
  await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
  const port = (s.address() as { port: number }).port;
  await new Promise<void>((r) => s.close(() => r()));
  return port;
}

async function keelson(dataDir: string): Promise<Running> {
  return start({
    host: "127.0.0.1",
    port: await freePort(),
    dataDir,
    insecureNoAuth: true,
    trustProxy: false,
    allowedHosts: [],
    schedule: false,
    updateCheck: false,
    databaseCheck: false,
    publicRanges: false,
  });
}

/** The rows of a query in the SQL data, asked as the API is (sign-in is off, so as an admin). */
async function rowsOf(k: Running, sql: string): Promise<unknown[][]> {
  const res = await fetch(`${k.url}/api/data/query`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ sql, scope: "all" }),
  });
  const body = (await res.json()) as { rows?: unknown[][]; error?: string };
  assert.equal(res.status, 200, JSON.stringify(body));
  return body.rows ?? [];
}

describe("Keelson started again after a scan was cut short", () => {
  test("the scan is failed in the SQL data's scans table, not only in the control store", async () => {
    const dataDir = mkdtempSync(join(tmpdir(), "keelson-test-restart-"));
    let k: Running | null = null;
    try {
      k = await keelson(dataDir);
      assert.ok(k.data, "the SQL data layer is on");
      const entity = k.repo.entities.create("Fictional Restart");
      k.repo.accounts.add({
        id: "fictional-restart",
        name: "Fictional restart",
        entityId: entity.id,
        tokenId: "token",
        tokenKind: null,
        provider: "cloudflare",
      });
      await k.data.idle(60_000);
      const { id } = k.repo.scans.create("fictional-restart", "manual");
      await k.close();
      k = null;

      k = await keelson(dataDir);
      assert.ok(k.data);
      await k.data.idle(60_000);
      const control = k.repo.scans.list(["fictional-restart"]).find((s) => s.id === id);
      assert.equal(control?.status, "failed");
      assert.deepEqual(await rowsOf(k, "SELECT scan_id, status FROM scans"), [[id, "failed"]]);
    } finally {
      await k?.close();
      forgetTempRoot();
      rmSync(dataDir, { recursive: true, force: true });
    }
  });
});
