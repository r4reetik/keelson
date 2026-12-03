// How Keelson tells that a newer database is out without downloading it: Grype's own
// answer to `db check`, the manifest Trivy's database is published under (two small
// GETs, the second only for a registry that asks for a token), and a conditional
// request for CISA's catalog. Every request here is answered by a stand-in for fetch;
// nothing reaches the internet.

import { test, describe, afterEach } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { grypeCheck } from "../src/core/anchore.ts";
import { publishedTrivyDb, trivy, trivyDbCheck, TRIVY_DB_REPOSITORIES } from "../src/core/trivy.ts";
import { kev } from "../src/core/kev.ts";

const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
});

type Answer = { status?: number; body?: unknown; headers?: Record<string, string> };
/** Answers each request from `answer`, and keeps what was asked. */
function serve(answer: (url: string, headers: Headers) => Answer) {
  const asked: { url: string; headers: Headers; method: string }[] = [];
  globalThis.fetch = (async (input: string | URL, init?: RequestInit) => {
    const url = String(input);
    const headers = new Headers(init?.headers);
    asked.push({ url, headers, method: init?.method ?? "GET" });
    const a = answer(url, headers);
    return new Response(a.status === 304 || a.body === undefined ? null : JSON.stringify(a.body), { status: a.status ?? 200, headers: a.headers });
  }) as typeof fetch;
  return asked;
}

const manifest = (created: string, digest = "sha256:layer") => ({
  schemaVersion: 2,
  mediaType: "application/vnd.oci.image.manifest.v1+json",
  layers: [{ mediaType: "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip", digest, size: 148_000_000 }],
  annotations: { "org.opencontainers.image.created": created },
});

describe("Grype's db check", () => {
  test("reads this copy, Anchore's newest and Grype's verdict", () => {
    const out = JSON.stringify({
      currentDB: { schemaVersion: "v6.1.10", built: "2026-12-01T06:20:00Z" },
      candidateDB: { schemaVersion: "v6.1.10", built: "2026-12-02T06:27:14Z" },
      updateAvailable: true,
    });
    assert.deepEqual(grypeCheck(out), { built: "2026-12-01T06:20:00.000Z", published: "2026-12-02T06:27:14.000Z", newer: true });
    // Without a database, as a real Grype 0.121 answered with exit code 100.
    assert.deepEqual(grypeCheck('{"currentDB":null,"candidateDB":{"built":"2026-12-02T06:27:14Z"},"updateAvailable":true}'), {
      built: null,
      published: "2026-12-02T06:27:14.000Z",
      newer: true,
    });
  });

  test('an answer without Grype\'s verdict is a failed check, never "up to date"', () => {
    assert.throws(() => grypeCheck('{"currentDB":{"built":"2026-12-01T00:00:00Z"}}'), /didn't say whether a newer database is out/);
    assert.throws(() => grypeCheck("[0000] ERROR unable to check"), /couldn't be read/);
  });
});

describe("Trivy's database, from the registry's manifest", () => {
  test("a manifest pushed within the hour after this copy was built is this copy; one made later is newer", () => {
    const built = "2026-12-03T01:18:03.000Z";
    const pushed = (minutes: number) => ({ created: new Date(Date.parse(built) + minutes * 60_000).toISOString(), digest: "sha256:x" });
    assert.equal(trivyDbCheck(built, pushed(7)).newer, false);
    assert.equal(trivyDbCheck(built, pushed(6 * 60 + 7)).newer, true, "the next build, six hours on");
    assert.equal(trivyDbCheck(null, pushed(7)).newer, true, "any is newer than none");
    assert.equal(trivyDbCheck(built, pushed(7)).id, "sha256:x");
  });

  test("reads only the manifest, from a registry that needs no token", async () => {
    const asked = serve(() => ({ body: manifest("2026-12-03T01:24:55Z"), headers: { "content-type": "application/vnd.oci.image.manifest.v1+json" } }));
    assert.deepEqual(await publishedTrivyDb("mirror.gcr.io/aquasec/trivy-db", "2"), { created: "2026-12-03T01:24:55.000Z", digest: "sha256:layer" });
    assert.equal(asked.length, 1);
    assert.equal(asked[0].url, "https://mirror.gcr.io/v2/aquasec/trivy-db/manifests/2");
    assert.equal(asked[0].method, "GET");
    assert.match(asked[0].headers.get("accept") ?? "", /oci\.image\.manifest/);
  });

  test("asks for an anonymous token on the registry's own host when it answers 401", async () => {
    const asked = serve((url, headers) => {
      if (url.startsWith("https://ghcr.io/token")) return { body: { token: "anonymous-pull" } };
      if (headers.get("authorization") === "Bearer anonymous-pull") return { body: manifest("2026-12-03T01:24:47Z") };
      return {
        status: 401,
        headers: { "www-authenticate": 'Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:aquasecurity/trivy-db:pull"' },
      };
    });
    assert.equal((await publishedTrivyDb("ghcr.io/aquasecurity/trivy-db", "2")).created, "2026-12-03T01:24:47.000Z");
    const token = new URL(asked[1].url);
    assert.equal(token.host, "ghcr.io");
    assert.equal(token.searchParams.get("scope"), "repository:aquasecurity/trivy-db:pull");
    assert.equal(asked.length, 3);
  });

  test("a token realm on another host is never asked", async () => {
    const asked = serve(() => ({ status: 401, headers: { "www-authenticate": 'Bearer realm="https://elsewhere.example/token",service="x"' } }));
    await assert.rejects(() => publishedTrivyDb("ghcr.io/aquasecurity/trivy-db", "2"), /asked for a sign-in Keelson doesn't give/);
    assert.equal(asked.length, 1);
  });

  test("a manifest that doesn't say when it was made is a failed check", async () => {
    serve(() => ({ body: { ...manifest("x"), annotations: {} } }));
    await assert.rejects(() => publishedTrivyDb("mirror.gcr.io/aquasec/trivy-db", "2"), /doesn't say when it was made/);
  });

  test("tries Trivy's registries in its own order, under the tag of this copy's schema", async () => {
    const realVersion = trivy.version;
    trivy.version = async () => ({ version: "0.76.2", dbUpdated: "2026-12-02T19:18:03.4196Z", dbSchema: 2 });
    const asked = serve((url) =>
      url.includes("mirror.gcr.io") ? { status: 503 } : url.includes("/token") ? { body: { token: "t" } } : { body: manifest("2026-12-03T01:24:47Z") },
    );
    try {
      const found = await trivy.dbCheck("/bin/trivy", null);
      assert.equal(found.newer, true);
      assert.equal(found.built, "2026-12-02T19:18:03.419Z");
      assert.equal(asked[0].url, `https://${TRIVY_DB_REPOSITORIES[0].replace("/", "/v2/")}/manifests/2`);
      assert.match(asked.at(-1)!.url, /^https:\/\/ghcr\.io\/v2\/aquasecurity\/trivy-db\/manifests\/2$/);

      serve(() => ({ status: 503 }));
      await assert.rejects(() => trivy.dbCheck("/bin/trivy", null), /No registry said which database is the newest/);
    } finally {
      trivy.version = realVersion;
    }
  });
});

describe("Trivy's database, swapped in when the download is complete", () => {
  // A stand-in for Trivy that writes a database into the cache folder it is given, or fails when told to.
  const standIn = (dir: string, fail: boolean) => {
    mkdirSync(join(dir, "bin"), { recursive: true });
    const bin = join(dir, "bin", fail ? "trivy-failing" : "trivy");
    writeFileSync(
      bin,
      fail
        ? '#!/bin/sh\necho "FATAL\tFatal error\tinit error: DB error: failed to download vulnerability DB: connection refused" >&2\nexit 1\n'
        : '#!/bin/sh\nwhile [ "$1" != "--cache-dir" ]; do shift; done\nmkdir -p "$2/db"\necho new > "$2/db/trivy.db"\necho \'{"Version":2,"UpdatedAt":"2026-12-03T01:18:03Z"}\' > "$2/db/metadata.json"\n',
    );
    chmodSync(bin, 0o755);
    return bin;
  };

  test("the copy in place stays until the new one is complete, then is replaced, and nothing is left beside it", async () => {
    const root = mkdtempSync(join(tmpdir(), "keelson-trivy-db-"));
    const tools = join(root, "tools");
    try {
      mkdirSync(join(tools, "trivy", "db"), { recursive: true });
      writeFileSync(join(tools, "trivy", "db", "trivy.db"), "old\n");
      writeFileSync(join(tools, "trivy", "keep"), "layers Trivy read\n");

      await assert.rejects(() => trivy.refreshDb(standIn(root, true), tools), /connection refused/);
      assert.equal(readFileSync(join(tools, "trivy", "db", "trivy.db"), "utf8"), "old\n", "a failed download leaves the old copy");
      assert.equal(existsSync(join(tools, "trivy.next")), false);

      await trivy.refreshDb(standIn(root, false), tools);
      assert.equal(readFileSync(join(tools, "trivy", "db", "trivy.db"), "utf8"), "new\n");
      assert.match(readFileSync(join(tools, "trivy", "db", "metadata.json"), "utf8"), /2026-12-03T01:18:03Z/);
      assert.equal(readFileSync(join(tools, "trivy", "keep"), "utf8"), "layers Trivy read\n", "the rest of the cache is untouched");
      assert.equal(existsSync(join(tools, "trivy", "db.previous")), false);
      assert.equal(existsSync(join(tools, "trivy.next")), false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("CISA's catalog, kept current", () => {
  const catalog = (n: number) => ({ vulnerabilities: Array.from({ length: n }, (_, i) => ({ cveID: `CVE-2026-${10000 + i}` })) });

  test("is left alone until a scan has read it, then asked whether it changed, and read again only when it did", async () => {
    const dir = mkdtempSync(join(tmpdir(), "keelson-kev-"));
    try {
      const asked = serve((_url, headers) => {
        if (headers.get("if-none-match") === '"v1"') return { status: 304 };
        if (headers.get("if-none-match") === '"v2"') return { status: 304 };
        return { body: catalog(150), headers: { etag: '"v1"', "last-modified": "Mon, 30 Nov 2026 19:44:39 GMT" } };
      });
      const now = Date.parse("2026-12-03T00:00:00Z");
      assert.equal(await kev.refresh(dir, now), "none", "no scan has read it");
      assert.equal(asked.length, 0, "and nothing was asked");

      assert.equal((await kev.load(dir, now)).size, 150);
      assert.equal(asked.length, 1);

      assert.equal(await kev.refresh(dir, now + 15 * 60_000), "same");
      assert.equal(asked[1].headers.get("if-none-match"), '"v1"');
      assert.equal(asked[1].headers.get("if-modified-since"), "Mon, 30 Nov 2026 19:44:39 GMT");

      // CISA adds an entry.
      serve(() => ({ body: catalog(151), headers: { etag: '"v2"' } }));
      assert.equal(await kev.refresh(dir, now + 30 * 60_000), "changed");
      const kept = JSON.parse(readFileSync(join(dir, "kev.json"), "utf8"));
      assert.equal(kept.ids.length, 151);
      assert.equal(kept.etag, '"v2"');

      // A scan a day after the last check still asks, conditionally, and gets the list it has.
      const later = serve((_url, headers) => (headers.get("if-none-match") === '"v2"' ? { status: 304 } : { status: 500 }));
      assert.equal((await kev.load(dir, now + 30 * 60_000 + 86_400_000)).size, 151);
      assert.equal(later.length, 1);

      serve(() => ({ status: 503 }));
      await assert.rejects(() => kev.refresh(dir, now + 2 * 86_400_000), /answered 503/);
      assert.equal((await kev.load(dir, now + 3 * 86_400_000)).size, 151, "a failed check keeps the list");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
