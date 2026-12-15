// Keelson's own PostgreSQL client (src/data/postgres/), against dev/mock/postgres.ts: a fake
// server that speaks protocol 3.0, checks the client's SCRAM proof and channel binding as
// PostgreSQL does, and misbehaves when told to. Every rule of the client is tried here without a
// real server: the URL, framing across chunk boundaries, each way of signing in, TLS, each column
// type it reads, pipelines with an error in the middle, the guards on what the server sends, COPY,
// time limits with CancelRequest and the socket kill, and the pool's backoff. No error or
// description may hold the password. The same client against a real PostgreSQL is in
// test/postgres-backend.test.ts.

import { after, describe, test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inspect } from "node:util";
import { Worker } from "node:worker_threads";
import {
  MOCK_PG_PASSWORD,
  MOCK_PG_USER,
  type MockAnswer,
  type MockAuth,
  type MockConnection,
  type MockMisbehaviour,
  type MockPgOptions,
  type MockPostgres,
  type MockSignature,
  mockCertificates,
  pgMessage,
  startMockPostgres,
} from "../dev/mock/postgres.ts";
import { PgConnection, PgError, PgPool, type PgPoolOptions, type PgResult, type PgValue, quoteIdent } from "../src/data/postgres/client.ts";
import { endpointBinding, MAX_ITERATIONS, NOT_PROVEN, saslprep, scramClient, scramVerifier, signatureAlgorithm } from "../src/data/postgres/scram.ts";
import { canonicalAddress, copyText, decodeText, parseArrayLiteral, textArray } from "../src/data/postgres/types.ts";
import { describePg, isLoopback, type PgConfig, parsePgUrl } from "../src/data/postgres/url.ts";
import { KILL_MS, versionNumber } from "../src/data/postgres/wire.ts";
import type { Cell } from "../src/data/project/types.ts";

const MIB = 1024 * 1024;
const int32 = (n: number): Buffer => {
  const b = Buffer.alloc(4);
  b.writeInt32BE(n);
  return b;
};

const dir = mkdtempSync(join(tmpdir(), "keelson-pgwire-"));
let made = 0;
/** A file in the test's own folder holding the text given. */
function file(text: string | Buffer): string {
  const path = join(dir, `file-${++made}`);
  writeFileSync(path, text);
  return path;
}

const mocks: MockPostgres[] = [];
const opened: PgConnection[] = [];
const pools: PgPool[] = [];
after(async () => {
  await Promise.all([...pools.map((p) => p.close()), ...opened.map((c) => c.close())]);
  await Promise.all(mocks.map((m) => m.close()));
  rmSync(dir, { recursive: true, force: true });
});

async function server(options: MockPgOptions = {}, o: { unixSocket?: boolean } = {}): Promise<MockPostgres> {
  const mock = await startMockPostgres(options, o);
  mocks.push(mock);
  return mock;
}

async function open(cfg: PgConfig, o?: { signal?: AbortSignal; applicationName?: string }): Promise<PgConnection> {
  const c = await PgConnection.connect(cfg, o);
  opened.push(c);
  return c;
}

function pool(o: PgPoolOptions): PgPool {
  const p = new PgPool(o);
  pools.push(p);
  return p;
}

/** What a promise rejects with; the test fails when it resolves. */
async function rejection(p: Promise<unknown>): Promise<unknown> {
  try {
    await p;
  } catch (e) {
    return e;
  }
  return assert.fail("it should have failed");
}

/** The PgError a promise rejects with, checked for its code and, when given, its message. */
async function refused(p: Promise<unknown>, code: string, message?: string | RegExp): Promise<PgError> {
  const e = await rejection(p);
  assert.ok(e instanceof PgError, `not a PgError: ${String(e)}`);
  assert.equal(e.code, code, e.message);
  if (typeof message === "string") assert.equal(e.message, message);
  else if (message) assert.match(e.message, message);
  return e;
}

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, Math.max(0, ms)));

async function until(check: () => boolean, what: string): Promise<void> {
  const end = Date.now() + 10_000;
  while (!check()) {
    if (Date.now() > end) assert.fail(`waited 10 seconds for ${what}`);
    await sleep(5);
  }
}

/** The types of the frontend messages a connection of the mock got after signing in, in order. */
const sent = (c: MockConnection | undefined) => (c?.messages ?? []).map((m) => m.type).join("");

/** The mock's answers, by statement text; others fall back to its built-in ones. */
const script =
  (answers: Record<string, MockAnswer>): NonNullable<MockPgOptions["answer"]> =>
  (sql) =>
    answers[sql];

/** A statement that waits on the server: a cancellable one ends with 57014 when a CancelRequest for it arrives, as
 *  PostgreSQL's does; a stuck one never answers. */
const WAIT: MockAnswer = { events: [{ wait: 10_000, cancellable: true }] };
const STUCK: MockAnswer = { events: [{ wait: 10_000 }] };

const POOLER = "Keelson can't use PostgreSQL through a connection pooler. Point KEELSON_POSTGRES_URL at PostgreSQL itself.";

// Verifiers PostgreSQL 16.16 stored for fictional passwords on a throwaway server: plain ASCII; one SASLprep maps (a
// no-break space and a soft hyphen); one it refuses before normalising, so the raw password is used; one it accepts
// before normalising although its normalised form would be refused; and one with a character Unicode 3.2 hadn't assigned.
const POSTGRES_VERIFIERS: [string, string][] = [
  [
    "keelson-test-password",
    "SCRAM-SHA-256$4096:kdE4PPuVoD8B4ZUJtwaWbg==$ZSVN+zZKiVunSUWIqVQB7tdJ8ENeVddm1D7R7p1OrUE=:4DlW2WwvpHO+X3GMRy9dl2XuGHKGers7z8wTf+LRH5Y=",
  ],
  ["pass word­", "SCRAM-SHA-256$4096:3bxSl6wSRVzn9sg2fgpPOg==$B6hXb+w24aRUnGo+wfs0y++ld7Z+9mo0G/DFFRmh/Ds=:BMw+otrg0C7NFc/W4gXZH+8x+pgigEtAjev+islrfCU="],
  ["à", "SCRAM-SHA-256$4096:Duf2Z8MNfh42FQ6XgEgD5w==$nzkdV2mY7kahmmls3Q3yCBF5+w0DNgV63+qkCAGFKp8=:LKdPU01+mUdyX7jAw28LZBPeLSpgeeR9UnkrvagSnmQ="],
  ["יִ", "SCRAM-SHA-256$4096:SKiIynUfXTbAOdbnbyo1lw==$6ep5jcJ0vrrjiTLZA81rUW9BXSbds4WeLpwDMifv34k=:qo5H0KU7Ub+24MtxEeXEpLF6o+0jGeAYngcoDSXLyfE="],
  ["pw\u{1f100}", "SCRAM-SHA-256$4096:clfDbKD06+2Ny6fjSpOgnQ==$nRS2xBea2xEWdbgMebVxq0douZO/pJwPQHwMnHh4lsM=:ztY1aPvHF1dk5un3FbNsmW22rYXEv9LbnJS6y9+bx/w="],
];

describe("the connection URL", () => {
  const parsed = (url: string, passwordFile: string | null = null): PgConfig => {
    const r = parsePgUrl(url, passwordFile);
    assert.ok("config" in r, "problem" in r ? r.problem : url);
    return r.config;
  };
  const problem = (url: string, passwordFile: string | null = null): string => {
    const r = parsePgUrl(url, passwordFile);
    assert.ok("problem" in r, `${url} was accepted`);
    return r.problem;
  };

  test("a remote server gets verify-full with the system's authorities, and channel binding when it can", () => {
    assert.deepEqual(parsed("postgres://keelson_owner:s%40cret@db.internal/keelson"), {
      host: "db.internal",
      port: 5432,
      socketDir: null,
      database: "keelson",
      user: "keelson_owner",
      password: "s@cret",
      sslmode: "verify-full",
      sslrootcert: "system",
      channelBinding: "prefer",
      connectTimeoutMs: 10_000,
      allowNoPassword: false,
    });
    const required = parsed("postgresql://u@10.0.0.5:6543/db?sslmode=require&connect_timeout=3");
    assert.deepEqual([required.port, required.sslmode, required.channelBinding, required.connectTimeoutMs], [6543, "require", "require", 3000]);
    assert.equal(parsed("postgres://u@db.internal/k?sslmode=require&channel_binding=disable").channelBinding, "disable");
    const ca = join(dir, "ca.pem");
    assert.equal(parsed(`postgres://u@db.internal/k?sslmode=verify-ca&sslrootcert=${ca}`).sslrootcert, ca);
    const v6 = parsed("postgres://u@[2001:db8::1]:5433/k");
    assert.deepEqual([v6.host, v6.port, v6.sslmode], ["2001:db8::1", 5433, "verify-full"]);
  });

  test("this machine and a Unix socket need no TLS, and may let Keelson in without a password", () => {
    for (const host of ["localhost", "127.0.0.1", "127.8.9.10", "[::1]"]) {
      const cfg = parsed(`postgres://u@${host}/k`);
      assert.deepEqual([cfg.sslmode, cfg.channelBinding, cfg.allowNoPassword], ["disable", "disable", true], host);
    }
    assert.deepEqual(parsed("postgres://u@/k?host=/var/run/postgresql"), {
      host: null,
      port: 5432,
      socketDir: "/var/run/postgresql",
      database: "k",
      user: "u",
      password: null,
      sslmode: "disable",
      sslrootcert: "system",
      channelBinding: "disable",
      connectTimeoutMs: 10_000,
      allowNoPassword: true,
    });
    assert.equal(parsed("postgres://u@localhost/k?sslmode=verify-full").sslmode, "verify-full");
    const cases: [string | null, boolean][] = [
      ["localhost", true],
      ["LOCALHOST", true],
      ["127.0.0.1", true],
      ["127.255.0.1", true],
      ["::1", true],
      ["[::1]", true],
      ["::ffff:127.0.0.1", true],
      [null, true],
      ["10.0.0.1", false],
      ["128.0.0.1", false],
      ["::2", false],
      ["::ffff:10.0.0.1", false],
      ["db.internal", false],
      ["localhost.example.test", false],
    ];
    for (const [host, loopback] of cases) assert.equal(isLoopback(host), loopback, String(host));
  });

  test("anything that could weaken TLS, or that Keelson doesn't support, is refused with the fix", () => {
    const cases: [string, string][] = [
      ["mysql://u:s3cret-pw@h/k", "The PostgreSQL URL must start with postgres:// or postgresql://."],
      [
        "postgres://u:s3cret-pw@h/k?sslmode=prefer",
        "sslmode=prefer isn't supported: it falls back to plain text without saying so. Use verify-full, verify-ca or require, or disable on a trusted network.",
      ],
      [
        "postgres://u:s3cret-pw@h/k?sslmode=allow",
        "sslmode=allow isn't supported: it falls back to plain text without saying so. Use verify-full, verify-ca or require, or disable on a trusted network.",
      ],
      ["postgres://u:s3cret-pw@h/k?sslmode=on", "sslmode must be disable, require, verify-ca or verify-full."],
      ["postgres://u:s3cret-pw@h/k?application_name=x", "Keelson doesn't support the PostgreSQL URL option application_name."],
      ["postgres://u:s3cret-pw@h/k?password=s3cret-pw", "Keelson doesn't support the PostgreSQL URL option password."],
      ["postgres://u:s3cret-pw@h/k?sslmode=require&sslmode=disable", "The PostgreSQL URL gives the option sslmode twice."],
      [
        "postgres://u:s3cret-pw@h/k?sslmode=disable&channel_binding=require",
        "channel_binding=require needs TLS. Set sslmode to verify-full, verify-ca or require.",
      ],
      ["postgres://u:s3cret-pw@h/k?channel_binding=maybe", "channel_binding must be require, prefer or disable."],
      ["postgres://u:s3cret-pw@h/k?sslmode=verify-ca", "sslmode=verify-ca needs sslrootcert: the file of the authority that signed the server's certificate."],
      ["postgres://u:s3cret-pw@h/k?sslrootcert=", "sslrootcert must be the path of a PEM file, or system."],
      ["postgres://u:s3cret-pw@/k?host=/run/pg&sslmode=require", "A Unix socket doesn't use TLS. Remove sslmode, or set sslmode=disable."],
      ["postgres://u:s3cret-pw@/k?host=relative/dir", "The PostgreSQL URL's host option must be the absolute path of the folder holding PostgreSQL's socket."],
      [
        "postgres://u:s3cret-pw@h/k?host=/run/pg",
        "The PostgreSQL URL gives a host and the host option. Use the host option only for a Unix socket's folder, with an empty host: postgres://user@/database?host=/var/run/postgresql.",
      ],
      [
        "postgres://u:s3cret-pw@/k",
        "The PostgreSQL URL has no host. Name the server, or give a Unix socket's folder: postgres://user@/database?host=/var/run/postgresql.",
      ],
      ["postgres://u:s3cret-pw@h1,h2/k", "The PostgreSQL URL names several hosts. Keelson connects to one: name only the primary."],
      ["postgres://h/k", "The PostgreSQL URL must name a user: postgres://user@host/database."],
      ["postgres://u:s3cret-pw@h", "The PostgreSQL URL must name a database: postgres://user@host/database."],
      ["postgres://u:s3cret-pw@h:0/k", "The PostgreSQL URL's port must be a whole number from 1 to 65535."],
      ["postgres://u:s3cret-pw@h:65536/k", "The PostgreSQL URL's port must be a whole number from 1 to 65535."],
      ["postgres://u:s3cret-pw@h/k?connect_timeout=0", "connect_timeout must be a whole number of seconds from 1 to 120."],
      ["postgres://u:s3cret-pw@h/k?connect_timeout=121", "connect_timeout must be a whole number of seconds from 1 to 120."],
      [
        "postgres://u:s3cret-pw@2001:db8::1/k",
        "The PostgreSQL URL's host has a colon. Write an IPv6 address in brackets: postgres://user@[2001:db8::1]:5432/database.",
      ],
      ["postgres://u:s3cret-pw@[db.internal]/k", "The PostgreSQL URL's host in [ ] isn't an IPv6 address."],
      ["postgres://u:s3cret-pw@bad_host!/k", "The PostgreSQL URL's host isn't a valid host name or address."],
      ["postgres://u:s3cret#pw@h/k", "The PostgreSQL URL holds a #. Write a # in the password or another part as %23."],
      ["postgres://u:s3cret%zzpw@h/k", "The PostgreSQL URL's password has a % that isn't followed by two hex digits; write a % as %25."],
      ["postgres://u:s3cret%C3pw@h/k", "The PostgreSQL URL's password isn't valid UTF-8 once its %-escapes are decoded."],
    ];
    for (const [url, message] of cases) {
      assert.equal(problem(url), message, url);
      assert.ok(!message.includes("s3cret"), url);
    }
  });

  test("the password can come from a file, never from both places", () => {
    const pw = file("from-the-file\n");
    assert.equal(parsed("postgres://u@db.internal/k", pw).password, "from-the-file");
    assert.equal(parsed("postgres://u@db.internal/k", file("crlf-ended\r\n")).password, "crlf-ended");
    assert.equal(
      problem("postgres://u:in-the-url@db.internal/k", pw),
      "Give the PostgreSQL password in KEELSON_POSTGRES_URL or in KEELSON_POSTGRES_PASSWORD_FILE, not both.",
    );
    assert.equal(problem("postgres://u@db.internal/k", file("\n")), "KEELSON_POSTGRES_PASSWORD_FILE is empty. Put the PostgreSQL password in it.");
    assert.equal(problem("postgres://u@db.internal/k", file(Buffer.from([0x70, 0xff, 0xfe]))), "KEELSON_POSTGRES_PASSWORD_FILE isn't UTF-8 text.");
    assert.equal(
      problem("postgres://u@db.internal/k", file("nul\0inside")),
      "KEELSON_POSTGRES_PASSWORD_FILE holds a NUL character, which a PostgreSQL password can't.",
    );
    const missing = join(dir, "no-such-password-file");
    assert.equal(
      problem("postgres://u@db.internal/k", missing),
      `KEELSON_POSTGRES_PASSWORD_FILE can't be read (ENOENT). Check that ${missing} exists and Keelson may read it.`,
    );
  });

  test("describePg names the server and its TLS, never the password or an option", () => {
    const remote = parsed("postgres://keelson_owner:s3cret-pw@db.internal/keelson?sslrootcert=/etc/keelson/ca.pem&connect_timeout=5");
    assert.equal(describePg(remote), "postgres://keelson_owner@db.internal:5432/keelson (TLS verify-full)");
    assert.equal(describePg(parsed("postgres://u:s3cret-pw@[::1]:5433/k")), "postgres://u@[::1]:5433/k (no TLS)");
    assert.equal(describePg(parsed("postgres://u@/k?host=/var/run/postgresql")), "postgres://u@/k (Unix socket /var/run/postgresql)");
    assert.equal(describePg(parsed("postgres://u@:6000/k?host=/tmp")), "postgres://u@/k (Unix socket /tmp, port 6000)");
    assert.equal(
      describePg(parsed("postgres://odd%20user@db.internal/odd%2Fdb?sslmode=require")),
      "postgres://odd%20user@db.internal:5432/odd%2Fdb (TLS require)",
    );
  });
});

describe("SCRAM", () => {
  const RFC_FIRST = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
  const RFC_FINAL = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";
  const rfcClient = () => scramClient({ binding: null, tls: false, nonce: "rOprNGfwEbeRWgbNEkqO", user: "user" });

  test("RFC 7677's exchange", async () => {
    const client = rfcClient();
    assert.equal(client.mechanism, "SCRAM-SHA-256");
    assert.equal(client.first.toString(), "n,,n=user,r=rOprNGfwEbeRWgbNEkqO");
    const final = await client.final(RFC_FIRST, "pencil");
    assert.equal(final.toString(), "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=");
    client.verify(RFC_FINAL);
  });

  test("a server that can't prove it holds the verifier is refused", async () => {
    for (const serverFinal of [
      "v=AAAATRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=",
      "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4",
      "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5n",
      "v=",
      "e=invalid-proof",
      `x=1,${RFC_FINAL}`,
      "",
    ]) {
      const client = rfcClient();
      await client.final(RFC_FIRST, "pencil");
      assert.throws(() => client.verify(serverFinal), { message: NOT_PROVEN }, serverFinal);
    }
    assert.throws(() => rfcClient().verify(RFC_FINAL), { message: NOT_PROVEN }, "before the client's final message");
    const twice = rfcClient();
    await twice.final(RFC_FIRST, "pencil");
    twice.verify(RFC_FINAL);
    assert.throws(() => twice.verify(RFC_FINAL), { message: NOT_PROVEN }, "a second time");
  });

  test("a server's first message that would weaken the exchange or stall Keelson is refused", async () => {
    const nonce = "fyko+d2lbbFgONRv9qkxdawL";
    const salt = "QSXCR+Q6sek8bf92";
    const cases: [string, string][] = [
      [`m=ext,r=${nonce}abc,s=${salt},i=4096`, "PostgreSQL asked for a SCRAM extension Keelson doesn't support. The connection was closed."],
      [
        `r=other${nonce},s=${salt},i=4096`,
        "PostgreSQL's SCRAM message doesn't continue Keelson's nonce, as the server holding the password would. The connection was closed.",
      ],
      [
        `r=${nonce},s=${salt},i=4096`,
        "PostgreSQL's SCRAM message doesn't continue Keelson's nonce, as the server holding the password would. The connection was closed.",
      ],
      [`r=${nonce}abc,s=,i=4096`, "PostgreSQL's SCRAM message has no valid salt. The connection was closed."],
      [`r=${nonce}abc,s=not*base64,i=4096`, "PostgreSQL's SCRAM message has no valid salt. The connection was closed."],
      [`r=${nonce}abc,s=${salt},i=0`, "PostgreSQL asked for 0 SCRAM iterations; Keelson accepts 1 to 1,000,000. The connection was closed."],
      [
        `r=${nonce}abc,s=${salt},i=${MAX_ITERATIONS + 1}`,
        "PostgreSQL asked for 1000001 SCRAM iterations; Keelson accepts 1 to 1,000,000. The connection was closed.",
      ],
      [
        `r=${nonce}abc,s=${salt},i=lots`,
        "PostgreSQL asked for an invalid number of SCRAM iterations; Keelson accepts 1 to 1,000,000. The connection was closed.",
      ],
      [`s=${salt},r=${nonce}abc,i=4096`, "PostgreSQL's SCRAM message isn't valid. The connection was closed."],
      ["garbage", "PostgreSQL's SCRAM message isn't valid. The connection was closed."],
    ];
    for (const [serverFirst, message] of cases) {
      const e = await rejection(scramClient({ binding: null, tls: true, nonce }).final(serverFirst, "pencil"));
      assert.equal((e as Error).message, message, serverFirst);
    }
    const again = scramClient({ binding: null, tls: false, nonce });
    await again.final(`r=${nonce}abc,s=${salt},i=1`, "pencil");
    const e = await rejection(again.final(`r=${nonce}abc,s=${salt},i=1`, "pencil"));
    assert.equal((e as Error).message, "PostgreSQL sent SCRAM's first message twice. The connection was closed.");
  });

  test("the GS2 header says whether Keelson binds to the channel, could have, or couldn't", async () => {
    const binding = Buffer.alloc(32, 0xab);
    const plus = scramClient({ binding, tls: true });
    assert.equal(plus.mechanism, "SCRAM-SHA-256-PLUS");
    const first = plus.first.toString();
    assert.match(first, /^p=tls-server-end-point,,n=,r=[A-Za-z0-9+/]{24}$/);
    const nonce = first.slice(first.lastIndexOf("r=") + 2);
    const final = (await plus.final(`r=${nonce}xyz,s=QSXCR+Q6sek8bf92,i=1`, "pencil")).toString();
    assert.equal(final.split(",")[0], `c=${Buffer.concat([Buffer.from("p=tls-server-end-point,,"), binding]).toString("base64")}`);
    const could = scramClient({ binding: null, tls: true });
    assert.equal(could.mechanism, "SCRAM-SHA-256");
    assert.match(could.first.toString(), /^y,,n=,r=/);
    assert.match(scramClient({ binding: null, tls: false }).first.toString(), /^n,,n=,r=/);
    // A fresh nonce for each exchange.
    assert.notEqual(scramClient({ binding: null, tls: false }).first.toString(), scramClient({ binding: null, tls: false }).first.toString());
  });

  test("channel binding hashes the certificate with its signature's hash, and has none for Ed25519 and RSA-PSS", () => {
    const expected: [MockSignature, string, string | null][] = [
      ["ecdsa-sha1", "1.2.840.10045.4.1", "sha256"],
      ["ecdsa-sha256", "1.2.840.10045.4.3.2", "sha256"],
      ["ecdsa-sha384", "1.2.840.10045.4.3.3", "sha384"],
      ["ecdsa-sha512", "1.2.840.10045.4.3.4", "sha512"],
      ["ed25519", "1.3.101.112", null],
      ["rsa-pss", "1.2.840.113549.1.1.10", null],
    ];
    for (const [signature, oid, hash] of expected) {
      const certs = mockCertificates({ signature });
      assert.equal(signatureAlgorithm(certs.der), oid, signature);
      const binding = endpointBinding(certs.der);
      assert.deepEqual(binding, hash ? createHash(hash).update(certs.der).digest() : null, signature);
      assert.deepEqual(binding, certs.binding, signature);
    }
    assert.equal(signatureAlgorithm(Buffer.from([0x30, 0x03, 0x02, 0x01, 0x01])), null);
    assert.equal(endpointBinding(Buffer.alloc(0)), null);
  });

  test("scramVerifier makes what PostgreSQL stores, SASLprep included", () => {
    for (const [password, stored] of POSTGRES_VERIFIERS) {
      const m = /^SCRAM-SHA-256\$(\d+):([^$]+)\$/.exec(stored);
      assert.ok(m);
      assert.equal(scramVerifier(password, { salt: Buffer.from(m[2], "base64"), iterations: Number(m[1]) }), stored, JSON.stringify(password));
    }
    const made = scramVerifier("keelson-test-password");
    assert.match(made, /^SCRAM-SHA-256\$4096:[A-Za-z0-9+/]{22}==\$[A-Za-z0-9+/]{43}=:[A-Za-z0-9+/]{43}=$/);
    assert.notEqual(made, scramVerifier("keelson-test-password"), "a fresh salt each time");
    assert.throws(() => scramVerifier("x", { iterations: 0 }), RangeError);
    assert.throws(() => scramVerifier("x", { iterations: MAX_ITERATIONS + 1 }), RangeError);
    assert.throws(() => scramVerifier("x", { salt: Buffer.alloc(0) }), RangeError);
  });

  test("SASLprep prepares a password as PostgreSQL does", () => {
    assert.equal(saslprep("plain ASCII, even \u0007"), "plain ASCII, even \u0007");
    assert.equal(saslprep("I­X"), "IX");
    assert.equal(saslprep("user name"), "user name");
    assert.equal(saslprep("ª"), "a");
    assert.equal(saslprep("xⅨ"), "xIX");
    assert.equal(saslprep("اب"), "اب");
    // Refused, so the raw password is used.
    assert.equal(saslprep("­"), null);
    assert.equal(saslprep("café\u0007"), null);
    assert.equal(saslprep("ا1"), null);
    assert.equal(saslprep("اxا"), null);
    assert.equal(saslprep("pw\u{1f100}"), null);
    // PostgreSQL checks the mapped password before normalising it, where RFC 4013 checks the normalised one.
    assert.equal(saslprep("à"), null);
    assert.equal(saslprep("יִ"), "יִ".normalize("NFKC"));
  });
});

describe("connecting", () => {
  test("the startup message carries the settings Keelson reads text by, and nothing else", async () => {
    const mock = await server();
    const c = await open(mock.config(), { applicationName: "keelson-writer" });
    assert.deepEqual(mock.connections[0].startup, {
      user: MOCK_PG_USER,
      database: "keelson",
      application_name: "keelson-writer",
      client_encoding: "UTF8",
      DateStyle: "ISO, YMD",
      TimeZone: "UTC",
      IntervalStyle: "iso_8601",
      extra_float_digits: "3",
    });
    assert.equal(c.pid, mock.connections[0].pid);
    assert.equal(c.serverVersion, 160006);
    assert.equal(c.parameters.get("server_version"), "16.6 (Mock)");
    assert.equal(c.parameters.get("application_name"), "keelson-writer");
    assert.equal(c.broken, false);
    assert.deepEqual(c.warnings, []);
    assert.deepEqual((await c.query("SELECT 1")).rows, [[1]]);
    await open(mock.config());
    assert.equal(mock.connections[1].startup?.application_name, "keelson");
  });

  test("server_version is read as server_version_num gives it", () => {
    assert.equal(versionNumber("17.4"), 170004);
    assert.equal(versionNumber("16.6 (Debian 16.6-1.pgdg120+1)"), 160006);
    assert.equal(versionNumber("18beta1"), 180000);
    assert.equal(versionNumber("18devel"), 180000);
    assert.equal(versionNumber("9.6.24"), 90624);
    assert.equal(versionNumber("not a version"), 0);
    assert.equal(versionNumber(undefined), 0);
  });

  test("a connection whose settings Keelson can't read text by is refused", async () => {
    const wrong: [string, string | null][] = [
      ["client_encoding", "SQL_ASCII"],
      ["DateStyle", "Postgres, MDY"],
      ["TimeZone", "Europe/Berlin"],
      ["IntervalStyle", "postgres"],
      ["standard_conforming_strings", "off"],
      ["integer_datetimes", null],
    ];
    const mock = await server();
    for (const [name, value] of wrong) {
      mock.options.parameters = { [name]: value };
      await refused(PgConnection.connect(mock.config()), "KEELSON_CONNECT", `PostgreSQL didn't accept the connection settings Keelson needs: ${name}.`);
    }
  });

  test("BackendKeyData's key is read at its own length, and a CancelRequest carries it", async () => {
    const key = Buffer.alloc(32, 0x5a);
    const mock = await server({ key, answer: script({ "SELECT wait": WAIT }) });
    const c = await open(mock.config());
    const waiting = c.query("SELECT wait");
    await until(() => mock.connections[0].waiting, "the statement to wait");
    // The command settles while cancel() still waits for its socket to close, so it is watched first.
    const cancelling = c.cancel();
    await refused(waiting, "KEELSON_CANCELLED", "The command was cancelled.");
    await cancelling;
    assert.deepEqual(mock.cancels, [{ pid: c.pid, key: key.toString("hex"), matched: true }]);
  });

  test("NegotiateProtocolVersion is accepted only for what Keelson asked: 3.0 and no options", async () => {
    const mock = await server({ negotiate: { minor: 0, options: [] } });
    await open(mock.config());
    mock.options.negotiate = { minor: 0, options: ["_pq_.compression"] };
    await refused(
      PgConnection.connect(mock.config()),
      "KEELSON_PROTOCOL",
      "PostgreSQL answered with protocol version 3.0 and 1 unknown options, which Keelson doesn't use.",
    );
    mock.options.negotiate = { minor: 2, options: [] };
    await refused(
      PgConnection.connect(mock.config()),
      "KEELSON_PROTOCOL",
      "PostgreSQL answered with protocol version 3.2 and 0 unknown options, which Keelson doesn't use.",
    );
  });

  test("a ParameterStatus before AuthenticationOk is refused: PostgreSQL reports its settings only once it let Keelson in", async () => {
    const mock = await server({ beforeAuth: pgMessage("S", Buffer.from("application_name\0early\0")) });
    await refused(PgConnection.connect(mock.config()), "KEELSON_PROTOCOL", "PostgreSQL sent a message Keelson doesn't expect.");
    mock.options.beforeAuth = undefined;
    const c = await open(mock.config());
    assert.equal(c.parameters.get("application_name"), "keelson");
  });

  test("a server that refuses at startup is reported in its own words", async () => {
    const mock = await server({ startupError: { code: "3D000", message: 'database "keelson" does not exist' } });
    await refused(PgConnection.connect(mock.config()), "KEELSON_CONNECT", 'database "keelson" does not exist');
    mock.options.startupError = {
      code: "28000",
      message: 'no pg_hba.conf entry for host "127.0.0.1", user "keelson_owner", database "keelson", no encryption',
    };
    await refused(PgConnection.connect(mock.config()), "KEELSON_AUTH", /^no pg_hba\.conf entry for host/);
    mock.options.startupError = { code: "53300", message: "sorry, too many clients already" };
    await refused(PgConnection.connect(mock.config()), "KEELSON_CONNECT", "sorry, too many clients already");
  });

  test("connect_timeout covers TLS, the startup and signing in", async () => {
    for (const hang of ["ssl", "startup", "ready"] as const) {
      const mock = await server({ hang });
      const started = Date.now();
      await refused(
        PgConnection.connect(mock.config({ sslmode: hang === "ssl" ? "require" : "disable", connectTimeoutMs: 300 })),
        "KEELSON_CONNECT",
        `PostgreSQL at 127.0.0.1:${mock.port} didn't answer within 0.3 seconds.`,
      );
      const took = Date.now() - started;
      assert.ok(took >= 280 && took < 5000, `${hang}: ${took} ms`);
      await until(() => mock.connections[0]?.closed === true, `the socket to close (${hang})`);
    }
  });

  test("an AbortSignal stops connecting", async () => {
    const mock = await server({ hang: "startup" });
    const ac = new AbortController();
    const connecting = PgConnection.connect(mock.config(), { signal: ac.signal });
    await until(() => mock.connections[0]?.startup != null, "the startup message");
    ac.abort();
    await refused(connecting, "KEELSON_CANCELLED", "Keelson stopped connecting to PostgreSQL.");
    await until(() => mock.connections[0].closed, "the socket to close");
    await refused(PgConnection.connect(mock.config(), { signal: AbortSignal.abort() }), "KEELSON_CANCELLED", "Keelson stopped connecting to PostgreSQL.");
    await sleep(50);
    assert.equal(mock.connections.length, 1, "an aborted signal opens no socket");
  });

  test("a server that isn't there is named, with the reason", async () => {
    const gone = await startMockPostgres();
    const cfg = gone.config();
    await gone.close();
    await refused(PgConnection.connect(cfg), "KEELSON_CONNECT", `PostgreSQL at 127.0.0.1:${cfg.port} refused the connection.`);
    await refused(
      PgConnection.connect({ ...cfg, host: null, socketDir: dir }),
      "KEELSON_CONNECT",
      `There's no PostgreSQL socket at ${join(dir, `.s.PGSQL.${cfg.port}`)}.`,
    );
  });

  test("a Unix socket needs no TLS, and its CancelRequest goes over the socket too", async () => {
    const mock = await server({ answer: script({ "SELECT wait": WAIT }) }, { unixSocket: true });
    const cfg = mock.config();
    assert.equal(cfg.host, null);
    const c = await open(cfg);
    assert.equal(mock.connections[0].ssl, false);
    assert.deepEqual((await c.query("SELECT 1")).rows, [[1]]);
    const waiting = c.query("SELECT wait");
    await until(() => mock.connections[0].waiting, "the statement to wait");
    const cancelling = c.cancel();
    await refused(waiting, "KEELSON_CANCELLED", "The command was cancelled.");
    await cancelling;
    assert.deepEqual(
      mock.cancels.map((x) => x.matched),
      [true],
    );
  });
});

describe("TLS", () => {
  test("verify-full checks the authority and the name, asks for postgresql by ALPN, and sends no address as SNI", async () => {
    const mock = await server();
    const byName = await open(mock.config({ host: "localhost", sslmode: "verify-full" }));
    const first = mock.connections[0];
    assert.deepEqual([first.ssl, first.tls, first.alpn, first.servername, first.mechanism], [true, true, "postgresql", "localhost", "SCRAM-SHA-256-PLUS"]);
    assert.deepEqual((await byName.query("SELECT 1")).rows, [[1]]);
    await open(mock.config({ sslmode: "verify-full" }));
    assert.equal(mock.connections[1].servername, null);
    await open(mock.config({ sslmode: "verify-ca" }));
    assert.equal(mock.connections[2].tls, true);
  });

  test("a certificate from another authority, for another name, expired or not yet valid is refused", async () => {
    const mock = await server();
    const other = file(mockCertificates().ca);
    const untrusted = `PostgreSQL at 127.0.0.1:${mock.port} presented a certificate that isn't signed by the authority in ${other}.`;
    await refused(PgConnection.connect(mock.config({ sslmode: "verify-full", sslrootcert: other })), "KEELSON_TLS", untrusted);
    await refused(PgConnection.connect(mock.config({ sslmode: "verify-ca", sslrootcert: other })), "KEELSON_TLS", untrusted);
    // require encrypts without checking, and binds the sign-in to the certificate it saw.
    await open(mock.config({ sslmode: "require", sslrootcert: other }));
    assert.equal(mock.connections.at(-1)?.mechanism, "SCRAM-SHA-256-PLUS");

    const elsewhere = mockCertificates({ names: ["db.example.test"] });
    mock.options.tls = { cert: elsewhere.cert, key: elsewhere.key, binding: elsewhere.binding };
    const ca = file(elsewhere.ca);
    await refused(
      PgConnection.connect(mock.config({ sslmode: "verify-full", sslrootcert: ca })),
      "KEELSON_TLS",
      `PostgreSQL at 127.0.0.1:${mock.port} presented a certificate for another name than 127.0.0.1.`,
    );
    await open(mock.config({ sslmode: "verify-ca", sslrootcert: ca }));

    const day = 86_400_000;
    const expired = mockCertificates({ notBefore: new Date(Date.now() - 400 * day), notAfter: new Date(Date.now() - day) });
    mock.options.tls = { cert: expired.cert, key: expired.key, binding: expired.binding };
    await refused(
      PgConnection.connect(mock.config({ sslmode: "verify-full", sslrootcert: file(expired.ca) })),
      "KEELSON_TLS",
      `PostgreSQL at 127.0.0.1:${mock.port} presented a certificate that has expired.`,
    );
    const early = mockCertificates({ notBefore: new Date(Date.now() + day), notAfter: new Date(Date.now() + 400 * day) });
    mock.options.tls = { cert: early.cert, key: early.key, binding: early.binding };
    await refused(
      PgConnection.connect(mock.config({ sslmode: "verify-full", sslrootcert: file(early.ca) })),
      "KEELSON_TLS",
      `PostgreSQL at 127.0.0.1:${mock.port} presented a certificate that isn't valid yet.`,
    );
  });

  test("an unreadable sslrootcert, or the system's authorities for a private one, are refused", async () => {
    const mock = await server();
    const missing = join(dir, "missing-ca.pem");
    await refused(
      PgConnection.connect(mock.config({ sslmode: "verify-full", sslrootcert: missing })),
      "KEELSON_TLS",
      `Keelson can't read sslrootcert ${missing} (ENOENT).`,
    );
    const notPem = file("not a certificate");
    await refused(
      PgConnection.connect(mock.config({ sslmode: "verify-full", sslrootcert: notPem })),
      "KEELSON_TLS",
      `sslrootcert ${notPem} holds no PEM certificate.`,
    );
    await refused(
      PgConnection.connect(mock.config({ sslmode: "verify-full", sslrootcert: "system" })),
      "KEELSON_TLS",
      `PostgreSQL at 127.0.0.1:${mock.port} presented a certificate that isn't signed by an authority Keelson trusts.`,
    );
  });

  test("a server that refuses TLS, doesn't know SSLRequest, or sends data before the handshake is refused", async () => {
    const mock = await server({ ssl: "refuse" });
    await refused(
      PgConnection.connect(mock.config({ sslmode: "verify-full" })),
      "KEELSON_TLS",
      "PostgreSQL at 127.0.0.1 doesn't accept TLS. Set sslmode=disable only if the network between Keelson and PostgreSQL is trusted.",
    );
    mock.options.ssl = "error";
    await refused(
      PgConnection.connect(mock.config({ sslmode: "require" })),
      "KEELSON_TLS",
      "PostgreSQL at 127.0.0.1 didn't answer Keelson's request for TLS as PostgreSQL does. Check the host and port.",
    );
    mock.options.ssl = "inject";
    await refused(
      PgConnection.connect(mock.config({ sslmode: "verify-full" })),
      "KEELSON_TLS",
      "PostgreSQL at 127.0.0.1 sent data before the TLS handshake, which someone on the network may have injected. The connection was closed.",
    );
    assert.ok(
      mock.connections.every((c) => c.startup === null),
      "no startup message was sent",
    );
  });
});

describe("signing in", () => {
  test("SCRAM-SHA-256-PLUS binds to the certificate with its signature's hash", async () => {
    for (const signature of ["ecdsa-sha1", "ecdsa-sha256", "ecdsa-sha384", "ecdsa-sha512"] as const) {
      const certs = mockCertificates({ signature });
      const mock = await server({ tls: { cert: certs.cert, key: certs.key, binding: certs.binding } });
      const c = await open(mock.config({ sslmode: "require" }));
      const conn = mock.connections[0];
      assert.deepEqual([conn.mechanism, conn.gs2], ["SCRAM-SHA-256-PLUS", "p=tls-server-end-point,,"], signature);
      assert.deepEqual(conn.binding, certs.binding, signature);
      assert.deepEqual(c.warnings, []);
    }
  });

  test("a server that offers only SCRAM-SHA-256: refused when binding is required, y,, over TLS and n,, without", async () => {
    const mock = await server({ offerPlus: false });
    await refused(
      PgConnection.connect(mock.config({ sslmode: "require" })),
      "KEELSON_AUTH",
      "PostgreSQL didn't offer channel binding, which sslmode=require needs. Use sslmode=verify-full, or set channel_binding=disable.",
    );
    await refused(
      PgConnection.connect(mock.config({ sslmode: "verify-full", channelBinding: "require" })),
      "KEELSON_AUTH",
      "PostgreSQL didn't offer channel binding, which channel_binding=require needs. Set channel_binding=prefer or disable.",
    );
    await open(mock.config({ sslmode: "verify-full" }));
    assert.deepEqual([mock.connections.at(-1)?.mechanism, mock.connections.at(-1)?.gs2], ["SCRAM-SHA-256", "y,,"]);
    await open(mock.config());
    assert.deepEqual([mock.connections.at(-1)?.mechanism, mock.connections.at(-1)?.gs2], ["SCRAM-SHA-256", "n,,"]);
  });

  test("someone in the middle who hides SCRAM-SHA-256-PLUS is caught: Keelson says y,, and the server refuses", async () => {
    const mock = await server({ stripPlus: true });
    await refused(PgConnection.connect(mock.config({ sslmode: "verify-full" })), "KEELSON_CONNECT", "SCRAM channel binding negotiation error");
    assert.equal(mock.connections[0].gs2, "y,,");
    await refused(PgConnection.connect(mock.config({ sslmode: "require" })), "KEELSON_AUTH", /^PostgreSQL didn't offer channel binding/);
  });

  test("a certificate signed with Ed25519 or RSA-PSS can't be bound to", async () => {
    for (const signature of ["ed25519", "rsa-pss"] as const) {
      const certs = mockCertificates({ signature });
      const ca = file(certs.ca);
      const mock = await server({ tls: { cert: certs.cert, key: certs.key, binding: null } });
      await refused(
        PgConnection.connect(mock.config({ sslmode: "require" })),
        "KEELSON_AUTH",
        "Channel binding isn't possible with this server's certificate. Its signature (such as Ed25519 or RSA-PSS) has no hash to bind with, and sslmode=require needs binding. Use sslmode=verify-full, or set channel_binding=disable.",
      );
      await refused(
        PgConnection.connect(mock.config({ sslmode: "verify-full", sslrootcert: ca, channelBinding: "require" })),
        "KEELSON_AUTH",
        "Channel binding isn't possible with this server's certificate. Its signature (such as Ed25519 or RSA-PSS) has no hash to bind with, and channel_binding=require needs binding. Set channel_binding=prefer or disable.",
      );
      const c = await open(mock.config({ sslmode: "verify-full", sslrootcert: ca }));
      assert.deepEqual([mock.connections.at(-1)?.mechanism, mock.connections.at(-1)?.gs2], ["SCRAM-SHA-256", "n,,"], signature);
      assert.deepEqual(c.warnings, ["Channel binding isn't possible with this server's certificate."]);
      mock.options.auth = "scram-plus-only";
      await refused(
        PgConnection.connect(mock.config({ sslmode: "verify-full", sslrootcert: ca })),
        "KEELSON_AUTH",
        "PostgreSQL offered only SCRAM-SHA-256-PLUS, and channel binding isn't possible with this server's certificate.",
      );
    }
  });

  test("channel_binding=disable signs in without binding, even when it is offered", async () => {
    const mock = await server();
    await open(mock.config({ sslmode: "verify-full", channelBinding: "disable" }));
    assert.deepEqual([mock.connections[0].mechanism, mock.connections[0].gs2], ["SCRAM-SHA-256", "n,,"]);
    mock.options.auth = "scram-plus-only";
    await refused(
      PgConnection.connect(mock.config({ sslmode: "verify-full", channelBinding: "disable" })),
      "KEELSON_AUTH",
      "PostgreSQL offered only SCRAM-SHA-256-PLUS, which needs channel binding over TLS.",
    );
  });

  test("being let in without a password is accepted only on this machine", async () => {
    const mock = await server({ auth: "trust" });
    await refused(
      PgConnection.connect(mock.config({ password: null })),
      "KEELSON_AUTH",
      "PostgreSQL let Keelson in without checking a password. Keelson only uses a PostgreSQL that checks passwords, except on this machine.",
    );
    await open(mock.config({ password: null, allowNoPassword: true }));
    const local = await server({ auth: "trust" }, { unixSocket: true });
    const fromUrl = parsePgUrl(`postgres://${MOCK_PG_USER}@/keelson?host=${local.socketDir}`, null);
    assert.ok("config" in fromUrl);
    assert.equal(fromUrl.config.allowNoPassword, true);
    const c = await open(fromUrl.config);
    assert.deepEqual((await c.query("SELECT 1")).rows, [[1]]);
  });

  test("every way of signing in but SCRAM is refused, naming it", async () => {
    const cases: [MockAuth, string][] = [
      [
        "cleartext",
        "PostgreSQL asked for a password in plain text. Keelson signs in only with SCRAM-SHA-256: set password_encryption = 'scram-sha-256' and set the role's password again.",
      ],
      [
        "md5",
        "PostgreSQL asked for an MD5 password. Keelson signs in only with SCRAM-SHA-256: set password_encryption = 'scram-sha-256' and set the role's password again.",
      ],
      ["kerberos", "PostgreSQL asked for Kerberos V5 authentication, which Keelson doesn't support. Keelson signs in only with SCRAM-SHA-256."],
      ["gss", "PostgreSQL asked for GSSAPI authentication, which Keelson doesn't support. Keelson signs in only with SCRAM-SHA-256."],
      ["sspi", "PostgreSQL asked for SSPI authentication, which Keelson doesn't support. Keelson signs in only with SCRAM-SHA-256."],
      ["sasl-other", "PostgreSQL asked to sign in with OAUTHBEARER. Keelson signs in only with SCRAM-SHA-256."],
      ["unknown", "PostgreSQL asked for an authentication method Keelson doesn't know (42). Keelson signs in only with SCRAM-SHA-256."],
    ];
    const mock = await server();
    for (const [auth, message] of cases) {
      mock.options.auth = auth;
      await refused(PgConnection.connect(mock.config()), "KEELSON_AUTH", message);
    }
  });

  test("a server that misbehaves in SCRAM is refused before anything runs", async () => {
    const cases: [MockMisbehaviour, string][] = [
      ["signature", NOT_PROVEN],
      ["server-error", NOT_PROVEN],
      ["no-verifier", NOT_PROVEN],
      ["ok-before-final", NOT_PROVEN],
      ["early-ok", NOT_PROVEN],
      ["nonce", "PostgreSQL's SCRAM message doesn't continue Keelson's nonce, as the server holding the password would. The connection was closed."],
      ["iterations", "PostgreSQL asked for 2000000 SCRAM iterations; Keelson accepts 1 to 1,000,000. The connection was closed."],
      ["extension", "PostgreSQL asked for a SCRAM extension Keelson doesn't support. The connection was closed."],
    ];
    const mock = await server();
    for (const [misbehave, message] of cases) {
      mock.options.misbehave = misbehave;
      await refused(PgConnection.connect(mock.config()), "KEELSON_AUTH", message);
    }
    assert.ok(
      mock.connections.every((c) => !c.ready || c.messages.length === 0),
      "no statement was sent",
    );
  });

  test("a wrong password, or none, is refused", async () => {
    const mock = await server({ password: "the-servers-own-password" });
    await refused(PgConnection.connect(mock.config({ password: MOCK_PG_PASSWORD })), "KEELSON_AUTH", `PostgreSQL refused the password for ${MOCK_PG_USER}.`);
    await refused(
      PgConnection.connect(mock.config({ password: null })),
      "KEELSON_AUTH",
      `PostgreSQL asked for the password of ${MOCK_PG_USER}, and Keelson wasn't given one.`,
    );
  });

  test("a verifier PostgreSQL made signs Keelson in, SASLprep included", async () => {
    for (const [password, verifier] of POSTGRES_VERIFIERS) {
      const mock = await server({ verifier });
      const c = await open(mock.config({ password }));
      assert.deepEqual((await c.query("SELECT 1")).rows, [[1]], JSON.stringify(password));
    }
  });
});

describe("pipelines", () => {
  test("a pipeline goes in one write: unnamed statements, text format, one Sync", async () => {
    const mock = await server({
      answer: script({
        "SELECT $1::int, $2::text": {
          fields: [
            { name: "n", typeOid: 23 },
            { name: "t", typeOid: 25, tableOid: 16384, column: 2 },
          ],
          events: [{ row: ["7", null] }],
        },
        "INSERT INTO t VALUES ($1)": { tag: "INSERT 0 1" },
      }),
    });
    const c = await open(mock.config());
    const results = await c.pipeline([
      { sql: "SELECT $1::int, $2::text", params: ["7", null], describe: true },
      { sql: "INSERT INTO t VALUES ($1)", params: ["naïve"] },
      { sql: "SELECT 1" },
    ]);
    const conn = mock.connections[0];
    assert.equal(sent(conn), "PBDEPBEPBES");
    assert.equal(conn.chunks.length, 1, "one write");
    for (const m of conn.messages.filter((m) => m.type === "P")) assert.deepEqual([m.name, m.paramTypes], ["", 0]);
    const binds = conn.messages.filter((m) => m.type === "B");
    assert.deepEqual(
      binds.map((m) => m.params),
      [["7", null], ["naïve"], []],
    );
    assert.ok(binds.every((m) => m.formats?.length === 0 && m.resultFormats?.length === 0));
    assert.ok(conn.messages.filter((m) => m.type === "E").every((m) => m.maxRows === 0));
    assert.deepEqual(results, [
      {
        fields: [
          { name: "n", tableOid: 0, column: 0, typeOid: 23 },
          { name: "t", tableOid: 16384, column: 2, typeOid: 25 },
        ],
        rows: [[7, null]],
        command: "SELECT",
        rowCount: 1,
      },
      { fields: [], rows: [], command: "INSERT", rowCount: 1 },
      // Without Describe there is no row description: the values stay text.
      { fields: [], rows: [["1"]], command: "SELECT", rowCount: 1 },
    ]);
    assert.deepEqual(await c.pipeline([]), []);
  });

  test("an error fails its step, the steps after it are skipped, and the connection stays usable", async () => {
    const mock = await server({ answer: script({ "SELECT 1/0": { events: [{ error: { code: "22012", message: "division by zero", position: 9 } }] } }) });
    const c = await open(mock.config());
    const [first, second, third] = await c.pipeline([{ sql: "SELECT 1" }, { sql: "SELECT 1/0" }, { sql: "SELECT 1" }]);
    assert.deepEqual((first as PgResult).rows, [["1"]]);
    assert.ok(second instanceof PgError);
    assert.deepEqual(
      [second.name, second.code, second.message, second.severity, second.position, second.fromServer],
      ["PgError", "22012", "division by zero", "ERROR", 9, true],
    );
    assert.ok(third instanceof PgError);
    assert.deepEqual([third.code, third.message], ["KEELSON_SKIPPED", "The statement didn't run, because one before it in the pipeline didn't finish."]);
    assert.equal(c.broken, false);
    assert.deepEqual((await c.query("SELECT 1")).rows, [[1]]);
    await refused(c.query("SELECT 1/0"), "22012", "division by zero");
    assert.equal(c.broken, false);
  });

  test("each column type the client reads is read from its text, with every message split across chunk boundaries", async () => {
    const values: [string, number, string | null, PgValue][] = [
      ["bool_t", 16, "t", true],
      ["bool_f", 16, "f", false],
      ["int2", 21, "-32768", -32768],
      ["int4", 23, "2147483647", 2147483647],
      ["oid", 26, "4294967295", 4294967295],
      ["int8_safe", 20, "-9007199254740991", -9007199254740991],
      ["int8_big", 20, "9223372036854775807", "9223372036854775807"],
      ["float4", 700, "1.5", 1.5],
      ["float8", 701, "0.30000000000000004", 0.30000000000000004],
      ["float8_nan", 701, "NaN", "NaN"],
      ["float8_infinity", 701, "-Infinity", "-Infinity"],
      ["numeric", 1700, "12.50", 12.5],
      ["numeric_precise", 1700, "3.14159265358979323846", "3.14159265358979323846"],
      ["date", 1082, "2026-12-06", "2026-12-06"],
      ["date_bc", 1082, "0044-03-15 BC", "0044-03-15 BC"],
      ["date_infinity", 1082, "infinity", "infinity"],
      ["timestamptz", 1184, "2026-12-06 10:20:30.123456+00", "2026-12-06T10:20:30.123Z"],
      ["timestamptz_whole", 1184, "2026-12-06 10:20:30+00", "2026-12-06T10:20:30.000Z"],
      ["timestamptz_infinity", 1184, "-infinity", "-infinity"],
      ["timestamptz_bc", 1184, "0044-03-15 12:00:00+00 BC", "0044-03-15 12:00:00+00 BC"],
      ["timestamp", 1114, "2026-12-06 10:20:30.5", "2026-12-06T10:20:30.500Z"],
      ["interval", 1186, "P1DT2H", "P1DT2H"],
      ["json", 114, '{"a": [1, 2]}', '{"a": [1, 2]}'],
      ["jsonb", 3802, '{"a": "naïve"}', '{"a": "naïve"}'],
      ["bytea", 17, "\\x0102ff", "0x0102ff"],
      ["text", 25, "naïve ✓ \u{1f680}\ttab", "naïve ✓ \u{1f680}\ttab"],
      ["varchar_empty", 1043, "", ""],
      ["uuid", 2950, "0f8fad5b-d9cb-469f-a165-70867728950e", "0f8fad5b-d9cb-469f-a165-70867728950e"],
      ["cidr", 650, "10.0.0.0/8", "10.0.0.0/8"],
      ["inet", 869, "192.0.2.1", "192.0.2.1"],
      ["int4_array", 1007, "{1,2,NULL}", "[1,2,null]"],
      ["text_array", 1009, '{"a,b","c\\"d",NULL,plain,"NULL"}', '["a,b","c\\"d",null,"plain","NULL"]'],
      ["timestamptz_array", 1185, '{"2026-12-06 10:20:30+00",NULL}', '["2026-12-06T10:20:30.000Z",null]'],
      ["bool_array", 1000, "{t,f}", "[true,false]"],
      ["nested_array", 1007, "{{1,2},{3,4}}", "{{1,2},{3,4}}"],
      ["other_array", 1561, "{1,0}", "{1,0}"],
      ["unknown_type", 99999, "anything", "anything"],
      ["null", 25, null, null],
    ];
    const row = values.map(([, , text]) => text);
    const mock = await server({
      dribble: true,
      answer: script({
        "SELECT values": {
          fields: values.map(([name, typeOid]) => ({ name, typeOid })),
          events: [{ row }, { notice: "between the rows" }, { row }],
        },
      }),
    });
    const c = await open(mock.config());
    const r = await c.query("SELECT values");
    assert.deepEqual(
      r.fields.map((f) => [f.name, f.typeOid]),
      values.map(([name, typeOid]) => [name, typeOid]),
    );
    const expected = values.map(([, , , value]) => value);
    assert.deepEqual(r.rows, [expected, expected]);
    assert.equal(r.rowCount, 2);
  });

  test("decodeText cuts bytea, and leaves what doesn't read exactly as the text", () => {
    assert.equal(decodeText(17, `\\x${"ab".repeat(1025)}`), `0x${"ab".repeat(1024)}…`);
    assert.equal(decodeText(17, `\\x${"ab".repeat(1024)}`), `0x${"ab".repeat(1024)}`);
    assert.equal(decodeText(20, "9007199254740991"), 9007199254740991);
    assert.equal(decodeText(20, "-9007199254740992"), "-9007199254740992");
    assert.equal(decodeText(1700, "0.1"), 0.1);
    assert.equal(decodeText(1700, "-0.000001"), -0.000001);
    assert.equal(decodeText(1700, "123456789012345678"), "123456789012345678");
    assert.equal(decodeText(1184, "2026-12-06 10:20:30.5+05:30"), "2026-12-06 10:20:30.5+05:30");
    assert.equal(decodeText(1184, "12026-12-06 10:20:30+00"), "12026-12-06 10:20:30+00");
    assert.equal(decodeText(1114, "2026-12-06 10:20:30+00"), "2026-12-06 10:20:30+00");
    assert.equal(decodeText(16, "maybe"), "maybe");
    assert.equal(decodeText(23, "12abc"), "12abc");
  });

  test("addresses and ranges read as src/shared/cidr.ts writes them, as SQLite stores them and the pages show them", () => {
    // PostgreSQL writes an IPv4-compatible IPv6 address dotted; the canonical form is two hex groups.
    for (const [oid, text, canonical] of [
      [869, "::0.10.0.11", "::a:b"],
      [869, "::1.2.3.4", "::102:304"],
      [869, "::1.2.3.0/120", "::102:300/120"],
      [869, "::0.10.0.11/96", "::a:b/96"],
      [650, "::0.10.0.11/128", "::a:b/128"],
      [650, "::16.0.0.0/100", "::1000:0/100"],
      [650, "::0.1.0.0/112", "::1:0/112"],
      // The forms both write alike, and what isn't an address, stay as they are.
      [869, "::ffff:192.0.2.1", "::ffff:192.0.2.1"],
      [869, "64:ff9b::c000:201", "64:ff9b::c000:201"],
      [869, "::1", "::1"],
      [869, "192.0.2.1", "192.0.2.1"],
      [650, "::ffff:0.0.0.0/96", "::ffff:0.0.0.0/96"],
      [650, "::/0", "::/0"],
      [869, "::not.an.address", "::not.an.address"],
    ] as const) {
      assert.equal(decodeText(oid, text), canonical, text);
      assert.equal(canonicalAddress(text), canonical, text);
    }
    assert.equal(decodeText(1041, "{::0.10.0.11,NULL,10.0.0.1}"), '["::a:b",null,"10.0.0.1"]');
    assert.equal(decodeText(651, '{"::16.0.0.0/100"}'), '["::1000:0/100"]');
  });

  test("a numeric with a long run of zeros is read in time that grows with its length alone", () => {
    // numeric keeps up to 16,383 digits after the point. A pattern that tried every zero of a run stopping short of the
    // end took some 80 ms for this one value, on the thread every other request waits for.
    const long = `0.1${"0".repeat(16_380)}1`;
    const started = performance.now();
    for (let k = 0; k < 20; k++) assert.equal(decodeText(1700, long), long);
    const took = performance.now() - started;
    assert.ok(took < 500, `${took.toFixed(0)} ms for 20 values`);
    const tiny = `0.${"0".repeat(16_000)}1`;
    assert.equal(decodeText(1700, tiny), tiny);
    assert.equal(decodeText(1700, "00012.50"), 12.5);
    assert.equal(decodeText(1700, "0.000"), 0);
    assert.equal(decodeText(1700, "100"), 100);
  });

  test("Execute's row limit ends a step at PortalSuspended", async () => {
    const mock = await server({
      answer: script({ "SELECT k": { fields: [{ name: "k", typeOid: 23 }], events: Array.from({ length: 5 }, (_, k) => ({ row: [String(k)] })) } }),
    });
    const c = await open(mock.config());
    const [limited, all] = await c.pipeline([
      { sql: "SELECT k", describe: true, maxRows: 2 },
      { sql: "SELECT k", describe: true },
    ]);
    assert.deepEqual(limited, { fields: [{ name: "k", tableOid: 0, column: 0, typeOid: 23 }], rows: [[0], [1]], command: "", rowCount: 2 });
    assert.deepEqual((all as PgResult).rows, [[0], [1], [2], [3], [4]]);
    assert.deepEqual(
      mock.connections[0].messages.filter((m) => m.type === "E").map((m) => m.maxRows),
      [2, 0],
    );
  });

  test("an empty statement answers EmptyQueryResponse, and a tag gives the command and its count", async () => {
    const mock = await server({
      answer: script({ "CREATE TABLE t ()": { tag: "CREATE TABLE" }, "UPDATE t": { tag: "UPDATE 12" }, "INSERT t": { tag: "INSERT 0 3" } }),
    });
    const c = await open(mock.config());
    const results = await c.pipeline([{ sql: "", describe: true }, { sql: "   " }, { sql: "CREATE TABLE t ()" }, { sql: "UPDATE t" }, { sql: "INSERT t" }]);
    assert.deepEqual(
      results.map((r) => (r instanceof PgError ? r.code : [r.command, r.rowCount, r.rows.length])),
      [
        ["", 0, 0],
        ["", 0, 0],
        ["CREATE TABLE", 0, 0],
        ["UPDATE", 12, 0],
        ["INSERT", 3, 0],
      ],
    );
  });

  test("a tag is read in time that grows with its length alone, whatever it holds", async () => {
    // Many numbers, then a word: a pattern that tried every way to split it took 0.8 s at a fifth of this length, and
    // grows with the square of it, while every other request waits.
    const tag = `${" 1".repeat(100_000)}x`;
    const mock = await server({ answer: script({ "SELECT tagged": { tag }, "SELECT counted": { tag: `MOCK${" 7".repeat(1000)} 42` } }) });
    const c = await open(mock.config());
    const started = Date.now();
    const r = await c.query("SELECT tagged");
    const took = Date.now() - started;
    assert.ok(took < 2000, `${took} ms`);
    assert.deepEqual([r.command, r.rowCount], [tag, 0]);
    const counted = await c.query("SELECT counted");
    assert.deepEqual([counted.command, counted.rowCount], ["MOCK", 42]);
  });

  test("onFields and onRow see a step's answer as it arrives, and rows given to onRow aren't kept", async () => {
    const mock = await server({
      answer: script({ "SELECT k": { fields: [{ name: "k", typeOid: 20 }], events: [{ row: ["1"] }, { row: ["2"] }, { row: ["3"] }] } }),
    });
    const c = await open(mock.config());
    const seen: unknown[] = [];
    const [r] = await c.pipeline([
      {
        sql: "SELECT k",
        describe: true,
        onFields: (fields) => seen.push(fields.map((f) => f.name)),
        onRow: (row) => {
          seen.push(row);
        },
      },
    ]);
    assert.deepEqual(seen, [["k"], [1], [2], [3]]);
    assert.deepEqual(r, { fields: [{ name: "k", tableOid: 0, column: 0, typeOid: 20 }], rows: [], command: "SELECT", rowCount: 3 });
    assert.equal(c.broken, false);
  });

  test("onRow returning false stops the command: the rows so far are kept, and the connection is cancelled and closed", async () => {
    const mock = await server({
      answer: script({ "SELECT k": { fields: [{ name: "k", typeOid: 23 }], events: Array.from({ length: 100 }, (_, k) => ({ row: [String(k)] })) } }),
    });
    const c = await open(mock.config());
    const seen: PgValue[] = [];
    const results = await c.pipeline([
      {
        sql: "SELECT k",
        describe: true,
        onRow: (row) => {
          seen.push(row[0]);
          return seen.length < 3;
        },
      },
      { sql: "SELECT 1" },
    ]);
    assert.deepEqual(seen, [0, 1, 2]);
    assert.equal((results[0] as PgResult).rowCount, 3);
    assert.equal((results[1] as PgError).code, "KEELSON_SKIPPED");
    assert.equal(c.broken, true);
    await mock.cancelled(1);
    assert.equal(mock.cancels[0].matched, true);
    await until(() => mock.connections[0].closed, "the connection to close");
    await refused(c.query("SELECT 1"), "KEELSON_CONNECT", "The connection to PostgreSQL can't be used any more.");
  });

  test("a callback that throws stops the command, and the pipeline rejects with what it threw", async () => {
    const mock = await server({ answer: script({ "SELECT k": { fields: [{ name: "k", typeOid: 23 }], events: [{ row: ["1"] }, { row: ["2"] }] } }) });
    const boom = new Error("the caller's own failure");
    const throwing = await open(mock.config());
    const fromRow = await rejection(
      throwing.pipeline([
        {
          sql: "SELECT k",
          describe: true,
          onRow: () => {
            throw boom;
          },
        },
      ]),
    );
    assert.equal(fromRow, boom);
    assert.equal(throwing.broken, true);
    const other = await open(mock.config());
    const fromFields = await rejection(
      other.pipeline([
        {
          sql: "SELECT k",
          describe: true,
          onFields: () => {
            throw boom;
          },
        },
      ]),
    );
    assert.equal(fromFields, boom);
  });

  test("a statement that can't be sent is refused before anything is written", async () => {
    const mock = await server();
    const c = await open(mock.config());
    const nul = "PostgreSQL can't take a statement that holds a NUL character.";
    await refused(c.pipeline([{ sql: "SELECT 1" }, { sql: "SELECT '\0'" }]), "KEELSON_PROTOCOL", nul);
    await refused(c.simple("SELECT '\0'"), "KEELSON_PROTOCOL", nul);
    await refused(c.copyIn("COPY t FROM STDIN\0", []), "KEELSON_PROTOCOL", nul);
    await refused(
      c.query(
        "SELECT $1",
        Array.from({ length: 65_536 }, () => "x"),
      ),
      "KEELSON_PROTOCOL",
      "A statement can't take more than 65,535 parameters.",
    );
    assert.equal(mock.connections[0].messages.length, 0);
    assert.equal(c.broken, false);
    assert.deepEqual((await c.query("SELECT 1")).rows, [[1]]);
  });

  test("commands on one connection run in turn, each written once the one before it ended", async () => {
    const mock = await server({ answer: script({ "SELECT slow": { fields: [{ name: "s", typeOid: 25 }], events: [{ wait: 100 }, { row: ["done"] }] } }) });
    const c = await open(mock.config());
    const [a, b] = await Promise.all([c.query("SELECT slow"), c.query("SELECT 1")]);
    assert.deepEqual([a.rows, b.rows], [[["done"]], [[1]]]);
    assert.equal(sent(mock.connections[0]), "PBDESPBDES");
    assert.equal(mock.connections[0].chunks.length, 2);
  });

  test("notices and notifications are passed over, and other settings are only noted", async () => {
    const mock = await server({
      answer: script({
        "SELECT noisy": {
          fields: [{ name: "n", typeOid: 23 }],
          events: [
            { notice: "a notice" },
            { notification: "a payload" },
            { row: ["5"] },
            { parameter: ["application_name", "renamed"] },
            { notice: "another" },
          ],
        },
      }),
    });
    const c = await open(mock.config());
    assert.deepEqual((await c.query("SELECT noisy")).rows, [[5]]);
    assert.equal(c.parameters.get("application_name"), "renamed");
    assert.equal(c.broken, false);
  });

  test("a statement that changes a setting Keelson reads text by fails, and its connection is closed", async () => {
    const mock = await server({
      answer: script({
        "SELECT set_config('TimeZone', 'Europe/Berlin', true)": {
          fields: [{ name: "set_config", typeOid: 25 }],
          events: [{ row: ["Europe/Berlin"] }, { parameter: ["TimeZone", "Europe/Berlin"] }],
        },
      }),
    });
    const c = await open(mock.config());
    const results = await c.pipeline([{ sql: "SELECT 1" }, { sql: "SELECT set_config('TimeZone', 'Europe/Berlin', true)" }, { sql: "SELECT 1" }]);
    for (const r of results) {
      assert.ok(r instanceof PgError);
      assert.deepEqual([r.code, r.message], ["KEELSON_SETTING", "The query changed a connection setting Keelson relies on."]);
    }
    assert.equal(c.broken, true);
    await until(() => mock.connections[0].closed, "the connection to close");
  });

  test("a FATAL fails the command and ends the connection", async () => {
    const mock = await server({
      answer: script({
        "SELECT doomed": {
          fields: [{ name: "n", typeOid: 23 }],
          events: [{ row: ["1"] }, { fatal: { code: "57P01", message: "terminating connection due to administrator command" } }],
        },
      }),
    });
    const c = await open(mock.config());
    const [r, next] = await c.pipeline([{ sql: "SELECT doomed", describe: true }, { sql: "SELECT 1" }]);
    assert.ok(r instanceof PgError);
    assert.deepEqual([r.code, r.severity, r.fromServer, r.message], ["57P01", "FATAL", false, "terminating connection due to administrator command"]);
    assert.equal((next as PgError).code, "KEELSON_SKIPPED");
    assert.equal(c.broken, true);
    await refused(c.query("SELECT 1"), "KEELSON_CONNECT", "The connection to PostgreSQL can't be used any more.");
  });

  test("a connection ended while idle is broken, and says so on the next command", async () => {
    const mock = await server();
    const c = await open(mock.config());
    mock.kill(c.pid);
    await until(() => c.broken, "the connection to break");
    await refused(c.query("SELECT 1"), "KEELSON_CONNECT", "The connection to PostgreSQL can't be used any more.");
  });

  test("a message Keelson never expects ends the connection", async () => {
    const mock = await server({
      answer: script({
        "COPY t TO STDOUT": { events: [{ copyOut: true }] },
        "SELECT both": { events: [{ raw: pgMessage("W", Buffer.from([0]), Buffer.alloc(2)) }] },
        "SELECT odd": { events: [{ raw: pgMessage("x", Buffer.from("?")) }] },
        "SELECT twice": { fields: [{ name: "n", typeOid: 23 }], events: [{ raw: pgMessage("T", Buffer.alloc(2)) }] },
        "SELECT wide": { fields: [{ name: "n", typeOid: 23 }], events: [{ row: ["1", "2"] }] },
        "SELECT nodata": { events: [{ row: ["1"] }] },
      }),
    });
    // A second row description, a row with more columns than described, or rows after NoData: rows read under a
    // description they don't match would be decoded as the wrong types.
    for (const sql of ["COPY t TO STDOUT", "SELECT both", "SELECT odd", "SELECT twice", "SELECT wide", "SELECT nodata"]) {
      const c = await open(mock.config());
      await refused(c.query(sql), "KEELSON_PROTOCOL", "PostgreSQL sent a message Keelson doesn't expect.");
      assert.equal(c.broken, true, sql);
    }
  });
});

describe("guards on what the server sends", () => {
  const header = (type: string, length: number) => Buffer.concat([Buffer.from(type), int32(length)]);

  test("a length under 4 ends the connection", async () => {
    const mock = await server({ answer: script({ "SELECT short": { events: [{ raw: header("D", 3) }] } }) });
    const c = await open(mock.config());
    await refused(c.query("SELECT short"), "KEELSON_PROTOCOL", "PostgreSQL sent a message Keelson doesn't expect.");
    assert.equal(c.broken, true);
  });

  test("a DataRow over the command's budget is refused on its header, with a CancelRequest", async () => {
    const mock = await server({
      answer: script({ "SELECT huge": { fields: [{ name: "t", typeOid: 25 }], events: [{ raw: header("D", 100 * MIB) }, { wait: 10_000 }] } }),
    });
    const c = await open(mock.config());
    const started = Date.now();
    await refused(c.query("SELECT huge"), "KEELSON_TOO_LARGE", "PostgreSQL sent more row data than the command allows.");
    assert.ok(Date.now() - started < 5000, "refused on the header, without waiting for the body");
    await mock.cancelled(1);
    assert.equal(mock.cancels[0].matched, true);
    assert.equal(c.broken, true);
  });

  test("the budget counts every row the command received, and a row isn't held to the 1 MiB other messages are", async () => {
    const big = "x".repeat(300_000);
    const rows = (n: number): MockAnswer => ({ fields: [{ name: "t", typeOid: 25 }], events: Array.from({ length: n }, () => ({ row: [big] })) });
    const huge = "y".repeat(1.5 * MIB);
    const mock = await server({
      answer: script({ "SELECT three": rows(3), "SELECT ten": rows(10), "SELECT one": { fields: [{ name: "t", typeOid: 25 }], events: [{ row: [huge] }] } }),
    });
    const c = await open(mock.config());
    assert.equal((await c.query("SELECT three", [], { maxBytes: MIB })).rowCount, 3);
    assert.equal((await c.query("SELECT one")).rows[0][0], huge);
    await refused(c.query("SELECT ten", [], { maxBytes: MIB }), "KEELSON_TOO_LARGE");
    assert.equal(c.broken, true);
  });

  test("a row that comes when no command runs is held to 1 MiB, like any other message", async () => {
    // The command's own end, then a row header: what follows ReadyForQuery belongs to no command.
    const late = Buffer.concat([pgMessage("C", Buffer.from("SELECT 0\0")), pgMessage("Z", Buffer.from("I")), header("D", 2 * MIB)]);
    const mock = await server({ answer: script({ "SELECT early": { fields: [{ name: "n", typeOid: 23 }], events: [{ raw: late }] } }) });
    const c = await open(mock.config());
    assert.deepEqual((await c.query("SELECT early")).rows, []);
    await until(() => c.broken, "the connection to end");
    await refused(c.query("SELECT 1"), "KEELSON_CONNECT", "The connection to PostgreSQL can't be used any more.");
  });

  test("any other message over 1 MiB ends the connection", async () => {
    const mock = await server({ answer: script({ "SELECT loud": { events: [{ raw: header("N", MIB + 5) }] } }) });
    const c = await open(mock.config());
    await refused(c.query("SELECT loud"), "KEELSON_PROTOCOL", "PostgreSQL sent a message Keelson doesn't expect.");
    assert.equal(c.broken, true);
  });

  test("a row kept in a result counts what holding it takes, so rows of nothing can't outgrow the budget", async () => {
    // A row without columns is a 2-byte body, but a whole array in the result: counted by its body alone, 40,000 of them
    // came to 80 KB, and the server could make Keelson hold twenty times its budget.
    const empty = (n: number): MockAnswer => ({
      fields: [],
      events: [{ raw: Buffer.concat(Array.from({ length: n }, () => pgMessage("D", Buffer.alloc(2)))) }],
    });
    const mock = await server({ answer: script({ "SELECT many": empty(40_000), "SELECT some": empty(20_000) }) });
    const c = await open(mock.config());
    // A budget of one byte leaves the 1 MiB any row may take beyond what is left of it.
    assert.equal((await c.query("SELECT some", [], { maxBytes: 1 })).rows.length, 20_000);
    // Rows given to onRow aren't kept, so they count their bodies only.
    let seen = 0;
    const [streamed] = await c.pipeline(
      [
        {
          sql: "SELECT many",
          describe: true,
          onRow: () => {
            seen++;
          },
        },
      ],
      { maxBytes: 1 },
    );
    assert.ok(!(streamed instanceof PgError));
    assert.equal(seen, 40_000);
    await refused(c.query("SELECT many", [], { maxBytes: 1 }), "KEELSON_TOO_LARGE", "PostgreSQL sent more row data than the command allows.");
    assert.equal(c.broken, true);
  });

  test("the parameters a server reports are held to 64 names and 64 K characters, at startup or later", async () => {
    // PostgreSQL reports thirteen at startup. Each message is held to 1 MiB, but a stream of new names would be kept
    // without end.
    const extra = (n: number) => Object.fromEntries(Array.from({ length: n }, (_, k) => [`mock_setting_${k}`, "on"]));
    const mock = await server({
      parameters: extra(51),
      answer: script({
        "SELECT renamed": { events: Array.from({ length: 200 }, (_, k) => ({ parameter: ["application_name", `renamed-${k}`] as const })) },
        "SELECT more": { events: [{ parameter: ["mock_setting_new", "on"] }] },
      }),
    });
    const c = await open(mock.config());
    assert.equal(c.parameters.size, 64);
    // One name reported again and again is one name.
    await c.query("SELECT renamed");
    assert.equal(c.parameters.get("application_name"), "renamed-199");
    await refused(c.query("SELECT more"), "KEELSON_PROTOCOL", "PostgreSQL sent a message Keelson doesn't expect.");
    assert.equal(c.broken, true);
    mock.options.parameters = extra(52);
    await refused(PgConnection.connect(mock.config()), "KEELSON_PROTOCOL", "PostgreSQL sent a message Keelson doesn't expect.");
    mock.options.parameters = { mock_long: "v".repeat(64 * 1024) };
    await refused(PgConnection.connect(mock.config()), "KEELSON_PROTOCOL", "PostgreSQL sent a message Keelson doesn't expect.");
  });
});

describe("COPY", () => {
  test("copyIn sends rows in CopyData of about 64 KB, then CopyDone, and returns the count", async () => {
    const mock = await server();
    const c = await open(mock.config());
    const lines = Array.from({ length: 5000 }, (_, k) => `${k}\tfinding-${k}\t${"z".repeat(30)}`);
    const sql = `COPY ${quoteIdent("keelson")}.${quoteIdent("findings")} (${quoteIdent("n")}, ${quoteIdent("id")}, ${quoteIdent("pad")}) FROM STDIN`;
    assert.equal(await c.copyIn(sql, lines), 5000);
    const conn = mock.connections[0];
    assert.deepEqual(
      conn.copies.map((x) => [x.sql, x.outcome]),
      [[sql, "done"]],
    );
    assert.equal(conn.copies[0].data, `${lines.join("\n")}\n`);
    const data = conn.messages.filter((m) => m.type === "d").map((m) => m.data ?? "");
    assert.ok(data.length >= 3, `${data.length} CopyData messages`);
    for (const chunk of data.slice(0, -1)) assert.ok(chunk.length >= 64 * 1024 && chunk.length < 64 * 1024 + 100, `${chunk.length} bytes`);
    assert.equal(sent(conn), `Q${"d".repeat(data.length)}c`);
    assert.deepEqual((await c.query("SELECT 1")).rows, [[1]]);
  });

  test("values are written in COPY's text form", async () => {
    const mock = await server();
    const c = await open(mock.config());
    const row = [
      copyText("text", "tab\there\nline\\back\rcr"),
      copyText("integer", 42),
      copyText("boolean", true),
      copyText("json", { note: "two\nlines" }),
      copyText("timestamp", "2026-12-06T10:20:30+01:00"),
      copyText("cidr", "10.1.2.3/8"),
      copyText("text", null),
    ];
    assert.equal(await c.copyIn("COPY t FROM STDIN", [row.join("\t")]), 1);
    assert.equal(
      mock.connections[0].copies[0].data,
      'tab\\there\\nline\\\\back\\rcr\t42\tt\t{"note":"two\\\\nlines"}\t2026-12-06T09:20:30.000Z\t10.0.0.0/8\t\\N\n',
    );
  });

  test("copyText escapes what COPY reads as delimiters, and refuses what PostgreSQL can't store", () => {
    assert.equal(copyText("text", null), "\\N");
    assert.equal(copyText("json", null), "\\N");
    assert.equal(copyText("text", "a\\b\tc\nd\re"), "a\\\\b\\tc\\nd\\re");
    assert.equal(copyText("text", 12), "12");
    assert.equal(copyText("integer", -0), "0");
    assert.equal(copyText("integer", 2n ** 63n - 1n), "9223372036854775807");
    assert.equal(copyText("real", 0.1), "0.1");
    assert.equal(copyText("real", Number.NaN), "NaN");
    assert.equal(copyText("real", Number.NEGATIVE_INFINITY), "-Infinity");
    assert.equal(copyText("boolean", false), "f");
    assert.equal(copyText("boolean", 1), "t");
    assert.equal(copyText("json", "plain"), '"plain"');
    assert.equal(copyText("json", [1, "two", null]), '[1,"two",null]');
    assert.equal(copyText("timestamp", "2026-12-06 10:20:30.123456Z"), "2026-12-06T10:20:30.123Z");
    assert.equal(copyText("timestamp", "2026-12-06"), "2026-12-06T00:00:00.000Z");
    assert.equal(copyText("timestamp", new Date(0) as unknown as Cell), "1970-01-01T00:00:00.000Z");
    assert.equal(copyText("timestamp", "not a time"), "\\N");
    assert.equal(copyText("date", "2026-12-06T23:59:59Z"), "2026-12-06");
    assert.equal(copyText("cidr", "2001:db8::1/32"), "2001:db8::/32");
    assert.equal(copyText("inet", "10.0.0.1/32"), "10.0.0.1");
    assert.equal(copyText("inet", "10.0.0.1/24"), "10.0.0.1/24");
    assert.equal(copyText("inet", "::ffff:10.0.0.1"), "::ffff:10.0.0.1");
    assert.throws(() => copyText("integer", 1.5), TypeError);
    assert.throws(() => copyText("boolean", "yes"), TypeError);
    assert.throws(() => copyText("cidr", "10.0.0.0/33"), TypeError);
    assert.throws(() => copyText("inet", "10.0.0.256"), TypeError);
    assert.throws(() => copyText("json", 1n), TypeError);
    assert.throws(() => copyText("text", "nul\0"), /U\+0000/);
    assert.throws(() => copyText("json", { "k\0": 1 }), /U\+0000/);
    assert.throws(() => copyText("json", { k: "v\0" }), /U\+0000/);
  });

  test("half of a surrogate pair standing alone reaches json as U+FFFD, which jsonb can store", () => {
    // Text cut between the two halves of an emoji. JSON.stringify writes the half as an escape that jsonb refuses (22P02),
    // which would fail the whole COPY; a text column gets U+FFFD from Node's UTF-8 already.
    assert.equal(copyText("json", { topics: ["Deploy \ud83d"] }), '{"topics":["Deploy \ufffd"]}');
    assert.equal(copyText("json", "\udc00 alone"), '"\ufffd alone"');
    assert.equal(copyText("json", { "key \ud83d": 1 }), '{"key \ufffd":1}');
    // A whole pair is written as it is, and an escape that only looks like one (an escaped backslash, then "ud83d") is
    // left alone, as are the escapes of control characters.
    assert.equal(copyText("json", { note: "Deploy \ud83d\ude80" }), '{"note":"Deploy \ud83d\ude80"}');
    assert.equal(copyText("json", "\\ud83d"), '"\\\\\\\\ud83d"');
    assert.equal(copyText("json", "\\\ud83d"), '"\\\\\\\\\ufffd"');
    assert.equal(copyText("json", "bell\u0007"), '"bell\\\\u0007"');
    assert.equal(copyText("text", "Deploy \ud83d"), "Deploy \ud83d");
  });

  test("rows can come from an async source", async () => {
    const mock = await server();
    const c = await open(mock.config());
    async function* rows() {
      for (let k = 0; k < 3; k++) {
        await sleep(5);
        yield String(k);
      }
    }
    assert.equal(await c.copyIn("COPY t FROM STDIN", rows()), 3);
    assert.equal(mock.connections[0].copies[0].data, "0\n1\n2\n");
  });

  test("a row source that throws ends the copy with CopyFail and gives back its own error", async () => {
    const mock = await server();
    const c = await open(mock.config());
    const broke = new Error("the rows couldn't be read");
    function* rows() {
      yield "1";
      yield "2";
      throw broke;
    }
    assert.equal(await rejection(c.copyIn("COPY t FROM STDIN", rows())), broke);
    assert.deepEqual(
      mock.connections[0].copies.map((x) => [x.outcome, x.reason]),
      [["failed", "Keelson stopped the copy"]],
    );
    assert.equal(c.broken, false);
    assert.deepEqual((await c.query("SELECT 1")).rows, [[1]]);
    // A line with a line feed would be two rows: refused the same way.
    const bad = await rejection(c.copyIn("COPY t FROM STDIN", ["ok", "two\nrows"]));
    assert.ok(bad instanceof TypeError);
    assert.equal(bad.message, "A COPY line must be a string without a line feed or U+0000.");
    assert.equal(mock.connections[0].copies[1].outcome, "failed");
    assert.equal(c.broken, false);
  });

  test("a row the server refuses fails the copy with the server's error, and the connection stays usable", async () => {
    const mock = await server({
      answer: script({
        "COPY t FROM STDIN": { events: [{ copyIn: true }], copyError: { afterLines: 3, code: "22P02", message: 'invalid input syntax for type integer: "x"' } },
      }),
    });
    const c = await open(mock.config());
    const e = await refused(
      c.copyIn(
        "COPY t FROM STDIN",
        Array.from({ length: 50_000 }, (_, k) => String(k)),
      ),
      "22P02",
      'invalid input syntax for type integer: "x"',
    );
    assert.equal(e.fromServer, true);
    assert.equal(mock.connections[0].copies[0].outcome, "error");
    assert.equal(c.broken, false);
    assert.deepEqual((await c.query("SELECT 1")).rows, [[1]]);
  });

  test("copyIn of a statement that isn't a COPY fails, and simple() refuses a COPY", async () => {
    const mock = await server();
    const c = await open(mock.config());
    await refused(c.copyIn("SELECT 1", ["1"]), "KEELSON_PROTOCOL", "The statement given to copyIn didn't start a COPY FROM STDIN.");
    await refused(c.simple("COPY t FROM STDIN"), "KEELSON_PROTOCOL", "The statement started a COPY FROM STDIN, which Keelson runs only through copyIn.");
    assert.equal(mock.connections[0].copies[0].outcome, "failed");
    assert.equal(c.broken, false);
    await c.simple("SET search_path = keelson");
    await refused(c.simple("DROP everything"), "42601");
    assert.equal(c.broken, false);
  });

  test("a COPY started by an extended statement gets CopyFail and a second Sync, and the connection is retired", async () => {
    const mock = await server();
    const c = await open(mock.config());
    await refused(c.query("COPY t FROM STDIN"), "KEELSON_PROTOCOL", "The statement started a COPY FROM STDIN, which Keelson runs only through copyIn.");
    assert.equal(sent(mock.connections[0]), "PBDESfS");
    assert.equal(mock.connections[0].copies[0].outcome, "failed");
    assert.equal(c.broken, true);
  });
});

describe("time limits and cancelling", { concurrency: true }, () => {
  test("a command past its time limit is cancelled a second later, and its connection is retired", async () => {
    const mock = await server({ answer: script({ "SELECT wait": WAIT }) });
    const c = await open(mock.config());
    const started = Date.now();
    await refused(c.query("SELECT wait", [], { timeoutMs: 200 }), "KEELSON_TIMEOUT", "PostgreSQL didn't finish the command within its time limit.");
    const took = Date.now() - started;
    assert.ok(took >= 1150 && took < 10_000, `${took} ms`);
    assert.deepEqual(
      mock.cancels.map((x) => [x.pid, x.matched]),
      [[c.pid, true]],
    );
    // The server answered the cancel, so the socket wasn't killed; the connection is retired all the same.
    assert.equal(mock.connections[0].closed, false);
    assert.equal(c.broken, true);
    await refused(c.query("SELECT 1"), "KEELSON_CONNECT", "The connection to PostgreSQL can't be used any more.");
  });

  test("a command whose cancel goes unanswered loses its socket 2 seconds later", async () => {
    const mock = await server({ answer: script({ "SELECT stuck": STUCK }) });
    const c = await open(mock.config());
    const started = Date.now();
    await refused(c.query("SELECT stuck", [], { timeoutMs: 100 }), "KEELSON_TIMEOUT", "PostgreSQL didn't finish the command within its time limit.");
    const took = Date.now() - started;
    assert.ok(took >= 1100 + KILL_MS - 50 && took < 15_000, `${took} ms`);
    assert.equal(mock.cancels.length, 1);
    await until(() => mock.connections[0].closed, "the socket to close");
    assert.equal(c.broken, true);
  });

  test("an AbortSignal cancels at once, and kills the socket when the cancel goes unanswered", async () => {
    const mock = await server({ answer: script({ "SELECT wait": WAIT, "SELECT stuck": STUCK }) });
    const c = await open(mock.config());
    const ac = new AbortController();
    const waiting = c.query("SELECT wait", [], { signal: ac.signal });
    await until(() => mock.connections[0].waiting, "the statement to wait");
    ac.abort();
    await refused(waiting, "KEELSON_CANCELLED", "The command was cancelled.");
    assert.equal(mock.connections[0].closed, false, "answered by the server");
    assert.equal(c.broken, true);

    const stuck = await open(mock.config());
    const ac2 = new AbortController();
    const hanging = stuck.query("SELECT stuck", [], { signal: ac2.signal });
    await until(() => mock.connections[1].waiting, "the statement to wait");
    const started = Date.now();
    ac2.abort();
    await refused(hanging, "KEELSON_CANCELLED", "The command was cancelled.");
    assert.ok(Date.now() - started >= KILL_MS - 50);
    await until(() => mock.connections[1].closed, "the socket to close");
    assert.deepEqual(
      mock.cancels.map((x) => x.matched),
      [true, true],
    );
  });

  test("a command whose signal was aborted is never sent, and one cancelled in the queue leaves it", async () => {
    const mock = await server({ answer: script({ "SELECT slow": { fields: [{ name: "s", typeOid: 25 }], events: [{ wait: 300 }, { row: ["done"] }] } }) });
    const c = await open(mock.config());
    await refused(c.query("SELECT 1", [], { signal: AbortSignal.abort() }), "KEELSON_CANCELLED", "The command was cancelled.");
    assert.equal(mock.connections[0].messages.length, 0);
    const ac = new AbortController();
    const slow = c.query("SELECT slow");
    const queued = c.query("SELECT 1", [], { signal: ac.signal });
    ac.abort();
    await refused(queued, "KEELSON_CANCELLED", "The command was cancelled.");
    assert.deepEqual((await slow).rows, [["done"]]);
    assert.equal(sent(mock.connections[0]), "PBDES");
    assert.equal(mock.cancels.length, 0);
    assert.equal(c.broken, false);
    assert.deepEqual((await c.query("SELECT 1")).rows, [[1]]);
  });

  test("cancel() stops the running command over TLS too; with none running it only retires the connection", async () => {
    const mock = await server({ answer: script({ "SELECT wait": WAIT }) });
    const idle = await open(mock.config());
    await idle.cancel();
    assert.equal(idle.broken, true);
    assert.equal(mock.cancels.length, 0);
    const secure = await open(mock.config({ sslmode: "verify-full" }));
    const waiting = secure.query("SELECT wait");
    await until(() => mock.connections[1].waiting, "the statement to wait");
    const cancelling = secure.cancel();
    await refused(waiting, "KEELSON_CANCELLED", "The command was cancelled.");
    await cancelling;
    // The CancelRequest went on a plain connection of its own, naming the TLS session's process.
    assert.deepEqual(
      mock.cancels.map((x) => [x.pid, x.matched]),
      [[secure.pid, true]],
    );
    assert.equal(secure.broken, true);
  });

  test("a command the server finishes after Keelson's CancelRequest still fails: its outcome can't be trusted", async () => {
    // Statements that can't be cancelled and answer in full after the CancelRequest went out, well before the socket
    // would be killed: 300 ms after a time limit's (100 ms and the second of grace), 600 ms after a signal's.
    const answer = (ms: number): MockAnswer => ({ fields: [{ name: "n", typeOid: 23 }], events: [{ wait: ms }, { row: ["1"] }] });
    const mock = await server({ answer: script({ "SELECT late": answer(1400), "SELECT soon": answer(600) }) });
    const [query, pipeline, simple, signalled] = [await open(mock.config()), await open(mock.config()), await open(mock.config()), await open(mock.config())];
    const ac = new AbortController();
    const aborted = (async () => {
      await until(() => mock.connections[3].waiting, "the statement to wait");
      const at = Date.now();
      ac.abort();
      return at;
    })();
    const TIMEOUT = "PostgreSQL didn't finish the command within its time limit.";
    const [, steps, , [abortedAt, cancelledAt]] = await Promise.all([
      refused(query.query("SELECT late", [], { timeoutMs: 100 }), "KEELSON_TIMEOUT", TIMEOUT),
      pipeline.pipeline([{ sql: "SELECT 1" }, { sql: "SELECT late", describe: true }, { sql: "DROP everything" }], { timeoutMs: 100 }),
      refused(simple.simple("SELECT late", { timeoutMs: 100 }), "KEELSON_TIMEOUT", TIMEOUT),
      Promise.all([
        aborted,
        refused(signalled.query("SELECT soon", [], { signal: ac.signal }), "KEELSON_CANCELLED", "The command was cancelled.").then(() => Date.now()),
      ]),
    ]);
    // Every step that answered is a failure now; an error the server gave stays as it came.
    assert.deepEqual(
      steps.map((r) => (r instanceof PgError ? r.code : "a result")),
      ["KEELSON_TIMEOUT", "KEELSON_TIMEOUT", "42601"],
    );
    // The server's answer ended the cancelled command, not the socket's kill.
    assert.ok(cancelledAt - abortedAt < KILL_MS, `${cancelledAt - abortedAt} ms`);
    for (const c of [query, pipeline, simple, signalled]) assert.equal(c.broken, true);
    await mock.cancelled(4);
    assert.deepEqual(mock.cancels.map((x) => [x.pid, x.matched]).sort(), [query, pipeline, simple, signalled].map((c) => [c.pid, true]).sort());
  });

  test("a copy that ends after Keelson's CancelRequest still fails", async () => {
    // Nothing in the mock answers a CancelRequest during a copy, so the copy runs to its end and the server counts it.
    const mock = await server();
    const c = await open(mock.config());
    const ac = new AbortController();
    async function* rows() {
      for (let k = 0; k < 6; k++) {
        if (k === 2) ac.abort();
        await sleep(10);
        yield String(k);
      }
    }
    await refused(c.copyIn("COPY t FROM STDIN", rows(), { signal: ac.signal }), "KEELSON_CANCELLED", "The command was cancelled.");
    assert.deepEqual(
      mock.connections[0].copies.map((x) => x.outcome),
      ["done"],
    );
    await mock.cancelled(1);
    assert.equal(c.broken, true);
  });

  test("close() sends Terminate and ends the socket", async () => {
    const mock = await server();
    const c = await PgConnection.connect(mock.config());
    await c.close();
    await until(() => mock.connections[0].terminated && mock.connections[0].closed, "Terminate");
    assert.equal(c.broken, true);
    await c.close();
    await refused(c.query("SELECT 1"), "KEELSON_CONNECT", "The connection to PostgreSQL can't be used any more.");
  });
});

describe("the pool", { concurrency: true }, () => {
  test("slots go to callers in the order they asked, each connected once", async () => {
    const mock = await server();
    const connected: number[] = [];
    const p = pool({
      size: 2,
      config: () => mock.config(),
      applicationName: "keelson-query",
      onConnect: async (_c, slot) => {
        connected.push(slot);
      },
    });
    const gates = [0, 1, 2, 3].map(() => Promise.withResolvers<void>());
    const order: string[] = [];
    const uses = ["a", "b", "c", "d"].map((name, k) =>
      p.use(async (c, slot) => {
        order.push(`${name}${slot}`);
        await gates[k].promise;
        return c.pid;
      }),
    );
    await until(() => order.length === 2, "the first two callers");
    assert.deepEqual([...order].sort(), ["a1", "b2"]);
    assert.deepEqual(p.stats(), { open: 2, busy: 2, failures: 0, lastError: null });
    // The first slot to come free goes to the caller who asked first, whichever slot it is.
    gates[1].resolve();
    await until(() => order.length === 3, "the third caller");
    assert.equal(order[2], "c2");
    gates[0].resolve();
    await until(() => order.length === 4, "the fourth caller");
    assert.equal(order[3], "d1");
    gates[2].resolve();
    gates[3].resolve();
    const [a, b, c, d] = await Promise.all(uses);
    assert.deepEqual([c, d], [b, a], "each connection is used again, not opened anew");
    assert.deepEqual(connected.sort(), [1, 2]);
    assert.equal(mock.connections.length, 2);
    assert.equal(mock.connections[0].startup?.application_name, "keelson-query");
    assert.deepEqual(p.stats(), { open: 2, busy: 0, failures: 0, lastError: null });
  });

  test("a slot that can't connect backs off from 1 s, doubling, and fails at once meanwhile", async () => {
    const mock = await server();
    let password = "not-the-password";
    const p = pool({ size: 1, config: () => mock.config({ password }), applicationName: "keelson-query" });
    const REFUSED = `PostgreSQL refused the password for ${MOCK_PG_USER}.`;

    await refused(
      p.use(async () => 0),
      "KEELSON_AUTH",
      REFUSED,
    );
    const first = Date.now();
    await refused(
      p.use(async () => 0),
      "KEELSON_CONNECT",
      REFUSED,
    );
    assert.equal(mock.connections.length, 1, "no new connection while backing off");
    assert.deepEqual(p.stats(), { open: 0, busy: 0, failures: 1, lastError: REFUSED });

    await sleep(first + 1050 - Date.now());
    await refused(
      p.use(async () => 0),
      "KEELSON_AUTH",
      REFUSED,
    );
    const second = Date.now();
    assert.equal(mock.connections.length, 2);
    await sleep(second + 1050 - Date.now());
    await refused(
      p.use(async () => 0),
      "KEELSON_CONNECT",
      REFUSED,
    );
    assert.equal(mock.connections.length, 2, "the second wait is 2 seconds");

    password = MOCK_PG_PASSWORD;
    await sleep(second + 2050 - Date.now());
    assert.equal(await p.use(async (c) => (await c.query("SELECT 1")).rows[0][0]), 1);
    assert.deepEqual(p.stats(), { open: 1, busy: 0, failures: 2, lastError: null });
  });

  test("onConnect's throw closes the new connection, fails use() and backs the slot off", async () => {
    const mock = await server();
    let calls = 0;
    const p = pool({
      size: 1,
      config: () => mock.config(),
      applicationName: "keelson-query",
      onConnect: async () => {
        calls++;
        throw new PgError(POOLER, { code: "KEELSON_CONNECT" });
      },
    });
    await refused(
      p.use(async () => 0),
      "KEELSON_CONNECT",
      POOLER,
    );
    await until(() => mock.connections[0].terminated, "the connection to close");
    await refused(
      p.use(async () => 0),
      "KEELSON_CONNECT",
      POOLER,
    );
    assert.equal(calls, 1);
    assert.deepEqual(p.stats(), { open: 0, busy: 0, failures: 1, lastError: POOLER });
  });

  test("a pooler that answers for another server process than it named is caught when its connection is checked", async () => {
    // The pooler part of checkQueryConnection in src/data/postgres/checks.ts, which isn't part of this client: the
    // process BackendKeyData named runs the connection's SQL. The whole check also reads the role and its settings,
    // which this fake server doesn't keep, so it runs as onConnect against a real PostgreSQL in test/postgres-backend.test.ts.
    const sameProcess = async (c: PgConnection) => {
      const [[pid]] = (await c.query("SELECT pg_backend_pid()")).rows;
      if (pid !== c.pid) throw new PgError(POOLER, { code: "KEELSON_CONNECT" });
    };
    const direct = await server();
    const fine = pool({ size: 1, config: () => direct.config(), applicationName: "keelson-query", onConnect: sameProcess });
    assert.equal(await fine.use(async (c) => c.pid), direct.connections[0].pid);
    const pooled = await server({ pid: 4242, backendPid: 31337 });
    const behind = pool({ size: 1, config: () => pooled.config(), applicationName: "keelson-query", onConnect: sameProcess });
    await refused(
      behind.use(async () => 0),
      "KEELSON_CONNECT",
      POOLER,
    );
    assert.equal(behind.stats().lastError, POOLER);
  });

  test("a connection left in a transaction or cancelled is closed after use, and a good one is kept", async () => {
    const mock = await server();
    const p = pool({ size: 1, config: () => mock.config(), applicationName: "keelson-query" });
    const pids: number[] = [];
    const run = (work: (c: PgConnection) => Promise<unknown>) =>
      p.use(async (c) => {
        pids.push(c.pid);
        await work(c);
      });
    await run((c) => c.query("SELECT 1"));
    await run((c) => c.query("SELECT 1"));
    await run((c) => c.simple("BEGIN"));
    await run((c) => c.cancel());
    await run((c) => c.query("SELECT 1"));
    assert.equal(pids[1], pids[0], "kept");
    assert.equal(pids[2], pids[0]);
    assert.equal(new Set(pids.slice(2)).size, 3, "the open transaction's and the cancelled connection's were replaced");
    await until(() => mock.connections[0].terminated && mock.connections[1].terminated, "the spent connections to close");
    assert.equal(p.stats().open, 1);
  });

  test("a connection past its lifetime is replaced", async () => {
    const mock = await server();
    const p = pool({ size: 1, config: () => mock.config(), applicationName: "keelson-query", maxLifetimeMs: 200 });
    const first = await p.use(async (c) => c.pid);
    await sleep(250);
    const second = await p.use(async (c) => c.pid);
    assert.notEqual(second, first);
    await until(() => mock.connections[0].terminated, "the old connection to close");
  });

  test("a connection that ended while idle is replaced on the next use", async () => {
    const mock = await server();
    const p = pool({ size: 1, config: () => mock.config(), applicationName: "keelson-query" });
    let held: PgConnection | null = null;
    const first = await p.use(async (c) => {
      held = c;
      return c.pid;
    });
    mock.kill(first);
    await until(() => held?.broken === true, "the connection to break");
    const second = await p.use(async (c) => {
      await c.query("SELECT 1");
      return c.pid;
    });
    assert.notEqual(second, first);
  });

  test("work that throws gives its error back, and a connection still fit for use is kept", async () => {
    const mock = await server();
    const p = pool({ size: 1, config: () => mock.config(), applicationName: "keelson-query" });
    const mine = new Error("the caller's own failure");
    assert.equal(
      await rejection(
        p.use(async () => {
          throw mine;
        }),
      ),
      mine,
    );
    await refused(
      p.use((c) => c.query("SELECT nonsense")),
      "42601",
    );
    assert.equal(await p.use(async (c) => c.pid), mock.connections[0].pid);
    assert.equal(mock.connections.length, 1);
  });

  test("a caller that goes away while waiting leaves the queue", async () => {
    const mock = await server();
    const p = pool({ size: 1, config: () => mock.config(), applicationName: "keelson-query" });
    const hold = Promise.withResolvers<void>();
    const holding = p.use(() => hold.promise);
    await until(() => p.stats().open === 1 && p.stats().busy === 1, "the first caller");
    const ac = new AbortController();
    const waiting = p.use(async () => "never", ac.signal);
    ac.abort();
    await refused(waiting, "KEELSON_CANCELLED", "The command was cancelled.");
    hold.resolve();
    await holding;
    assert.equal(await p.use(async () => "next"), "next");
    await refused(
      p.use(async () => 0, AbortSignal.abort()),
      "KEELSON_CANCELLED",
      "The command was cancelled.",
    );
  });

  test("close() cancels busy connections, terminates every one, and fails waiters and later callers", async () => {
    const mock = await server({ answer: script({ "SELECT wait": WAIT }) });
    const p = pool({ size: 2, config: () => mock.config(), applicationName: "keelson-query" });
    await Promise.all([p.use(() => sleep(20)), p.use(() => sleep(20))]);
    assert.equal(p.stats().open, 2);
    const hold = Promise.withResolvers<void>();
    const busy = p.use((c) => c.query("SELECT wait"));
    const holding = p.use(() => hold.promise);
    const waiter = p.use(async () => "never");
    await until(() => mock.connections.some((c) => c.waiting), "the long statement to wait");
    const CLOSED = "The connections to PostgreSQL were closed: Keelson is stopping or reconnecting.";
    // close() settles them while it runs, so each is watched before it starts.
    const [busyError, waiterError] = await Promise.all([rejection(busy), rejection(waiter), p.close()]);
    assert.ok(busyError instanceof PgError && waiterError instanceof PgError);
    assert.deepEqual([busyError.code, busyError.message], ["KEELSON_CANCELLED", "The command was cancelled."]);
    assert.deepEqual([waiterError.code, waiterError.message], ["KEELSON_CONNECT", CLOSED]);
    await mock.cancelled(1);
    assert.equal(mock.cancels.length, 1, "a CancelRequest only for the connection running a command");
    await until(() => mock.connections.every((c) => c.closed), "every connection to close");
    assert.ok(mock.connections.some((c) => c.terminated));
    await refused(
      p.use(async () => 0),
      "KEELSON_CONNECT",
      CLOSED,
    );
    hold.resolve();
    await holding;
    assert.deepEqual(p.stats(), { open: 0, busy: 0, failures: 0, lastError: null });
  });

  test("close() reaches a connection while onConnect checks it: its check is cancelled, and close() waits for it", async () => {
    const mock = await server({ answer: script({ "SELECT check": WAIT }) });
    let ran = false;
    const p = pool({ size: 1, config: () => mock.config(), applicationName: "keelson-query", onConnect: (c) => c.query("SELECT check").then(() => {}) });
    const using = rejection(
      p.use(async () => {
        ran = true;
      }),
    );
    await until(() => mock.connections[0]?.waiting === true, "the check to wait");
    assert.deepEqual(p.stats(), { open: 1, busy: 1, failures: 0, lastError: null });
    await p.close();
    // close() waited for it: by the time it resolves the server has seen the connection end, not 10 s later when the
    // check would have.
    assert.equal(mock.connections[0].closed, true);
    const e = await using;
    assert.ok(e instanceof PgError);
    assert.deepEqual([e.code, e.message], ["KEELSON_CONNECT", "The connections to PostgreSQL were closed: Keelson is stopping or reconnecting."]);
    assert.equal(ran, false);
    // Like a busy connection's command, the check's statement got a CancelRequest.
    await until(() => mock.cancels.length === 1, "the CancelRequest");
    assert.equal(mock.cancels[0].matched, true);
    assert.deepEqual(p.stats(), { open: 0, busy: 0, failures: 0, lastError: null });
  });

  test("a caller that goes away while its connection is checked is let go at once, and the slot doesn't back off", async () => {
    const mock = await server({ answer: script({ "SELECT check": WAIT }) });
    let checks = 0;
    let ran = false;
    const p = pool({
      size: 1,
      config: () => mock.config(),
      applicationName: "keelson-query",
      onConnect: async (c) => {
        if (++checks === 1) await c.query("SELECT check");
      },
    });
    const ac = new AbortController();
    const using = p.use(async () => {
      ran = true;
    }, ac.signal);
    await until(() => mock.connections[0]?.waiting === true, "the check to wait");
    const started = Date.now();
    ac.abort();
    await refused(using, "KEELSON_CANCELLED", "The command was cancelled.");
    assert.ok(Date.now() - started < 1000, `${Date.now() - started} ms: the check would have waited 10 s`);
    assert.equal(ran, false);
    // Its check was cancelled and its connection closed; the caller leaving says nothing about the server.
    await mock.cancelled(1);
    await until(() => mock.connections[0].closed, "the checked connection to close");
    assert.deepEqual(p.stats(), { open: 0, busy: 0, failures: 0, lastError: null });
    assert.equal(await p.use(async () => "next"), "next");
    assert.equal(checks, 2);
  });

  test("a caller that goes away just as its connection's check passes doesn't have its work run", async () => {
    const mock = await server();
    const ac = new AbortController();
    let ran = false;
    const p = pool({
      size: 1,
      config: () => mock.config(),
      applicationName: "keelson-query",
      // The check passes, and the caller goes away two turns of the microtask queue later: after the pool stopped
      // watching the check, before the work would start.
      onConnect: () => {
        const passed = Promise.resolve();
        void passed.then(() => {}).then(() => ac.abort());
        return passed;
      },
    });
    await refused(
      p.use(async () => {
        ran = true;
      }, ac.signal),
      "KEELSON_CANCELLED",
      "The command was cancelled.",
    );
    assert.equal(ran, false);
    assert.equal(await p.use(async () => "next"), "next");
  });

  test("a pool needs at least one slot", () => {
    assert.throws(
      () =>
        new PgPool({
          size: 0,
          config: () => {
            throw new Error("unused");
          },
          applicationName: "keelson-query",
        }),
      RangeError,
    );
  });
});

describe("the password is never shown", () => {
  test("no error, description or inspection holds it", async () => {
    const SECRET = MOCK_PG_PASSWORD;
    const texts: string[] = [];
    const keep = (e: unknown) => {
      texts.push(String(e), e instanceof Error ? (e.stack ?? "") : "", inspect(e, { depth: 10, showHidden: true }), JSON.stringify(e) ?? "");
    };
    const wrong = await server({ password: "the-servers-own-password" });
    keep(await rejection(PgConnection.connect(wrong.config({ password: SECRET }))));
    for (const misbehave of ["signature", "nonce", "iterations", "extension", "early-ok"] as const) {
      wrong.options.misbehave = misbehave;
      keep(await rejection(PgConnection.connect(wrong.config({ password: SECRET }))));
    }
    wrong.options = { auth: "md5" };
    keep(await rejection(PgConnection.connect(wrong.config({ password: SECRET }))));
    wrong.options = { hang: "ready" };
    keep(await rejection(PgConnection.connect(wrong.config({ password: SECRET, connectTimeoutMs: 200 }))));
    wrong.options = {};
    keep(await rejection(PgConnection.connect(wrong.config({ password: SECRET, sslmode: "verify-full", sslrootcert: file(mockCertificates().ca) }))));

    const ok = await server();
    const c = await open(ok.config({ password: SECRET }));
    texts.push(inspect(c, { depth: 10, showHidden: true }), JSON.stringify(c) ?? "");
    keep(await rejection(c.query("SELECT nonsense")));
    const p = pool({ size: 1, config: () => ok.config({ password: SECRET }), applicationName: "keelson-query" });
    await p.use(async () => undefined);
    texts.push(inspect(p, { depth: 10, showHidden: true }), JSON.stringify(p.stats()));
    texts.push(describePg(ok.config({ password: SECRET })));
    const fromUrl = parsePgUrl(`postgres://${MOCK_PG_USER}:${SECRET}@db.internal/keelson`, null);
    assert.ok("config" in fromUrl);
    texts.push(describePg(fromUrl.config), inspect(describePg(fromUrl.config)));
    for (const bad of ["?sslmode=prefer", "?nonsense=1", "?connect_timeout=0", "?sslmode=verify-ca", "?sslmode=disable&channel_binding=require"]) {
      const r = parsePgUrl(`postgres://${MOCK_PG_USER}:${SECRET}@db.internal/keelson${bad}`, null);
      assert.ok("problem" in r, bad);
      texts.push(r.problem);
    }
    assert.ok(texts.length > 30);
    for (const text of texts) assert.ok(!text.includes(SECRET), text);
  });
});

describe("names and arrays", () => {
  test("quoteIdent quotes a name and doubles its quotes", () => {
    assert.equal(quoteIdent("findings"), '"findings"');
    assert.equal(quoteIdent('we"ird'), '"we""ird"');
    assert.equal(quoteIdent("Mixed Case"), '"Mixed Case"');
    assert.throws(() => quoteIdent(""), TypeError);
    assert.throws(() => quoteIdent("a\0b"), TypeError);
  });

  test("textArray writes a literal that parseArrayLiteral reads back", () => {
    const literal = textArray(["plain", "with,comma", 'with"quote', "back\\slash", "{braces}", " spaced ", "NULL", "", null, 42, 7n]);
    assert.equal(literal, '{"plain","with,comma","with\\"quote","back\\\\slash","{braces}"," spaced ","NULL","",NULL,"42","7"}');
    assert.deepEqual(parseArrayLiteral(literal), ["plain", "with,comma", 'with"quote', "back\\slash", "{braces}", " spaced ", "NULL", "", null, "42", "7"]);
    assert.deepEqual(parseArrayLiteral("{}"), []);
    assert.deepEqual(parseArrayLiteral("{a,NULL,null}"), ["a", null, null]);
    for (const text of ["{{1,2},{3,4}}", "[0:1]={1,2}", '{"unterminated}', "{a,,b}", "not an array", "{"]) assert.equal(parseArrayLiteral(text), null, text);
    assert.throws(() => textArray(["a\0"]), TypeError);
  });

  test("parseArrayLiteral keeps what a backslash escapes, wherever the escapes fall", () => {
    assert.deepEqual(parseArrayLiteral('{"a\\"b\\\\c\\xd"}'), ['a"b\\cxd']);
    assert.deepEqual(parseArrayLiteral('{"\\\\\\\\"}'), ["\\\\"]);
    assert.deepEqual(parseArrayLiteral('{"\\"",x,"\\\\"}'), ['"', "x", "\\"]);
    assert.deepEqual(parseArrayLiteral('{"a\\\\"}'), ["a\\"]);
    for (const text of ['{"a\\"}', '{"a\\', '{"\\"}']) assert.equal(parseArrayLiteral(text), null, text);
    // Many elements before the first backslash, and more escapes in one element than are joined at a time.
    const many = parseArrayLiteral(`{${'"e",'.repeat(10_000)}"tail\\"q"}`);
    assert.equal(many?.length, 10_001);
    assert.deepEqual([many?.[0], many?.[9_999], many?.[10_000]], ["e", "e", 'tail"q']);
    assert.deepEqual(parseArrayLiteral(`{"${'a\\"'.repeat(10_000)}"}`), ['a"'.repeat(10_000)]);
  });

  test("a long array element takes about its own size in memory, not a rope node per character", async () => {
    // A 16 MB element (a row under the command's budget) in a heap held to 128 MB. Built a character at a time it took
    // some twenty times its size, and ran the heap out within half a second.
    const code = `
      const { parentPort, workerData } = require("node:worker_threads");
      import(workerData.module).then(({ decodeText, parseArrayLiteral }) => {
        const literal = '{"' + "x".repeat(workerData.size) + '\\\\"y"}';
        const [element] = parseArrayLiteral(literal);
        const decoded = decodeText(1009, literal);
        parentPort.postMessage({ length: element.length, end: element.slice(-3), decoded: decoded.length });
      });`;
    const size = 16 * MIB;
    const worker = new Worker(code, {
      eval: true,
      workerData: { module: new URL("../src/data/postgres/types.ts", import.meta.url).href, size },
      resourceLimits: { maxOldGenerationSizeMb: 128 },
    });
    const answer = await new Promise<unknown>((resolve, reject) => {
      worker.once("message", resolve);
      worker.once("error", reject);
      worker.once("exit", (code) => reject(new Error(`the worker stopped with ${code} before answering`)));
    });
    await worker.terminate();
    assert.deepEqual(answer, { length: size + 2, end: 'x"y', decoded: size + 7 });
  });
});
