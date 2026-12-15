// A fake PostgreSQL server on node:net, only for the tests of Keelson's PostgreSQL client
// (src/data/postgres). It speaks enough of protocol 3.0 for that client: SSLRequest and TLS, SCRAM-SHA-256 with and
// without channel binding (checking the client's proof and binding as PostgreSQL does), the
// extended and simple protocols with scripted answers, COPY FROM STDIN and CancelRequest.
// It can be told to misbehave in each way the client must refuse, and it records what it
// was sent, so tests can check what went over the wire.
//
// Nothing here is a real server's: the certificates and keys are made when asked for, and
// the password is the fictional MOCK_PG_PASSWORD.

import { constants, createHash, createHmac, generateKeyPairSync, type KeyObject, pbkdf2Sync, randomBytes, sign } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { type AddressInfo, createServer, isIP, type Server, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createSecureContext, TLSSocket } from "node:tls";
import type { PgConfig } from "../../src/data/postgres/url.ts";
import { makeAuthority } from "./certificate.ts";

export const MOCK_PG_USER = "keelson_owner";
export const MOCK_PG_PASSWORD = "mock-pg-password-7f3e";
export const MOCK_PG_DATABASE = "keelson";

// ---- Certificates ----

/** How a certificate is signed, which decides the channel binding's hash (RFC 5929): SHA-1 and SHA-256 bind with
 *  SHA-256, SHA-384 and SHA-512 with themselves, Ed25519 and RSA-PSS with none. */
export type MockSignature = "ecdsa-sha1" | "ecdsa-sha256" | "ecdsa-sha384" | "ecdsa-sha512" | "ed25519" | "rsa-pss";

const BINDING_HASH: Record<MockSignature, string | null> = {
  "ecdsa-sha1": "sha256",
  "ecdsa-sha256": "sha256",
  "ecdsa-sha384": "sha384",
  "ecdsa-sha512": "sha512",
  ed25519: null,
  "rsa-pss": null,
};

const derLength = (n: number): Buffer => {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  for (let v = n; v > 0; v = Math.floor(v / 256)) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
};
const tlv = (tag: number, ...parts: Buffer[]): Buffer => {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), derLength(body.length), body]);
};
const seq = (...parts: Buffer[]) => tlv(0x30, ...parts);
const NULL = Buffer.from([0x05, 0x00]);
const oid = (dotted: string): Buffer => {
  const [a, b, ...rest] = dotted.split(".").map(Number);
  const out = [a * 40 + b];
  for (const n of rest) {
    const chunk = [n & 0x7f];
    for (let v = Math.floor(n / 128); v > 0; v = Math.floor(v / 128)) chunk.unshift((v & 0x7f) | 0x80);
    out.push(...chunk);
  }
  return tlv(0x06, Buffer.from(out));
};
const integer = (b: Buffer) => tlv(0x02, b[0] & 0x80 ? Buffer.concat([Buffer.from([0]), b]) : b);
const time = (d: Date) => {
  const iso = d.toISOString();
  const year = d.getUTCFullYear();
  // UTCTime for 1950 to 2049, GeneralizedTime otherwise (RFC 5280).
  return year >= 1950 && year < 2050
    ? tlv(0x17, Buffer.from(`${iso.slice(2, 19).replace(/[-:T]/g, "")}Z`))
    : tlv(0x18, Buffer.from(`${iso.slice(0, 19).replace(/[-:T]/g, "")}Z`));
};
const name = (cn: string) => seq(tlv(0x31, seq(oid("2.5.4.3"), tlv(0x0c, Buffer.from(cn)))));

function ipBytes(address: string): Buffer {
  if (isIP(address) === 4) return Buffer.from(address.split(".").map(Number));
  const [head, tail] = address.includes("::") ? address.split("::") : [address, ""];
  const words = (s: string) => (s ? s.split(":").map((w) => Number.parseInt(w, 16)) : []);
  const left = words(head);
  const right = words(tail);
  const all = [...left, ...new Array(8 - left.length - right.length).fill(0), ...right];
  const out = Buffer.alloc(16);
  all.forEach((w, k) => out.writeUInt16BE(w, k * 2));
  return out;
}

function algorithm(kind: MockSignature): Buffer {
  switch (kind) {
    case "ecdsa-sha1":
      return seq(oid("1.2.840.10045.4.1"));
    case "ecdsa-sha256":
      return seq(oid("1.2.840.10045.4.3.2"));
    case "ecdsa-sha384":
      return seq(oid("1.2.840.10045.4.3.3"));
    case "ecdsa-sha512":
      return seq(oid("1.2.840.10045.4.3.4"));
    case "ed25519":
      return seq(oid("1.3.101.112"));
    case "rsa-pss": {
      const sha256 = seq(oid("2.16.840.1.101.3.4.2.1"), NULL);
      return seq(
        oid("1.2.840.113549.1.1.10"),
        seq(tlv(0xa0, sha256), tlv(0xa1, seq(oid("1.2.840.113549.1.1.8"), sha256)), tlv(0xa2, integer(Buffer.from([32])))),
      );
    }
  }
}

function signWith(kind: MockSignature, data: Buffer, key: KeyObject): Buffer {
  if (kind === "ed25519") return sign(null, data, key);
  if (kind === "rsa-pss") return sign("sha256", data, { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 });
  return sign(kind.slice("ecdsa-".length), data, key);
}

const pem = (der: Buffer) => `-----BEGIN CERTIFICATE-----\n${(der.toString("base64").match(/.{1,64}/g) ?? []).join("\n")}\n-----END CERTIFICATE-----\n`;

function certificate(o: {
  subject: string;
  issuer: string;
  key: KeyObject;
  signer: KeyObject;
  kind: MockSignature;
  ca: boolean;
  names: readonly string[];
  notBefore: Date;
  notAfter: Date;
}): Buffer {
  const extensions = [
    seq(oid("2.5.29.19"), tlv(0x01, Buffer.from([0xff])), tlv(0x04, seq(...(o.ca ? [tlv(0x01, Buffer.from([0xff]))] : [])))),
    ...(o.names.length ? [seq(oid("2.5.29.17"), tlv(0x04, seq(...o.names.map((n) => (isIP(n) ? tlv(0x87, ipBytes(n)) : tlv(0x82, Buffer.from(n)))))))] : []),
  ];
  const serial = randomBytes(12);
  serial[0] = (serial[0] & 0x7f) | 0x01;
  const tbs = seq(
    tlv(0xa0, integer(Buffer.from([2]))),
    integer(serial),
    algorithm(o.kind),
    name(o.issuer),
    seq(time(o.notBefore), time(o.notAfter)),
    name(o.subject),
    o.key.export({ type: "spki", format: "der" }),
    tlv(0xa3, seq(...extensions)),
  );
  return seq(tbs, algorithm(o.kind), tlv(0x03, Buffer.from([0]), signWith(o.kind, tbs, o.signer)));
}

export interface MockCertificates {
  /** The authority's certificate, for sslrootcert. */
  ca: string;
  cert: string;
  key: string;
  /** The server certificate's DER, which tls-server-end-point hashes. */
  der: Buffer;
  /** The channel binding data a client must send for it; null when its signature has no hash. */
  binding: Buffer | null;
}

/** An authority made on the spot and a server certificate it signed, for the names given (default localhost and 127.0.0.1). */
export function mockCertificates(o: { signature?: MockSignature; names?: readonly string[]; notBefore?: Date; notAfter?: Date } = {}): MockCertificates {
  const kind = o.signature ?? "ecdsa-sha256";
  const authority =
    kind === "ed25519"
      ? generateKeyPairSync("ed25519")
      : kind === "rsa-pss"
        ? generateKeyPairSync("rsa", { modulusLength: 2048 })
        : generateKeyPairSync("ec", { namedCurve: kind === "ecdsa-sha512" || kind === "ecdsa-sha384" ? "secp384r1" : "prime256v1" });
  const leaf = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const day = 86_400_000;
  const now = Date.now();
  const ca = certificate({
    subject: "Mock PostgreSQL Root CA",
    issuer: "Mock PostgreSQL Root CA",
    key: authority.publicKey,
    signer: authority.privateKey,
    kind,
    ca: true,
    names: [],
    notBefore: new Date(now - day),
    notAfter: new Date(now + 365 * day),
  });
  const der = certificate({
    subject: "mock-postgres",
    issuer: "Mock PostgreSQL Root CA",
    key: leaf.publicKey,
    signer: authority.privateKey,
    kind,
    ca: false,
    names: o.names ?? ["localhost", "127.0.0.1"],
    notBefore: o.notBefore ?? new Date(now - day),
    notAfter: o.notAfter ?? new Date(now + 365 * day),
  });
  const hash = BINDING_HASH[kind];
  return {
    ca: pem(ca),
    cert: pem(der),
    key: leaf.privateKey.export({ type: "pkcs8", format: "pem" }) as string,
    der,
    binding: hash ? createHash(hash).update(der).digest() : null,
  };
}

function derOf(certPem: string): Buffer {
  const body = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/.exec(certPem)?.[1] ?? "";
  return Buffer.from(body.replace(/\s+/g, ""), "base64");
}

// ---- Messages ----

const int16 = (n: number) => {
  const b = Buffer.alloc(2);
  b.writeInt16BE(n);
  return b;
};
const int32 = (n: number) => {
  const b = Buffer.alloc(4);
  b.writeInt32BE(n);
  return b;
};
const cstr = (s: string) => Buffer.from(`${s}\0`, "utf8");

/** A backend message: its type letter, then Int32 length and the body. */
export function pgMessage(type: string, ...parts: Buffer[]): Buffer {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from(type, "latin1"), int32(body.length + 4), body]);
}

/** A DataRow of text values. */
export function pgDataRow(values: readonly (string | null)[]): Buffer {
  return pgMessage(
    "D",
    int16(values.length),
    ...values.map((v) => (v === null ? int32(-1) : Buffer.concat([int32(Buffer.byteLength(v)), Buffer.from(v, "utf8")]))),
  );
}

const authentication = (code: number, ...parts: Buffer[]) => pgMessage("R", int32(code), ...parts);
const parameterStatus = (name: string, value: string) => pgMessage("S", cstr(name), cstr(value));
const readyForQuery = (status: string) => pgMessage("Z", Buffer.from(status, "latin1"));
const commandComplete = (tag: string) => pgMessage("C", cstr(tag));

function errorResponse(severity: string, code: string, message: string, position?: number): Buffer {
  const fields: [string, string][] = [
    ["S", severity],
    ["V", severity],
    ["C", code],
    ["M", message],
  ];
  if (position !== undefined) fields.push(["P", String(position)]);
  return pgMessage("E", ...fields.map(([k, v]) => Buffer.concat([Buffer.from(k), cstr(v)])), Buffer.from([0]));
}

const noticeResponse = (message: string) =>
  pgMessage("N", Buffer.from("S"), cstr("NOTICE"), Buffer.from("C"), cstr("00000"), Buffer.from("M"), cstr(message), Buffer.from([0]));

function rowDescription(fields: readonly MockField[]): Buffer {
  return pgMessage(
    "T",
    int16(fields.length),
    ...fields.map((f) => Buffer.concat([cstr(f.name), int32(f.tableOid ?? 0), int16(f.column ?? 0), int32(f.typeOid), int16(-1), int32(-1), int16(0)])),
  );
}

// ---- What the server is told to do ----

export interface MockField {
  name: string;
  typeOid: number;
  tableOid?: number;
  column?: number;
}

/** One thing the server does while it runs a statement, in order. */
export type MockEvent =
  | { row: readonly (string | null)[] }
  /** An ERROR: the statement fails; in the extended protocol the server skips to the Sync. */
  | { error: { code: string; message: string; position?: number } }
  /** A FATAL: the server sends it and closes the connection. */
  | { fatal: { code: string; message: string } }
  | { parameter: readonly [string, string] }
  | { notice: string }
  | { notification: string }
  /** Waits; a CancelRequest for this connection ends a cancellable wait with 57014, as PostgreSQL does. */
  | { wait: number; cancellable?: boolean }
  /** CopyInResponse: the server takes CopyData until CopyDone or CopyFail. */
  | { copyIn: true }
  | { copyOut: true }
  /** Bytes as they are, for answers no PostgreSQL would send. */
  | { raw: Buffer }
  /** Closes the connection without a word. */
  | { close: true };

export interface MockAnswer {
  /** RowDescription, sent for Describe and before the rows of a simple query. */
  fields?: readonly MockField[];
  events?: readonly MockEvent[];
  /** CommandComplete's tag; default "SELECT <rows>" with fields, else "OK". */
  tag?: string;
  /** During a COPY: an error after this many lines, as a bad row gives. */
  copyError?: { afterLines: number; code: string; message: string };
}

export type MockAuth = "scram" | "scram-plus-only" | "trust" | "md5" | "cleartext" | "kerberos" | "gss" | "sspi" | "sasl-other" | "unknown";

export type MockMisbehaviour =
  /** A server signature that doesn't match. */
  | "signature"
  /** A nonce that doesn't continue the client's. */
  | "nonce"
  /** i=2000000. */
  | "iterations"
  /** m=, a mandatory extension. */
  | "extension"
  /** e= in the final message. */
  | "server-error"
  /** AuthenticationOk before any SCRAM message. */
  | "early-ok"
  /** A final message without v=. */
  | "no-verifier"
  /** AuthenticationOk instead of the final message. */
  | "ok-before-final";

export interface MockPgOptions {
  user?: string;
  password?: string;
  /** A verifier as PostgreSQL stores it (SCRAM-SHA-256$<i>:<salt>$<StoredKey>:<ServerKey>); default: made from the password. */
  verifier?: string;
  /** The answer to SSLRequest: S (accept), N (refuse), an error as a server too old to know it gives, or S with
   *  plaintext after it in the same write (inject). */
  ssl?: "accept" | "refuse" | "error" | "inject";
  /** The certificate it presents; default one from makeAuthority() for localhost and 127.0.0.1. */
  tls?: { cert: string; key: string; binding?: Buffer | null };
  auth?: MockAuth;
  /** Offer SCRAM-SHA-256-PLUS; default when the connection is over TLS. */
  offerPlus?: boolean;
  /** What someone in the middle does to force a downgrade: the client is shown the offer without -PLUS, though the
   *  server made it, so a client that could bind says "y" and the server refuses. */
  stripPlus?: boolean;
  misbehave?: MockMisbehaviour;
  /** Parameters reported at startup, over the defaults; null leaves one out. */
  parameters?: Record<string, string | null>;
  /** BackendKeyData's process ID; and what pg_backend_pid() answers, when a pooler makes them differ. */
  pid?: number;
  backendPid?: number;
  key?: Buffer;
  negotiate?: { minor: number; options: readonly string[] };
  /** Raw bytes written after the StartupMessage, before signing in starts: what a server that breaks the protocol there
   *  sends (a ParameterStatus before AuthenticationOk, for one). */
  beforeAuth?: Buffer;
  /** A FATAL in answer to the StartupMessage. */
  startupError?: { code: string; message: string };
  /** Never answers at this point, so the client's connect_timeout acts. */
  hang?: "ssl" | "startup" | "ready";
  /** Answers for statements; undefined falls back to the built-in ones (pg_backend_pid(), BEGIN, COMMIT, ROLLBACK,
   *  SELECT 1, SET, COPY … FROM STDIN), else an error. */
  answer?: (sql: string, params: readonly (string | null)[], c: MockConnection) => MockAnswer | undefined;
  /** Writes its answers a byte or a few at a time, so messages cross the client's chunk boundaries. */
  dribble?: boolean;
}

export interface MockMessage {
  /** The frontend message's type letter. */
  type: string;
  /** Parse: the statement's name, its text and how many parameter types it gave. */
  name?: string;
  sql?: string;
  paramTypes?: number;
  /** Bind: the parameters, their format codes and the results'. */
  params?: (string | null)[];
  formats?: number[];
  resultFormats?: number[];
  maxRows?: number;
  data?: string;
}

export interface MockCopy {
  sql: string;
  data: string;
  outcome: "done" | "failed" | "error" | null;
  reason?: string;
}

export interface MockConnection {
  readonly id: number;
  pid: number;
  key: Buffer;
  ssl: boolean;
  tls: boolean;
  servername: string | null;
  alpn: string | null;
  startup: Record<string, string> | null;
  mechanism: string | null;
  /** The client's GS2 header: "n,,", "y,," or "p=tls-server-end-point,,". */
  gs2: string | null;
  /** The channel binding data the client sent. */
  binding: Buffer | null;
  /** Signed in. */
  ready: boolean;
  /** Frontend messages after startup, in order. */
  messages: MockMessage[];
  /** The sizes of what arrived after startup, one per read, so a test can tell a pipeline came in one write. */
  chunks: number[];
  copies: MockCopy[];
  /** A statement is in a wait event; once true, a CancelRequest for it ends a cancellable one. */
  waiting: boolean;
  terminated: boolean;
  closed: boolean;
}

export interface MockCancel {
  pid: number;
  key: string;
  /** It named a connection of this server with its key. */
  matched: boolean;
}

export interface MockPostgres {
  host: string | null;
  port: number;
  socketDir: string | null;
  /** The authority's PEM file, for sslrootcert. */
  caFile: string;
  /** Changed between connections to change how the next one behaves. */
  options: MockPgOptions;
  connections: MockConnection[];
  cancels: MockCancel[];
  /** A configuration for this server, over defaults: no TLS, the mock user and password. */
  config(o?: Partial<PgConfig>): PgConfig;
  /** Waits until n CancelRequests have arrived. */
  cancelled(n?: number): Promise<void>;
  /** Ends a connection as pg_terminate_backend does: a FATAL, then the socket closed, whether or not it runs anything. */
  kill(pid: number): void;
  close(): Promise<void>;
}

const SSL_REQUEST = 80877103;
const CANCEL_REQUEST = 80877102;
const PROTOCOL_3_0 = 196608;

const hmac = (key: Buffer, text: string) => createHmac("sha256", key).update(text).digest();
const sha256 = (data: Buffer) => createHash("sha256").update(data).digest();

interface Verifier {
  iterations: number;
  salt: Buffer;
  storedKey: Buffer;
  serverKey: Buffer;
}

function verifierFrom(o: MockPgOptions): Verifier {
  if (o.verifier) {
    const m = /^SCRAM-SHA-256\$(\d+):([^$]+)\$([^:]+):(.+)$/.exec(o.verifier);
    if (!m) throw new Error("The mock's verifier isn't in PostgreSQL's form.");
    return { iterations: Number(m[1]), salt: Buffer.from(m[2], "base64"), storedKey: Buffer.from(m[3], "base64"), serverKey: Buffer.from(m[4], "base64") };
  }
  // The password as it is: ASCII needs no SASLprep, and a test of SASLprep gives the prepared form here.
  const salt = randomBytes(16);
  const salted = pbkdf2Sync(Buffer.from(o.password ?? MOCK_PG_PASSWORD, "utf8"), salt, 4096, 32, "sha256");
  return { iterations: 4096, salt, storedKey: sha256(hmac(salted, "Client Key")), serverKey: hmac(salted, "Server Key") };
}

// ---- Reading ----

/** What a client sent, read as it arrives: the startup packets, then typed messages. */
class Reader {
  private chunks: Buffer[] = [];
  private head = 0;
  private size = 0;
  private ended = false;
  private wake: (() => void) | null = null;
  private readonly stream: Socket;
  private readonly onData = (chunk: Buffer) => {
    this.chunks.push(chunk);
    this.size += chunk.length;
    this.sizes?.push(chunk.length);
    this.poke();
  };
  private readonly onEnd = () => {
    this.ended = true;
    this.poke();
  };
  sizes: number[] | null = null;

  constructor(stream: Socket) {
    this.stream = stream;
    stream.on("data", this.onData);
    stream.on("end", this.onEnd);
    stream.on("close", this.onEnd);
  }

  private poke(): void {
    const wake = this.wake;
    this.wake = null;
    wake?.();
  }

  async read(n: number): Promise<Buffer | null> {
    while (this.size < n) {
      if (this.ended) return null;
      await new Promise<void>((resolve) => {
        this.wake = resolve;
      });
    }
    const out = Buffer.allocUnsafe(n);
    let filled = 0;
    while (filled < n) {
      const chunk = this.chunks[0];
      const k = Math.min(chunk.length - this.head, n - filled);
      chunk.copy(out, filled, this.head, this.head + k);
      filled += k;
      this.head += k;
      if (this.head === chunk.length) {
        this.chunks.shift();
        this.head = 0;
      }
    }
    this.size -= n;
    return out;
  }

  /** A startup packet: its code and body. */
  async packet(): Promise<{ code: number; body: Buffer } | null> {
    const head = await this.read(4);
    if (!head) return null;
    const length = head.readInt32BE(0);
    if (length < 8 || length > 10_000) return null;
    const rest = await this.read(length - 4);
    return rest ? { code: rest.readInt32BE(0), body: rest.subarray(4) } : null;
  }

  async message(): Promise<{ type: string; body: Buffer } | null> {
    const head = await this.read(5);
    if (!head) return null;
    const length = head.readInt32BE(1);
    if (length < 4) return null;
    const body = await this.read(length - 4);
    return body ? { type: String.fromCharCode(head[0]), body } : null;
  }

  /** Stops reading this stream, which TLS takes over. */
  detach(): void {
    this.stream.off("data", this.onData);
    this.stream.off("end", this.onEnd);
    this.stream.off("close", this.onEnd);
  }
}

/** A message body's NUL-terminated strings and numbers, read in turn. */
class Body {
  private at = 0;
  private readonly buf: Buffer;
  constructor(buf: Buffer) {
    this.buf = buf;
  }
  cstr(): string {
    const end = this.buf.indexOf(0, this.at);
    const out = this.buf.toString("utf8", this.at, end);
    this.at = end + 1;
    return out;
  }
  int16(): number {
    const n = this.buf.readInt16BE(this.at);
    this.at += 2;
    return n;
  }
  int32(): number {
    const n = this.buf.readInt32BE(this.at);
    this.at += 4;
    return n;
  }
  bytes(n: number): Buffer {
    const out = this.buf.subarray(this.at, this.at + n);
    this.at += n;
    return out;
  }
  rest(): Buffer {
    return this.buf.subarray(this.at);
  }
}

// ---- The server ----

export async function startMockPostgres(options: MockPgOptions = {}, o: { unixSocket?: boolean } = {}): Promise<MockPostgres> {
  const folder = mkdtempSync(join(tmpdir(), "keelson-pg-"));
  const authority = makeAuthority("Mock PostgreSQL Root CA");
  const caFile = join(folder, "ca.pem");
  writeFileSync(caFile, authority.ca);
  const defaultTls = { cert: authority.cert, key: authority.key, binding: sha256(derOf(authority.cert)) };

  const sockets = new Set<Socket>();
  const timers = new Set<NodeJS.Timeout>();
  const byPid = new Map<number, { conn: MockConnection; cancel: (() => void) | null; kill: () => void }>();
  const cancelWaiters: (() => void)[] = [];
  let nextPid = 4100;
  let nextId = 1;

  const mock: MockPostgres = {
    host: o.unixSocket ? null : "127.0.0.1",
    port: 0,
    socketDir: o.unixSocket ? folder : null,
    caFile,
    options,
    connections: [],
    cancels: [],
    config(c: Partial<PgConfig> = {}): PgConfig {
      const sslmode = c.sslmode ?? "disable";
      return {
        host: mock.host,
        port: mock.port,
        socketDir: mock.socketDir,
        database: MOCK_PG_DATABASE,
        user: mock.options.user ?? MOCK_PG_USER,
        password: mock.options.password ?? MOCK_PG_PASSWORD,
        sslmode,
        sslrootcert: caFile,
        channelBinding: sslmode === "require" ? "require" : sslmode === "disable" ? "disable" : "prefer",
        connectTimeoutMs: 5000,
        allowNoPassword: false,
        ...c,
      };
    },
    async cancelled(n = 1) {
      while (mock.cancels.length < n) await new Promise<void>((resolve) => cancelWaiters.push(resolve));
    },
    kill(pid: number) {
      byPid.get(pid)?.kill();
    },
    async close() {
      for (const timer of timers) clearTimeout(timer);
      for (const socket of sockets) socket.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      rmSync(folder, { recursive: true, force: true });
    },
  };

  const later = (ms: number, fn: () => void) => {
    const timer = setTimeout(() => {
      timers.delete(timer);
      fn();
    }, ms);
    timers.add(timer);
    return timer;
  };

  async function session(socket: Socket): Promise<void> {
    const opts = mock.options;
    const conn: MockConnection = {
      id: nextId++,
      pid: 0,
      key: Buffer.alloc(0),
      ssl: false,
      tls: false,
      servername: null,
      alpn: null,
      startup: null,
      mechanism: null,
      gs2: null,
      binding: null,
      ready: false,
      messages: [],
      chunks: [],
      copies: [],
      waiting: false,
      terminated: false,
      closed: false,
    };
    let stream: Socket = socket;
    let reader = new Reader(socket);
    let closed = false;
    const closedWaiters: (() => void)[] = [];
    socket.on("close", () => {
      closed = true;
      conn.closed = true;
      for (const wake of closedWaiters.splice(0)) wake();
    });

    // Writing, a few bytes at a time when dribbling.
    let chain = Promise.resolve();
    const send = (bytes: Buffer) => {
      if (!opts.dribble) {
        if (!closed) stream.write(bytes);
        return;
      }
      const target = stream;
      chain = chain.then(async () => {
        let step = 1;
        for (let k = 0; k < bytes.length && !closed; k += step, step = (step % 5) + 1) {
          target.write(bytes.subarray(k, k + step));
          await new Promise((resolve) => setImmediate(resolve));
        }
      });
    };
    const flushed = () => chain;
    const hangUp = async () => {
      await flushed();
      stream.end();
      later(200, () => socket.destroy());
    };
    const untilClosed = () => (closed ? Promise.resolve() : new Promise<void>((resolve) => closedWaiters.push(resolve)));

    let first = await reader.packet();
    if (!first) return;
    if (first.code === SSL_REQUEST) {
      conn.ssl = true;
      mock.connections.push(conn);
      if (opts.hang === "ssl") return untilClosed();
      if (opts.ssl === "refuse") socket.write("N");
      else if (opts.ssl === "error") {
        socket.write(errorResponse("FATAL", "08P01", "unsupported frontend protocol 1234.5679: server supports 2.0 to 3.0"));
        return hangUp();
      } else if (opts.ssl === "inject") {
        // What someone in the middle would add after the "S": a sign-in that never happened.
        socket.write(Buffer.concat([Buffer.from("S"), authentication(0), readyForQuery("I")]));
        return untilClosed();
      } else {
        // The client sends its ClientHello only after the "S", so nothing it sends is read before TLS takes the socket.
        socket.write("S");
        reader.detach();
        const certificate = opts.tls ?? defaultTls;
        const secure = new TLSSocket(socket, {
          isServer: true,
          secureContext: createSecureContext({ cert: certificate.cert, key: certificate.key }),
          ALPNProtocols: ["postgresql"],
        });
        secure.on("error", () => {});
        sockets.add(secure);
        const ok = await new Promise<boolean>((resolve) => {
          secure.once("secure", () => resolve(true));
          secure.once("close", () => resolve(false));
        });
        if (!ok) return;
        conn.tls = true;
        conn.servername = typeof secure.servername === "string" ? secure.servername : null;
        conn.alpn = typeof secure.alpnProtocol === "string" ? secure.alpnProtocol : null;
        stream = secure;
        reader = new Reader(secure);
      }
      first = await reader.packet();
      if (!first) return;
    } else if (first.code !== CANCEL_REQUEST) mock.connections.push(conn);

    if (first.code === CANCEL_REQUEST) {
      const body = new Body(first.body);
      const pid = body.int32();
      const key = body.rest();
      const target = byPid.get(pid);
      const matched = !!target && target.conn.key.equals(key);
      mock.cancels.push({ pid, key: key.toString("hex"), matched });
      for (const wake of cancelWaiters.splice(0)) wake();
      if (matched) target?.cancel?.();
      socket.end();
      return;
    }
    if (first.code !== PROTOCOL_3_0) {
      send(errorResponse("FATAL", "0A000", "unsupported frontend protocol"));
      return hangUp();
    }
    const startup: Record<string, string> = {};
    const body = new Body(first.body);
    for (;;) {
      const key = body.cstr();
      if (!key) break;
      startup[key] = body.cstr();
    }
    conn.startup = startup;
    if (opts.hang === "startup") return untilClosed();
    if (opts.negotiate) send(pgMessage("v", int32(opts.negotiate.minor), int32(opts.negotiate.options.length), ...opts.negotiate.options.map(cstr)));
    if (opts.beforeAuth) send(opts.beforeAuth);
    if (opts.startupError) {
      send(errorResponse("FATAL", opts.startupError.code, opts.startupError.message));
      return hangUp();
    }

    // Signing in.
    const auth = opts.auth ?? "scram";
    const refuse = (code: string, message: string) => {
      send(errorResponse("FATAL", code, message));
      return hangUp();
    };
    if (auth === "trust") send(authentication(0));
    else if (auth === "scram" || auth === "scram-plus-only") {
      const offerPlus = auth === "scram-plus-only" || (opts.offerPlus ?? conn.tls);
      const mechanisms = auth === "scram-plus-only" ? ["SCRAM-SHA-256-PLUS"] : offerPlus ? ["SCRAM-SHA-256-PLUS", "SCRAM-SHA-256"] : ["SCRAM-SHA-256"];
      const shown = opts.stripPlus ? mechanisms.filter((m) => m !== "SCRAM-SHA-256-PLUS") : mechanisms;
      send(authentication(10, ...shown.map(cstr), Buffer.from([0])));
      const initial = await reader.message();
      if (initial?.type !== "p") return refuse("08P01", "expected SASL response");
      const ib = new Body(initial.body);
      const mechanism = ib.cstr();
      const data = ib.bytes(ib.int32()).toString("utf8");
      conn.mechanism = mechanism;
      if (!mechanisms.includes(mechanism)) return refuse("08P01", "client selected an invalid SASL authentication mechanism");
      const firstComma = data.indexOf(",");
      const secondComma = data.indexOf(",", firstComma + 1);
      const flag = data.slice(0, firstComma);
      const header = data.slice(0, secondComma + 1);
      const bare = data.slice(secondComma + 1);
      conn.gs2 = header;
      if (mechanism === "SCRAM-SHA-256-PLUS" && flag !== "p=tls-server-end-point")
        return refuse("08P01", "channel binding is required, but client does not support it");
      if (mechanism === "SCRAM-SHA-256" && flag.startsWith("p=")) return refuse("08P01", "channel binding not supported by this mechanism");
      // A client that could bind but thinks this server can't: someone removed the -PLUS from the offer.
      if (flag === "y" && offerPlus) return refuse("08P01", "SCRAM channel binding negotiation error");
      const clientNonce = /(?:^|,)r=([^,]*)/.exec(bare)?.[1] ?? "";
      if (opts.misbehave === "early-ok") send(authentication(0));
      else {
        const verifier = verifierFrom(opts);
        const nonce = opts.misbehave === "nonce" ? randomBytes(24).toString("base64") : clientNonce + randomBytes(18).toString("base64");
        const iterations = opts.misbehave === "iterations" ? 2_000_000 : verifier.iterations;
        const serverFirst = `${opts.misbehave === "extension" ? "m=x-mock," : ""}r=${nonce},s=${verifier.salt.toString("base64")},i=${iterations}`;
        send(authentication(11, Buffer.from(serverFirst)));
        const response = await reader.message();
        if (response?.type !== "p") return refuse("08P01", "expected SASL response");
        const clientFinal = response.body.toString("utf8");
        const proofAt = clientFinal.lastIndexOf(",p=");
        const withoutProof = clientFinal.slice(0, proofAt);
        const attrs = new Map(withoutProof.split(",").map((part) => [part[0], part.slice(2)]));
        const channel = Buffer.from(attrs.get("c") ?? "", "base64");
        const binding = flag === "p=tls-server-end-point" ? (opts.tls ?? defaultTls).binding : null;
        const expected = binding ? Buffer.concat([Buffer.from(header), binding]) : Buffer.from(header);
        conn.binding = flag === "p=tls-server-end-point" ? channel.subarray(header.length) : null;
        if (!channel.equals(expected)) return refuse("28000", "SCRAM channel binding check failed");
        if (attrs.get("r") !== nonce) return refuse("08P01", "unexpected SCRAM nonce");
        const authMessage = `${bare},${serverFirst},${withoutProof}`;
        const proof = Buffer.from(clientFinal.slice(proofAt + 3), "base64");
        const signature = hmac(verifier.storedKey, authMessage);
        const clientKey = Buffer.from(proof.map((b, k) => b ^ (signature[k] ?? 0)));
        if (proof.length !== 32 || !sha256(clientKey).equals(verifier.storedKey))
          return refuse("28P01", `password authentication failed for user "${startup.user ?? ""}"`);
        const serverSignature = opts.misbehave === "signature" ? randomBytes(32) : hmac(verifier.serverKey, authMessage);
        if (opts.misbehave === "ok-before-final") send(authentication(0));
        else {
          const serverFinal =
            opts.misbehave === "server-error" ? "e=invalid-proof" : opts.misbehave === "no-verifier" ? "x=mock" : `v=${serverSignature.toString("base64")}`;
          send(authentication(12, Buffer.from(serverFinal)));
          send(authentication(0));
        }
      }
    } else {
      const codes: Record<string, Buffer> = {
        md5: authentication(5, randomBytes(4)),
        cleartext: authentication(3),
        kerberos: authentication(2),
        gss: authentication(7),
        sspi: authentication(9),
        "sasl-other": authentication(10, cstr("OAUTHBEARER"), Buffer.from([0])),
        unknown: authentication(42),
      };
      send(codes[auth]);
      return untilClosed();
    }

    // Parameters, the key, then ReadyForQuery.
    conn.pid = opts.pid ?? nextPid++;
    conn.key = opts.key ?? randomBytes(4);
    const parameters: Record<string, string | null> = {
      application_name: startup.application_name ?? "",
      client_encoding: startup.client_encoding ?? "SQL_ASCII",
      DateStyle: startup.DateStyle ?? "ISO, MDY",
      default_transaction_read_only: "off",
      in_hot_standby: "off",
      integer_datetimes: "on",
      IntervalStyle: startup.IntervalStyle ?? "postgres",
      is_superuser: "off",
      server_encoding: "UTF8",
      server_version: "16.6 (Mock)",
      session_authorization: startup.user ?? "",
      standard_conforming_strings: "on",
      TimeZone: startup.TimeZone ?? "Etc/UTC",
      ...opts.parameters,
    };
    for (const [key, value] of Object.entries(parameters)) if (value !== null) send(parameterStatus(key, value));
    send(pgMessage("K", int32(conn.pid), conn.key));
    if (opts.hang === "ready") return untilClosed();
    send(readyForQuery("I"));
    conn.ready = true;
    const entry = {
      conn,
      cancel: null as (() => void) | null,
      kill: () => {
        send(errorResponse("FATAL", "57P01", "terminating connection due to administrator command"));
        void hangUp();
      },
    };
    byPid.set(conn.pid, entry);
    reader.sizes = conn.chunks;
    const backendPid = opts.backendPid ?? conn.pid;

    // Statements.
    let status: "I" | "T" | "E" = "I";
    let skipping = false;
    let sql = "";
    let answer: MockAnswer = {};
    let copy: { record: MockCopy; extended: boolean; lines: number; answer: MockAnswer } | null = null;

    const builtIn = (text: string): MockAnswer => {
      const s = text.trim().replace(/;$/, "").trim();
      if (/^select pg_backend_pid\(\)$/i.test(s)) return { fields: [{ name: "pg_backend_pid", typeOid: 23 }], events: [{ row: [String(backendPid)] }] };
      if (/^select 1$/i.test(s)) return { fields: [{ name: "?column?", typeOid: 23 }], events: [{ row: ["1"] }] };
      if (/^(begin|start transaction)\b/i.test(s)) return { tag: "BEGIN" };
      if (/^commit$/i.test(s)) return { tag: "COMMIT" };
      if (/^rollback$/i.test(s)) return { tag: "ROLLBACK" };
      if (/^set\s/i.test(s)) return { tag: "SET" };
      if (/^copy\s[\s\S]*\sfrom\s+stdin/i.test(s)) return { events: [{ copyIn: true }] };
      return { events: [{ error: { code: "42601", message: "The mock PostgreSQL has no answer for this statement." } }] };
    };
    const answerFor = (text: string, params: readonly (string | null)[]) => opts.answer?.(text, params, conn) ?? builtIn(text);
    const track = (text: string) => {
      const s = text.trim().toLowerCase();
      if (s.startsWith("begin") || s.startsWith("start transaction")) status = "T";
      else if (s.startsWith("commit") || s.startsWith("rollback")) status = "I";
    };
    const failed = () => {
      if (status === "T") status = "E";
    };

    const sleep = (ms: number, cancellable: boolean) =>
      new Promise<"done" | "cancelled" | "closed">((done) => {
        let over = false;
        const finish = (how: "done" | "cancelled" | "closed") => {
          if (over) return;
          over = true;
          clearTimeout(timer);
          timers.delete(timer);
          entry.cancel = null;
          conn.waiting = false;
          done(how);
        };
        const timer = later(ms, () => finish("done"));
        if (cancellable) entry.cancel = () => finish("cancelled");
        conn.waiting = true;
        void untilClosed().then(() => finish("closed"));
      });

    /** Runs a statement's events: "done" when it ran to its end, "suspended" at maxRows, else how it stopped. */
    const run = async (a: MockAnswer, maxRows: number): Promise<{ end: "done" | "suspended" | "error" | "copy" | "gone"; rows: number }> => {
      let rows = 0;
      for (const event of a.events ?? []) {
        if (closed) return { end: "gone", rows };
        if ("row" in event) {
          if (maxRows > 0 && rows >= maxRows) return { end: "suspended", rows };
          send(pgDataRow(event.row));
          rows++;
        } else if ("error" in event) {
          send(errorResponse("ERROR", event.error.code, event.error.message, event.error.position));
          return { end: "error", rows };
        } else if ("fatal" in event) {
          send(errorResponse("FATAL", event.fatal.code, event.fatal.message));
          await hangUp();
          return { end: "gone", rows };
        } else if ("parameter" in event) send(parameterStatus(event.parameter[0], event.parameter[1]));
        else if ("notice" in event) send(noticeResponse(event.notice));
        else if ("notification" in event) send(pgMessage("A", int32(conn.pid), cstr("mock_channel"), cstr(event.notification)));
        else if ("wait" in event) {
          await flushed();
          const how = await sleep(event.wait, event.cancellable ?? false);
          if (how === "closed") return { end: "gone", rows };
          if (how === "cancelled") {
            send(errorResponse("ERROR", "57014", "canceling statement due to user request"));
            return { end: "error", rows };
          }
        } else if ("copyIn" in event) {
          send(pgMessage("G", Buffer.from([0]), int16(0)));
          return { end: "copy", rows };
        } else if ("copyOut" in event) send(pgMessage("H", Buffer.from([0]), int16(0)));
        else if ("raw" in event) send(event.raw);
        else if ("close" in event) {
          await flushed();
          socket.destroy();
          return { end: "gone", rows };
        }
      }
      // PostgreSQL suspends a portal that gave maxRows rows, even when none is left.
      if (maxRows > 0 && rows >= maxRows) return { end: "suspended", rows };
      return { end: "done", rows };
    };
    const tagOf = (a: MockAnswer, rows: number) => a.tag ?? (a.fields ? `SELECT ${rows}` : "OK");

    /** CopyData, CopyDone or CopyFail during a COPY; true when the COPY is over. */
    const copyMessage = (type: string, body: Buffer): boolean => {
      if (!copy) return false;
      const c = copy;
      if (type === "d") {
        const text = body.toString("utf8");
        c.record.data += text;
        c.lines += text.split("\n").length - 1;
        const error = c.answer.copyError;
        if (error && c.lines >= error.afterLines) {
          send(errorResponse("ERROR", error.code, error.message));
          c.record.outcome = "error";
          copy = null;
          failed();
          if (c.extended) skipping = true;
          else send(readyForQuery(status));
          return true;
        }
        return false;
      }
      if (type === "c") {
        send(commandComplete(c.answer.tag ?? `COPY ${c.lines}`));
        c.record.outcome = "done";
        copy = null;
        if (!c.extended) send(readyForQuery(status));
        return true;
      }
      if (type === "f") {
        const reason = new Body(body).cstr();
        c.record.outcome = "failed";
        c.record.reason = reason;
        send(errorResponse("ERROR", "57014", `COPY from stdin failed: ${reason}`));
        copy = null;
        failed();
        if (c.extended) skipping = true;
        else send(readyForQuery(status));
        return true;
      }
      return false;
    };

    for (;;) {
      const m = await reader.message();
      if (!m) return;
      const b = new Body(m.body);
      const record: MockMessage = { type: m.type };
      conn.messages.push(record);
      if (copy && (m.type === "d" || m.type === "c" || m.type === "f")) {
        if (m.type === "d") record.data = m.body.toString("utf8");
        copyMessage(m.type, m.body);
        continue;
      }
      if (copy && m.type !== "S" && m.type !== "H") {
        // Anything else ends the copy with an error, as PostgreSQL's CopyGetData does; in the extended protocol the
        // server then skips to the next Sync.
        send(errorResponse("ERROR", "08P01", `unexpected message type 0x${m.type.charCodeAt(0).toString(16).toUpperCase()} during COPY from stdin`));
        copy.record.outcome = "error";
        const extended = copy.extended;
        copy = null;
        failed();
        if (extended) skipping = true;
        else send(readyForQuery(status));
        continue;
      }
      switch (m.type) {
        case "P": {
          record.name = b.cstr();
          record.sql = b.cstr();
          record.paramTypes = b.int16();
          if (skipping) break;
          sql = record.sql;
          send(pgMessage("1"));
          break;
        }
        case "B": {
          b.cstr();
          b.cstr();
          const formats = b.int16();
          record.formats = [];
          for (let k = 0; k < formats; k++) record.formats.push(b.int16());
          const count = b.int16();
          const params: (string | null)[] = [];
          for (let k = 0; k < count; k++) {
            const length = b.int32();
            params.push(length < 0 ? null : b.bytes(length).toString("utf8"));
          }
          record.params = params;
          const results = b.int16();
          record.resultFormats = [];
          for (let k = 0; k < results; k++) record.resultFormats.push(b.int16());
          if (skipping) break;
          answer = answerFor(sql, params);
          send(pgMessage("2"));
          break;
        }
        case "D": {
          if (skipping) break;
          send(answer.fields && sql.trim() ? rowDescription(answer.fields) : pgMessage("n"));
          break;
        }
        case "E": {
          b.cstr();
          record.maxRows = b.int32();
          if (skipping) break;
          if (!sql.trim()) {
            send(pgMessage("I"));
            break;
          }
          const { end, rows } = await run(answer, record.maxRows);
          if (end === "gone") return;
          if (end === "error") {
            skipping = true;
            failed();
          } else if (end === "suspended") send(pgMessage("s"));
          else if (end === "copy") {
            const copyRecord: MockCopy = { sql, data: "", outcome: null };
            conn.copies.push(copyRecord);
            copy = { record: copyRecord, extended: true, lines: 0, answer };
          } else {
            track(sql);
            send(commandComplete(tagOf(answer, rows)));
          }
          break;
        }
        case "S": {
          // In copy-in mode PostgreSQL ignores a Sync: only CopyDone or CopyFail ends the copy.
          if (copy) break;
          skipping = false;
          send(readyForQuery(status));
          break;
        }
        case "H":
          break;
        case "C":
          if (!skipping) send(pgMessage("3"));
          break;
        case "Q": {
          const text = b.cstr();
          record.sql = text;
          if (!text.trim()) {
            send(pgMessage("I"));
            send(readyForQuery(status));
            break;
          }
          const a = answerFor(text, []);
          if (a.fields) send(rowDescription(a.fields));
          const { end, rows } = await run(a, 0);
          if (end === "gone") return;
          if (end === "copy") {
            const copyRecord: MockCopy = { sql: text, data: "", outcome: null };
            conn.copies.push(copyRecord);
            copy = { record: copyRecord, extended: false, lines: 0, answer: a };
            break;
          }
          if (end === "error") failed();
          else {
            track(text);
            send(commandComplete(tagOf(a, rows)));
          }
          send(readyForQuery(status));
          break;
        }
        case "d":
          record.data = m.body.toString("utf8");
          break;
        case "c":
        case "f":
          break;
        case "X":
          conn.terminated = true;
          await flushed();
          stream.end();
          return;
        default:
          send(errorResponse("FATAL", "08P01", `invalid frontend message type ${m.type.charCodeAt(0)}`));
          return hangUp();
      }
    }
  }

  const server: Server = createServer((socket) => {
    sockets.add(socket);
    socket.setNoDelay(true);
    socket.on("error", () => {});
    socket.on("close", () => sockets.delete(socket));
    session(socket).catch(() => socket.destroy());
  });
  await new Promise<void>((resolve) => {
    if (o.unixSocket) {
      mock.port = 5432;
      server.listen(join(folder, `.s.PGSQL.${mock.port}`), () => resolve());
    } else
      server.listen(0, "127.0.0.1", () => {
        mock.port = (server.address() as AddressInfo).port;
        resolve();
      });
  });
  return mock;
}
