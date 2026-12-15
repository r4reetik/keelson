// SCRAM-SHA-256: how Keelson signs in to PostgreSQL, with channel binding over TLS,
// and the verifier form PostgreSQL stores, which Keelson computes itself so the query
// roles' passwords never reach the server or its logs. RFC 5802 and RFC 7677, with
// SASLprep (RFC 4013) done the way PostgreSQL's own pg_saslprep does it, so a password
// with non-ASCII characters signs in as it does with libpq.
//
// The password is only ever an argument: nothing here keeps it, logs it or puts it in an
// error, and an exchange forgets what it derived from it once the server's proof is checked.

import { createHash, createHmac, pbkdf2, pbkdf2Sync, randomBytes, timingSafeEqual } from "node:crypto";

/** Why a sign-in failed when the server didn't prove it holds the password's verifier. */
export const NOT_PROVEN = "PostgreSQL's reply didn't prove it knows the password. The connection was closed.";

/** A count larger than this would let a hostile server hold Keelson in PBKDF2 for minutes. */
export const MAX_ITERATIONS = 1_000_000;

// ---- SASLprep ----

// RFC 3454's tables, from Unicode 3.2 as the RFC fixes them, the same tables PostgreSQL's
// saslprep.c carries. Each is a list of code point ranges written as hex deltas: "<gap>"
// for one code point, "<gap>.<length - 1>" for a run, each gap counted from the end of the
// range before, so the tables stay a few kilobytes.

function ranges(lines: readonly string[]): Uint32Array {
  const out: number[] = [];
  let at = 0;
  for (const token of lines.join(" ").split(" ")) {
    const [gap, span] = token.split(".");
    const start = at + Number.parseInt(gap, 16);
    at = start + (span ? Number.parseInt(span, 16) : 0);
    out.push(start, at);
  }
  return Uint32Array.from(out);
}

function inRanges(table: Uint32Array, c: number): boolean {
  let lo = 0;
  let hi = table.length / 2 - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (c < table[2 * mid]) hi = mid - 1;
    else if (c > table[2 * mid + 1]) lo = mid + 1;
    else return true;
  }
  return false;
}

/** C.1.2, non-ASCII spaces: mapped to a space. */
const TO_SPACE = ranges(["a0 15e0 980.b 24 30 fa1"]);
/** B.1, commonly mapped to nothing. */
const TO_NOTHING = ranges(["ad 2a2 14b7 5.2 7fe.2 53 dda0.f f0"]);
/** C.1.2, C.2.1, C.2.2, C.3, C.4, C.5, C.6, C.7, C.8 and C.9: what RFC 4013 prohibits in the output. */
const PROHIBITED = ranges([
  "0.1f 60.21 2a0.1 39c 32 f71 18e 7f2.f 19.7 30.4 7.5 f81.b 5 a800.20ff 4d1.1f 110 fa.6 d174.7 2e84.1 ffff.1 ffff.1 ffff.1 ffff.1",
  "ffff.1 ffff.1 ffff.1 ffff.1 ffff.1 ffff.1 ffff.1 ffff.1 2 1f.5f ff7f.20001",
]);
/** D.1, characters with bidirectional property R or AL. */
const RAND_AL_CAT = ranges([
  "5be 2 3 d.1a 6.4 27 4 2.19 6.a 23.2 2.64 8 8.1 14.4 2.d 3 2.1a 54.25 c 185e db0e 2.9 2.c 2.4 2 2.1 2.1 2.6b 22.16a 13.3f 3.35 29.c",
  "74.4 2.86",
]);
/** D.2, characters with bidirectional property L. */
const L_CAT = ranges([
  "41.19 7.19 30 b 5 6.16 2.1e 2.128 2.11 1d.5d 3.8 3.6 f.1 f.4 a 8c c 2.2 2 2.13 2.2b 2.25 b.82 8.44 2.25 3.1 7.f 22.25 3.6 2.26 2",
  "37a 2.34 4.3 9.3 4 8.9 3.c 12.1 2.7 3.1 3.15 2.6 2 4.3 5.2 7.1 3.1 b 5.1 2.2 5.b 3.6 b.5 5.1 3.15 2.6 2.1 2.1 2.1 5.2 19.3 2 8.9",
  "3.2 f 2.6 2 2.2 2.15 2.6 2.1 2.4 4.3 9 2.1 4 10 6.9 13.1 2.7 3.1 3.15 2.6 2.1 3.3 4.1 2 7.1 3.1 b 5.1 2.2 5.a 13 2.5 4.2 2.3 4.1 2",
  "2.1 4.1 4.2 4.7 2.2 5.1 2.1 4.2 2.2 b 10.b f.2 2.7 2.2 2.16 2.9 2.4 8.3 1c.1 5.9 13.1 2.7 2.2 2.16 2.9 2.4 5 2.4 3.1 2.1 a.1 8 2.1",
  "5.9 13.1 2.7 2.2 2.16 2.f 5.2 6.2 2.2 b 9.1 5.9 13.1 2.11 4.17 2.8 2 3.6 9.2 7.7 13.2 d.2f 2.1 d.6 9.c 26.1 2 3.1 2 3 7.3 2.6 2.2",
  "2 2 3.1 2.3 2.1 a 3.4 2 a.9 3.1 23.17 3.1a 2 2 6.9 2.21 15 6 3.3 33.7 2.5 3 31.21 2.4 2.1 2 5 7 8.17 49.25 b.28 3 5.59 6.43 6.51",
  "7.6 2.3e 2 2.3 3.6 2 2.3 3.26 2 2.3 3.1e 2 2.3 3.6 2 2.3 3.6 2.6 2.16 2.1e 2 2.3 3.6 2.26 2.12 7.1b 24.54 d.275 b.19 6.50 10.c 2.3",
  "f.11 4.1 a.11 f.c 2.2 10.36 8.7 2.1 c.6 2 4.9 27.9 7.57 9.28 558.9b 5.59 7.15 3.5 3.25 3.5 3.7 2 2 2 2.1e 3.34 2.6 2 4.2 2.6 4.3",
  "3.5 5.c 6.2 2.6 12 63 e 83 5 3.9 2 4.4 7 2 2 2.3 2.2 2.6 4.2 6.4 17.23 1b3.44 1b 107.4d b1c.2 1a.8 8.4 3.4 5.55 7.2 2.59 2.3 6.27",
  "5.5d 2.27 39.2c 4.23 1d.1b 4.31 10.b 5.2e 2.76 5.62 3.1e 2.19b5 4b.51a5 5b.48c 774.2ba3 5d.222d 3.3a 96.6 d.4 40a.19 7.19 c.58 4.5",
  "3.5 3.5 3.2 324.1e 2.3 d.1a b6.25 3.25 cbb3.f5 b.26 4.3c 4.8 11.1 8.1d 5.2f 223.54 2.46 2.1 3 3.1 3.3 2.b 2 2.3 2.1 2.40 2.3 3.7",
  "2.6 2.1b 2.3 2.4 2 4.6 2.151 5.121 2837.a6d6 512a.21d c05e3.fffd 3.fffd",
]);
/** A.1, code points Unicode 3.2 hadn't assigned. */
const UNASSIGNED = ranges([
  "221 13.1b 5f.1 40.10 51.f 11.3 3.3 2.2 2.4 8 2 15 2d 28.8 88 48 27.1 3.5 11.20 27.1 8 28 3.5 12 18 b.a 1c.4 6.16 2.d 2.2 2 1b.4",
  "17.9 8f.1 10 f 1f.2 1c.34 33.14e 4 36.1 13.1 6.2 1a.f 4 9.1 3.1 17 8 2.2 5.1 2 8.1 3.1 4.8 2.3 3 6.1 16.6 2.1 7.3 3.1 17 8 3 3 3.1",
  "2 6.3 3.1 4.a 5 2.6 10.b 4 8 2 4 17 8 3 6.1 b 4 4.1 2.e 2.4 b.10 4 9.1 3.1 17 8 3.1 5.1 9.2 3.1 4.7 3.3 3 4.3 c.10 3 7.2 4 5.2 3 2",
  "3.2 3.2 4.2 9 4.3 6.2 4 5.8 2.e d.d 4 9 4 18 b 6.3 8 4 5.6 3.8 3.3 b.11 3 9 4 18 b 6.3 8 4 5.6 3.6 2 3.3 b.11 3 9 4 18 11.3 7.1 4",
  "5.8 2.7 3.3 b.11 3 13.2 19 a 2.1 8.2 2.3 7 2 9.11 4.b 3b.3 1e.24 3 2.1 3 2.1 2.5 5 8 4 2 2.1 3 e 4.1 6 2 7.1 b.1 3.21 49 23.5 1c.3",
  "9 25 10.1 2.2f 23 6 3 8.2 5.5 1b.45 27.9 2a.1 2.3 5b.4 45.4 53.5 8 40 2 5.1 8 2 5.1 28 2 5.1 20 2 5.1 8 2 5.1 8 8 18 20 2 5.1 8 28",
  "14.5 1d.22 56.b 277.8 1e.2 52.e e 8.a 18.8 15.b e 4 3.b 5e.2 b.15 10 b.5 59.7 2b.555 9d.3 5b.5 17.1 7.1 27.1 7.1 9 2 2 2 20.1 36",
  "10 f.1 7 14.1 4 a 54.3 2.6 6.5 9.1 1c.10 13.1d 1c.14 3c.1 10.6 32.b 240.30 28.18 c.14 a0 115.1 3 66.1 b.76 5 5.1 1d 24 2 5.2 2 8.1",
  "35.2 19 f.10 1d.3 311.37f 1b 5a.b d7.19 d.3 41 57.1 68.4 29.3 5f 29.37 2e.2 25.c 2c.2 4e.3 30 78.3 64.1 20 19b7.49 51a7.59 48e.2",
  "38.738 2ba5.5b 222f.1 3c.94 8.b 6.4 1b 6 2 3 3 6d.20 16e.f 41.1 37.7 2e.2 11.f 5.b 18.1 b 14 5.3 6 88.1 2 bf.2 7.1 7.1 7.1 4.2 8",
  "8.9 8.2ff 20 5.b 1c.b4 27.1 27.cbb1 f7.9 28.2 b5.221 56 48 3.1 2.1 3.1 5 d 2 5 3 42 5.1 9 8 1d 5 6 2.2 8 153.3 123.3 33.27fd",
  "a6da.5128 21f.5df 3.fffd 3.fffd 3.fffd 3.fffd 3.fffd 3.fffd 3.fffd 3.fffd 3.fffd 3.fffd 3.fffd 3 2.1d 61.ff7d",
]);

/**
 * SASLprep as PostgreSQL's pg_saslprep does it: plain ASCII as it is; otherwise non-ASCII spaces become a space and the
 * characters mapped to nothing are removed; that mapped password is checked for prohibited, unassigned and badly mixed
 * bidirectional characters, and NFKC-normalised. null when the password fails, and then the raw password is used, as
 * PostgreSQL and libpq do on both sides of the exchange.
 *
 * PostgreSQL runs its checks on the mapped password before normalising it, where RFC 4013 checks the normalised one; a
 * verifier only matches when both sides prepare alike, so this follows PostgreSQL. Checked against PostgreSQL 16's own
 * verifiers: "à" (a prohibited mark that NFKC composes away) is refused, and "יִ" (a right-to-left letter
 * that NFKC splits into one and a mark) is prepared.
 */
export function saslprep(password: string): string | null {
  // Every code point below 0x80, control characters included, as PostgreSQL's pg_is_ascii counts them.
  if (/^[\x00-\x7f]*$/.test(password)) return password;
  let mapped = "";
  for (const ch of password) {
    const c = ch.codePointAt(0) as number;
    if (inRanges(TO_SPACE, c)) mapped += " ";
    else if (!inRanges(TO_NOTHING, c)) mapped += ch;
  }
  if (!mapped) return null;
  const codes = Array.from(mapped, (ch) => ch.codePointAt(0) as number);
  if (codes.some((c) => inRanges(PROHIBITED, c) || inRanges(UNASSIGNED, c))) return null;
  if (codes.some((c) => inRanges(RAND_AL_CAT, c))) {
    if (codes.some((c) => inRanges(L_CAT, c))) return null;
    if (!inRanges(RAND_AL_CAT, codes[0]) || !inRanges(RAND_AL_CAT, codes[codes.length - 1])) return null;
  }
  return mapped.normalize("NFKC");
}

/** The bytes PBKDF2 is given: the prepared password, or the raw one when SASLprep refuses it. */
const passwordBytes = (password: string): Buffer => Buffer.from(saslprep(password) ?? password, "utf8");

const hmac = (key: Buffer, data: string): Buffer => createHmac("sha256", key).update(data, "utf8").digest();
const sha256 = (data: Buffer): Buffer => createHash("sha256").update(data).digest();

function saltedPassword(password: string, salt: Buffer, iterations: number): Promise<Buffer> {
  return new Promise((resolve, reject) => pbkdf2(passwordBytes(password), salt, iterations, 32, "sha256", (e, key) => (e ? reject(e) : resolve(key))));
}

// ---- The verifier ----

/** SCRAM-SHA-256$<iterations>:<salt>$<StoredKey>:<ServerKey> (16 random bytes of salt, 4,096 iterations by default),
 *  the form PostgreSQL stores. */
export function scramVerifier(password: string, o?: { salt?: Buffer; iterations?: number }): string {
  const salt = o?.salt ?? randomBytes(16);
  const iterations = o?.iterations ?? 4096;
  if (!Number.isInteger(iterations) || iterations < 1 || iterations > MAX_ITERATIONS)
    throw new RangeError("scramVerifier: iterations must be a whole number from 1 to 1,000,000");
  if (!salt.length) throw new RangeError("scramVerifier: the salt is empty");
  const salted = pbkdf2Sync(passwordBytes(password), salt, iterations, 32, "sha256");
  const storedKey = sha256(hmac(salted, "Client Key"));
  const serverKey = hmac(salted, "Server Key");
  return `SCRAM-SHA-256$${iterations}:${salt.toString("base64")}$${storedKey.toString("base64")}:${serverKey.toString("base64")}`;
}

// ---- Channel binding ----

// tls-server-end-point (RFC 5929 4.1): the server certificate's DER hashed with the hash of
// its own signature algorithm, SHA-256 in place of MD5 and SHA-1. Algorithms that sign
// without one fixed hash (Ed25519, Ed448, RSA-PSS) leave the binding undefined.
const SIGNATURE_HASH: Readonly<Record<string, string>> = {
  "1.2.840.113549.1.1.4": "sha256", // md5WithRSAEncryption
  "1.2.840.113549.1.1.5": "sha256", // sha1WithRSAEncryption
  "1.2.840.113549.1.1.14": "sha224",
  "1.2.840.113549.1.1.11": "sha256",
  "1.2.840.113549.1.1.12": "sha384",
  "1.2.840.113549.1.1.13": "sha512",
  "1.2.840.10045.4.1": "sha256", // ecdsa-with-SHA1
  "1.2.840.10045.4.3.1": "sha224",
  "1.2.840.10045.4.3.2": "sha256",
  "1.2.840.10045.4.3.3": "sha384",
  "1.2.840.10045.4.3.4": "sha512",
  "1.2.840.10040.4.3": "sha256", // dsa-with-sha1
  "2.16.840.1.101.3.4.3.1": "sha224", // dsa-with-sha224
  "2.16.840.1.101.3.4.3.2": "sha256", // dsa-with-sha256
};

/** The OID of a certificate's signatureAlgorithm, read from its DER; null when the DER isn't laid out as a certificate. */
export function signatureAlgorithm(der: Uint8Array): string | null {
  let p = 0;
  // One DER header: its tag and the length of what follows, or null past the end.
  const header = (): { tag: number; length: number } | null => {
    if (p + 2 > der.length) return null;
    const tag = der[p++];
    let length = der[p++];
    if (length & 0x80) {
      const n = length & 0x7f;
      if (n === 0 || n > 4 || p + n > der.length) return null;
      length = 0;
      for (let k = 0; k < n; k++) length = length * 256 + der[p++];
    }
    return p + length > der.length ? null : { tag, length };
  };
  // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm AlgorithmIdentifier, signatureValue }
  if (header()?.tag !== 0x30) return null;
  const tbs = header();
  if (tbs?.tag !== 0x30) return null;
  p += tbs.length;
  if (header()?.tag !== 0x30) return null;
  const oid = header();
  if (oid?.tag !== 0x06 || oid.length === 0) return null;
  const bytes = der.subarray(p, p + oid.length);
  const arcs: number[] = [];
  let value = 0;
  for (let k = 0; k < bytes.length; k++) {
    value = value * 128 + (bytes[k] & 0x7f);
    if (bytes[k] & 0x80) continue;
    if (!arcs.length) arcs.push(value < 40 ? 0 : value < 80 ? 1 : 2, value < 80 ? value % 40 : value - 80);
    else arcs.push(value);
    value = 0;
  }
  return bytes[bytes.length - 1] & 0x80 ? null : arcs.join(".");
}

/** The tls-server-end-point binding for a server certificate's DER, or null when its signature has no hash for it. */
export function endpointBinding(der: Uint8Array): Buffer | null {
  const oid = signatureAlgorithm(der);
  const hash = oid ? SIGNATURE_HASH[oid] : undefined;
  return hash ? createHash(hash).update(der).digest() : null;
}

// ---- The exchange ----

export interface ScramClient {
  readonly mechanism: "SCRAM-SHA-256" | "SCRAM-SHA-256-PLUS";
  /** SASLInitialResponse's data: the GS2 header and client-first-message-bare. */
  readonly first: Buffer;
  /** client-final-message for the server's first message. Rejects with a sentence of Keelson's when that message isn't
   *  acceptable; the sentence never holds the password. */
  final(serverFirst: string, password: string): Promise<Buffer>;
  /** Throws NOT_PROVEN unless the server's final message holds the signature only the verifier's holder can make. */
  verify(serverFinal: string): void;
}

// printable = %x21-2B / %x2D-7E (RFC 5802): a nonce's characters, everything visible but a comma.
const PRINTABLE = /^[\x21-\x2b\x2d-\x7e]+$/;
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/** A message's attributes in order, or null when one isn't "<letter>=<value>". */
function attributes(message: string): [string, string][] | null {
  const out: [string, string][] = [];
  for (const part of message.split(",")) {
    if (part.length < 2 || part[1] !== "=" || !/^[A-Za-z]$/.test(part[0])) return null;
    out.push([part[0], part.slice(2)]);
  }
  return out;
}

/**
 * One SCRAM-SHA-256 exchange. `binding` is the tls-server-end-point data for SCRAM-SHA-256-PLUS (null without it), and
 * `tls` says, for SCRAM-SHA-256, whether the client could have bound to the channel ("y,,", so a server that offered
 * binding sees a downgrade) or couldn't ("n,,"). The nonce and the user name in n= are for RFC 7677's test vector only:
 * PostgreSQL uses the startup user, so Keelson leaves n= empty, as libpq does.
 */
export function scramClient(o: { binding: Buffer | null; tls: boolean; nonce?: string; user?: string }): ScramClient {
  const nonce = o.nonce ?? randomBytes(18).toString("base64");
  const header = o.binding ? "p=tls-server-end-point,," : o.tls ? "y,," : "n,,";
  const firstBare = `n=${(o.user ?? "").replace(/=/g, "=3D").replace(/,/g, "=2C")},r=${nonce}`;
  const channel = o.binding ? Buffer.concat([Buffer.from(header), o.binding]) : Buffer.from(header);
  let expected: Buffer | null = null;
  let stage: "first" | "final" | "done" = "first";
  return {
    mechanism: o.binding ? "SCRAM-SHA-256-PLUS" : "SCRAM-SHA-256",
    first: Buffer.from(header + firstBare, "utf8"),
    async final(serverFirst, password) {
      if (stage !== "first") throw new Error("PostgreSQL sent SCRAM's first message twice. The connection was closed.");
      stage = "final";
      const attrs = attributes(serverFirst);
      if (!attrs) throw new Error("PostgreSQL's SCRAM message isn't valid. The connection was closed.");
      if (attrs[0]?.[0] === "m") throw new Error("PostgreSQL asked for a SCRAM extension Keelson doesn't support. The connection was closed.");
      const [r, s, i] = [attrs[0], attrs[1], attrs[2]];
      if (r?.[0] !== "r" || s?.[0] !== "s" || i?.[0] !== "i") throw new Error("PostgreSQL's SCRAM message isn't valid. The connection was closed.");
      const combined = r[1];
      if (!PRINTABLE.test(combined) || !combined.startsWith(nonce) || combined.length <= nonce.length)
        throw new Error("PostgreSQL's SCRAM message doesn't continue Keelson's nonce, as the server holding the password would. The connection was closed.");
      if (!s[1] || !BASE64.test(s[1])) throw new Error("PostgreSQL's SCRAM message has no valid salt. The connection was closed.");
      const iterations = /^[1-9][0-9]{0,8}$/.test(i[1]) ? Number(i[1]) : 0;
      if (iterations < 1 || iterations > MAX_ITERATIONS)
        throw new Error(
          `PostgreSQL asked for ${/^\d{1,20}$/.test(i[1]) ? i[1] : "an invalid number of"} SCRAM iterations; Keelson accepts 1 to 1,000,000. The connection was closed.`,
        );
      const salted = await saltedPassword(password, Buffer.from(s[1], "base64"), iterations);
      const clientKey = hmac(salted, "Client Key");
      const withoutProof = `c=${channel.toString("base64")},r=${combined}`;
      const authMessage = `${firstBare},${serverFirst},${withoutProof}`;
      const signature = hmac(sha256(clientKey), authMessage);
      for (let k = 0; k < clientKey.length; k++) clientKey[k] ^= signature[k];
      expected = hmac(hmac(salted, "Server Key"), authMessage);
      salted.fill(0);
      return Buffer.from(`${withoutProof},p=${clientKey.toString("base64")}`, "utf8");
    },
    verify(serverFinal) {
      const want = expected;
      expected = null;
      const proven = stage === "final" && want !== null && provesSignature(serverFinal, want);
      stage = "done";
      want?.fill(0);
      if (!proven) throw new Error(NOT_PROVEN);
    },
  };
}

function provesSignature(serverFinal: string, want: Buffer): boolean {
  const attrs = attributes(serverFinal);
  const v = attrs?.[0]?.[0] === "v" ? attrs[0][1] : null;
  if (v === null || !BASE64.test(v)) return false;
  const got = Buffer.from(v, "base64");
  return got.length === want.length && timingSafeEqual(got, want);
}
