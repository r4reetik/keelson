// An OpenID Connect client for single sign-on, with no dependency: the
// provider's discovery document, the authorization code flow with PKCE, a state
// and a nonce, and the ID token's signature checked against the provider's
// published keys with node:crypto (RSA, RSA-PSS, ECDSA and EdDSA; never "none"
// or a shared secret).
//
// What is checked, by OpenID Connect Core 3.1.3.7: the discovery document names
// the issuer that was configured; the token's issuer is that issuer, its audience
// holds Keelson's client ID (and the authorized party is Keelson when there are
// several), it hasn't expired, it wasn't issued in the future, and its nonce is the
// one this sign-in sent. The issuer and every endpoint are HTTPS, except on this
// machine (a provider run for development).
//
// The token request is a POST to the provider's token endpoint, which follows no
// redirect, and the user info a GET with the access token, which follows none
// either. Requests take the Networks page's default route, like Keelson's other
// own lookups, so a provider inside a VPN can be reached. No message built here
// contains a code, a token, the client secret or the PKCE verifier.

import { constants, createHash, createPublicKey, randomBytes, verify, type KeyObject, type webcrypto } from "node:crypto";
import { ownRequest } from "../core/net.ts";

const TIMEOUT_MS = 15_000;
/** Discovery documents and keys are read again after this, or sooner when a token names a key Keelson hasn't seen. */
const CACHE_MS = 3600_000;
/** A provider that couldn't be read isn't asked again for this long, so a broken one isn't asked on every click. */
const FAILURE_MS = 30_000;
/** Keys are fetched again for an unknown key ID at most this often. */
const REFETCH_KEYS_MS = 60_000;
/** Clock difference tolerated between Keelson and the provider. */
const SKEW_S = 120;
const MAX_BODY = 1_000_000;

/** A key in the provider's key set, with the ID that tokens name it by. */
type JsonWebKey = webcrypto.JsonWebKey & { kid?: string; use?: string };

export class OidcError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OidcError";
  }
}

export interface Discovery {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  userinfo_endpoint?: string;
  token_endpoint_auth_methods_supported?: string[];
  code_challenge_methods_supported?: string[];
  /** RFC 9207: the provider names itself in its answer to the browser, so a mix-up between providers is caught. */
  authorization_response_iss_parameter_supported?: boolean;
}

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** HTTPS, or HTTP on this machine only. */
export function secureUrl(value: string): URL | null {
  let u: URL;
  try {
    u = new URL(value);
  } catch {
    return null;
  }
  if (u.username || u.password || u.hash) return null;
  if (u.protocol === "https:") return u;
  return u.protocol === "http:" && LOOPBACK.has(u.hostname) ? u : null;
}

/** The issuer as configured, without a trailing slash, which some providers' issuers end with and others don't. */
const bare = (issuer: string) => issuer.replace(/\/+$/, "");

/**
 * Google's ID tokens name their issuer with or without the scheme (its documentation says either may come), while
 * its discovery document says https://accounts.google.com.
 */
const ISSUER_ALIASES: Record<string, string[]> = { "https://accounts.google.com": ["accounts.google.com"] };

async function getJson(url: string, what: string, init: RequestInit = {}): Promise<Record<string, unknown>> {
  let res: Response;
  try {
    res = await ownRequest(url, {
      ...init,
      headers: { accept: "application/json", ...(init.headers as Record<string, string>) },
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (e) {
    const err = e as Error;
    throw new OidcError(`Couldn't reach ${what} at ${new URL(url).host}: ${err.name === "TimeoutError" ? "it didn't answer in time" : err.message}.`);
  }
  const text = await res.text();
  if (text.length > MAX_BODY) throw new OidcError(`${what} at ${new URL(url).host} answered with too much.`);
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    body = null;
  }
  if (!res.ok) {
    const o = (body ?? {}) as Record<string, unknown>;
    const code = typeof o.error === "string" ? o.error : null;
    const detail = typeof o.error_description === "string" ? o.error_description.slice(0, 300) : null;
    throw new OidcError(`${what} at ${new URL(url).host} answered ${res.status}${code ? `: ${code}` : ""}${detail ? ` (${detail})` : ""}.`);
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) throw new OidcError(`${what} at ${new URL(url).host} didn't answer with JSON.`);
  return body as Record<string, unknown>;
}

const discoveries = new Map<string, { at: number; doc: Discovery | null; error?: string }>();
const keySets = new Map<string, { at: number; keys: JsonWebKey[] }>();

/** Forgets what was read from providers, for tests. */
export function forgetProviders(): void {
  discoveries.clear();
  keySets.clear();
}

/** The provider's discovery document, checked and cached. */
export async function discover(issuer: string): Promise<Discovery> {
  const key = bare(issuer);
  const cached = discoveries.get(key);
  const now = Date.now();
  if (cached?.doc && now - cached.at < CACHE_MS) return cached.doc;
  if (cached?.error && now - cached.at < FAILURE_MS) throw new OidcError(cached.error);
  try {
    if (!secureUrl(key)) throw new OidcError("The issuer must be an https:// address.");
    const raw = await getJson(`${key}/.well-known/openid-configuration`, "The provider's discovery document");
    const doc = raw as unknown as Discovery;
    if (typeof doc.issuer !== "string" || bare(doc.issuer) !== key)
      throw new OidcError(
        `The provider calls itself ${typeof doc.issuer === "string" ? doc.issuer : "nothing"}, not ${issuer}. Use the issuer its discovery document names.`,
      );
    for (const field of ["authorization_endpoint", "token_endpoint", "jwks_uri"] as const)
      if (typeof doc[field] !== "string" || !secureUrl(doc[field])) throw new OidcError(`The provider's discovery document has no usable ${field}.`);
    if (doc.userinfo_endpoint !== undefined && (typeof doc.userinfo_endpoint !== "string" || !secureUrl(doc.userinfo_endpoint))) delete doc.userinfo_endpoint;
    if (doc.code_challenge_methods_supported && !doc.code_challenge_methods_supported.includes("S256"))
      throw new OidcError("The provider doesn't support PKCE with S256, which Keelson needs.");
    discoveries.set(key, { at: now, doc });
    return doc;
  } catch (e) {
    const message = e instanceof OidcError ? e.message : `Couldn't read the provider's discovery document: ${(e as Error).message}`;
    discoveries.set(key, { at: now, doc: null, error: message });
    throw new OidcError(message);
  }
}

// ---- the request to the provider

export interface Started {
  state: string;
  nonce: string;
  verifier: string;
  url: string;
}

const random = () => randomBytes(32).toString("base64url");

/** Where to send the browser: the provider's authorization endpoint, with a fresh state, nonce and PKCE challenge. */
export function authorizationUrl(meta: Discovery, o: { clientId: string; redirectUri: string; scopes: string }): Started {
  const state = random();
  const nonce = random();
  const verifier = random();
  const url = new URL(meta.authorization_endpoint);
  const scopes = new Set(["openid", ...o.scopes.split(/\s+/).filter(Boolean)]);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", o.clientId);
  url.searchParams.set("redirect_uri", o.redirectUri);
  url.searchParams.set("scope", [...scopes].join(" "));
  url.searchParams.set("state", state);
  url.searchParams.set("nonce", nonce);
  url.searchParams.set("code_challenge", createHash("sha256").update(verifier).digest("base64url"));
  url.searchParams.set("code_challenge_method", "S256");
  return { state, nonce, verifier, url: url.toString() };
}

/** The issuer names an ID token may carry for this provider. */
export const issuersOf = (meta: Discovery): string[] => [meta.issuer, ...(ISSUER_ALIASES[meta.issuer] ?? [])];

// ---- the token request

export interface Tokens {
  idToken: string;
  accessToken: string | null;
}

/** RFC 6749 2.3.1: the client ID and secret are form-encoded before they're joined for Basic. */
const formEncode = (s: string) => encodeURIComponent(s).replace(/%20/g, "+");

/** Trades the code for tokens, authenticating as the provider says it accepts: Basic, in the body, or with PKCE alone. */
export async function exchange(
  meta: Discovery,
  o: { clientId: string; clientSecret: string | null; code: string; verifier: string; redirectUri: string },
): Promise<Tokens> {
  const methods = meta.token_endpoint_auth_methods_supported ?? ["client_secret_basic"];
  const body = new URLSearchParams({ grant_type: "authorization_code", code: o.code, redirect_uri: o.redirectUri, code_verifier: o.verifier });
  const headers: Record<string, string> = { "content-type": "application/x-www-form-urlencoded" };
  if (!o.clientSecret) body.set("client_id", o.clientId);
  else if (methods.includes("client_secret_basic") || !methods.includes("client_secret_post"))
    headers.authorization = `Basic ${Buffer.from(`${formEncode(o.clientId)}:${formEncode(o.clientSecret)}`).toString("base64")}`;
  else {
    body.set("client_id", o.clientId);
    body.set("client_secret", o.clientSecret);
  }
  const answer = await getJson(meta.token_endpoint, "The provider's token endpoint", { method: "POST", headers, body: body.toString(), redirect: "error" });
  if (typeof answer.id_token !== "string") throw new OidcError("The provider's token endpoint sent no ID token. Check that the openid scope is allowed.");
  return { idToken: answer.id_token, accessToken: typeof answer.access_token === "string" ? answer.access_token : null };
}

/** The user info endpoint's claims, for what the ID token left out. Null when there is none, or it doesn't answer JSON. */
export async function userInfo(meta: Discovery, accessToken: string): Promise<Record<string, unknown> | null> {
  if (!meta.userinfo_endpoint) return null;
  try {
    return await getJson(meta.userinfo_endpoint, "The provider's user info", { headers: { authorization: `Bearer ${accessToken}` }, redirect: "error" });
  } catch {
    return null;
  }
}

// ---- the ID token

/** The algorithms an ID token may be signed with, and how node:crypto checks each. */
const ALGORITHMS: Record<string, { kty: string; hash: string | null; pss?: true; ec?: true }> = {
  RS256: { kty: "RSA", hash: "sha256" },
  RS384: { kty: "RSA", hash: "sha384" },
  RS512: { kty: "RSA", hash: "sha512" },
  PS256: { kty: "RSA", hash: "sha256", pss: true },
  PS384: { kty: "RSA", hash: "sha384", pss: true },
  PS512: { kty: "RSA", hash: "sha512", pss: true },
  ES256: { kty: "EC", hash: "sha256", ec: true },
  ES384: { kty: "EC", hash: "sha384", ec: true },
  ES512: { kty: "EC", hash: "sha512", ec: true },
  EdDSA: { kty: "OKP", hash: null },
};

async function keys(meta: Discovery, refresh: boolean): Promise<JsonWebKey[]> {
  const cached = keySets.get(meta.jwks_uri);
  const now = Date.now();
  if (cached && now - cached.at < (refresh ? REFETCH_KEYS_MS : CACHE_MS)) return cached.keys;
  const set = await getJson(meta.jwks_uri, "The provider's signing keys");
  const list = Array.isArray(set.keys) ? (set.keys as JsonWebKey[]).filter((k) => k && typeof k === "object") : [];
  keySets.set(meta.jwks_uri, { at: now, keys: list });
  return list;
}

function decodePart(part: string, what: string): Record<string, unknown> {
  try {
    const v = JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
    if (v && typeof v === "object" && !Array.isArray(v)) return v;
  } catch {
    /* below */
  }
  throw new OidcError(`The provider's ID token has an unreadable ${what}.`);
}

/** The key a token names, among keys of the algorithm's type that may sign. */
function pickKey(all: JsonWebKey[], header: Record<string, unknown>, kty: string): JsonWebKey | null {
  const usable = all.filter((k) => k.kty === kty && (!k.use || k.use === "sig") && (!k.alg || k.alg === header.alg));
  if (typeof header.kid === "string") return usable.find((k) => k.kid === header.kid) ?? null;
  return usable.length === 1 ? usable[0] : null;
}

function checkSignature(jwk: JsonWebKey, alg: string, data: string, signature: Buffer): boolean {
  const a = ALGORITHMS[alg];
  let key: KeyObject;
  try {
    key = createPublicKey({ key: jwk, format: "jwk" });
  } catch {
    return false;
  }
  try {
    if (a.pss)
      return verify(a.hash, Buffer.from(data), { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: constants.RSA_PSS_SALTLEN_DIGEST }, signature);
    if (a.ec) return verify(a.hash, Buffer.from(data), { key, dsaEncoding: "ieee-p1363" }, signature);
    return verify(a.hash, Buffer.from(data), key, signature);
  } catch {
    return false;
  }
}

/** The ID token's claims, once its signature and every claim Keelson relies on are checked. */
export async function verifyIdToken(
  meta: Discovery,
  token: string,
  expect: { clientId: string; nonce: string; now?: number },
): Promise<Record<string, unknown>> {
  const parts = token.split(".");
  if (parts.length !== 3) throw new OidcError("The provider's ID token isn't a signed JWT.");
  const header = decodePart(parts[0], "header");
  const claims = decodePart(parts[1], "body");
  const alg = typeof header.alg === "string" ? header.alg : "";
  const a = Object.hasOwn(ALGORITHMS, alg) ? ALGORITHMS[alg] : null;
  if (!a) throw new OidcError(`The provider signed its ID token with ${alg || "no algorithm"}, which Keelson doesn't accept. Use RS256 or ES256.`);
  if (header.crit !== undefined) throw new OidcError("The provider's ID token has critical header parameters Keelson doesn't understand.");
  const signature = Buffer.from(parts[2], "base64url");
  const data = `${parts[0]}.${parts[1]}`;
  let jwk = pickKey(await keys(meta, false), header, a.kty);
  // A key Keelson hasn't seen: the provider may have rotated its keys since they were read.
  if (!jwk) jwk = pickKey(await keys(meta, true), header, a.kty);
  if (!jwk) throw new OidcError("The provider's ID token is signed with a key it doesn't publish.");
  if (!checkSignature(jwk, alg, data, signature)) throw new OidcError("The provider's ID token has a signature that doesn't match its key.");

  const now = Math.floor((expect.now ?? Date.now()) / 1000);
  if (typeof claims.iss !== "string" || !issuersOf(meta).includes(claims.iss)) throw new OidcError("The ID token was issued by another provider.");
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!aud.includes(expect.clientId)) throw new OidcError("The ID token was issued for another application.");
  if ((aud.length > 1 || claims.azp !== undefined) && claims.azp !== expect.clientId) throw new OidcError("The ID token was issued for another application.");
  if (typeof claims.exp !== "number" || claims.exp < now - SKEW_S) throw new OidcError("The ID token has expired. Check that this machine's clock is right.");
  if (typeof claims.iat === "number" && claims.iat > now + SKEW_S)
    throw new OidcError("The ID token was issued in the future. Check that this machine's clock is right.");
  if (claims.nonce !== expect.nonce) throw new OidcError("The ID token wasn't issued for this sign-in.");
  if (typeof claims.sub !== "string" || !claims.sub) throw new OidcError("The ID token doesn't say who signed in.");
  return claims;
}
