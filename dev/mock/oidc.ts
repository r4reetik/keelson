// A mock OpenID Connect provider, for single sign-on in tests and the mock dev
// server. Its discovery document, keys, token endpoint and user info answer
// Keelson's requests in place of fetch, and check them as a real provider would:
// the client's ID and secret, the redirect URI, the code (once), and the PKCE
// verifier against the challenge. Its signing keys are made when it loads.
//
// A browser can't reach the mock's own host, so the page that asks who is
// signing in is served on this machine by the mock dev server (`serveMockIdp`),
// and tests skip it: `approve` gives the address the provider would send the
// browser back to. `mockIdp.tamper` makes it send a token that must be refused.

import { createHash, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { createServer, type Server } from "node:http";

export const MOCK_ISSUER = "https://idp.mock.example";
export const MOCK_CLIENT_ID = "keelson-mock-client";
export const MOCK_CLIENT_SECRET = "mock-client-secret";

export interface MockPerson {
  subject: string;
  email?: string;
  emailVerified?: boolean;
  name?: string;
  groups?: string[];
  /** Google's Workspace domain claim. */
  hd?: string;
}

/** The people at the mock provider. Fictional, like every mock. */
export const MOCK_PEOPLE: Record<string, MockPerson> = {
  alice: { subject: "00u1alice", email: "alice@mock.example", name: "Alice Admin", groups: ["keelson-admins", "everyone"] },
  bob: { subject: "00u2bob", email: "bob@mock.example", name: "Bob Analyst", groups: ["keelson-analysts", "everyone"] },
  carol: { subject: "00u3carol", email: "carol@other.example", name: "Carol Client", groups: ["other-ltd"] },
  dave: { subject: "00u4dave", email: "dave@mock.example", name: "Dave Nogroup", groups: ["everyone"] },
  eve: { subject: "00u5eve", email: "eve@mock.example", emailVerified: false, name: "Eve Unverified", groups: ["keelson-admins"] },
};

export type Tamper = "nonce" | "audience" | "issuer" | "expired" | "signature" | "alg-none" | "hs256" | "unknown-key" | "mix-up";

/** What the mock does, which tests change. */
export const mockIdp = {
  /** Where the browser is sent to sign in. The mock dev server points it at its own page. */
  authorizeUrl: `${MOCK_ISSUER}/authorize`,
  /** Sends a token or an answer Keelson must refuse. */
  tamper: null as Tamper | null,
  /** How the token endpoint accepts the client's secret. */
  authMethods: ["client_secret_basic", "client_secret_post"],
  /** Groups only in the user info, as some providers send them. */
  groupsInUserInfo: false,
  /** Answers the browser with RFC 9207's iss parameter. */
  issParam: true,
  /** Every request Keelson sent, without its body's secrets. */
  requests: [] as { method: string; path: string; auth: string | null; grant?: string }[],
};

const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
const other = generateKeyPairSync("rsa", { modulusLength: 2048 });
const JWKS = { keys: [{ ...rsa.publicKey.export({ format: "jwk" }), kid: "mock-1", use: "sig", alg: "RS256" }] };

interface Grant {
  person: MockPerson;
  clientId: string;
  redirectUri: string;
  nonce: string;
  challenge: string;
  used: boolean;
}
const grants = new Map<string, Grant>();
const accessTokens = new Map<string, MockPerson>();
let counter = 0;

const b64 = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");

function jwt(header: Record<string, unknown>, claims: Record<string, unknown>, key: KeyObject | null): string {
  const data = `${b64(header)}.${b64(claims)}`;
  if (!key) return `${data}.`;
  return `${data}.${sign("sha256", Buffer.from(data), key).toString("base64url")}`;
}

function idToken(g: Grant): string {
  const now = Math.floor(Date.now() / 1000);
  const t = mockIdp.tamper;
  const p = g.person;
  const claims: Record<string, unknown> = {
    iss: t === "issuer" ? "https://idp.someone-else.example" : MOCK_ISSUER,
    sub: p.subject,
    aud: t === "audience" ? "another-client" : g.clientId,
    exp: t === "expired" ? now - 3600 : now + 300,
    iat: t === "expired" ? now - 3900 : now,
    nonce: t === "nonce" ? "a-nonce-from-another-sign-in" : g.nonce,
    ...(p.email ? { email: p.email, email_verified: p.emailVerified ?? true } : {}),
    ...(p.name ? { name: p.name } : {}),
    ...(p.groups && !mockIdp.groupsInUserInfo ? { groups: p.groups } : {}),
    ...(p.hd ? { hd: p.hd } : {}),
  };
  if (t === "alg-none") return jwt({ alg: "none", typ: "JWT" }, claims, null);
  if (t === "hs256") {
    const data = `${b64({ alg: "HS256", typ: "JWT", kid: "mock-1" })}.${b64(claims)}`;
    return `${data}.${createHash("sha256")
      .update(data + MOCK_CLIENT_SECRET)
      .digest("base64url")}`;
  }
  return jwt(
    { alg: "RS256", typ: "JWT", kid: t === "unknown-key" ? "mock-retired" : "mock-1" },
    claims,
    t === "signature" || t === "unknown-key" ? other.privateKey : rsa.privateKey,
  );
}

/**
 * The address the provider sends the browser back to once `who` signs in, for the sign-in Keelson started at
 * `authorizeUrl` (its Location). Throws for a request the provider would refuse.
 */
export function approve(authorizeUrl: string, who: keyof typeof MOCK_PEOPLE | MockPerson): string {
  const q = new URL(authorizeUrl).searchParams;
  const redirectUri = q.get("redirect_uri") ?? "";
  if (q.get("response_type") !== "code") throw new Error("mock provider: response_type must be code");
  if (q.get("client_id") !== MOCK_CLIENT_ID) throw new Error("mock provider: unknown client");
  if (!(q.get("scope") ?? "").split(" ").includes("openid")) throw new Error("mock provider: openid scope missing");
  if (q.get("code_challenge_method") !== "S256" || !q.get("code_challenge")) throw new Error("mock provider: PKCE is required");
  const code = `code-${++counter}-${Math.random().toString(36).slice(2)}`;
  const person = typeof who === "string" ? MOCK_PEOPLE[who] : who;
  grants.set(code, { person, clientId: MOCK_CLIENT_ID, redirectUri, nonce: q.get("nonce") ?? "", challenge: q.get("code_challenge") ?? "", used: false });
  const back = new URL(redirectUri);
  back.searchParams.set("code", code);
  back.searchParams.set("state", q.get("state") ?? "");
  if (mockIdp.issParam) back.searchParams.set("iss", mockIdp.tamper === "mix-up" ? "https://idp.someone-else.example" : MOCK_ISSUER);
  return back.toString();
}

/** Where the provider sends the browser when the person refuses, or isn't assigned the application. */
export function deny(authorizeUrl: string, error = "access_denied"): string {
  const q = new URL(authorizeUrl).searchParams;
  const back = new URL(q.get("redirect_uri") ?? "");
  back.searchParams.set("error", error);
  back.searchParams.set("state", q.get("state") ?? "");
  return back.toString();
}

/** Answers Keelson's requests to the mock provider. Returns a function that puts the real fetch back. */
export function installMockIdp(): () => void {
  const real = globalThis.fetch;
  const host = new URL(MOCK_ISSUER).host;
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(typeof input === "string" || input instanceof URL ? input : input.url);
    if (url.host !== host) return real(input as string, init);
    const method = init?.method ?? "GET";
    const headers = new Headers(init?.headers);
    const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    const auth = headers.get("authorization");
    // Any path's discovery document is the provider's own, as a multi-tenant endpoint's is: one that calls itself something else.
    if (url.pathname.endsWith("/.well-known/openid-configuration")) {
      mockIdp.requests.push({ method, path: url.pathname, auth });
      return json({
        issuer: MOCK_ISSUER,
        authorization_endpoint: mockIdp.authorizeUrl,
        token_endpoint: `${MOCK_ISSUER}/token`,
        userinfo_endpoint: `${MOCK_ISSUER}/userinfo`,
        jwks_uri: `${MOCK_ISSUER}/keys`,
        response_types_supported: ["code"],
        subject_types_supported: ["public"],
        id_token_signing_alg_values_supported: ["RS256"],
        token_endpoint_auth_methods_supported: mockIdp.authMethods,
        code_challenge_methods_supported: ["S256"],
        authorization_response_iss_parameter_supported: mockIdp.issParam,
      });
    }
    if (url.pathname === "/keys") {
      mockIdp.requests.push({ method, path: url.pathname, auth });
      return json(JWKS);
    }
    if (url.pathname === "/token") {
      const form = new URLSearchParams(String(init?.body ?? ""));
      mockIdp.requests.push({ method, path: url.pathname, auth, grant: form.get("grant_type") ?? undefined });
      if (method !== "POST") return json({ error: "invalid_request" }, 405);
      if (!(headers.get("content-type") ?? "").startsWith("application/x-www-form-urlencoded")) return json({ error: "invalid_request" }, 400);
      // The client authenticates one way only, and with its own secret.
      let id: string | null = null;
      let secret: string | null = null;
      if (auth?.startsWith("Basic ")) {
        if (!mockIdp.authMethods.includes("client_secret_basic")) return json({ error: "invalid_client" }, 401);
        const [i, s] = Buffer.from(auth.slice(6), "base64").toString("utf8").split(":");
        id = decodeURIComponent(i.replace(/\+/g, " "));
        secret = decodeURIComponent((s ?? "").replace(/\+/g, " "));
        if (form.has("client_secret")) return json({ error: "invalid_request", error_description: "two ways of authenticating" }, 400);
      } else if (form.has("client_secret")) {
        if (!mockIdp.authMethods.includes("client_secret_post")) return json({ error: "invalid_client" }, 401);
        id = form.get("client_id");
        secret = form.get("client_secret");
      }
      if (id !== MOCK_CLIENT_ID || secret !== MOCK_CLIENT_SECRET) return json({ error: "invalid_client" }, 401);
      if (form.get("grant_type") !== "authorization_code") return json({ error: "unsupported_grant_type" }, 400);
      const g = grants.get(form.get("code") ?? "");
      if (!g || g.used) return json({ error: "invalid_grant", error_description: "The code is unknown or was used." }, 400);
      g.used = true;
      if (form.get("redirect_uri") !== g.redirectUri) return json({ error: "invalid_grant", error_description: "redirect_uri differs" }, 400);
      const verifier = form.get("code_verifier") ?? "";
      if (createHash("sha256").update(verifier).digest("base64url") !== g.challenge)
        return json({ error: "invalid_grant", error_description: "PKCE verification failed" }, 400);
      const access = `mock-access-${++counter}`;
      accessTokens.set(access, g.person);
      return json({ token_type: "Bearer", expires_in: 3600, access_token: access, id_token: idToken(g), scope: "openid email profile" });
    }
    if (url.pathname === "/userinfo") {
      mockIdp.requests.push({ method, path: url.pathname, auth });
      const p = accessTokens.get((auth ?? "").replace(/^Bearer /, ""));
      if (!p) return json({ error: "invalid_token" }, 401);
      return json({
        sub: p.subject,
        ...(p.email ? { email: p.email, email_verified: p.emailVerified ?? true } : {}),
        ...(p.name ? { name: p.name } : {}),
        ...(p.groups ? { groups: p.groups } : {}),
      });
    }
    return json({ error: "not_found" }, 404);
  }) as typeof fetch;
  return () => {
    globalThis.fetch = real;
  };
}

const page = (body: string) =>
  `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Mock identity provider</title>
<style>body{font:15px system-ui,sans-serif;max-width:28rem;margin:4rem auto;padding:0 1rem;color:#222}a{display:block;padding:.75rem 1rem;margin:.5rem 0;border:1px solid #ccc;border-radius:.5rem;text-decoration:none;color:inherit}a:hover{background:#f4f4f4}small{color:#666}@media(prefers-color-scheme:dark){body{background:#111;color:#eee}a{border-color:#444}a:hover{background:#222}small{color:#999}}</style>
${body}`;
const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

/**
 * The mock provider's sign-in page, for the mock dev server: a list of its people, each a link that signs in as them.
 * Listens on this machine only, and points `mockIdp.authorizeUrl` at itself.
 */
export function serveMockIdp(port: number): Promise<Server> {
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? "/", `http://127.0.0.1:${port}`);
    try {
      if (url.pathname === "/authorize") {
        const people = Object.entries(MOCK_PEOPLE)
          .map(([k, p]) => {
            const next = new URL(`/approve?${url.searchParams}`, url);
            next.searchParams.set("who", k);
            return `<a href="${esc(next.pathname + next.search)}"><strong>${esc(p.name ?? k)}</strong><br><small>${esc(p.email ?? "no email")}${p.emailVerified === false ? " (unverified)" : ""} · ${esc((p.groups ?? []).join(", ") || "no groups")}</small></a>`;
          })
          .join("");
        const cancel = new URL(`/cancel?${url.searchParams}`, url);
        res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
        res.end(
          page(`<h1>Mock identity provider</h1><p>Sign in to Keelson as:</p>${people}<p><a href="${esc(cancel.pathname + cancel.search)}">Cancel</a></p>`),
        );
        return;
      }
      if (url.pathname === "/approve" || url.pathname === "/cancel") {
        const authorize = new URL(`${MOCK_ISSUER}/authorize?${url.searchParams}`);
        const who = url.searchParams.get("who") ?? "";
        const back = url.pathname === "/cancel" ? deny(authorize.toString()) : approve(authorize.toString(), who in MOCK_PEOPLE ? who : "dave");
        res.writeHead(302, { location: back });
        res.end();
        return;
      }
      res.writeHead(404).end();
    } catch (e) {
      res.writeHead(400, { "content-type": "text/plain" }).end((e as Error).message);
    }
  });
  mockIdp.authorizeUrl = `http://127.0.0.1:${port}/authorize`;
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => resolve(server));
  });
}
