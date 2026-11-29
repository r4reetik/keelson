// Google's token endpoint, mocked for the Google Cloud and Google Workspace mocks.
// Each mock service account's key is made when this loads, and the endpoint checks
// the JWT Keelson signs with it as Google would: the signature, the audience, the
// lifetime, and for Workspace the administrator it acts as and whether domain-wide
// delegation granted the scope. The access token it hands back says who and which
// scope, so each mock API can refuse a token that wasn't meant for it.

import { createVerify, generateKeyPairSync, type KeyObject } from "node:crypto";

export const TOKEN_HOST = "oauth2.googleapis.com";

interface MockAccount {
  email: string;
  projectId: string;
  keyId: string;
  clientId: string;
  publicKey: KeyObject;
  privateKeyPem: string;
}

const accounts = new Map<string, MockAccount>();

/** A fictional service account and its JSON key, as the console downloads it. */
export function mockServiceAccount(email: string, projectId: string, keyId: string, clientId: string): { json: string; account: MockAccount } {
  let account = accounts.get(email);
  if (!account) {
    const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    account = { email, projectId, keyId, clientId, publicKey, privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString() };
    accounts.set(email, account);
  }
  const json = JSON.stringify({
    type: "service_account",
    project_id: projectId,
    private_key_id: keyId,
    private_key: account.privateKeyPem,
    client_email: email,
    client_id: clientId,
    auth_uri: "https://accounts.google.com/o/oauth2/auth",
    // A crafted key could name another endpoint: Keelson always uses Google's own.
    token_uri: "https://keelson-must-not-use-this.example/token",
  });
  return { json, account };
}

export interface MockToken {
  iss: string;
  sub: string | null;
  scope: string;
}

/** What a mock access token says: the service account, the administrator it acts as, and the scope. */
export function readToken(header: string | null): MockToken | null {
  const m = /^Bearer mock\.(.+)$/.exec(header ?? "");
  if (!m) return null;
  try {
    return JSON.parse(Buffer.from(m[1], "base64url").toString("utf8")) as MockToken;
  } catch {
    return null;
  }
}

export interface MockGoogleAuthOptions {
  /** Scopes domain-wide delegation granted, by administrator; absent: every scope. */
  delegated?: (sub: string, scope: string) => boolean;
  /** Administrators Workspace knows: acting as anyone else is refused. */
  admins?: string[];
  onRequest?: (url: URL, init?: RequestInit) => void;
}

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

/** Installs the token endpoint. Returns a function that removes it. */
export function installMockGoogleAuth(o: MockGoogleAuthOptions = {}): () => void {
  const real = globalThis.fetch;
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(typeof input === "string" || input instanceof URL ? input : input.url);
    if (url.hostname !== TOKEN_HOST) return real(input as string, init);
    o.onRequest?.(url, init);
    // A network test asks the host with a GET and no credential.
    if ((init?.method || "GET") === "GET") return new Response("", { status: 404 });
    if (url.pathname !== "/token" || init?.method !== "POST") return json({ error: "invalid_request" }, 400);
    const form = new URLSearchParams(String(init.body ?? ""));
    if (form.get("grant_type") !== "urn:ietf:params:oauth:grant-type:jwt-bearer") return json({ error: "unsupported_grant_type" }, 400);
    const [h, p, sig] = String(form.get("assertion") ?? "").split(".");
    let claims: { iss?: string; sub?: string; scope?: string; aud?: string; iat?: number; exp?: number };
    try {
      claims = JSON.parse(Buffer.from(p, "base64url").toString("utf8"));
    } catch {
      return json({ error: "invalid_grant", error_description: "Invalid JWT." }, 400);
    }
    const account = accounts.get(String(claims.iss ?? ""));
    if (!account || !createVerify("RSA-SHA256").update(`${h}.${p}`).verify(account.publicKey, sig, "base64url"))
      return json({ error: "invalid_grant", error_description: "Invalid JWT Signature." }, 400);
    const now = Math.floor(Date.now() / 1000);
    if (claims.aud !== `https://${TOKEN_HOST}/token` || !claims.exp || claims.exp - (claims.iat ?? 0) > 3600 || claims.exp < now)
      return json({ error: "invalid_grant", error_description: "Invalid JWT: Token must be a short-lived token and in a reasonable timeframe." }, 400);
    const sub = claims.sub ?? null;
    if (sub) {
      if (o.admins && !o.admins.includes(sub)) return json({ error: "invalid_grant", error_description: "Invalid email or User ID" }, 400);
      if (o.delegated && !o.delegated(sub, String(claims.scope)))
        return json(
          {
            error: "unauthorized_client",
            error_description: "Client is unauthorized to retrieve access tokens using this method, or client not authorized for any of the scopes requested.",
          },
          401,
        );
    }
    const token: MockToken = { iss: account.email, sub, scope: String(claims.scope ?? "") };
    return json({ access_token: `mock.${Buffer.from(JSON.stringify(token)).toString("base64url")}`, expires_in: 3599, token_type: "Bearer" });
  }) as typeof fetch;
  return () => {
    globalThis.fetch = real;
  };
}
