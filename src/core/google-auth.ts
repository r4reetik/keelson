// Signing in to Google as a service account, for Google Cloud and Google Workspace.
// The credential is the service account's JSON key; Keelson signs a short JWT with
// its private key (node:crypto, RS256) and trades it at Google's token endpoint for
// an access token that lasts an hour. That trade is a POST, and the only one either
// provider sends besides the read methods their clients allow by name.
//
// For Workspace the JWT names a super administrator (`sub`): domain-wide delegation
// lets the service account act as them, limited to the scopes the Admin console
// granted, which are all read-only. One token is asked for per scope, so a scope that
// wasn't granted fails alone.
//
// The token endpoint is always Google's own: a key file's token_uri is never used,
// so a crafted key can't send the signed assertion anywhere else. No message built
// here contains the key, the assertion or a token.

import { createPrivateKey, createSign, type KeyObject } from "node:crypto";
import { request } from "./net.ts";

export const TOKEN_URL = "https://oauth2.googleapis.com/token";
const TIMEOUT_MS = 30_000;
/** Google accepts assertions for at most an hour. */
const LIFETIME_S = 3600;

export interface ServiceAccountKey {
  clientEmail: string;
  /** The key's ID, to recognise Keelson's own key among a service account's keys. */
  keyId: string;
  /** The project the service account belongs to: Google bills reads there. */
  projectId: string;
  /** The service account's numeric client ID, which the Admin console's domain-wide delegation names. */
  clientId: string;
  privateKey: KeyObject;
}

export class GoogleAuthError extends Error {
  readonly status: number;
  /** Google's OAuth error code: invalid_grant, unauthorized_client, access_denied… */
  readonly code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export const KEY_FORMAT =
  'Paste the whole JSON key file of a service account (it starts with {"type": "service_account"). Create one in the Google Cloud console under IAM & Admin → Service Accounts → Keys.';

/** The key file's fields Keelson uses, or null when the text isn't a service account's JSON key. */
export function parseServiceAccountKey(text: string): ServiceAccountKey | null {
  let json: Record<string, unknown>;
  try {
    json = JSON.parse(text.trim());
  } catch {
    return null;
  }
  if (!json || typeof json !== "object" || json.type !== "service_account") return null;
  const clientEmail = String(json.client_email ?? "");
  const pem = String(json.private_key ?? "");
  if (!/^[^@\s]+@[^@\s]+$/.test(clientEmail) || !pem.includes("PRIVATE KEY")) return null;
  let privateKey: KeyObject;
  try {
    // A key pasted where line breaks were lost keeps its "\n" escapes, which JSON turns back into line breaks.
    privateKey = createPrivateKey(pem);
  } catch {
    return null;
  }
  return {
    clientEmail: clientEmail.toLowerCase(),
    keyId: String(json.private_key_id ?? ""),
    projectId: String(json.project_id ?? clientEmail.split("@")[1]?.split(".")[0] ?? ""),
    clientId: String(json.client_id ?? ""),
    privateKey,
  };
}

const b64url = (s: string) => Buffer.from(s).toString("base64url");

/** The signed assertion for one scope, acting as `subject` when one is given (domain-wide delegation). */
export function assertion(key: ServiceAccountKey, scope: string, subject: string | null, now = Date.now()): string {
  const iat = Math.floor(now / 1000) - 30;
  const claims = { iss: key.clientEmail, scope, aud: TOKEN_URL, iat, exp: iat + LIFETIME_S, ...(subject ? { sub: subject } : {}) };
  const unsigned = `${b64url(JSON.stringify({ alg: "RS256", typ: "JWT", kid: key.keyId }))}.${b64url(JSON.stringify(claims))}`;
  return `${unsigned}.${createSign("RSA-SHA256").update(unsigned).sign(key.privateKey, "base64url")}`;
}

/** Access tokens for one service account (and one administrator, for Workspace), asked for once per scope and kept until shortly before they expire. */
export class GoogleTokens {
  readonly key: ServiceAccountKey;
  readonly subject: string | null;
  /** How many token requests were sent, counted with the scan's calls. */
  requests = 0;
  readonly #cache = new Map<string, Promise<{ token: string; expires: number }>>();

  constructor(key: ServiceAccountKey, subject: string | null = null) {
    this.key = key;
    this.subject = subject;
  }

  async token(scope: string): Promise<string> {
    const cached = this.#cache.get(scope);
    if (cached) {
      const t = await cached.catch(() => null);
      if (t && t.expires > Date.now() + 60_000) return t.token;
    }
    const fresh = this.#exchange(scope);
    this.#cache.set(scope, fresh);
    // A refused scope is asked again next time rather than remembered as refused.
    fresh.catch(() => this.#cache.delete(scope));
    return (await fresh).token;
  }

  async #exchange(scope: string): Promise<{ token: string; expires: number }> {
    this.requests++;
    const body = new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: assertion(this.key, scope, this.subject) });
    let res: Response;
    try {
      res = await request(TOKEN_URL, {
        method: "POST",
        redirect: "manual",
        signal: AbortSignal.timeout(TIMEOUT_MS),
        headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json", "User-Agent": "Keelson" },
        body: body.toString(),
      });
    } catch (e) {
      throw new GoogleAuthError(0, "network", `Couldn't reach Google's sign-in (${TOKEN_URL}): ${(e as Error).message}`);
    }
    let json: Record<string, unknown> | null = null;
    try {
      json = (await res.json()) as Record<string, unknown>;
    } catch {
      /* not JSON */
    }
    const token = String(json?.access_token ?? "");
    if (res.ok && token) return { token, expires: Date.now() + (Number(json?.expires_in) || 3600) * 1000 };
    const code = String(json?.error ?? res.status);
    throw new GoogleAuthError(res.status, code, refusal(code, String(json?.error_description ?? ""), this.subject));
  }
}

/** What Google's refusal means for the person who set the key up. Google's own description is short and holds no secret. */
function refusal(code: string, description: string, subject: string | null): string {
  const said = description ? ` Google said: ${description.slice(0, 160)}` : "";
  if (code === "unauthorized_client")
    return `Google won't let the service account act as ${subject ?? "an administrator"} for this scope. In the Admin console, under Security → Access and data control → API controls → Domain-wide delegation, add the service account's client ID with Keelson's scopes.${said}`;
  if (code === "invalid_grant" && /email|user|subject/i.test(description))
    return `${subject ?? "That user"} isn't a user of the Google Workspace organization. Enter the email of one of its super administrators.${said}`;
  if (code === "invalid_grant")
    return `Google refused the key: it may have been deleted or disabled, or the service account removed. Create a new key and paste it into Keelson.${said}`;
  if (code === "access_denied") return `Google refused access for this scope.${said}`;
  return `Google's sign-in answered ${code}.${said}`;
}
