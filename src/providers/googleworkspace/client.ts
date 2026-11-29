// A read-only Google Workspace client. The credential is a super administrator's
// email and a service account's JSON key; with domain-wide delegation the service
// account acts as that administrator, limited to the read-only scopes the Admin
// console granted it (src/shared/googleworkspace.ts). Keelson asks for one token per
// scope, so a scope that wasn't granted leaves only its own sources unread.
//
// Every request is a GET; the token request (src/core/google-auth.ts) is the only
// POST, and test/googleworkspace.test.ts fails on anything else. Shapes are from the
// Admin SDK's and the Cloud Identity API's discovery documents.

import { request } from "../../core/net.ts";
import { type GoogleAuthError, GoogleTokens, KEY_FORMAT, parseServiceAccountKey } from "../../core/google-auth.ts";
import { WORKSPACE_SCOPES } from "../../shared/googleworkspace.ts";
import { WORKSPACE_SOURCES, type WorkspaceSourceKey } from "./sources.ts";
import type { Coverage } from "../../shared/api.ts";

export type Json = any;

const TIMEOUT_MS = 30_000;
const MAX_IN_FLIGHT = 6;
const MAX_PAGES = 400;

export class WorkspaceError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export const BAD_FORMAT = `Enter a super administrator's email, and the service account's JSON key. ${KEY_FORMAT}`;

/** The stored credential is "<email>:<JSON key>"; an email has no colon, so the key is everything after the first. */
export function parseCredential(credential: string): { subject: string; key: NonNullable<ReturnType<typeof parseServiceAccountKey>> } | null {
  const at = credential.indexOf(":");
  if (at < 0) return null;
  const subject = credential.slice(0, at).trim().toLowerCase();
  const key = parseServiceAccountKey(credential.slice(at + 1));
  return /^[^@\s:]+@[^@\s:]+\.[^@\s:]+$/.test(subject) && key ? { subject, key } : null;
}

export const accountIdOf = (customerId: string): string => `gws_${customerId}`;

export class WorkspaceClient {
  calls = 0;
  readonly coverage = new Map<WorkspaceSourceKey, Coverage & { key: WorkspaceSourceKey }>();
  readonly tokens: GoogleTokens;
  readonly subject: string;
  #inFlight = 0;
  #queue: (() => void)[] = [];

  constructor(credential: string) {
    const parsed = parseCredential(credential);
    if (!parsed) throw new WorkspaceError(0, BAD_FORMAT);
    this.subject = parsed.subject;
    this.tokens = new GoogleTokens(parsed.key, parsed.subject);
  }

  /** One GET with the token for the source's scope; throws WorkspaceError. */
  async get(source: WorkspaceSourceKey, url: string): Promise<Json> {
    let token: string;
    try {
      token = await this.tokens.token(WORKSPACE_SCOPES[source]);
    } catch (e) {
      const err = e as GoogleAuthError;
      throw new WorkspaceError(err.status || 401, err.message);
    }
    return this.#send(url, token);
  }

  /** A body, or undefined (and a coverage gap) when it couldn't be read. */
  async read<T = Json>(source: WorkspaceSourceKey, url: string): Promise<T | undefined> {
    try {
      const body = await this.get(source, url);
      this.note(source, true);
      return body as T;
    } catch (e) {
      this.note(source, false, e);
      return undefined;
    }
  }

  /** Every page of a list, or null (and a coverage gap) when it couldn't be read. */
  async list<T = Json>(source: WorkspaceSourceKey, url: string, items: string, max = 100_000): Promise<T[] | null> {
    try {
      const out = await this.pages(source, url, items, max);
      this.note(source, true);
      return out as T[];
    } catch (e) {
      this.note(source, false, e);
      return null;
    }
  }

  /** Follows nextPageToken until the list ends. Throws WorkspaceError. */
  async pages(source: WorkspaceSourceKey, url: string, items: string, max = 100_000): Promise<Json[]> {
    const out: Json[] = [];
    let token = "";
    for (let page = 0; page < MAX_PAGES && out.length < max; page++) {
      const body = await this.get(source, token ? `${url}${url.includes("?") ? "&" : "?"}pageToken=${encodeURIComponent(token)}` : url);
      if (Array.isArray(body?.[items])) out.push(...body[items]);
      token = String(body?.nextPageToken ?? "");
      if (!token) break;
    }
    return out.slice(0, max);
  }

  /** Records whether a source was readable. The first failure sticks, as in the other clients. */
  note(source: WorkspaceSourceKey, ok: boolean, err?: unknown): void {
    const prev = this.coverage.get(source);
    if (prev && !prev.ok) return;
    const { label, permission } = WORKSPACE_SOURCES[source];
    this.coverage.set(
      source,
      ok
        ? { key: source, label, permission, ok: true }
        : {
            key: source,
            label,
            permission,
            ok: false,
            status: (err as WorkspaceError)?.status || 0,
            message: String((err as Error)?.message || err).slice(0, 300),
          },
    );
  }

  async #send(url: string, token: string): Promise<Json> {
    await this.#acquire();
    try {
      for (let attempt = 0; ; attempt++) {
        this.calls++;
        let res: Response;
        try {
          res = await request(url, {
            method: "GET",
            redirect: "manual",
            signal: AbortSignal.timeout(TIMEOUT_MS),
            headers: { Authorization: `Bearer ${token}`, Accept: "application/json", "User-Agent": "Keelson" },
          });
        } catch (e) {
          if (attempt < 2) {
            await sleep(1000 * (attempt + 1));
            continue;
          }
          throw new WorkspaceError(0, `Network error reaching ${new URL(url).host}: ${(e as Error).message}`);
        }
        if ((res.status === 429 || res.status >= 500) && attempt < 3) {
          await res.body?.cancel().catch(() => {});
          await sleep(Math.min(Number(res.headers.get("retry-after")) || 2 ** attempt, 30) * 1000);
          continue;
        }
        let json: Json = null;
        try {
          json = await res.json();
        } catch {
          /* empty or not JSON */
        }
        if (!res.ok) throw errorOf(res.status, json, url);
        return json ?? {};
      }
    } finally {
      this.#inFlight--;
      this.#queue.shift()?.();
    }
  }

  async #acquire(): Promise<void> {
    while (this.#inFlight >= MAX_IN_FLIGHT) await new Promise<void>((r) => this.#queue.push(r));
    this.#inFlight++;
  }
}

function errorOf(status: number, body: Json, url: string): WorkspaceError {
  const err = body?.error ?? {};
  const message = String(err.message ?? "").slice(0, 240);
  const reason = String(err.details?.find?.((d: Json) => d?.reason)?.reason ?? err.errors?.[0]?.reason ?? "");
  if (reason === "SERVICE_DISABLED" || reason === "accessNotConfigured")
    return new WorkspaceError(
      status,
      `The ${new URL(url).host} API isn't enabled in the service account's project. Enable the Admin SDK API and the Cloud Identity API there. ${message}`.trim(),
    );
  if (status === 403)
    return new WorkspaceError(status, `The administrator Keelson acts as can't read this. Use a super administrator's email. ${message}`.trim());
  return new WorkspaceError(status, message || `Google Workspace answered ${status}`);
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, Math.max(0, ms)));
