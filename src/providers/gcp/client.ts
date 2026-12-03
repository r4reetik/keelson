// A read-only Google Cloud client for one project, signed in as a service account
// (src/core/google-auth.ts). Every request is a GET, except the read methods Google
// only offers as POST, which post() sends by name and refuses anything else:
// Resource Manager's and IAM's getIamPolicy, and Compute Engine's
// instanceGroups.listInstances. test/gcp.test.ts fails on any other POST.
//
// Google bills a read to the caller's project, and an API that isn't enabled
// answers 403 SERVICE_DISABLED. When it is the scanned project that hasn't
// enabled it, nothing of that kind can exist there, so the source reads as empty;
// when it is the service account's own project, it is a coverage gap that names
// the API to enable there.
//
// Shapes are from each API's discovery document (https://www.googleapis.com/discovery/v1/apis).

import { request } from "../../core/net.ts";
import { type GoogleAuthError, GoogleTokens, KEY_FORMAT, parseServiceAccountKey, type ServiceAccountKey } from "../../core/google-auth.ts";
import { GCP_SOURCES, type GcpSourceKey } from "./sources.ts";
import type { Coverage } from "../../shared/api.ts";

/** API bodies are checked field by field where they're read. */
export type Json = any;

export const CLOUD_SCOPE = "https://www.googleapis.com/auth/cloud-platform";
const TIMEOUT_MS = 30_000;
const MAX_IN_FLIGHT = 8;
const MAX_PAGES = 200;

/** The read methods Google only offers as POST. Anything else post() refuses before sending it. */
export const READ_POSTS: RegExp[] = [
  /^https:\/\/cloudresourcemanager\.googleapis\.com\/v3\/(projects|folders|organizations)\/[^/:]+:getIamPolicy$/,
  /^https:\/\/iam\.googleapis\.com\/v1\/projects\/[^/]+\/serviceAccounts\/[^/:]+:getIamPolicy$/,
  /^https:\/\/compute\.googleapis\.com\/compute\/v1\/projects\/[^/]+\/zones\/[^/]+\/instanceGroups\/[^/]+\/listInstances(\?.*)?$/,
];

export class GcpError extends Error {
  readonly status: number;
  /** An API that isn't enabled: which, and in which project (its number). */
  readonly disabled: { service: string; project: string } | null;
  constructor(status: number, message: string, disabled: GcpError["disabled"] = null) {
    super(message);
    this.status = status;
    this.disabled = disabled;
  }
}

/** Keelson's ID for a project: its number, which can't be mistaken for another platform's and never changes. */
export const accountIdOf = (projectNumber: string | number): string => `gcp_${projectNumber}`;
export const projectNumberOf = (accountId: string): string => accountId.replace(/^gcp_/, "");

export function keyOf(credential: string): ServiceAccountKey {
  const key = parseServiceAccountKey(credential);
  if (!key) throw new GcpError(0, KEY_FORMAT);
  return key;
}

export class GcpClient {
  calls = 0;
  readonly coverage = new Map<GcpSourceKey, Coverage & { key: GcpSourceKey }>();
  readonly tokens: GoogleTokens;
  /** The project's ID once connect() found it ("my-app-prod"), and its number. */
  project = "";
  number: string;
  /** APIs enabled in the project, once read; null: unknown, every API is tried. */
  enabled: Set<string> | null = null;
  #inFlight = 0;
  #queue: (() => void)[] = [];

  constructor(credential: string | ServiceAccountKey, accountId: string | null = null) {
    this.tokens = new GoogleTokens(typeof credential === "string" ? keyOf(credential) : credential);
    this.number = accountId ? projectNumberOf(accountId) : "";
  }

  get key(): ServiceAccountKey {
    return this.tokens.key;
  }

  /** Finds the project by its number and remembers its ID. */
  async connect(): Promise<Json> {
    const p = await this.get(`https://cloudresourcemanager.googleapis.com/v3/projects/${this.number}`);
    this.project = String(p.projectId ?? "");
    if (!this.project) throw new GcpError(404, "Google Cloud didn't return the project's ID.");
    return p;
  }

  /** Whether the project has an API enabled, as far as Keelson knows. */
  has(api: string): boolean {
    return !this.enabled || this.enabled.has(api);
  }

  /** One GET; throws GcpError. */
  get(url: string): Promise<Json> {
    return this.#send("GET", url);
  }

  /** One of the read methods Google only offers as POST (READ_POSTS); anything else is refused before it is sent. */
  post(url: string, body: Json = {}): Promise<Json> {
    if (!READ_POSTS.some((r) => r.test(url))) return Promise.reject(new GcpError(0, `Keelson doesn't send ${url.split("?")[0]}: it only reads.`));
    return this.#send("POST", url, body);
  }

  /** A body, or undefined (and a coverage gap) when it couldn't be read. An API the project hasn't enabled reads as `empty`. */
  async read<T = Json>(source: GcpSourceKey, url: string, empty?: T): Promise<T | undefined> {
    try {
      const body = await this.get(url);
      this.note(source, true);
      return body as T;
    } catch (e) {
      if (this.#notHere(e)) {
        this.note(source, true);
        return empty;
      }
      this.note(source, false, e);
      return undefined;
    }
  }

  /**
   * Every page of a list, or null (and a coverage gap) when it couldn't be read. `items` names the field the list is in,
   * or picks it out (Compute Engine's aggregated lists hold one list per zone or region). An API the project hasn't
   * enabled is an empty list.
   */
  async list<T = Json>(
    source: GcpSourceKey,
    url: string,
    items: string | ((body: Json) => Json[]),
    { max = 20_000, quiet = false }: { max?: number; quiet?: boolean } = {},
  ): Promise<T[] | null> {
    try {
      const out = await this.pages(url, items, max);
      if (!quiet) this.note(source, true);
      return out as T[];
    } catch (e) {
      if (this.#notHere(e)) {
        if (!quiet) this.note(source, true);
        return [];
      }
      this.note(source, false, e);
      return null;
    }
  }

  /**
   * Follows nextPageToken (or Knative's metadata.continue) until the list ends, or up to MAX_PAGES pages, or every page
   * when `max` is unbounded (a registry's images, since every image is scanned). Throws GcpError.
   */
  async pages(url: string, items: string | ((body: Json) => Json[]), max = 20_000): Promise<Json[]> {
    const out: Json[] = [];
    const every = max === Number.POSITIVE_INFINITY;
    const seen = new Set<string>();
    let token = "";
    for (let page = 0; (every || page < MAX_PAGES) && out.length < max; page++) {
      const knative = url.includes("serving.knative.dev");
      const next = token ? `${url}${url.includes("?") ? "&" : "?"}${knative ? "continue" : "pageToken"}=${encodeURIComponent(token)}` : url;
      const body = await this.get(next);
      const got = typeof items === "string" ? body?.[items] : items(body);
      if (Array.isArray(got)) out.push(...got);
      token = String((knative ? body?.metadata?.continue : body?.nextPageToken) ?? "");
      if (!token) break;
      // Unbounded, a page token given twice would be read forever: the list is unread rather than cut short.
      if (every && seen.has(token)) throw new GcpError(0, "Google gave the same page token twice.");
      seen.add(token);
    }
    return out.slice(0, max);
  }

  /** An API this project hasn't enabled: nothing of that kind can be in it. */
  #notHere(e: unknown): boolean {
    const d = (e as GcpError)?.disabled;
    return !!d && (d.project === this.number || d.project === this.project);
  }

  /** Records whether a source was readable. The first failure sticks, as in the other clients. */
  note(source: GcpSourceKey, ok: boolean, err?: unknown): void {
    const prev = this.coverage.get(source);
    if (prev && !prev.ok) return;
    const { label, permission } = GCP_SOURCES[source];
    this.coverage.set(
      source,
      ok
        ? { key: source, label, permission, ok: true }
        : { key: source, label, permission, ok: false, status: (err as GcpError)?.status || 0, message: String((err as Error)?.message || err).slice(0, 300) },
    );
  }

  async #send(method: "GET" | "POST", url: string, body?: Json): Promise<Json> {
    let token: string;
    try {
      token = await this.tokens.token(CLOUD_SCOPE);
    } catch (e) {
      const err = e as GoogleAuthError;
      throw new GcpError(err.status || 401, err.message);
    }
    await this.#acquire();
    try {
      for (let attempt = 0; ; attempt++) {
        this.calls++;
        let res: Response;
        try {
          res = await request(url, {
            method,
            redirect: "manual",
            signal: AbortSignal.timeout(TIMEOUT_MS),
            headers: {
              Authorization: `Bearer ${token}`,
              Accept: "application/json",
              "User-Agent": "Keelson",
              ...(method === "POST" ? { "Content-Type": "application/json" } : {}),
            },
            ...(method === "POST" ? { body: JSON.stringify(body ?? {}) } : {}),
          });
        } catch (e) {
          if (attempt < 2) {
            await sleep(1000 * (attempt + 1));
            continue;
          }
          throw new GcpError(0, `Network error reaching ${new URL(url).host}: ${(e as Error).message}`);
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

/** Google's error, worded for the person who set the key up. An API that isn't enabled names itself and the project. */
export function errorOf(status: number, body: Json, url: string): GcpError {
  const err = body?.error ?? {};
  const details: Json[] = Array.isArray(err.details) ? err.details : [];
  const info = details.find((d) => String(d?.["@type"] ?? "").endsWith("google.rpc.ErrorInfo"));
  const reason = String(info?.reason ?? err.errors?.[0]?.reason ?? "");
  const message = String(err.message ?? "").slice(0, 240);
  if (reason === "SERVICE_DISABLED" || reason === "accessNotConfigured") {
    const service = String(info?.metadata?.service ?? new URL(url).host);
    const project = String(info?.metadata?.consumer ?? "").replace(/^projects\//, "") || (/project (\S+?) (before|is)/.exec(message)?.[1] ?? "");
    return new GcpError(
      status,
      `The ${service} API isn't enabled in project ${project || "the service account's project"}. Enable it there (gcloud services enable ${service}), or in the Google Cloud console under APIs & Services.`,
      { service, project },
    );
  }
  if (status === 401) return new GcpError(status, "Google didn't accept the service account's token. Create a new key and paste it into Keelson.");
  if (status === 403) return new GcpError(status, `The service account lacks a permission this needs. ${message}`.trim());
  if (status === 404) return new GcpError(status, message || "Google Cloud has nothing at that address (404).");
  return new GcpError(status, message || `Google Cloud answered ${status}`);
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, Math.max(0, ms)));
