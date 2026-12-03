// Request parsing and validation. Every function either returns clean values or
// throws a 400 HttpError with a message fit to show the user.

import type { Context } from "hono";
import { badRequest } from "./errors.ts";
import { validWebhookUrl } from "../notify.ts";
import { isSeverity, SCORED_SEVERITIES } from "../shared/severity.ts";
import { TRIAGE_STATUSES, type TriageStatus } from "../shared/triage.ts";
import type { Entity, EntityUpdate, TriagePatch } from "../store/repo.ts";
import type { Settings } from "../shared/api.ts";
import { ACCOUNT_ID_PATTERN, PROVIDER_INFO, isProvider, type ProviderId } from "../shared/providers.ts";
import { isRole, type Role } from "../shared/roles.ts";
import { isIP } from "node:net";
import { isNetworkKind, isProxyProtocol, type NetworkKind, type NetworkTarget, type ProxyProtocol } from "../shared/networks.ts";
import { certificatesIn } from "../networks.ts";
import { MAX_PASSWORD, MIN_PASSWORD } from "./passwords.ts";
import { parseCidr } from "../shared/cidr.ts";
import { cleanTags, MAX_BATCH, MAX_NOTE_LENGTH, MAX_TAGS, tagProblem } from "../shared/known-addresses.ts";
import {
  isPasswordSignIn,
  isSsoAccess,
  isSsoKind,
  MAX_GROUP,
  MAX_SSO_DOMAINS,
  MAX_SSO_RULES,
  SSO_KIND_INFO,
  type PasswordSignIn,
  type SsoInput,
  type SsoRule,
} from "../shared/sso.ts";
import { secureUrl } from "./oidc.ts";

export const FINGERPRINT = /^[0-9a-f]{20}$/;
export const ACCOUNT_ID = ACCOUNT_ID_PATTERN.cloudflare;
const DATE = /^\d{4}-\d{2}-\d{2}$/;
// A GitHub App's private key is about 1,700 characters for a 2048-bit key, 3,300 for 4096; an IAM Roles Anywhere
// certificate with its chain and key, the longest credential Keelson takes, can pass 8,000.
const MAX_TOKEN = 32_768;
export const MAX_ACCOUNTS_PER_ADD = 50;
export const MAX_TRIAGE_BATCH = 5000;

// Body is Record<string, any> on purpose: every field is checked before use.
export type Body = Record<string, any>;

/** The JSON body, or null when it is missing or malformed. Hono caches it, so this can run twice. */
export async function readJson(c: Context): Promise<Body | null> {
  try {
    const b = await c.req.json();
    return b && typeof b === "object" && !Array.isArray(b) ? b : null;
  } catch {
    return null;
  }
}

export async function requireJson(c: Context): Promise<Body> {
  const b = await readJson(c);
  if (!b) throw badRequest("Invalid request");
  return b;
}

/** A provider's credential as it is stored: a token, or its several fields joined (PROVIDER_INFO.fields). */
export function token(v: unknown, provider: ProviderId = "cloudflare"): string {
  const t = String(v ?? "").trim();
  const info = PROVIDER_INFO[provider];
  const what = info.credential;
  // A provider whose credential is optional (Sonar's Shodan key) stores an empty one.
  if (!t && info.fields.every((f) => f.optional)) return "";
  if (!t || t.length > MAX_TOKEN) throw badRequest(`Enter ${/^[aeiou]/i.test(what) ? "an" : "a"} ${what}.`);
  return t;
}

/** A display name: trimmed, one line, at most 80 characters. */
export function cleanName(v: unknown): string {
  return String(v ?? "")
    .replace(/[\u0000-\u001f\u007f]/g, "")
    .trim()
    .slice(0, 80);
}

export function requiredName(v: unknown, what = "entity"): string {
  const n = cleanName(v);
  if (!n) throw badRequest(`Give the ${what} a name.`);
  return n;
}

/** The provider a request is about. Requests from before providers existed are Cloudflare's. */
export function providerId(v: unknown): ProviderId {
  if (v == null || v === "") return "cloudflare";
  if (!isProvider(v)) throw badRequest("Unknown provider");
  return v;
}

export function accountIds(v: unknown, provider: ProviderId = "cloudflare"): string[] {
  if (v == null) return [];
  if (!Array.isArray(v)) throw badRequest("accountIds must be a list");
  // Some providers' IDs are hex and compared lowercase; others are case-sensitive.
  const info = PROVIDER_INFO[provider];
  const ids = [...new Set(v.map((x) => (info.lowercaseIds ? String(x).trim().toLowerCase() : String(x).trim())))];
  if (ids.some((id) => !ACCOUNT_ID_PATTERN[provider].test(id))) throw badRequest(info.idHint);
  if (ids.length > MAX_ACCOUNTS_PER_ADD) throw badRequest(`Add at most ${MAX_ACCOUNTS_PER_ADD} accounts at a time.`);
  return ids;
}

export function fingerprints(v: unknown): string[] {
  const fps = Array.isArray(v) ? v.map(String) : [];
  if (!fps.length || fps.length > MAX_TRIAGE_BATCH || fps.some((f) => !FINGERPRINT.test(f))) throw badRequest("Invalid findings");
  return fps;
}

export const direction = (v: unknown): "up" | "down" => {
  if (v !== "up" && v !== "down") throw badRequest("move must be up or down");
  return v;
};

export function bool(v: unknown, name: string): boolean {
  if (typeof v !== "boolean") throw badRequest(`${name} must be true or false`);
  return v;
}

/**
 * A triage change. Fields that are absent stay as they are; null or "" clears
 * them. `appendNote` adds to the note instead of replacing it (bulk triage).
 */
export function triagePatch(b: Body): { patch: TriagePatch; appendNote?: string } {
  const text = (v: unknown, n: number) => (v == null || v === "" ? null : String(v).trim().slice(0, n) || null);
  const date = (v: unknown) => {
    const d = text(v, 10);
    if (d && !DATE.test(d)) throw badRequest("Dates must be YYYY-MM-DD");
    return d;
  };
  const patch: TriagePatch = {};
  if (b.status !== undefined) {
    if (!TRIAGE_STATUSES.includes(b.status)) throw badRequest("Invalid status");
    patch.status = b.status as TriageStatus;
  }
  if (b.owner !== undefined) patch.owner = text(b.owner, 120);
  if (b.note !== undefined) patch.note = text(b.note, 4000);
  if (b.dueDate !== undefined) patch.dueDate = date(b.dueDate);
  if (b.acceptUntil !== undefined) patch.acceptUntil = date(b.acceptUntil);
  const appendNote = text(b.appendNote, 4000) || undefined;
  if (!Object.keys(patch).length && !appendNote) throw badRequest("Nothing to change");
  return { patch, appendNote };
}

/** Applies a partial entity update; webhook URLs are kept when omitted and cleared with "". */
export function mergeEntity(cur: Entity, b: Body): EntityUpdate {
  const next: EntityUpdate = { name: cur.name, includeInAll: cur.includeInAll, orgDomains: [...cur.orgDomains], notifications: { ...cur.notifications } };
  if (b.name !== undefined) next.name = requiredName(b.name);
  if (b.includeInAll !== undefined) next.includeInAll = bool(b.includeInAll, "includeInAll");
  if (b.orgDomains !== undefined) {
    if (!Array.isArray(b.orgDomains)) throw badRequest("orgDomains must be a list");
    const doms = b.orgDomains.map((d: unknown) => String(d).trim().toLowerCase()).filter(Boolean);
    if (doms.some((d: string) => !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(d))) throw badRequest("Each company domain must look like example.com");
    next.orgDomains = [...new Set<string>(doms)].slice(0, 50);
  }
  if (b.notifications) {
    const n = b.notifications;
    for (const k of ["slackWebhookUrl", "webhookUrl"] as const) {
      if (n[k] === undefined) continue;
      const u = String(n[k]).trim();
      if (!validWebhookUrl(u)) throw badRequest("Webhook URLs must start with https://");
      next.notifications[k] = u;
    }
    if (n.minSeverity !== undefined) {
      if (!(SCORED_SEVERITIES as readonly string[]).includes(n.minSeverity)) throw badRequest("Invalid minimum severity");
      next.notifications.minSeverity = n.minSeverity;
    }
  }
  return next;
}

/** Applies a partial settings update. */
export function mergeSettings(cur: Settings, b: Body): Settings {
  const next: Settings = structuredClone(cur);
  const int = (v: unknown, min: number, max: number, msg: string) => {
    const n = Number(v);
    if (!Number.isInteger(n) || n < min || n > max) throw badRequest(msg);
    return n;
  };
  if (b.schedule) {
    next.schedule = {
      enabled: b.schedule.enabled === undefined ? cur.schedule.enabled : !!b.schedule.enabled,
      hourUtc: b.schedule.hourUtc === undefined ? cur.schedule.hourUtc : int(b.schedule.hourUtc, 0, 23, "Schedule time is invalid"),
      minuteUtc: b.schedule.minuteUtc === undefined ? cur.schedule.minuteUtc : int(b.schedule.minuteUtc, 0, 59, "Schedule time is invalid"),
    };
  }
  if (b.retentionDays !== undefined) next.retentionDays = int(b.retentionDays, 7, 3650, "Retention must be between 7 and 3650 days");
  if (b.slaDays) {
    for (const k of SCORED_SEVERITIES) {
      if (b.slaDays[k] !== undefined) next.slaDays[k] = int(b.slaDays[k], 1, 3650, "SLA days must be between 1 and 3650");
    }
  }
  if (b.updates !== undefined) next.updates = { check: bool(b.updates?.check, "updates.check") };
  if (b.probes !== undefined) next.probes = { takeover: bool(b.probes?.takeover, "probes.takeover") };
  if (b.baseUrl !== undefined) {
    const u = String(b.baseUrl).trim().replace(/\/$/, "");
    if (u && !/^https?:\/\/[^\s/]+/.test(u)) throw badRequest("Link URL must start with http:// or https://");
    next.baseUrl = u;
  }
  return next;
}

export function severityOrNull(v: unknown) {
  if (v == null) return null;
  if (!isSeverity(v)) throw badRequest("Invalid severity");
  return v;
}

/** A username: 1 to 64 letters, digits, dots, dashes, underscores or @, stored lowercase. An email address works too. */
/** Lowercase letters, digits and . _ @ + -, so any email address an identity provider sends fits, up to 128 characters. */
export const USERNAME = /^[a-z0-9][a-z0-9._@+-]{0,127}$/;

export function username(v: unknown): string {
  const u = String(v ?? "")
    .trim()
    .toLowerCase();
  if (!u) throw badRequest("Enter a username.");
  if (!USERNAME.test(u)) throw badRequest("Usernames use letters, digits, dots, dashes, underscores, + and @, up to 128 characters.");
  return u;
}

export function password(v: unknown): string {
  const p = typeof v === "string" ? v : "";
  if (p.length < MIN_PASSWORD) throw badRequest(`Passwords need at least ${MIN_PASSWORD} characters.`);
  if (p.length > MAX_PASSWORD) throw badRequest(`Passwords can have at most ${MAX_PASSWORD} characters.`);
  return p;
}

export function role(v: unknown): Role {
  if (!isRole(v)) throw badRequest("Choose a role: viewer, analyst, manager or admin.");
  return v;
}

/** The entities to limit a user to: null (or absent) for every entity, otherwise at least one entity of `known`. */
export function entityLimit(v: unknown, known: { id: number }[]): number[] | null {
  if (v == null) return null;
  if (!Array.isArray(v)) throw badRequest("entities must be a list of entity IDs, or null for every entity.");
  const ids = [...new Set(v.map(Number))];
  if (!ids.length) throw badRequest("Pick at least one entity, or All entities.");
  const unknown = ids.find((id) => !known.some((e) => e.id === id));
  if (unknown !== undefined) throw badRequest("One of those entities no longer exists. Reload and pick again.");
  return ids.sort((a, b) => a - b);
}

/** An optional display name for a person; empty clears it. */
export const personName = (v: unknown): string | null => cleanName(v) || null;

/** A path parameter (always present when the route matched). */
export function param(c: Context, name: string): string {
  const v = c.req.param(name);
  if (v == null) throw badRequest(`Missing ${name}`);
  return v;
}

/** A network as a request describes it, checked. `password` and `ca` are undefined when the request leaves them as they are. */
export interface CleanNetwork {
  name: string;
  kind: NetworkKind;
  proxy: { protocol: ProxyProtocol; host: string; port: number; username: string | null } | null;
  /** The proxy's password: undefined keeps the stored one, null removes it. */
  password: string | null | undefined;
  /** PEM certificates: undefined keeps the stored ones, null removes them. */
  ca: string | null | undefined;
}

const HOSTNAME = /^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?)*$/i;
/** SOCKS5 carries a username and a password in at most 255 bytes each. */
const MAX_PROXY_LOGIN = 255;
const MAX_CA = 200_000;
const MAX_CERTIFICATES = 20;

/** A proxy's host as people paste it: a name or an address, without a scheme, a port or brackets. */
function proxyHost(v: unknown): string {
  const h = String(v ?? "")
    .trim()
    .replace(/^\[|\]$/g, "");
  if (!h) throw badRequest("Enter the proxy's host: a name or an address.");
  if (/[/@\s]|:\/\//.test(h)) throw badRequest("Enter only the proxy's host, such as proxy.example.com: its type and port have their own fields.");
  if (!isIP(h) && !HOSTNAME.test(h)) throw badRequest("That isn't a host name or an address.");
  return h.toLowerCase();
}

export function networkInput(b: Body): CleanNetwork {
  const name = requiredName(b.name, "network");
  if (!isNetworkKind(b.kind)) throw badRequest("Choose what kind of network this is.");
  let proxy: CleanNetwork["proxy"] = null;
  let password: CleanNetwork["password"];
  if (b.proxy != null) {
    if (typeof b.proxy !== "object") throw badRequest("Invalid proxy");
    if (!isProxyProtocol(b.proxy.protocol)) throw badRequest("Choose the proxy's type: HTTP, HTTP over TLS or SOCKS5.");
    const port = Number(b.proxy.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw badRequest("The proxy's port is a number from 1 to 65535.");
    const username = b.proxy.username == null ? null : String(b.proxy.username).trim() || null;
    if (username && (Buffer.byteLength(username) > MAX_PROXY_LOGIN || /[\u0000-\u001f\u007f]/.test(username)))
      throw badRequest("That proxy username is too long.");
    // HTTP's Basic scheme splits the two at the first colon.
    if (username?.includes(":")) throw badRequest("A proxy username can't contain a colon.");
    proxy = { protocol: b.proxy.protocol, host: proxyHost(b.proxy.host), port, username };
    if (!username) password = null;
    else if (b.proxy.password !== undefined) {
      const p = typeof b.proxy.password === "string" ? b.proxy.password : "";
      if (Buffer.byteLength(p) > MAX_PROXY_LOGIN) throw badRequest("That proxy password is too long.");
      password = p || null;
    }
  } else password = null;
  let ca: CleanNetwork["ca"];
  if (b.ca !== undefined) {
    const text = String(b.ca ?? "").trim();
    if (text.length > MAX_CA) throw badRequest("That is too much text for certificates.");
    if (/PRIVATE KEY/.test(text)) throw badRequest("That contains a private key. Paste only the certificate: Keelson needs nothing secret to trust it.");
    if (!text) ca = null;
    else {
      let found: ReturnType<typeof certificatesIn>;
      try {
        found = certificatesIn(text);
      } catch {
        throw badRequest("One of those certificates can't be read. Paste them as PEM, each from -----BEGIN CERTIFICATE----- to -----END CERTIFICATE-----.");
      }
      if (!found.length) throw badRequest("No certificate found. Paste it as PEM, from -----BEGIN CERTIFICATE----- to -----END CERTIFICATE-----.");
      if (found.length > MAX_CERTIFICATES) throw badRequest(`Add at most ${MAX_CERTIFICATES} certificates to a network.`);
      // Only the certificates are kept, not what was pasted around them.
      ca = found.map((c) => c.toString().trim()).join("\n");
    }
  }
  return { name, kind: b.kind, proxy, password, ca };
}

/** What a network choice is for: everything without a choice of its own, or one platform. */
export function networkTarget(v: unknown): NetworkTarget {
  if (v === "default") return "default";
  if (!isProvider(v)) throw badRequest("Unknown platform");
  return v;
}

/** A known address as a request sends it, checked: its range canonical, its tags clean. `note` is undefined to keep the stored one. */
export interface CleanKnownAddress {
  cidr: string;
  tags: string[];
  note: string | null | undefined;
  entityId: number | null;
}

/** One entry of the known addresses (src/shared/known-addresses.ts). `used` are the tags in use, whose spelling a new one takes. */
export function knownAddressInput(v: unknown, used: string[]): CleanKnownAddress {
  if (!v || typeof v !== "object") throw badRequest("Invalid entry");
  const b = v as Body;
  const range = typeof b.cidr === "string" ? parseCidr(b.cidr) : null;
  if (!range) throw badRequest(`${typeof b.cidr === "string" && b.cidr.trim() ? b.cidr.trim().slice(0, 60) : "That"} isn't an address or a CIDR range.`);
  if (range.bits === 0) throw badRequest(`${range.text} is the whole internet, which Keelson always labels Internet.`);
  if (!Array.isArray(b.tags) || b.tags.some((t) => typeof t !== "string")) throw badRequest("Tags are a list of words.");
  const tags = cleanTags(b.tags as string[], used);
  const bad = tags.map(tagProblem).find(Boolean);
  if (bad) throw badRequest(bad);
  if (!tags.length) throw badRequest(`Give ${range.text} at least one tag, such as the company or service whose addresses they are.`);
  if (tags.length > MAX_TAGS) throw badRequest(`An entry can have at most ${MAX_TAGS} tags.`);
  let note: string | null | undefined;
  if (b.note !== undefined) {
    const text = b.note == null ? "" : String(b.note).trim();
    if (text.length > MAX_NOTE_LENGTH) throw badRequest(`A note is at most ${MAX_NOTE_LENGTH} characters.`);
    if (/[\u0000-\u001f\u007f]/.test(text)) throw badRequest("A note is one line of text.");
    note = text || null;
  }
  const entityId = b.entityId == null ? null : Number(b.entityId);
  if (entityId !== null && !Number.isInteger(entityId)) throw badRequest("Unknown entity");
  return { cidr: range.text, tags, note, entityId };
}

/** Several entries, for adding or importing at once. */
export function knownAddressList(v: unknown, used: string[]): CleanKnownAddress[] {
  if (!Array.isArray(v) || !v.length) throw badRequest("Add at least one address or CIDR range.");
  if (v.length > MAX_BATCH) throw badRequest(`Add at most ${MAX_BATCH} entries at once. Split the list and add the rest after.`);
  return v.map((e) => knownAddressInput(e, used));
}

/** Entry IDs, for removing several at once. */
export function knownAddressIds(v: unknown): number[] {
  if (!Array.isArray(v) || !v.length || v.length > MAX_BATCH || !v.every((id) => Number.isInteger(id))) throw badRequest("Choose the entries to remove.");
  return [...new Set(v as number[])];
}

// ---- single sign-on

const CONTROL = /[\u0000-\u001f\u007f]/;
/** RFC 6749 3.3: a scope is printable ASCII without spaces, quotes or backslashes. */
const SCOPE = /^[\x21\x23-\x5b\x5d-\x7e]+$/;
const CLAIM = /^[A-Za-z0-9_:./-]{1,100}$/;
const DOMAIN = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

/** A provider as the Users page sends it, checked. `clientSecret` is absent to keep the stored one, empty for none. */
export function ssoInput(b: Body, entities: { id: number }[]): SsoInput {
  const name = requiredName(b.name, "provider");
  if (name.length > 60) throw badRequest("Keep the name under 60 characters: it goes on the sign-in button.");
  if (!isSsoKind(b.kind)) throw badRequest("Choose which identity provider this is.");
  const info = SSO_KIND_INFO[b.kind];
  const issuer = String(b.issuer ?? "").trim();
  const url = secureUrl(issuer);
  if (!url || url.search) throw badRequest(`The issuer is an https:// address, such as ${info.issuer}.`);
  const clientId = String(b.clientId ?? "").trim();
  if (!clientId || clientId.length > 512 || CONTROL.test(clientId)) throw badRequest("Enter the client ID the provider gave Keelson.");
  let clientSecret: string | undefined;
  if (b.clientSecret !== undefined) {
    clientSecret = typeof b.clientSecret === "string" ? b.clientSecret.trim() : "";
    if (clientSecret.length > 4096 || CONTROL.test(clientSecret)) throw badRequest("That client secret can't be right: paste it again.");
  }
  const scopes = String(b.scopes ?? "").trim() || info.scopes;
  const list = scopes.split(/\s+/);
  if (list.length > 20 || !list.every((x) => SCOPE.test(x))) throw badRequest("Scopes are words separated by spaces, such as openid email profile.");
  const domains = [
    ...new Set(
      (Array.isArray(b.domains) ? b.domains : String(b.domains ?? "").split(/[\s,;]+/))
        .map((d: unknown) => String(d).trim().toLowerCase().replace(/^@/, ""))
        .filter(Boolean),
    ),
  ] as string[];
  if (domains.length > MAX_SSO_DOMAINS) throw badRequest(`Name at most ${MAX_SSO_DOMAINS} domains.`);
  const bad = domains.find((d) => !DOMAIN.test(d));
  if (bad) throw badRequest(`${bad} isn't a domain. Name domains such as example.com.`);
  if (info.hostedDomain && !domains.length)
    throw badRequest(`${info.label} lets anyone with an account sign in. Name your organization's domains, so only its accounts get in.`);
  if (!isSsoAccess(b.access)) throw badRequest("Choose who may sign in through it.");
  const r = b.role === undefined ? "viewer" : role(b.role);
  const limit = r === "admin" ? null : entityLimit(b.entities, entities);
  const groupsClaim = String(b.groupsClaim ?? "").trim() || info.groupsClaim || "groups";
  if (!CLAIM.test(groupsClaim)) throw badRequest("The groups claim is a name such as groups, or a path such as realm_access.roles.");
  const rules: SsoRule[] = [];
  if (b.access === "groups") {
    if (info.hostedDomain) throw badRequest(`${info.label} doesn't send groups. Let in the people added on the Users page, or anyone in your domains.`);
    if (!Array.isArray(b.rules) || !b.rules.length) throw badRequest("Add a group and the role it gives.");
    if (b.rules.length > MAX_SSO_RULES) throw badRequest(`Add at most ${MAX_SSO_RULES} groups.`);
    for (const x of b.rules as Body[]) {
      const group = String(x?.group ?? "").trim();
      if (!group || group.length > MAX_GROUP || CONTROL.test(group)) throw badRequest("Name each group as the provider sends it.");
      if (rules.some((y) => y.group === group)) throw badRequest(`${group} is listed twice. Give each group one role.`);
      const gr = role(x.role);
      rules.push({ group, role: gr, entities: gr === "admin" ? null : entityLimit(x.entities, entities) });
    }
  }
  return {
    name,
    kind: b.kind,
    issuer,
    clientId,
    ...(clientSecret === undefined ? {} : { clientSecret }),
    scopes: list.join(" "),
    enabled: b.enabled === undefined ? true : bool(b.enabled, "enabled"),
    domains,
    access: b.access,
    role: r,
    entities: limit,
    groupsClaim,
    rules,
  };
}

export function passwordSignIn(v: unknown): PasswordSignIn {
  if (!isPasswordSignIn(v)) throw badRequest("Choose who may sign in with a password: everyone, or only admins.");
  return v;
}
