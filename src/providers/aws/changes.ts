// Who last changed the resources behind failing findings, from CloudTrail's event
// history (`cloudtrail:LookupEvents`, in SecurityAudit): the 90 days of management
// events AWS keeps in every region, without a trail. One lookup per resource, by
// its name (the only way to ask for one resource), newest first; read events are
// skipped and the first write is kept, reduced as it is read to the call, its time,
// who made it and how. The raw event, its source address, its request and response
// and the user agent are dropped; an access key ID keeps its last four characters.
//
// LookupEvents is throttled at two requests a second per account and region, so a
// scan asks only about resources it has no answer for, or that a check newly fails
// on, at most MAX_LOOKUPS per region, and keeps each answer in the account cache.
// A refusal or a throttle is a coverage gap no check requires: findings never
// depend on it.

import { changeKey, type ChangeHow, type ChangeIdentity, type ChangesView, type ResourceChange, type ResourceChanges } from "../../shared/changes.ts";
import type { Result } from "../../core/types.ts";
import type { AccountCache } from "../../store/cache.ts";
import type { ProgressEvent } from "../../core/types.ts";
import type { AwsClient } from "./client.ts";
import { HOME_REGION } from "./sources.ts";
import type { AwsInventory } from "./types.ts";

/** Lookups per region per scan: at two a second, about half a minute at worst, with two pages each. */
export const MAX_LOOKUPS = 25;
/** Pages of 50 events read per resource before giving up on finding a write among them. */
const PAGES = 2;
/** How long an answer is reused when nothing new fails on the resource. */
const REFRESH_MS = 7 * 86_400_000;
/** How many days of events CloudTrail's event history keeps. */
export const HISTORY_DAYS = 90;
/** Time between lookups in one region: LookupEvents allows two a second. The mock sets it to 0. */
export const lookupPacing = { ms: 550 };

interface Cached {
  at: string;
  /** The checks failing on the resource when it was looked up: a new one asks again. */
  checks: string[];
  entry: Omit<ResourceChanges, "for">;
}

/** An ID AWS gives a resource ("sg-0abc…", "i-0abc…"): what CloudTrail names it by. */
const AWS_ID = /^(sg|i|vol|snap|ami|vpc|subnet|acl|rtb|eni|igw|nat|lt|tgw|pcx|eipalloc|vpce)-[0-9a-z]{6,17}$/;
/** A name CloudTrail could hold: no spaces, at least three characters. */
const NAME = /^[\w.:/@+=,-]{3,}$/;

/**
 * The name to ask CloudTrail about for a finding's resource: an AWS ID inside "name (ID)" or "ID (name)", else the
 * resource's first part when it is a name. Null for a resource that isn't one thing CloudTrail names: the account, a
 * service ("CloudTrail", "GuardDuty"), a setting ("Password policy"), a sentence, or a DNS name that isn't one of the
 * account's buckets (`isBucket`), since CloudTrail names a record's change by its hosted zone, not by the record.
 */
export function lookupName(resource: string, isBucket: (name: string) => boolean = () => false): string | null {
  const m = /^(.+?) \((.+)\)$/.exec(resource);
  const parts = m ? [m[1], m[2]] : [resource];
  const id = parts.find((p) => AWS_ID.test(p));
  if (id) return id;
  const name = parts[0];
  if (!NAME.test(name) || /^(account|root|global|organization)$/i.test(name) || /^[A-Z][A-Za-z]+$/.test(name)) return null;
  return name.split(".").length > 2 && !isBucket(name) ? null : name;
}

/** Event history in the console, for a resource or one event. */
export const historyLink = (region: string, name: string) =>
  `https://${region}.console.aws.amazon.com/cloudtrailv2/home?region=${region}#/events?ResourceName=${encodeURIComponent(name)}`;
const eventLink = (region: string, id: string) =>
  `https://${region}.console.aws.amazon.com/cloudtrailv2/home?region=${region}#/events/${encodeURIComponent(id)}`;

type Json = Record<string, unknown>;
const str = (v: unknown): string | null => (typeof v === "string" && v ? v : null);

/** How a call was made, from the service that made it for someone and the user agent's kind. The user agent isn't kept. */
export function howOf(userAgent: string | null, invokedBy: string | null, fromConsole: boolean): { how: ChangeHow; service: string | null } {
  const ua = (userAgent ?? "").toLowerCase();
  const by = invokedBy && /^[a-z0-9.-]+\.amazonaws\.com$/.test(invokedBy) ? invokedBy : null;
  if (by === "cloudformation.amazonaws.com" || ua.includes("cloudformation.amazonaws.com")) return { how: "cloudformation", service: by };
  if (ua.includes("terraform")) return { how: "terraform", service: null };
  if (fromConsole || ua.includes("console.amazonaws.com") || ua.includes("signin.amazonaws.com")) return { how: "console", service: null };
  if (/(^|\s)aws-cli\//.test(ua)) return { how: "cli", service: null };
  if (by) return { how: "service", service: by };
  if (/aws-sdk|boto3|botocore|aws-internal\/3/.test(ua)) return { how: "sdk", service: null };
  return { how: "unknown", service: null };
}

/**
 * One LookupEvents event, reduced: null for a read. The CloudTrailEvent JSON is parsed here and dropped; nothing of
 * it but who, how and when is kept.
 */
export function reduceEvent(e: Json, region: string): ResourceChange | null {
  let raw: Json = {};
  try {
    raw = JSON.parse(String(e.CloudTrailEvent ?? "{}")) as Json;
  } catch {
    raw = {};
  }
  const name = str(e.EventName) ?? str(raw.eventName);
  if (!name) return null;
  const readOnly =
    e.ReadOnly === "true" ||
    e.ReadOnly === true ||
    raw.readOnly === true ||
    (e.ReadOnly == null && raw.readOnly == null && /^(Describe|List|Get|BatchGet|Lookup|Head)/.test(name));
  if (readOnly) return null;
  const id = (raw.userIdentity ?? {}) as Json;
  const session = (id.sessionContext ?? {}) as Json;
  const issuer = (session.sessionIssuer ?? {}) as Json;
  const arn = str(id.arn) ?? "";
  const type = str(id.type);
  const kind: ChangeIdentity =
    type === "Root"
      ? "root"
      : type === "IAMUser"
        ? "user"
        : type === "AssumedRole"
          ? "role"
          : type === "FederatedUser"
            ? "federated"
            : type === "AWSService"
              ? "service"
              : "other";
  const invokedBy = str(id.invokedBy) ?? (kind === "service" ? str(raw.eventSource) : null);
  const fromConsole = (session.attributes as Json | undefined)?.sessionCredentialFromConsole === "true" || raw.sessionCredentialFromConsole === "true";
  const { how, service } = howOf(str(raw.userAgent), invokedBy, fromConsole);
  const key = str(e.AccessKeyId) ?? str(id.accessKeyId);
  const time = typeof e.EventTime === "number" ? new Date(e.EventTime * 1000).toISOString() : (str(raw.eventTime) ?? str(e.EventTime) ?? "");
  const eventId = str(e.EventId) ?? str(raw.eventID);
  return {
    event: name,
    at: time,
    region,
    kind,
    user:
      kind === "user"
        ? (str(id.userName) ?? str(e.Username))
        : kind === "federated"
          ? (arn.split("/").pop() ?? null)
          : kind === "other"
            ? str(id.userName)
            : null,
    role: kind === "role" ? (str(issuer.userName) ?? /assumed-role\/([^/]+)\//.exec(arn)?.[1] ?? null) : null,
    session: kind === "role" ? (/assumed-role\/[^/]+\/(.+)$/.exec(arn)?.[1] ?? null) : null,
    key: key ? key.slice(-4) : null,
    how: kind === "service" ? "service" : how,
    service: kind === "service" ? invokedBy : service,
    link: eventId ? eventLink(region, eventId) : null,
  };
}

/** The region whose event history holds a finding's resource: its zone, a bucket's own region, else us-east-1 for global services. */
function regionFor(inv: AwsInventory, zone: string | null, name: string): string {
  if (zone && /^[a-z]{2}(-gov)?-[a-z]+-\d$/.test(zone)) return zone;
  const bucket = inv.buckets?.find((b) => b.name === name);
  return bucket?.region ?? HOME_REGION;
}

const SEVERITY = ["critical", "high", "medium", "low", "info"];
const sleep = (ms: number) => new Promise((r) => setTimeout(r, Math.max(0, ms)));

/** Looks one resource up: the newest write among at most PAGES pages of events. */
async function lookUp(client: AwsClient, region: string, name: string): Promise<Omit<ResourceChanges, "for">> {
  let token: string | null = null;
  let complete = false;
  let last: ResourceChange | null = null;
  for (let page = 0; page < PAGES && !last; page++) {
    if (page) await sleep(lookupPacing.ms);
    const body = (await client.rpc("cloudtrail", region, "LookupEvents", {
      LookupAttributes: [{ AttributeKey: "ResourceName", AttributeValue: name }],
      MaxResults: 50,
      ...(token ? { NextToken: token } : {}),
    })) as Json | null;
    for (const e of (body?.Events as Json[] | undefined) ?? []) {
      last = reduceEvent(e, region);
      if (last) break;
    }
    token = str(body?.NextToken);
    if (!token) complete = true;
    if (!token) break;
  }
  return { name, region, lookedUpAt: new Date().toISOString(), last, complete: complete || !!last, history: historyLink(region, name) };
}

/**
 * Who last changed the resources of the scan's failing findings. Reads only what the cache doesn't answer (or what a
 * check newly fails on, or an answer over a week old), at most MAX_LOOKUPS per region, one region's lookups at a
 * time with LookupEvents' pace, regions side by side. Answers are kept per resource; those for resources nothing
 * fails on any more are dropped.
 */
export async function readChanges(
  client: AwsClient,
  inv: AwsInventory,
  failures: Result[],
  { cache, onProgress }: { cache: AccountCache; onProgress: (p: ProgressEvent) => void },
): Promise<ChangesView> {
  // Failing resources, worst first, each with the findings and checks it answers for. Detectors' findings aren't Keelson's to explain.
  const wanted = new Map<string, { region: string; name: string; for: Set<string>; checks: Set<string>; rank: number }>();
  for (const f of failures) {
    if (f.covers || f.pass) continue;
    const name = lookupName(f.resource, (n) => !!inv.buckets?.some((b) => b.name === n));
    if (!name) continue;
    const region = regionFor(inv, f.zone, name);
    const k = `trail:${region}/${name}`;
    const w = wanted.get(k) ?? { region, name, for: new Set<string>(), checks: new Set<string>(), rank: 9 };
    w.for.add(changeKey(f.zone, f.resource));
    w.checks.add(f.checkId);
    w.rank = Math.min(w.rank, SEVERITY.indexOf(f.severity));
    wanted.set(k, w);
  }
  for (const k of cache.keys("trail:")) if (!wanted.has(k)) cache.delete(k);

  const now = Date.now();
  const todo = new Map<string, string[]>();
  for (const [k, w] of [...wanted].sort((a, b) => a[1].rank - b[1].rank)) {
    const c = cache.get<Cached>(k);
    const fresh = c && now - Date.parse(c.at) < REFRESH_MS && [...w.checks].every((id) => c.checks.includes(id));
    if (fresh) continue;
    todo.set(w.region, [...(todo.get(w.region) ?? []), k]);
  }
  let waiting = 0;
  if (todo.size) onProgress({ phase: "Looking up who last changed failing resources" });
  await Promise.all(
    [...todo].map(async ([region, keys]) => {
      waiting += Math.max(0, keys.length - MAX_LOOKUPS);
      for (const [i, k] of keys.slice(0, MAX_LOOKUPS).entries()) {
        const w = wanted.get(k)!;
        if (i) await sleep(lookupPacing.ms);
        try {
          const entry = await lookUp(client, region, w.name);
          cache.put(k, { at: entry.lookedUpAt, checks: [...w.checks], entry } satisfies Cached);
          client.note("cloudtrailEvents", true);
        } catch (e) {
          // Refused or throttled past the client's retries: the rest of this region waits for the next scan.
          client.note("cloudtrailEvents", false, e);
          waiting += keys.slice(i).length;
          return;
        }
      }
    }),
  );
  const resources: ResourceChanges[] = [];
  for (const [k, w] of wanted) {
    const c = cache.get<Cached>(k);
    if (c) resources.push({ ...c.entry, for: [...w.for] });
  }
  return { resources, waiting, days: HISTORY_DAYS, log: "CloudTrail event history" };
}
