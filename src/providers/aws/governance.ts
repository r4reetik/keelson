// What an account's governance rests on: Amazon Bedrock's invocation logging and
// guardrails, how long the bucket behind each CloudTrail trail keeps its logs, and
// whether AWS has a security contact to write to. All reads in SecurityAudit.
//
// Only conclusions are kept. An agent's answer carries its instructions and prompts,
// a guardrail's its description, and the contact a person's name, email address and
// phone number: none of that leaves this file.

import { AwsError, type AwsClient, type Json } from "./client.ts";
import { arr, each, MAX_ITEMS, MAX_PAGES, restAll, str } from "./services.ts";
import { HOME_REGION } from "./sources.ts";
import { at, text, type XmlNode } from "../../core/xml.ts";
import type { AwsBedrock, AwsBucket, AwsGuardrails, AwsLogExpiry, AwsRegion, AwsTrail } from "./types.ts";

// ---- Amazon Bedrock

/** Every item of a Bedrock agents list, which answers only POST. */
async function agentList(client: AwsClient, region: string, action: string, listKey: string): Promise<Json[]> {
  const out: Json[] = [];
  let next: string | null = null;
  for (let page = 0; page < MAX_PAGES; page++) {
    const body: Json = await client.restPost("bedrock-agent", region, action, { maxResults: 100, ...(next ? { nextToken: next } : {}) });
    out.push(...arr(body?.[listKey]));
    next = str(body?.nextToken);
    if (!next) break;
  }
  return out;
}

/**
 * A part of Bedrock a region doesn't offer: no endpoint, or an operation it doesn't know. Nothing can exist there. With
 * `refusal`, a refused request (ValidationException) reads the same: only for lists that say what is in use, where the
 * worst it can do is leave a region unjudged.
 */
async function offered(fn: () => Promise<Json[]>, refusal = false): Promise<Json[]> {
  try {
    return await fn();
  } catch (e) {
    if (e instanceof AwsError && (e.noEndpoint || e.code === "UnknownOperationException" || (refusal && e.code === "ValidationException"))) return [];
    throw e;
  }
}

/** What is set up in Bedrock in the region, and, only when something is, whether model invocations are logged. */
export async function readBedrock(client: AwsClient, region: string): Promise<AwsBedrock> {
  const list = (path: string, key: string, refusal = false) =>
    offered(() => restAll(client, "bedrock", region, path, { maxResults: "100" }, key, ["nextToken", "nextToken"]), refusal);
  const [agents, knowledgeBases, guardrails, customModels, throughput] = await Promise.all([
    offered(() => agentList(client, region, "ListAgents", "agentSummaries")),
    offered(() => agentList(client, region, "ListKnowledgeBases", "knowledgeBaseSummaries")),
    list("/guardrails", "guardrails"),
    list("/custom-models", "modelSummaries", true),
    list("/provisioned-model-throughputs", "provisionedModelSummaries", true),
  ]);
  const count = (n: number, one: string, many: string) => (n ? [`${n} ${n === 1 ? one : many}`] : []);
  const uses = [
    ...count(agents.length, "agent", "agents"),
    ...count(knowledgeBases.length, "knowledge base", "knowledge bases"),
    ...count(guardrails.length, "guardrail", "guardrails"),
    ...count(customModels.length, "custom model", "custom models"),
    ...count(throughput.length, "provisioned throughput", "provisioned throughputs"),
  ];
  return {
    uses,
    logging: uses.length ? loggingOn(await client.json("bedrock", region, "/logging/modelinvocations")) : null,
    // One being made, deleted or that failed answers nobody.
    agents: agents
      .filter((a) => str(a?.agentId) && !/^(CREATING|DELETING|FAILED)$/.test(String(a?.agentStatus)))
      .map((a) => ({
        id: String(a.agentId),
        name: str(a.agentName) ?? String(a.agentId),
        guardrail: str(a.guardrailConfiguration?.guardrailIdentifier) ? true : null,
      })),
  };
}

/** The answer has no loggingConfig until logging is set up, and a configuration names where the logs go. Null: not an answer. */
function loggingOn(body: Json): boolean | null {
  if (!body || typeof body !== "object") return null;
  return !!(str(body.loggingConfig?.s3Config?.bucketName) || str(body.loggingConfig?.cloudWatchConfig?.logGroupName));
}

/**
 * Whether the account enforces a guardrail on every invocation in the region, and each agent's own guardrail where the
 * list didn't name one (GetAgent, for the first MAX_ITEMS). Sets `guardrail` on the agents; one that is gone keeps null.
 */
export async function readGuardrails(client: AwsClient, region: string, agents: AwsBedrock["agents"]): Promise<AwsGuardrails> {
  const body = await client.optional(() => client.json("bedrock", region, "/enforcedGuardrailsConfiguration"));
  await each(
    agents.filter((a) => a.guardrail == null),
    async (a) => {
      const agent = (await client.optional(() => client.json("bedrock-agent", region, `/agents/${a.id}/`)))?.agent;
      if (str(agent?.agentId)) a.guardrail = !!str(agent.guardrailConfiguration?.guardrailIdentifier);
    },
    MAX_ITEMS,
  );
  if (!Array.isArray(body?.guardrailsConfig)) return { enforced: null };
  const all = body.guardrailsConfig.filter((c: Json) => str(c?.guardrailId) || str(c?.guardrailArn));
  if (!all.length) return { enforced: "none" };
  // Without a list of models, or with "ALL" and nothing excluded, it applies to every model.
  const everyModel = (c: Json) => {
    const included = arr(c.modelEnforcement?.includedModels);
    return !arr(c.modelEnforcement?.excludedModels).length && (!included.length || included.includes("ALL"));
  };
  return { enforced: all.some(everyModel) ? "all" : "some" };
}

// ---- the account's security contact

/** Whether the account has an alternate contact for security. Null: the answer doesn't say. */
export async function readSecurityContact(client: AwsClient): Promise<boolean | null> {
  try {
    // Account Management has one endpoint, in us-east-1. Only whether there is a contact is read from the answer.
    const body = await client.restPost("account", HOME_REGION, "GetAlternateContact", { AlternateContactType: "SECURITY" });
    return body?.AlternateContact ? true : null;
  } catch (e) {
    if (e instanceof AwsError && e.code === "ResourceNotFoundException") return false;
    throw e;
  }
}

// ---- how long CloudTrail's logs are kept

const DAY = 86_400_000;

/**
 * Sets `expiry` on the account's own trails whose bucket is in this account, from the bucket's lifecycle rules. A trail
 * that logs to another account's bucket keeps it undefined: that account decides.
 */
export async function readLogExpiry(client: AwsClient, regions: AwsRegion[], buckets: AwsBucket[] | null): Promise<void> {
  const trails = regions.flatMap((r) => r.trails ?? []).filter((t) => t.own && t.bucket);
  const held = (buckets ?? []).filter((b) => trails.some((t) => t.bucket === b.name));
  if (!held.length) return;
  let failure: unknown = null;
  let read = 0;
  await each(held, async (b) => {
    try {
      const doc = await client.optional(() => client.s3(b.region, `/${b.name}`, { lifecycle: "" }));
      for (const t of trails) if (t.bucket === b.name) t.expiry = doc ? expiryOf(doc, t, client.accountId, Date.now()) : null;
      read++;
    } catch (e) {
      failure ??= e;
    }
  });
  client.note("logRetention", read > 0, failure);
}

/** Whether a prefix below AWSLogs/ reaches an organization trail's logs, at o-<id>/<account>/CloudTrail/…: any of them, or some. */
function inOrganizationLogs(below: string): boolean {
  const [org = "", account = "", service = "", ...rest] = below.split("/");
  return /^(o|o-[a-z0-9]*)?$/.test(org) && /^\d{0,12}$/.test(account) && (rest.length ? service === "CloudTrail" : "CloudTrail".startsWith(service));
}

/** The soonest a bucket's lifecycle rules delete a trail's logs. null: no rule does. undefined: can't tell. */
export function expiryOf(doc: XmlNode, trail: Pick<AwsTrail, "prefix" | "organization">, accountId: string, now: number): AwsLogExpiry | null | undefined {
  // CloudTrail writes to [prefix/]AWSLogs/<account>/CloudTrail/…, with the organization's ID before the account for its trail.
  const logs = `${trail.prefix ? `${trail.prefix}/` : ""}AWSLogs/${trail.organization ? "" : `${accountId}/CloudTrail/`}`;
  let soonest: AwsLogExpiry | null = null;
  let unsure = false;
  for (const rule of (at(doc, "LifecycleConfiguration") ?? doc).children.filter((c) => c.name === "Rule")) {
    if (text(rule, "Status") !== "Enabled") continue;
    const days = Number(text(rule, "Expiration", "Days"));
    const date = text(rule, "Expiration", "Date");
    const when = date ? Date.parse(date) : Number.NaN;
    // A rule with a date deletes what it covers from that date on, whatever its age.
    const after = days > 0 ? days : Number.isFinite(when) ? Math.max(0, Math.ceil((when - now) / DAY)) : null;
    if (after == null) continue;
    const filter = at(rule, "Filter");
    const parts = [filter, at(filter, "And")];
    // CloudTrail's log files carry no tags, so a rule for tagged objects leaves them alone.
    if (parts.some((p) => at(p, "Tag"))) continue;
    const prefix = text(rule, "Prefix") ?? parts.map((p) => text(p, "Prefix")).find((p) => p) ?? "";
    const covers = logs.startsWith(prefix) || (prefix.startsWith(logs) && (!trail.organization || inOrganizationLogs(prefix.slice(logs.length))));
    if (!covers) continue;
    if (parts.some((p) => at(p, "ObjectSizeGreaterThan") || at(p, "ObjectSizeLessThan"))) {
      if (after < 365) unsure = true;
      continue;
    }
    if (!soonest || after < soonest.days) soonest = { days: after, date: days > 0 ? null : new Date(when).toISOString().slice(0, 10) };
  }
  return unsure && !(soonest && soonest.days < 365) ? undefined : soonest;
}
