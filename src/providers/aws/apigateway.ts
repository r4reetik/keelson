// API Gateway, read in full with GETs (apigateway:GET, in SecurityAudit): REST APIs
// (v1) with their resource policies, methods, integrations and stages; HTTP and
// WebSocket APIs (v2) with their routes, integrations and stages; and the custom
// domain names they answer at, with the APIs each maps (v1's base path mappings,
// and v2's API mappings for regional ones, which also name HTTP APIs).
//
// A resource policy is reduced to who it lets call the API (policy.ts, apiCallers)
// and never kept. An integration keeps a Lambda function's or load balancer's name,
// an HTTP target's host or an AWS service's name: never an ARN, and never an
// address's path or query, which can carry a key. Routes cost requests per API, so
// they are read for the first MAX_ITEMS APIs of a region; the rest keep `routes:
// null`, which the checks skip and the Resources page says.

import type { AwsClient, Json } from "./client.ts";
import { apiCallers, otherAccounts, unescaped } from "./policy.ts";
import type { AwsApi, AwsApiDomain, AwsApiRoute, AwsApiTarget } from "./types.ts";

/** APIs (and custom domains) whose routes or mappings are read, one request or more each, in a region. */
export const MAX_APIS = 200;
const MAX_PAGES = 50;
const CONCURRENCY = 4;

const arr = (v: unknown): Json[] => (Array.isArray(v) ? v : v && typeof v === "object" ? [v] : []);
const str = (v: unknown): string | null => (typeof v === "string" && v ? v : null);

/** Every item of a v1 list: `item`, or `_embedded.item`, paged by `position`. */
async function v1All(client: AwsClient, region: string, path: string, query: Record<string, string> = {}): Promise<Json[]> {
  const out: Json[] = [];
  let position: string | null = null;
  for (let page = 0; page < MAX_PAGES; page++) {
    const body: Json = await client.json("apigateway", region, path, { ...query, limit: "500", ...(position ? { position } : {}) });
    out.push(...arr(body?.item ?? body?._embedded?.item));
    position = str(body?.position);
    if (!position) break;
  }
  return out;
}

/** Every item of a v2 list: `items`, paged by `nextToken`. */
async function v2All(client: AwsClient, region: string, path: string): Promise<Json[]> {
  const out: Json[] = [];
  let next: string | null = null;
  for (let page = 0; page < MAX_PAGES; page++) {
    const body: Json = await client.json("apigateway", region, path, { maxResults: "100", ...(next ? { nextToken: next } : {}) });
    out.push(...arr(body?.items));
    next = str(body?.nextToken);
    if (!next) break;
  }
  return out;
}

/** Runs `fn` over the first `limit` items, a few at a time. */
async function each<T, R>(list: T[], fn: (item: T) => Promise<R>, limit = MAX_APIS): Promise<R[]> {
  const todo = list.slice(0, limit);
  const out: R[] = new Array(todo.length);
  let next = 0;
  await Promise.all(
    Array.from({ length: Math.min(CONCURRENCY, todo.length) }, async () => {
      while (next < todo.length) {
        const i = next++;
        out[i] = await fn(todo[i]);
      }
    }),
  );
  return out;
}

/** A load balancer's name from its ARN or one of its listeners': `…:loadbalancer/app/<name>/…`, `…:listener/net/<name>/…`. */
const loadBalancerOf = (arn: string): string | null => /:(?:loadbalancer|listener)\/(?:app|net|gwy)\/([^/]+)\//.exec(arn)?.[1] ?? null;

/**
 * Where an integration sends requests, in names. `vpcLinks` are a REST API's VPC links, by ID, with the load balancers
 * each targets; an HTTP API's VPC link integration names the load balancer's listener itself.
 */
export function targetOf(
  i: { type: string | null; uri: string | null; connectionType: string | null; connectionId: string | null },
  account: string,
  vpcLinks: Map<string, string[]>,
): AwsApiTarget | null {
  const uri = i.uri ?? "";
  if (i.type === "MOCK") return { kind: "mock", id: "" };
  const fn = /:lambda:[^:]*:(\d{12}):function:([^:/]+)/.exec(uri);
  if (fn) return { kind: "lambda", id: fn[2], ...(fn[1] !== account ? { elsewhere: true as const } : {}) };
  if (i.connectionType === "VPC_LINK") {
    const lb = loadBalancerOf(uri) ?? (vpcLinks.get(i.connectionId ?? "") ?? []).map(loadBalancerOf).find(Boolean) ?? null;
    return lb ? { kind: "loadBalancer", id: lb } : { kind: "private", id: "" };
  }
  if (/^https?:\/\//i.test(uri)) {
    try {
      return { kind: "http", id: new URL(uri.replace(/\{[^}]*\}/g, "x")).hostname.toLowerCase() };
    } catch {
      return null;
    }
  }
  const service = /^arn:aws[a-z-]*:apigateway:[^:]*:([^:]+):/.exec(uri)?.[1];
  return service ? { kind: "aws", id: service } : null;
}

const typeOf = (api: Json): AwsApi["endpoint"] => {
  const t = arr(api?.endpointConfiguration?.types)[0] as unknown;
  return t === "EDGE" || t === "PRIVATE" ? t : "REGIONAL";
};

/** A region's REST APIs (v1). */
async function readRest(client: AwsClient, region: string): Promise<AwsApi[]> {
  const list = await v1All(client, region, "/restapis");
  let links: Promise<Map<string, string[]>> | null = null;
  const vpcLinks = () => (links ??= v1All(client, region, "/vpclinks").then((l) => new Map(l.map((x) => [String(x.id ?? ""), arr(x.targetArns).map(String)]))));
  const detail = await each(list, async (api) => {
    const id = String(api.id ?? "");
    const [resources, stages] = await Promise.all([
      v1All(client, region, `/restapis/${id}/resources`, { embed: "methods" }),
      client.json("apigateway", region, `/restapis/${id}/stages`),
    ]);
    const needsLinks = resources.some((r) => Object.values(r.resourceMethods ?? {}).some((m: Json) => m?.methodIntegration?.connectionType === "VPC_LINK"));
    const linkMap = needsLinks ? await vpcLinks() : new Map<string, string[]>();
    const routes: AwsApiRoute[] = resources.flatMap((r) =>
      Object.entries((r.resourceMethods ?? {}) as Record<string, Json>).map(([method, m]) => ({
        route: `${method} ${String(r.path ?? "/")}`,
        auth: str(m?.authorizationType) ?? "NONE",
        apiKey: m?.apiKeyRequired === true,
        target: m?.methodIntegration
          ? targetOf(
              {
                type: str(m.methodIntegration.type),
                uri: str(m.methodIntegration.uri),
                connectionType: str(m.methodIntegration.connectionType),
                connectionId: str(m.methodIntegration.connectionId),
              },
              client.accountId,
              linkMap,
            )
          : null,
      })),
    );
    return {
      routes,
      stages: arr(stages?.item).map((s) => ({ name: String(s.stageName ?? ""), webAcl: !!str(s.webAclArn), clientCertificate: !!str(s.clientCertificateId) })),
    };
  });
  return list.map((api, i): AwsApi => {
    const policy = str(api.policy);
    const callers = policy ? apiCallers(policy) : null;
    return {
      id: String(api.id ?? ""),
      name: String(api.name ?? api.id ?? ""),
      kind: "REST",
      endpoint: typeOf(api),
      executeApi: api.disableExecuteApiEndpoint !== true,
      policy: callers ? { ...callers, otherAccounts: otherAccounts(unescaped(policy), client.accountId).length } : null,
      routes: detail[i]?.routes ?? null,
      stages: detail[i]?.stages ?? null,
    };
  });
}

/** A region's HTTP and WebSocket APIs (v2). */
async function readV2(client: AwsClient, region: string): Promise<AwsApi[]> {
  const list = await v2All(client, region, "/v2/apis");
  const detail = await each(list, async (api) => {
    const id = String(api.apiId ?? "");
    const [routes, integrations, stages] = await Promise.all([
      v2All(client, region, `/v2/apis/${id}/routes`),
      v2All(client, region, `/v2/apis/${id}/integrations`),
      v2All(client, region, `/v2/apis/${id}/stages`),
    ]);
    const byId = new Map(integrations.map((i) => [String(i.integrationId ?? ""), i]));
    return {
      routes: routes.map((r): AwsApiRoute => {
        const i = byId.get(String(r.target ?? "").replace(/^integrations\//, ""));
        return {
          route: String(r.routeKey ?? ""),
          auth: str(r.authorizationType) ?? "NONE",
          apiKey: r.apiKeyRequired === true,
          target: i
            ? targetOf(
                { type: str(i.integrationType), uri: str(i.integrationUri), connectionType: str(i.connectionType), connectionId: str(i.connectionId) },
                client.accountId,
                new Map(),
              )
            : null,
        };
      }),
      // HTTP and WebSocket APIs can't have a WAF web ACL.
      stages: stages.map((s) => ({ name: String(s.stageName ?? ""), webAcl: false, clientCertificate: !!str(s.clientCertificateId) })),
    };
  });
  return list.map(
    (api, i): AwsApi => ({
      id: String(api.apiId ?? ""),
      name: String(api.name ?? api.apiId ?? ""),
      kind: api.protocolType === "WEBSOCKET" ? "WEBSOCKET" : "HTTP",
      endpoint: "REGIONAL",
      executeApi: api.disableExecuteApiEndpoint !== true,
      policy: null,
      routes: detail[i]?.routes ?? null,
      stages: detail[i]?.stages ?? null,
    }),
  );
}

/** Every API in a region: REST, HTTP and WebSocket. */
export async function readApis(client: AwsClient, region: string): Promise<AwsApi[]> {
  const [rest, v2] = await Promise.all([readRest(client, region), readV2(client, region)]);
  return [...rest, ...v2];
}

/**
 * A region's custom domain names, and the APIs each maps. v1's list holds every one, whichever kind of API uses it;
 * its base path mappings name REST APIs, and v2's API mappings (regional names only) name HTTP and WebSocket APIs too.
 */
export async function readCustomDomains(client: AwsClient, region: string): Promise<AwsApiDomain[]> {
  const list = await v1All(client, region, "/domainnames");
  const domains = list.map((d): AwsApiDomain => {
    const endpoint = typeOf(d);
    return {
      name: String(d.domainName ?? "").toLowerCase(),
      endpoint,
      target: (endpoint === "EDGE" ? str(d.distributionDomainName) : str(d.regionalDomainName))?.toLowerCase() ?? null,
      tls: str(d.securityPolicy),
      mtls: !!str(d?.mutualTlsAuthentication?.truststoreUri),
      mappings: null,
    };
  });
  const mappings = await each(domains, async (d) => {
    if (d.endpoint === "PRIVATE") return [];
    const [v1, v2] = await Promise.all([
      v1All(client, region, `/domainnames/${d.name}/basepathmappings`),
      d.endpoint === "REGIONAL" ? v2All(client, region, `/v2/domainnames/${d.name}/apimappings`) : Promise.resolve([]),
    ]);
    const out = [
      ...v1.map((m) => ({ api: String(m.restApiId ?? ""), path: m.basePath === "(none)" ? "" : String(m.basePath ?? ""), stage: str(m.stage) })),
      ...v2.map((m) => ({ api: String(m.apiId ?? ""), path: String(m.apiMappingKey ?? ""), stage: str(m.stage) })),
    ];
    return out.filter((m, i) => m.api && out.findIndex((x) => x.api === m.api && x.path === m.path) === i);
  });
  return domains.map((d, i) => ({ ...d, mappings: mappings[i] ?? null }));
}

/** An API's default endpoint. */
export const executeApiHost = (id: string, region: string) => `${id}.execute-api.${region}.amazonaws.com`;
