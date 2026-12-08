// API Gateway: routes anyone can call, protection in front of an API that its own
// endpoints let callers skip (a web ACL on a distribution, mutual TLS on a custom
// domain, Cloudflare's proxy), resource policies that let anyone invoke an API that
// is meant to be private or signed, old TLS on custom domains, and public REST APIs
// in front of an application with no web ACL. Many APIs are meant to be public
// (webhooks, public data), so an open API is one finding listing its routes, rated
// by what those routes can do, and "likely".

import { defineChecks } from "./define.ts";
import { withAdmits } from "../../../core/admits.ts";
import { inCloudflare } from "../../../core/cloudflare-ranges.ts";
import { executeApiHost } from "../apigateway.ts";
import type { AwsApi, AwsApiDomain, AwsApiRoute, AwsInventory, AwsRegion } from "../types.ts";

const ANYWHERE = ["0.0.0.0/0"];
const READS = new Set(["GET", "HEAD"]);
const KIND: Record<AwsApi["kind"], string> = { REST: "REST API", HTTP: "HTTP API", WEBSOCKET: "WebSocket API" };
const list = (xs: string[], n = 5) => `${xs.slice(0, n).join(", ")}${xs.length > n ? ` and ${xs.length - n} more` : ""}`;

/** How an API is named in a finding: its name, with its ID, which its row on the Resources page is matched by. */
export const apiResource = (api: AwsApi) => (api.name && api.name !== api.id ? `${api.name} (${api.id})` : api.id);

/**
 * The routes anyone can call: no authorization and no API key. CORS preflights, mock answers and a WebSocket API's
 * routes after `$connect` (only connecting is authorized) are left out.
 */
export function openRoutes(api: AwsApi): AwsApiRoute[] {
  return (api.routes ?? []).filter((r) => {
    if (r.auth !== "NONE" || r.apiKey || r.target?.kind === "mock") return false;
    if (api.kind === "WEBSOCKET") return r.route === "$connect";
    return !r.route.startsWith("OPTIONS ");
  });
}

/** A route that can change something: any method but GET and HEAD, ANY, a greedy path, an HTTP API's $default, a WebSocket connection. */
const changes = (r: AwsApiRoute) => {
  const [method, path = ""] = r.route.split(" ");
  return r.route.startsWith("$") || !READS.has(method) || /\{[^}]+\+\}/.test(path);
};

/** A route that passes any path on to what is behind it: ANY, a greedy path, $default. The API is then in front of an application. */
const proxies = (r: AwsApiRoute) => r.route === "$default" || r.route.startsWith("ANY ") || /\{[^}]+\+\}/.test(r.route);

/** The custom domains that map an API. */
const domainsOf = (r: AwsRegion, api: AwsApi): AwsApiDomain[] => (r.apiCustomDomains ?? []).filter((d) => d.mappings?.some((m) => m.api === api.id));

/** Anyone on the internet can send it a request: not private, deployed, and answering at its own endpoint or a custom domain. */
export const reachable = (r: AwsRegion, api: AwsApi): boolean =>
  api.endpoint !== "PRIVATE" && api.stages?.length !== 0 && (api.executeApi || domainsOf(r, api).some((d) => d.endpoint !== "PRIVATE"));

/** Every name an API answers at: its own endpoint while on, and each custom domain with the name DNS points it at. */
const namesOf = (r: AwsRegion, api: AwsApi): string[] => [
  ...(api.executeApi ? [executeApiHost(api.id, r.name)] : []),
  ...domainsOf(r, api).flatMap((d) => [d.name, ...(d.target ? [d.target] : [])]),
];

/**
 * The ways to call an API that skip what is in front of its custom domain: its own endpoint while on, and each regional
 * or edge domain's own name (d-….execute-api…, or the distribution AWS runs), which answer anyone who asks for the
 * domain, unless the domain asks for a client certificate.
 */
function around(r: AwsRegion, api: AwsApi, through: AwsApiDomain[] = []): string[] {
  return [
    ...(api.executeApi ? [`its default endpoint ${executeApiHost(api.id, r.name)}`] : []),
    ...through.flatMap((d) => (d.target && !d.mtls ? [`${d.target}, which AWS answers ${d.name} at`] : [])),
  ];
}

/** Distributions with a web ACL that send requests to one of these names. */
const wafFronts = (inv: AwsInventory, names: string[]) =>
  (inv.distributions ?? []).filter((x) => x.waf && x.enabled && x.origins.some((o) => names.includes(o.domain.toLowerCase())));

/** A TLS security policy that accepts TLS 1.0 or 1.1: "TLS_1_0", or a newer named policy whose minimum is 1.0 or 1.1. */
export const oldTls = (policy: string | null) => !!policy && (/^TLS_1_[01]$/i.test(policy) || /_1_[01]_\d{4}/.test(policy));

/** The resource policy's ranges are all Cloudflare's. */
const onlyCloudflare = (api: AwsApi) => !!api.policy?.ranges?.length && api.policy.ranges.every(inCloudflare);

export default defineChecks(
  {
    "AAG-001": {
      category: "Attack surface",
      severity: "medium",
      docs: "https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-control-access-to-api.html",
      requires: ["apiGateway", "apiDomains"],
      title: "API has routes anyone on the internet can call without signing in",
      why: "These routes need no authorizer, IAM signature, JWT or API key, and no resource policy limits who calls them, so anyone who finds the API's address can send requests to what is behind it. Some APIs are meant to be open (webhooks, public data); a route that changes something, or passes every path on to an application, is the one to check first.",
      fix: "In API Gateway → the API → the route or method → Authorization, attach an authorizer (Lambda, Cognito or JWT) or require IAM. For a webhook, check the sender's signature in the function and limit callers with a resource policy (aws:SourceIp) if the sender publishes its addresses. Mark this finding accepted for an API that is meant to be public.",
    },
    "AAG-002": {
      category: "WAF & bots",
      severity: "high",
      docs: "https://docs.aws.amazon.com/apigateway/latest/developerguide/rest-api-disable-default-endpoint.html",
      requires: ["apiGateway", "apiDomains", "cloudfront"],
      title: "API can be called around the protection in front of it",
      why: "The API is meant to be reached through something that protects it: a custom domain that asks for a client certificate (mutual TLS), or a CloudFront distribution with a WAF web ACL. It also answers at its own execute-api endpoint, or at the regional name AWS gives its custom domain, where neither applies, so a caller who uses those addresses skips the certificate or the web ACL.",
      fix: "1. Turn off the default endpoint: API Gateway → the API → Settings (or API details) → Default endpoint → Disabled, then redeploy. 2. For a WAF in front, also attach the web ACL to the API's stage (REST APIs), or have the distribution add a secret header that a Lambda authorizer or the resource policy checks. 3. Mutual TLS works only on the custom domain, so the default endpoint must stay off.",
    },
    "AAG-003": {
      category: "Identity & access",
      severity: "high",
      docs: "https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-resource-policies-examples.html",
      requires: ["apiGateway"],
      title: "API's resource policy lets anyone invoke it",
      why: "The resource policy allows execute-api:Invoke to every principal with nothing narrowing it. On a private API that means any VPC endpoint in any AWS account can reach it; on an API whose routes are signed with IAM, anyone with credentials in any AWS account can call them.",
      fix: "In API Gateway → the API → Resource policy, limit the Allow with a condition: aws:SourceVpce for the VPC endpoints that should reach a private API, aws:PrincipalOrgID or named accounts for signed routes, or aws:SourceIp for addresses. Then redeploy the API, which a policy change needs.",
    },
    "AAG-004": {
      category: "TLS & HTTPS",
      severity: "medium",
      docs: "https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-custom-domain-tls-version.html",
      requires: ["apiDomains"],
      title: "API custom domain accepts TLS 1.0 or 1.1",
      why: "TLS 1.0 and 1.1 have known weaknesses and every current browser and client library supports TLS 1.2, so keeping them only lets old or downgraded connections in. PCI DSS doesn't allow them.",
      fix: "In API Gateway → Custom domain names → the domain → Edit, choose the TLS 1.2 security policy (or a newer one) and save.",
    },
    "AAG-005": {
      category: "WAF & bots",
      severity: "low",
      docs: "https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-control-access-aws-waf.html",
      requires: ["apiGateway", "apiDomains", "cloudfront"],
      title: "Public REST API in front of an application has no web ACL",
      why: "The API passes any path anyone sends on to an application, with no sign-in and nothing filtering common attacks, bad bots or floods from single addresses, and no way to block an address quickly during an incident.",
      fix: "In WAF & Shield → Web ACLs, create a regional web ACL with AWS's managed core rule set and a rate-based rule, and associate it with the API's stage. A CloudFront distribution with a web ACL in front, with the default endpoint turned off, also works.",
    },
    "XP-055": {
      spans: ["cloudflare"],
      category: "WAF & bots",
      severity: "medium",
      docs: "https://developers.cloudflare.com/fundamentals/security/protect-your-origin-server/",
      requires: ["apiGateway", "apiDomains"],
      title: "API behind Cloudflare also answers callers who skip Cloudflare",
      why: "Visitors reach this API through Cloudflare's proxy, where your WAF, rate limits and bot rules run. API Gateway also answers at the API's own execute-api endpoint or at the name AWS gives its custom domain, and anyone who calls those addresses skips every Cloudflare protection.",
      fix: "1. Turn off the API's default endpoint (API Gateway → the API → Settings → Default endpoint → Disabled) and redeploy. 2. Require a client certificate on the custom domain (mutual TLS) and turn on Authenticated Origin Pulls in Cloudflare with that certificate, so only Cloudflare can connect. 3. For a REST API, a resource policy that refuses addresses outside Cloudflare's ranges (aws:SourceIp, cloudflare.com/ips) also works.",
    },
  },
  ({ inv, d, related }, report) => {
    // Cloudflare's proxied names, by the name each finally points at (through up to three CNAMEs of its own).
    const proxiedTo = new Map<string, string[]>();
    if (related.cloudflareDns) {
      const targets = new Map<string, string[]>();
      for (const rec of related.cloudflareDns)
        if (rec.type === "CNAME")
          targets.set(rec.host.toLowerCase(), [...(targets.get(rec.host.toLowerCase()) ?? []), rec.target.toLowerCase().replace(/\.$/, "")]);
      for (const rec of related.cloudflareDns) {
        if (!rec.proxied || rec.type !== "CNAME") continue;
        let names = [rec.target.toLowerCase().replace(/\.$/, "")];
        for (let hop = 0; hop < 3; hop++) names = [...new Set([...names, ...names.flatMap((n) => targets.get(n) ?? [])])];
        for (const n of names) proxiedTo.set(n, [...new Set([...(proxiedTo.get(n) ?? []), rec.host])]);
      }
    }

    for (const r of inv.regions) {
      const console = (hash: string) => d.console(r.name, "apigateway", hash);
      for (const dom of r.apiCustomDomains ?? []) {
        if (dom.endpoint === "PRIVATE" || !dom.tls) continue;
        report("AAG-004", {
          zone: r.name,
          resource: dom.name,
          pass: !oldTls(dom.tls),
          detail: oldTls(dom.tls) ? `Its security policy is ${dom.tls}` : "",
          link: console(`/domain-names/${encodeURIComponent(dom.name)}`),
        });
      }

      for (const api of r.apis ?? []) {
        const where = { zone: r.name, resource: apiResource(api), link: console(api.kind === "REST" ? `/apis/${api.id}/resources` : `/apis/${api.id}/routes`) };
        const open = openRoutes(api);
        const live = reachable(r, api);
        const domains = domainsOf(r, api);
        const anyone = !api.policy || api.policy.anyone;
        const ranges = api.policy?.ranges ?? null;

        // AAG-001: one finding per API, listing its open routes.
        if (live && api.routes) {
          const fails = open.length > 0 && anyone;
          const writing = open.filter(changes);
          report("AAG-001", {
            ...where,
            pass: !fails,
            severity: fails && !writing.length ? "low" : undefined,
            confidence: "likely",
            detail: fails
              ? `Anyone can call ${open.length === 1 ? "1 route" : `${open.length} routes`} of this ${KIND[api.kind]} without signing in: ${list(open.map((x) => x.route))}`
              : "",
            evidence: fails
              ? withAdmits(
                  {
                    chain: [
                      ...namesOf(r, api)
                        .slice(0, 3)
                        .map((n) => ({ label: "Answers at", value: n })),
                      ...open.slice(0, 8).map((x) => ({ label: "Open route", value: `${x.route}${x.target ? ` → ${targetWords(x)}` : ""}` })),
                    ],
                  },
                  ANYWHERE,
                )
              : withAdmits(null, open.length ? (ranges ?? []) : []),
          });
        }

        // AAG-002: protection in front that the API's own addresses skip.
        if (live && api.endpoint !== "PRIVATE" && inv.distributions) {
          const mtls = domains.filter((x) => x.mtls);
          const fronts = wafFronts(inv, namesOf(r, api).concat(executeApiHost(api.id, r.name)));
          const ownAcl = !!api.stages?.length && api.stages.every((s) => s.webAcl);
          const skipCert = mtls.length > 0 && api.executeApi;
          const ways = around(
            r,
            api,
            domains.filter((x) => fronts.some((f) => f.origins.some((o) => [x.name, x.target].includes(o.domain.toLowerCase())))),
          );
          const skipWaf = fronts.length > 0 && !ownAcl && ways.length > 0;
          if (mtls.length || fronts.length) {
            const fails = (skipCert || skipWaf) && anyone;
            report("AAG-002", {
              ...where,
              pass: !fails,
              severity: fails && !(skipCert && open.length) ? "medium" : undefined,
              detail: !fails
                ? ""
                : skipCert
                  ? `${mtls.map((x) => x.name).join(", ")} asks callers for a client certificate, but the default endpoint ${executeApiHost(api.id, r.name)} answers without one`
                  : `CloudFront distribution ${fronts.map((f) => f.id).join(", ")} filters requests with a web ACL, but the API also answers at ${list(ways, 2)}${api.kind === "REST" ? ", and its stage has no web ACL of its own" : ""}`,
              evidence: fails
                ? withAdmits(
                    {
                      chain: [
                        ...(skipCert
                          ? mtls.map((x) => ({ label: "Custom domain with mutual TLS", value: x.name }))
                          : fronts.map((f) => ({ label: "Distribution with a web ACL", value: `${f.id} (${f.domainName})` }))),
                        ...(skipCert ? [`the default endpoint ${executeApiHost(api.id, r.name)}`] : ways).map((w) => ({
                          label: "Answers around it at",
                          value: w,
                        })),
                      ],
                    },
                    ANYWHERE,
                  )
                : null,
            });
          }
        }

        // AAG-003: a policy that lets anyone invoke an API meant to be private or signed.
        const signed = (api.routes ?? []).some((x) => x.auth === "AWS_IAM");
        if (api.kind === "REST" && (api.endpoint === "PRIVATE" || (api.policy && signed))) {
          const fails = !!api.policy?.anyone;
          report("AAG-003", {
            ...where,
            pass: !fails,
            severity: fails && api.endpoint !== "PRIVATE" ? "medium" : undefined,
            detail: !fails
              ? ""
              : api.endpoint === "PRIVATE"
                ? "A private API whose resource policy lets any VPC endpoint, in any AWS account, reach it"
                : `${(api.routes ?? []).filter((x) => x.auth === "AWS_IAM").length} routes are signed with IAM, and the resource policy lets a principal in any AWS account call them`,
            evidence: withAdmits(null, fails ? ANYWHERE : (ranges ?? [])),
          });
        }

        // AAG-005: a public REST API in front of an application, with no web ACL anywhere.
        if (live && api.kind === "REST" && api.routes && api.stages && inv.distributions) {
          const front = wafFronts(inv, namesOf(r, api)).length > 0;
          const bare = api.stages.filter((s) => !s.webAcl);
          const fails = anyone && open.some(proxies) && bare.length > 0 && !front;
          report("AAG-005", {
            ...where,
            pass: !fails,
            detail: fails
              ? `${list(open.filter(proxies).map((x) => x.route))} pass${open.filter(proxies).length === 1 ? "es" : ""} any request on, and stage ${bare.map((s) => s.name).join(", ")} has no web ACL`
              : "",
          });
        }

        // XP-055: proxied by Cloudflare, and answering anyone who skips it.
        if (related.cloudflareDns && live) {
          const hosts = [...new Set(namesOf(r, api).flatMap((n) => proxiedTo.get(n) ?? []))];
          if (!hosts.length) continue;
          const through = domains.filter((x) => hosts.some((h) => h === x.name) || [x.name, x.target].some((n) => n && proxiedTo.has(n)));
          const ways = around(r, api, through.length ? through : domains);
          const fails = ways.length > 0 && !onlyCloudflare(api) && (anyone || !!ranges?.length);
          report("XP-055", {
            ...where,
            pass: !fails,
            detail: fails
              ? `${list(hosts, 3)} ${hosts.length === 1 ? "is" : "are"} proxied through Cloudflare to this ${KIND[api.kind]}, which also answers anyone at ${list(ways, 2)}`
              : "",
            evidence: fails
              ? withAdmits(
                  {
                    chain: [
                      ...hosts.slice(0, 5).map((h) => ({ label: "Proxied through Cloudflare", value: h })),
                      { label: "API", value: `${KIND[api.kind]} ${apiResource(api)} in ${r.name}` },
                      ...ways.map((w) => ({ label: "Also answers at", value: w })),
                    ],
                  },
                  ranges ?? ANYWHERE,
                )
              : withAdmits(null, ranges ?? []),
          });
        }
      }
    }
  },
);

/** Where a route sends requests, in words. */
function targetWords(r: AwsApiRoute): string {
  const t = r.target!;
  if (t.kind === "lambda") return `Lambda function ${t.id}${t.elsewhere ? " in another account" : ""}`;
  if (t.kind === "loadBalancer") return `load balancer ${t.id} through a VPC link`;
  if (t.kind === "http") return t.id;
  if (t.kind === "aws") return `AWS ${t.id}`;
  return t.kind === "private" ? "a VPC link" : "a mock answer";
}
