// What an AWS scan stores for the dashboard: one row per region (and one for the
// account's global resources) for the Regions page, one row per resource for the
// Resources page, the map and where a finding is in the entity, the endpoints,
// addresses and origins other providers' checks compare against, and the domains
// the account owns.

import { countBySeverity } from "../../shared/severity.ts";
import {
  blockedOf,
  namedById,
  type AwsExposureLink,
  type AwsLoadBalancerLink,
  type AwsOrigin,
  type AwsTargetLink,
  type ProviderLinks,
  type RegionRow,
  type ResourceRow,
  type ResourcesView,
} from "../../shared/api.ts";
import type { Result } from "../../core/types.ts";
import type { WorkloadLink } from "../../shared/images.ts";
import { publishedVulns, type HostVulnLink } from "../../shared/hosts.ts";
import type { RegistryImage } from "../../core/images.ts";
import { admitsOn, dash, opens, opensWeb, roleOfProfile, ruleText, usedBy } from "./checks/define.ts";
import { publicThrough } from "./checks/storage.ts";
import { originRanges, rangesField } from "../../core/admits.ts";
import { openRoutes } from "./checks/apis.ts";
import {
  GLOBAL,
  type AwsApi,
  type AwsApiTarget,
  type AwsDatabase,
  type AwsInstance,
  type AwsInventory,
  type AwsLoadBalancer,
  type AwsRegion,
  type AwsRole,
  type AwsSecurityGroup,
  type AwsService,
} from "./types.ts";
import { kubeExposure, workloadKey } from "./kubernetes.ts";
import { groupThrough, groupsThrough, lbReachable, listenerReach, ruleThrough, pathOf, knowsPaths } from "./paths.ts";
import { throughRoutes } from "../../core/network-acl.ts";
import { isInternal } from "../../core/cloudflare-ranges.ts";
import { identityReach } from "./limits.ts";
import type { IdentityReach } from "../../shared/attack.ts";

export { addressHistory } from "../../core/addresses.ts";

const counted = (pairs: [string, unknown[] | null | undefined][]): RegionRow["resources"] =>
  pairs.flatMap(([label, list]) => (list ? [{ label, count: list.length }] : []));

export function regionRows(inv: AwsInventory, failures: Result[]): RegionRow[] {
  const findings = (zone: string) => countBySeverity(failures.filter((f) => f.zone === zone));
  return [
    {
      name: GLOBAL,
      resources: counted([
        ["IAM users", inv.users],
        ["IAM roles", inv.roles?.filter((r) => !r.serviceLinked)],
        ["S3 buckets", inv.buckets],
        ["CloudFront distributions", inv.distributions],
        ["Hosted zones", inv.hostedZones],
      ]),
      guardDuty: null,
      skipped: false,
      findings: findings(GLOBAL),
    },
    ...inv.regions.map((r) => ({
      name: r.name,
      resources: counted([
        ["Instances", r.instances],
        ["Security groups", r.securityGroups],
        ["Databases", r.databases],
        ["Load balancers", r.loadBalancers],
        ["Functions", r.functions],
        ["Elastic IPs", r.addresses],
        ["VPCs", r.vpcs],
      ]),
      guardDuty: r.guardDuty,
      skipped: false,
      findings: findings(r.name),
    })),
    ...inv.skippedRegions.map((name) => ({ name, resources: [], guardDuty: null, skipped: true, findings: findings(name) })),
  ];
}

/**
 * Severity counts of the open findings on one resource, in its zone. AWS's findings name a thing by its ID, alone or
 * as "name (ID)", and one AWS knows by its name by that name (`namedById`): a name beside an ID is a tag anything
 * else can share, and a group called "web" isn't the image repository called "web". Every row says so (`byId`), so
 * the map counts a row's findings by the same rule.
 */
function findingsOn(failures: Result[]) {
  const byZone = new Map<string, Result[]>();
  for (const f of failures) byZone.set(f.zone ?? GLOBAL, [...(byZone.get(f.zone ?? GLOBAL) ?? []), f]);
  return (zone: string, id: string) => countBySeverity((byZone.get(zone) ?? []).filter((f) => namedById(f.resource ?? "", id)));
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** An API's kind in AWS's words: what its row and its line on the map are called. */
const API_KIND: Record<AwsApi["kind"], string> = { REST: "REST API", HTTP: "HTTP API", WEBSOCKET: "WebSocket API" };

/** Where a route sends requests, in a few words, never an ARN. */
const apiTargetWords = (t: AwsApiTarget): string =>
  t.kind === "lambda"
    ? `Lambda function ${t.id}`
    : t.kind === "loadBalancer"
      ? `load balancer ${t.id}`
      : t.kind === "http"
        ? t.id
        : t.kind === "aws"
          ? `AWS ${t.id}`
          : "a VPC link";

/** A load balancer's kind in AWS's words, by its type. */
const LOAD_BALANCER_KIND: Record<string, string> = {
  application: "Application load balancer",
  network: "Network load balancer",
  gateway: "Gateway load balancer",
  classic: "Classic load balancer",
};

const sameGroups = (a: string[], b: string[]) => a.length === b.length && a.every((g) => b.includes(g));

/**
 * A public database's address, when the region's interfaces say which it is: AWS names a database's interface only
 * "RDSNetworkInterface", so it is told by its security groups, and only when one public database and one such
 * interface with a public address share them. Null when it can't be told, never a guess.
 */
function addressOfDatabase(r: AwsRegion, db: AwsDatabase): string | null {
  if (!db.public || !db.securityGroups.length) return null;
  const nics = (r.interfaces ?? []).filter((i) => i.kind === "database" && i.publicIp && sameGroups(i.securityGroups, db.securityGroups));
  const peers = (r.databases ?? []).filter((x) => x.public && sameGroups(x.securityGroups, db.securityGroups));
  return nics.length === 1 && peers.length === 1 ? nics[0].publicIp : null;
}

/** The load balancers in front of an ECS service: the ones whose rules forward to its target groups, and its classic ones. */
function frontOf(r: AwsRegion, s: AwsService): AwsLoadBalancer[] {
  return frontOfGroups(r, s.targetGroups, (lb) => s.classicLoadBalancers.includes(lb.name));
}

/**
 * The load balancers in front of something: the ones whose rules forward to these target groups, the classic ones
 * `classic` picks, and the network load balancers that pass requests on to any of those.
 */
function frontOfGroups(r: AwsRegion, groups: string[], classic: (lb: AwsLoadBalancer) => boolean): AwsLoadBalancer[] {
  const lbs = r.loadBalancers ?? [];
  const forwardsTo = (arn: string) => lbs.filter((lb) => lb.listeners?.some((l) => l.rules?.some((rule) => rule.targetGroups.includes(arn))));
  const front = new Set([...groups.flatMap(forwardsTo), ...lbs.filter(classic)]);
  // A network load balancer can pass requests on to an application load balancer: what reaches it reaches the service.
  for (const lb of [...front])
    for (const g of r.targetGroups ?? [])
      if (g.type === "alb" && lb.arn && g.targets?.some((t) => t.id === lb.arn)) for (const outer of forwardsTo(g.arn)) front.add(outer);
  return [...front];
}

/**
 * Whether the internet reaches an instance, by what the scan read: a public address with a security group that lets
 * anyone in, or an internet-facing load balancer whose rules forward to a target group it is in (or a classic one it is
 * registered with). `via` says how, in words. Null when what decides it couldn't be read: never assumed.
 */
export function instanceReach(r: AwsRegion, i: AwsInstance): { internet: boolean | null; via: string[] } {
  const via: string[] = [];
  // Its groups as its subnet sees them: the network ACL and routes may keep the internet out of a public address.
  const open = groupsThrough(
    r,
    [i.subnetId],
    (r.securityGroups ?? []).filter((g) => i.securityGroups.includes(g.id)),
  ).filter((g) => g.open.length);
  if (i.publicIp && open.length) via.push(`its public address ${i.publicIp}, which ${open.map((g) => g.name).join(" and ")} let anyone reach`);
  const groups = (r.targetGroups ?? []).filter((g) => g.type === "instance" && g.targets?.some((t) => t.id === i.id)).map((g) => g.arn);
  for (const lb of frontOfGroups(r, groups, (lb) => !!lb.instances?.includes(i.id)).filter((x) => lbReachable(r, x)))
    via.push(`the internet-facing load balancer ${lb.name}`);
  const unread = (!!i.publicIp && !r.securityGroups) || !r.loadBalancers || r.targetGroups === null;
  return { internet: via.length ? true : unread ? null : false, via };
}

/**
 * Why the internet can't reach anything in these subnets at all (their network ACLs let no address in on any port, or
 * their routes never lead back to an internet gateway), or null when it can reach something through one of them, or
 * when that isn't known.
 */
export function closedTo(r: AwsRegion, subnets: (string | null | undefined)[]): string | null {
  const ids = [...new Set(subnets.filter((s): s is string => !!s))];
  if (!ids.length || !knowsPaths(r)) return null;
  const why = new Set<string>();
  for (const id of ids) {
    const path = pathOf(r, id);
    if (!path.acl && !path.routes) return null;
    const probe = (protocol: string) => ruleThrough(path, { protocol, from: 0, to: 65535, cidr: "0.0.0.0/0" });
    const n = [probe("tcp"), probe("udp")];
    if (n.some((x) => x.kept.some((k) => k.anyone))) return null;
    const route =
      path.routes &&
      !throughRoutes(path.routes.rules, { protocol: "tcp", from: 0, to: 65535, cidr: "0.0.0.0/0", anyone: true }, path.routes.id).kept.some((k) => k.anyone);
    // Private sources aren't the internet: an ACL that lets only them in lets no one from the internet in.
    const named = n.some((x) => x.kept.some((k) => !isInternal(k.cidr)));
    why.add(
      route
        ? `its subnet's route table ${path.routes!.id} has no route to an internet gateway`
        : named
          ? `its subnet's network ACL ${path.acl?.id ?? ""} lets in only the addresses it names`
          : `its subnet's network ACL ${path.acl?.id ?? ""} lets no one from the internet in`,
    );
  }
  return [...why].join("; ") || null;
}

/** What is known from inside the instances that have a public address, for Sonar to compare with Shodan (src/shared/hosts.ts). */
export function hostVulnLinks(inv: AwsInventory): HostVulnLink[] {
  const account = inv.accountName ?? inv.accountId;
  return (inv.hosts ?? []).flatMap((h): HostVulnLink[] => {
    const ip = inv.regions.find((r) => r.name === h.region)?.instances?.find((i) => i.id === h.id)?.publicIp;
    if (!ip) return [];
    return [
      {
        ip,
        provider: "aws",
        account,
        region: h.region,
        resource: h.id,
        via: h.via,
        source: h.via === "scanner" ? "Amazon Inspector" : "Systems Manager inventory, matched with Grype",
        scannedAt: h.scannedAt,
        os: h.os,
        software: h.software,
        ...publishedVulns(h.vulns),
        truncated: h.truncated,
      },
    ];
  });
}

const serviceLink = (region: string, s: AwsService) =>
  `https://${region}.console.aws.amazon.com/ecs/v2/clusters/${encodeURIComponent(s.cluster)}/services/${encodeURIComponent(s.name)}?region=${region}`;

/** Who a role's trust policy names, in a word: never the ARN or the account ID itself. */
function trusted(inv: AwsInventory, t: AwsRole["trust"][number]): string {
  if (t.github) return "GitHub Actions";
  if (t.oidc) return t.oidc.host;
  if (t.kind === "service") return t.principal.replace(/\.amazonaws\.com(\.cn)?$/, "");
  if (t.kind === "account") return t.principal.includes(inv.accountId) ? "this account" : "another account";
  return t.kind === "anyone" ? "anyone" : "a federated provider";
}

/**
 * One row per resource, in AWS's words: what it is, where it is, how the internet reaches it and the ranges its
 * security groups let in. Made from what the scan already read for its checks, so nothing here is a policy document,
 * a variable's value or a start-up script. Kinds that couldn't be read are left out.
 *
 * The Resources page lists the rows, and the map and "In your infrastructure" read them. The Regions page counts
 * the same things region by region.
 */
export function resourceView(inv: AwsInventory, failures: Result[]): ResourcesView {
  const on = findingsOn(failures);
  const rows: ResourceRow[] = [];
  // What each role can do, judged with the organization's policies as the checks were: conclusions, never a policy.
  const scp = inv.orgLimits?.scp ?? null;
  const identityOf = (role: string | null | undefined): { identity?: IdentityReach } => {
    const p = role ? inv.iamPowers?.find((x) => x.kind === "role" && x.name === role) : undefined;
    return p ? { identity: identityReach(p, scp) } : {};
  };
  const add = (r: Omit<ResourceRow, "findings" | "byId">) => rows.push({ ...r, facts: r.facts.filter(Boolean), findings: on(r.region, r.id), byId: true });

  const admins = new Set((inv.admins ?? []).map((a) => a.user));
  for (const u of inv.users ?? []) {
    const keys = (u.keys ?? []).filter((k) => k.active).length;
    add({
      kind: "IAM user",
      group: "Identity",
      id: u.name,
      name: u.name,
      region: GLOBAL,
      exposure: null,
      facts: [
        u.console ? (u.mfa === false ? "Console, no MFA" : "Console") : "",
        keys ? plural(keys, "access key") : "",
        admins.has(u.name) ? "Administrator" : "",
      ],
      link: dash.user(u.name),
    });
  }
  for (const role of inv.roles ?? []) {
    // The roles AWS makes for its own services aren't the account's to manage.
    if (role.serviceLinked) continue;
    const trusts = [...new Set(role.trust.map((t) => trusted(inv, t)))];
    add({
      kind: "IAM role",
      group: "Identity",
      id: role.name,
      name: role.name,
      region: GLOBAL,
      exposure: null,
      facts: [trusts.length ? `Trusts ${trusts.join(", ")}` : "", role.admin ? "Administrator" : ""],
      link: dash.role(role.name),
    });
  }
  for (const b of inv.buckets ?? []) {
    // A bucket whose settings couldn't be read, or an account block that couldn't, says nothing about who reads it.
    const readable = b.block !== undefined && b.policyPublic !== undefined && b.aclPublic !== undefined && inv.s3Block !== undefined;
    const through = readable ? publicThrough(b, inv.s3Block ?? null) : [];
    const blocked = (["blockPublicAcls", "ignorePublicAcls", "blockPublicPolicy", "restrictPublicBuckets"] as const).every(
      (k) => b.block?.[k] || inv.s3Block?.[k],
    );
    add({
      kind: "S3 bucket",
      group: "Storage",
      id: b.name,
      name: b.name,
      // Findings on a bucket carry its region.
      region: b.region,
      exposure: through.length ? `Public through ${through.join(" and ")}` : null,
      facts: [
        readable && blocked ? "Blocks public access" : "",
        b.policy?.otherAccounts.length ? `Its policy names ${plural(b.policy.otherAccounts.length, "other account")}` : "",
      ],
      link: dash.bucket(b.name),
    });
  }
  for (const x of inv.distributions ?? [])
    add({
      kind: "CloudFront distribution",
      group: "Edge",
      id: x.id,
      // The name DNS records point at; the hostnames it answers for are facts.
      name: x.domainName,
      region: GLOBAL,
      exposure: x.enabled ? (x.viewerPolicies.includes("allow-all") ? "Serves HTTP and HTTPS" : "Serves HTTPS") : null,
      facts: [x.enabled ? "" : "Disabled", ...x.aliases.slice(0, 2), ...x.origins.slice(0, 2).map((o) => `From ${o.domain}`), x.waf ? "Web ACL" : ""],
      link: dash.distribution(x.id),
    });

  for (const r of inv.regions) {
    const zone = r.name;
    const before = rows.length;
    const groupsOf = (ids: string[]) => (r.securityGroups ?? []).filter((g) => ids.includes(g.id));
    // Groups as something in these subnets sees them: their network ACLs and routes narrow what the rules let in.
    const seen = (subnets: (string | null | undefined)[] | undefined, ids: string[]) => groupsThrough(r, subnets, groupsOf(ids));
    for (const i of r.instances ?? []) {
      const nics = (r.interfaces ?? []).filter((n) => n.kind === "instance" && n.owner === i.id);
      const addresses = [...new Set([i.publicIp, ...nics.map((n) => n.publicIp)].flatMap((ip) => ip ?? []))];
      const closed = addresses.length ? closedTo(r, [i.subnetId, ...nics.map((n) => n.subnetId)]) : null;
      const role = roleOfProfile(inv, i.profile);
      add({
        kind: "EC2 instance",
        group: "Compute",
        id: i.id,
        name: i.name ?? i.id,
        region: zone,
        exposure: addresses.length ? `Public address ${addresses.join(", ")}${closed ? `, but ${closed}` : ""}` : null,
        // Who its security groups let in, on any port, through its subnet, for known addresses.
        ...rangesField([
          ...admitsOn(seen([i.subnetId], i.securityGroups), "any"),
          ...nics.flatMap((n) => admitsOn(seen([n.subnetId], n.securityGroups), "any")),
        ]),
        facts: [
          i.running ? "" : "Stopped",
          role ? `Runs as ${role.name}` : i.profile ? `Instance profile ${i.profile}` : "",
          i.imdsV2 === false ? "Metadata without a token" : "",
          i.cluster ? `Node of EKS cluster ${i.cluster}` : "",
        ],
        link: dash.instance(zone, i.id),
        ...identityOf(role?.name),
        guardedBy: [...new Set([...i.securityGroups, ...nics.flatMap((n) => n.securityGroups)])],
      });
    }
    for (const lb of r.loadBalancers ?? []) {
      const ports = (lb.listeners ?? []).map((l) => `${l.protocol} ${l.port ?? ""}`.trim());
      add({
        kind: LOAD_BALANCER_KIND[lb.type] ?? "Load balancer",
        group: "Networking",
        // Findings name a load balancer by its name; AWS gives it no shorter ID.
        id: lb.name,
        name: lb.name,
        region: zone,
        exposure: lb.internetFacing
          ? `Internet-facing at ${lb.dnsName}${lbReachable(r, lb) ? "" : ", but its subnets' network ACLs or routes let the internet reach none of its listeners"}`
          : null,
        // A network load balancer without groups of its own names no ranges: its targets' groups decide.
        ...rangesField(admitsOn(seen(lb.subnets, lb.securityGroups), "any")),
        facts: [
          lb.listeners
            ? ports.length
              ? `Listens on ${ports.slice(0, 4).join(", ")}${ports.length > 4 ? ` and ${ports.length - 4} more` : ""}`
              : "No listeners"
            : "",
        ],
        link: dash.loadBalancers(zone),
      });
    }
    for (const db of r.databases ?? []) {
      const address = addressOfDatabase(r, db);
      add({
        kind: "RDS instance",
        group: "Databases",
        id: db.id,
        name: db.id,
        region: zone,
        exposure: db.public ? (address ? `Public address ${address}` : "Public endpoint") : null,
        // Who its security groups let in on its port through its subnets, as ADB-001 judges it.
        ...rangesField(admitsOn(seen(db.subnets, db.securityGroups), db.port != null ? [db.port] : "any")),
        facts: [db.engine, db.cluster ? `In cluster ${db.cluster}` : "", db.replica ? "Read replica" : "", db.encrypted ? "" : "Not encrypted"],
        link: dash.database(zone, db.id),
      });
    }
    for (const c of r.caches ?? [])
      add({
        kind: "ElastiCache cluster",
        group: "Databases",
        id: c.id,
        name: c.id,
        region: zone,
        exposure: null,
        facts: [c.engine, c.transit ? "" : "No TLS", c.atRest ? "" : "Not encrypted at rest"],
        link: dash.console(zone, "elasticache", `/${c.engine === "memcached" ? "memcached" : "redis"}-cluster-details/${c.id}`),
      });
    for (const w of r.warehouses ?? [])
      add({
        kind: "Redshift cluster",
        group: "Databases",
        id: w.id,
        name: w.id,
        region: zone,
        exposure: w.public ? "Public endpoint" : null,
        ...rangesField(admitsOn(groupsOf(w.securityGroups ?? []), w.port != null ? [w.port] : "any")),
        facts: [w.encrypted ? "" : "Not encrypted"],
        link: dash.console(zone, "redshiftv2", `cluster-details?cluster=${encodeURIComponent(w.id)}`),
      });
    for (const s of r.searchDomains ?? [])
      add({
        kind: "OpenSearch domain",
        group: "Databases",
        id: s.name,
        name: s.name,
        region: zone,
        // Outside a VPC its access policy decides who gets in: one open to anyone lets every address in.
        exposure: s.vpc ? null : s.openPolicy ? "Public endpoint open to anyone" : "Public endpoint",
        ...rangesField(s.vpc ? [] : s.openPolicy ? ["0.0.0.0/0", "::/0"] : (s.policyRanges ?? [])),
        facts: [
          s.vpc ? "In a VPC" : s.openPolicy ? "" : "Its access policy limits who gets in",
          s.fineGrained ? "Fine-grained access control" : "",
          s.encryptedAtRest ? "" : "Not encrypted at rest",
        ],
        link: dash.console(zone, "aos", `opensearch/domains/${encodeURIComponent(s.name)}`),
      });
    for (const t of r.tables ?? [])
      add({
        kind: "DynamoDB table",
        group: "Databases",
        id: t.name,
        name: t.name,
        region: zone,
        exposure: null,
        facts: [t.pitr === false ? "No point-in-time recovery" : t.pitr ? "Point-in-time recovery" : ""],
        link: dash.console(zone, "dynamodbv2", `table?name=${encodeURIComponent(t.name)}`),
      });
    for (const f of r.functions ?? [])
      add({
        kind: "Lambda function",
        group: "Compute",
        id: f.name,
        name: f.name,
        region: zone,
        exposure: f.urls?.some((u) => u.authType === "NONE") ? "Anyone can call its function URL" : f.publicPolicy ? "Anyone can invoke it" : null,
        facts: [f.runtime ?? "", f.role ? `Runs as ${f.role}` : ""],
        link: dash.lambda(zone, f.name),
        ...identityOf(f.role),
      });
    for (const s of r.services ?? []) {
      const front = frontOf(r, s);
      const taskRole = r.taskDefinitions?.find((t) => t.name === s.taskDefinition)?.taskRole;
      add({
        kind: "ECS service",
        group: "Compute",
        // Two clusters can each run a service of one name.
        id: `${s.cluster}/${s.name}`,
        name: s.name,
        region: zone,
        // Its own addresses only: what reaches it through a load balancer is the load balancer's to say.
        exposure: s.publicIp ? `Public address on each task${closedTo(r, s.subnets ?? []) ? `, but ${closedTo(r, s.subnets ?? [])}` : ""}` : null,
        ...rangesField(admitsOn(seen(s.subnets, s.securityGroups), "any")),
        facts: [
          `Cluster ${s.cluster}`,
          s.running != null ? `${s.running} running` : "",
          front.length ? `Behind load balancer${front.length === 1 ? "" : "s"} ${front.map((lb) => lb.name).join(", ")}` : "",
          taskRole ? `Tasks run as ${taskRole}` : "",
        ],
        link: serviceLink(zone, s),
        ...identityOf(taskRole),
        guardedBy: s.securityGroups,
      });
    }
    for (const k of r.kubernetes ?? []) {
      const cidrs = k.publicEndpoint ? (k.publicAccessCidrs ?? (k.openToAll ? ["0.0.0.0/0"] : [])) : [];
      add({
        kind: "EKS cluster",
        group: "Compute",
        id: k.name,
        name: k.name,
        region: zone,
        exposure: k.publicEndpoint ? (k.openToAll ? "Public endpoint open to anyone" : `Public endpoint, ${plural(cidrs.length, "allowed range")}`) : null,
        ...rangesField(cidrs),
        facts: [
          k.version ? `Kubernetes ${k.version}` : "",
          k.versionStatus === "EXTENDED_SUPPORT" ? "Extended support" : k.versionStatus === "UNSUPPORTED" ? "Unsupported version" : "",
          k.inside?.workloads.length ? `${plural(k.inside.workloads.length, "workload")} read` : "",
        ],
        link: dash.console(zone, "eks", `/clusters/${encodeURIComponent(k.name)}`),
      });
    }
    // API Gateway's custom domains, by the name they answer for; DNS points at the CloudFront distribution AWS runs for
    // an edge-optimised one, or the regional name. A scan from before they were read has the distributions' names alone.
    const apiConsole = (hash: string) => dash.console(zone, "apigateway", hash);
    if (r.apiCustomDomains)
      for (const dom of r.apiCustomDomains) {
        const apis = (dom.mappings ?? []).map((m) => r.apis?.find((a) => a.id === m.api)?.name ?? m.api);
        add({
          kind: "API Gateway custom domain",
          group: "Edge",
          id: dom.name,
          name: dom.name,
          region: zone,
          exposure: dom.endpoint === "PRIVATE" ? null : dom.target ? `Internet-facing at ${dom.target}` : "Serves HTTPS",
          facts: [
            dom.endpoint === "EDGE" ? "Edge-optimised: a CloudFront distribution AWS runs" : dom.endpoint === "PRIVATE" ? "Private" : "Regional",
            dom.tls ? `Security policy ${dom.tls}` : "",
            dom.mtls ? "Asks callers for a client certificate" : "",
            apis.length ? `Serves ${apis.slice(0, 3).join(", ")}${apis.length > 3 ? ` and ${apis.length - 3} other APIs` : ""}` : "No API mapped",
          ],
          link: apiConsole(`/domain-names/${encodeURIComponent(dom.name)}`),
        });
      }
    else
      for (const name of r.apiDomains ?? [])
        add({
          kind: "API Gateway custom domain",
          group: "Edge",
          id: name,
          name,
          region: zone,
          exposure: "Serves HTTPS",
          facts: ["Edge-optimised: a CloudFront distribution AWS runs"],
          link: `https://${zone}.console.aws.amazon.com/apigateway/main/publish/domain?region=${zone}`,
        });
    for (const api of r.apis ?? []) {
      const host = `${api.id}.execute-api.${zone}.amazonaws.com`;
      const open = openRoutes(api);
      const mapped = (r.apiCustomDomains ?? []).filter((x) => x.mappings?.some((m) => m.api === api.id)).map((x) => x.name);
      const targets = [...new Set((api.routes ?? []).flatMap((x) => (x.target && x.target.kind !== "mock" ? [apiTargetWords(x.target)] : [])))];
      add({
        kind: API_KIND[api.kind],
        group: "Edge",
        id: api.id,
        name: api.name,
        region: zone,
        // Its own endpoint, while it answers anyone; one reached only through a custom domain is that domain's to say.
        exposure: api.endpoint !== "PRIVATE" && api.executeApi && api.stages?.length !== 0 ? `Internet-facing at ${host}` : null,
        ...rangesField(api.endpoint === "PRIVATE" || !api.executeApi ? [] : api.policy && !api.policy.anyone ? (api.policy.ranges ?? []) : ["0.0.0.0/0"]),
        facts: [
          api.endpoint === "PRIVATE" ? "Private: only through VPC endpoints" : api.endpoint === "EDGE" ? "Edge-optimised" : "",
          api.executeApi ? "" : "Default endpoint off",
          mapped.length ? `At ${mapped.slice(0, 2).join(", ")}` : "",
          api.routes
            ? open.length
              ? `${plural(open.length, "route")} anyone can call`
              : `${plural(api.routes.length, "route")}, all authorized`
            : "Routes not read: over 200 APIs in the region",
          targets.length ? `To ${targets.slice(0, 2).join(", ")}${targets.length > 2 ? ` and ${targets.length - 2} more` : ""}` : "",
          api.policy ? (api.policy.anyone ? "Resource policy lets anyone call it" : "Resource policy limits who calls it") : "",
          api.kind === "REST" && api.stages?.some((x) => x.webAcl) ? "Web ACL" : "",
        ],
        link: apiConsole(api.kind === "REST" ? `/apis/${api.id}/resources` : `/apis/${api.id}/routes`),
      });
    }
    // Networks last: every enabled region has a default VPC and its default security group, and in a region that holds
    // nothing else they would only make the region look in use. Any other VPC or group is listed wherever it is.
    const busy = rows.length > before;
    for (const g of r.securityGroups ?? []) {
      const attached = usedBy(r, g.id);
      if (!busy && g.name === "default" && !attached.length) continue;
      // A public address its subnet keeps the internet out of isn't a way in.
      const reachable = attached.filter((n) => n.publicIp && groupThrough(r, [n.subnetId], g).group.open.length).length;
      const open = [...new Set(g.open.map((x) => (x.protocol === "-1" ? "all traffic" : `${x.protocol} ${x.from === x.to ? x.from : `${x.from}-${x.to}`}`)))];
      add({
        kind: "Security group",
        group: "Networking",
        id: g.id,
        name: g.name,
        region: zone,
        ...rangesField(admitsOn([g], "any")),
        exposure:
          open.length && reachable ? `Open to anyone on ${open.slice(0, 4).join(", ")}, on ${plural(reachable, "public address", "public addresses")}` : null,
        facts: [
          r.interfaces ? (attached.length ? `Attached to ${plural(attached.length, "network interface")}` : "Not attached") : "",
          open.length && !reachable ? `Open to anyone on ${open.slice(0, 3).join(", ")}` : "",
        ],
        link: dash.securityGroup(zone, g.id),
      });
    }
    for (const v of r.vpcs ?? []) {
      if (!busy && v.isDefault) continue;
      add({
        kind: "VPC",
        group: "Networking",
        id: v.id,
        name: v.id,
        region: zone,
        exposure: null,
        facts: [v.isDefault ? "Default VPC" : "", v.flowLogs === false ? "No flow logs" : v.flowLogs ? "Flow logs" : ""],
        link: dash.vpc(zone, v.id),
      });
    }
  }

  const count = new Map<string, number>();
  for (const row of rows) if (row.region !== GLOBAL) count.set(row.region, (count.get(row.region) ?? 0) + 1);
  return {
    rows,
    regions: [...count]
      .map(([name, resources]) => ({ name, label: null, resources }))
      .sort((a, b) => b.resources - a.resources || a.name.localeCompare(b.name)),
    emptyRegions: inv.regions.filter((r) => !count.has(r.name)).length,
    skippedRegions: inv.skippedRegions,
  };
}

/**
 * The endpoints this account has that a DNS record can name: CloudFront domain names (its own distributions, and the
 * ones AWS runs for its API Gateway custom domains), load balancer DNS names and S3 buckets. Null when any of them
 * couldn't be read, so a missing one is never mistaken for a deleted one.
 */
export function ownEndpoints(inv: AwsInventory): NonNullable<ProviderLinks["awsEndpoints"]> | null {
  if (!inv.distributions || !inv.buckets || inv.regions.some((r) => !r.loadBalancers || !r.apiDomains)) return null;
  return [
    ...inv.distributions.map((x) => ({ kind: "cloudfront" as const, name: x.domainName })),
    ...inv.regions.flatMap((r) => r.apiDomains!.map((name) => ({ kind: "cloudfront" as const, name }))),
    ...inv.regions.flatMap((r) => r.loadBalancers!.map((lb) => ({ kind: "elb" as const, name: lb.dnsName }))),
    ...inv.buckets.map((b) => ({ kind: "s3" as const, name: b.name })),
  ];
}

/** Every public IPv4 address the account holds: Elastic IPs, attached or not, and the addresses of its network interfaces. Null when a region couldn't be read. */
export function ownAddresses(inv: AwsInventory): string[] | null {
  if (inv.regions.some((r) => !r.interfaces || !r.addresses)) return null;
  return [...new Set(inv.regions.flatMap((r) => [...r.addresses!, ...r.interfaces!.flatMap((i) => i.publicIp ?? [])]))];
}

/** Who a set of security groups lets reach ports 80 and 443, or null when Keelson can't tell (see AwsOrigin). */
export function webAccess(groups: AwsSecurityGroup[]): Pick<AwsOrigin, "web" | "groups" | "others" | "cloudflare"> | null {
  const named = (gs: AwsSecurityGroup[]) => gs.map((g) => ({ id: g.id, name: g.name }));
  // Who else the groups let in on the web ports, for known addresses to name.
  const ranges = originRanges(admitsOn(groups, [80, 443]));
  const open = groups.filter(opensWeb);
  if (open.length) return { web: "open", groups: named(open), ...ranges };
  if (!groups.length || groups.some((g) => !g.webFrom || g.webFrom.prefixLists.length)) return null;
  if (groups.some((g) => g.webFrom!.other)) return { web: "other", groups: named(groups), ...ranges };
  // No rule for the web ports at all: Cloudflare can't reach it there either, so it's served some other way.
  if (groups.some((g) => g.webFrom!.cloudflare)) return { web: "cloudflare", groups: named(groups), ...ranges };
  return null;
}

/**
 * Who can reach the account's web origins: its load balancers by DNS name, and every network interface with a public
 * address. Null when a region's security groups, load balancers or interfaces couldn't be read.
 */
export function ownOrigins(inv: AwsInventory): AwsOrigin[] | null {
  if (inv.regions.some((r) => !r.securityGroups || !r.loadBalancers || !r.interfaces)) return null;
  const out: AwsOrigin[] = [];
  for (const r of inv.regions) {
    const groupsOf = (ids: string[]) => r.securityGroups!.filter((g) => ids.includes(g.id));
    // A load balancer without groups of its own (a network load balancer) is judged through its targets' addresses.
    for (const lb of r.loadBalancers!) {
      const access = lb.securityGroups.length ? webAccess(groupsThrough(r, lb.subnets, groupsOf(lb.securityGroups))) : null;
      if (access) out.push({ kind: "elb", name: lb.dnsName, region: r.name, resource: `load balancer ${lb.name}`, ...access });
    }
    for (const i of r.interfaces!) {
      const access = i.publicIp ? webAccess(groupsThrough(r, [i.subnetId], groupsOf(i.securityGroups))) : null;
      if (!access) continue;
      const inst = i.kind === "instance" ? r.instances?.find((x) => x.id === i.owner) : undefined;
      const resource = inst ? `instance ${inst.name ? `${inst.name} (${inst.id})` : inst.id}` : `${i.kind} ${i.id}`;
      out.push({ kind: "ip", name: i.publicIp!, region: r.name, resource, ...access });
    }
  }
  return out;
}

/** What an interface or instance is, as AWS's checks name it. */
export function resourceOf(r: AwsRegion, kind: string, owner: string | null, id: string): string {
  const inst = kind === "instance" ? r.instances?.find((x) => x.id === owner) : undefined;
  if (inst) return `instance ${inst.name ? `${inst.name} (${inst.id})` : inst.id}`;
  // "ELB app/web-alb/0001" names the load balancer an interface belongs to.
  const lb = kind === "load balancer" ? (/^ELB (?:app|net|gwy)\/([^/]+)\//.exec(owner ?? "")?.[1] ?? /^ELB (\S+)$/.exec(owner ?? "")?.[1]) : undefined;
  return lb ? `load balancer ${lb}` : `${kind} ${id}`;
}

/**
 * Every load balancer with its listeners and where each route sends requests, down to the targets and whether each
 * can be reached without the load balancer. Null when a region's load balancers couldn't be read.
 */
export function loadBalancerLinks(inv: AwsInventory): AwsLoadBalancerLink[] | null {
  if (inv.regions.some((r) => !r.loadBalancers)) return null;
  const account = inv.accountName ?? inv.accountId;
  const fronted = new Set((inv.distributions ?? []).filter((x) => x.waf).flatMap((x) => x.origins.map((o) => o.domain.replace(/^dualstack\./, ""))));
  return inv.regions.flatMap((r) => {
    const groupsOf = (ids: string[]) => (r.securityGroups ?? []).filter((g) => ids.includes(g.id));
    // Whether a target's own address lets anyone in on the port, through its subnet's network ACL and routes.
    const openOn = (ids: string[], port: number | null, subnet: string | null | undefined): boolean | null =>
      !r.securityGroups || port == null ? null : groupsThrough(r, [subnet], groupsOf(ids)).some((g) => opens(g, port));
    const protectedArns = r.webAcls ? new Set(r.webAcls.flatMap((a) => a.loadBalancers)) : null;
    const target = (kind: string, id: string, port: number | null, health: string | null, group: string): AwsTargetLink => {
      if (kind === "instance") {
        const inst = r.instances?.find((i) => i.id === id);
        return {
          kind,
          id,
          name: inst?.name ?? null,
          group,
          port,
          health,
          publicIp: inst?.publicIp ?? null,
          openOnPort: inst ? openOn(inst.securityGroups, port, inst.subnetId) : null,
        };
      }
      if (kind === "ip") {
        const eni = r.interfaces?.find((i) => i.privateIp === id);
        const owner = eni ? resourceOf(r, eni.kind, eni.owner, eni.id) : null;
        return {
          kind,
          id,
          name: owner,
          group,
          port,
          health,
          publicIp: eni?.publicIp ?? null,
          openOnPort: eni ? openOn(eni.securityGroups, port, eni.subnetId) : null,
        };
      }
      // A Lambda function or another load balancer, named by the end of its ARN.
      const name = kind === "lambda" ? (id.split(":").pop() ?? id) : (id.split("/")[2] ?? id);
      return { kind, id: name, name: null, group, port, health, publicIp: null, openOnPort: null };
    };
    return r.loadBalancers!.map((lb): AwsLoadBalancerLink => {
      const lbGroups = groupsThrough(r, lb.subnets, groupsOf(lb.securityGroups));
      const access = lb.securityGroups.length && r.securityGroups ? webAccess(lbGroups) : null;
      const targetsOf = (groupArns: string[], instancePort: number | null | undefined): AwsTargetLink[] | null => {
        if (groupArns.includes("classic")) return (lb.instances ?? []).map((id) => target("instance", id, instancePort ?? null, null, ""));
        const out: AwsTargetLink[] = [];
        for (const arn of groupArns) {
          const g = r.targetGroups?.find((x) => x.arn === arn);
          if (!g?.targets) return null;
          for (const t of g.targets) out.push(target(g.type, t.id, t.port ?? g.port, t.health, g.name));
        }
        return out;
      };
      return {
        name: lb.name,
        dnsName: lb.dnsName,
        account,
        region: r.name,
        type: lb.type,
        internetFacing: lb.internetFacing,
        web: access?.web ?? null,
        ...rangesField(r.securityGroups ? admitsOn(lbGroups, "any") : []),
        waf:
          lb.type !== "application"
            ? null
            : fronted.has(lb.dnsName) || (lb.arn && protectedArns?.has(lb.arn))
              ? true
              : protectedArns && inv.distributions
                ? false
                : null,
        listeners: (lb.listeners ?? []).map((l) => ({
          port: l.port,
          protocol: l.protocol,
          ...blockedOf(listenerReach(r, lb, l.port, l.protocol).reaches),
          routes: l.rules
            ? l.rules.map((rule) => ({
                rule: rule.priority,
                hosts: rule.hosts,
                paths: rule.paths,
                conditions: rule.conditions,
                action: rule.action,
                authenticates: rule.authenticates,
                detail: rule.detail,
                targets: rule.action === "forward" ? targetsOf(rule.targetGroups, l.instancePort) : [],
              }))
            : null,
        })),
      };
    });
  });
}

/** Every public address the account holds, with what its security groups let anyone reach. Null when a region's interfaces couldn't be read. */
export function exposureLinks(inv: AwsInventory): AwsExposureLink[] | null {
  if (inv.regions.some((r) => !r.interfaces)) return null;
  const account = inv.accountName ?? inv.accountId;
  return inv.regions.flatMap((r) =>
    r.interfaces!.flatMap((i): AwsExposureLink[] => {
      if (!i.publicIp) return [];
      // Its groups as its subnet sees them: a rule the network ACL or routes keep the internet from isn't a way in.
      const groups = groupsThrough(r, [i.subnetId], r.securityGroups?.filter((g) => i.securityGroups.includes(g.id)) ?? []);
      const open = r.securityGroups
        ? groups.flatMap((g) => g.open.map((rule) => ({ protocol: rule.protocol, from: rule.from, to: rule.to, groups: [g.name || g.id] })))
        : null;
      // The same rule in two groups is one way in.
      const merged = open?.reduce<NonNullable<AwsExposureLink["open"]>>((acc, o) => {
        const same = acc.find((a) => a.protocol === o.protocol && a.from === o.from && a.to === o.to);
        if (same) same.groups.push(...o.groups.filter((g) => !same.groups.includes(g)));
        else acc.push(o);
        return acc;
      }, []);
      // Who else its groups let in, on any port, for known addresses.
      const ranges = rangesField(admitsOn(groups, "any"));
      return [{ ip: i.publicIp, account, region: r.name, resource: resourceOf(r, i.kind, i.owner, i.id), open: merged ?? null, ...ranges }];
    }),
  );
}

/**
 * The account's workloads that run container images: its ECS services and the workloads of the EKS clusters Keelson
 * could read inside, each with its containers' images and how the internet reaches it (an internet-facing load
 * balancer in front of it, or a public address with a port its security groups open to anyone). Null when a region's
 * ECS services couldn't be read.
 */
export function workloadLinks(inv: AwsInventory): WorkloadLink[] | null {
  if (inv.regions.some((r) => r.services === null || r.taskDefinitions === null)) return null;
  const account = inv.accountName ?? inv.accountId;
  return [...ecsWorkloads(inv, account), ...eksWorkloads(inv, account)];
}

/** The workloads of every EKS cluster Keelson could read inside, with how the internet reaches each (kubeExposure). */
function eksWorkloads(inv: AwsInventory, account: string): WorkloadLink[] {
  return inv.regions.flatMap((r) =>
    (r.kubernetes ?? []).flatMap((k) => {
      if (!k.inside) return [];
      const exposure = kubeExposure(r, k.inside);
      return k.inside.workloads.map((w): WorkloadLink => {
        const e = exposure.get(workloadKey(w));
        return {
          provider: "aws",
          kind: `EKS ${w.kind}`,
          name: `${w.namespace}/${w.name}`,
          group: k.name,
          account,
          region: r.name,
          link: `https://${r.name}.console.aws.amazon.com/eks/home?region=${r.name}#/clusters/${encodeURIComponent(k.name)}`,
          containers: w.containers,
          running: w.running,
          internet: e?.internet ?? null,
          via: e?.via ?? [],
          loadBalancers: e?.loadBalancers ?? [],
        };
      });
    }),
  );
}

function ecsWorkloads(inv: AwsInventory, account: string): WorkloadLink[] {
  return inv.regions.flatMap((r) =>
    (r.services ?? []).map((s): WorkloadLink => {
      const front = frontOf(r, s);
      const via = front.filter((lb) => lbReachable(r, lb)).map((lb) => `load balancer ${lb.name}`);
      if (s.publicIp) {
        const open = groupsThrough(
          r,
          s.subnets,
          (r.securityGroups ?? []).filter((g) => s.securityGroups.includes(g.id)),
        ).filter((g) => g.open.length);
        for (const g of open) via.push(`a public address, with ${ruleText(g.open[0])} in ${g.name || g.id}`);
      }
      const unknown =
        // Tasks on their instance's network are as exposed as the instance, which the service doesn't name.
        s.publicIp === null ||
        (s.publicIp && (!r.securityGroups || !s.securityGroups.length)) ||
        (!r.loadBalancers && s.targetGroups.length + s.classicLoadBalancers.length > 0);
      return {
        provider: "aws",
        kind: "ECS service",
        name: s.name,
        group: s.cluster,
        account,
        region: r.name,
        link: serviceLink(r.name, s),
        containers: r.taskDefinitions?.find((t) => t.name === s.taskDefinition)?.containers ?? [],
        running: s.running,
        internet: via.length ? true : unknown ? null : false,
        via,
        loadBalancers: front.map((lb) => lb.dnsName),
        // By name: a target group's ARN carries the account's ID.
        targetGroups: s.targetGroups.map((arn) => r.targetGroups?.find((g) => g.arn === arn)?.name ?? arn.split("/")[1] ?? "").filter(Boolean),
      };
    }),
  );
}

/** Every image the account's ECR repositories list, in the shape image scanning picks from. */
export function registryImages(inv: AwsInventory): RegistryImage[] {
  return inv.regions.flatMap((r) =>
    (r.repositories ?? []).flatMap((repo) =>
      (repo.images ?? []).map((i) => ({
        registry: `${inv.accountId}.dkr.ecr.${r.name}.amazonaws.com`,
        repository: repo.name,
        region: r.name,
        digest: i.digest,
        tags: i.tags,
        pushedAt: i.pushedAt,
        pulledAt: i.pulledAt,
        public: repo.publicPolicy,
        ...(i.platforms ? { platforms: i.platforms } : {}),
        ...(i.provenance ? { provenance: i.provenance } : {}),
      })),
    ),
  );
}

/**
 * What other accounts in the same entity need. A region that refused the scan makes the endpoint and address lists
 * incomplete, so they aren't shared; the account's own ID always is.
 */
export function awsLinks(inv: AwsInventory): ProviderLinks {
  const complete = !inv.skippedRegions.length;
  const endpoints = complete ? ownEndpoints(inv) : null;
  const addresses = complete ? ownAddresses(inv) : null;
  const origins = complete ? ownOrigins(inv) : null;
  const dns = route53Dns(inv);
  const loadBalancers = complete ? loadBalancerLinks(inv) : null;
  const exposure = complete ? exposureLinks(inv) : null;
  const workloads = complete ? workloadLinks(inv) : null;
  const apis = complete ? apiLinks(inv) : null;
  return {
    awsAccounts: [inv.accountId],
    awsReleased: inv.released,
    ...(endpoints ? { awsEndpoints: endpoints } : {}),
    ...(addresses ? { awsAddresses: addresses } : {}),
    ...(origins ? { awsOrigins: origins } : {}),
    ...(loadBalancers ? { awsLoadBalancers: loadBalancers } : {}),
    ...(exposure ? { awsExposure: exposure } : {}),
    ...(workloads ? { awsWorkloads: workloads } : {}),
    ...(apis ? { awsApis: apis } : {}),
    ...(inv.hosts ? { awsHostVulns: hostVulnLinks(inv) } : {}),
    ...(dns ? { route53Zones: hostedDomains(inv), route53Dns: dns } : {}),
    // What the organization's policies take away in each member account, from the account that can read them; an empty
    // list from every other account, so a merged list is complete. Left out when the organization couldn't be read.
    ...(inv.organization !== undefined ? { awsOrgPolicies: inv.organization?.policies ?? [] } : {}),
  };
}

/** Every API in the regions whose APIs and custom domains were read, with where its routes lead; null when none were. */
export function apiLinks(inv: AwsInventory): NonNullable<ProviderLinks["awsApis"]> | null {
  const read = inv.regions.filter((r) => r.apis && r.apiCustomDomains);
  if (!read.length) return null;
  const account = inv.accountName ?? inv.accountId;
  return read.flatMap((r) =>
    r.apis!.map((api) => {
      const open = new Set(openRoutes(api).map((x) => x.route));
      const targets = new Map<string, NonNullable<ProviderLinks["awsApis"]>[number]["targets"][number]>();
      for (const route of api.routes ?? []) {
        const t = route.target;
        if (!t || t.elsewhere || (t.kind !== "lambda" && t.kind !== "loadBalancer" && t.kind !== "http")) continue;
        const key = `${t.kind}:${t.id}`;
        const had = targets.get(key) ?? { kind: t.kind, id: t.id, routes: [] };
        if (had.routes.length < 24) had.routes.push({ route: route.route, open: open.has(route.route) });
        targets.set(key, had);
      }
      return {
        id: api.id,
        name: api.name,
        kind: API_KIND[api.kind],
        account,
        region: r.name,
        endpoint: api.endpoint !== "PRIVATE" && api.executeApi ? `${api.id}.execute-api.${r.name}.amazonaws.com` : null,
        domains: r.apiCustomDomains!.flatMap((d) => (d.mappings ?? []).filter((m) => m.api === api.id).map((m) => ({ name: d.name, path: m.path }))),
        targets: [...targets.values()].slice(0, 50),
        routesRead: api.routes != null,
      };
    }),
  );
}

/** Host records in public hosted zones, an alias as type ALIAS with its target; null unless every public zone's records were read. */
function route53Dns(inv: AwsInventory): NonNullable<ProviderLinks["route53Dns"]> | null {
  const zones = (inv.hostedZones ?? []).filter((z) => !z.private);
  if (!inv.hostedZones || zones.some((z) => !z.records)) return null;
  return zones.flatMap((z) =>
    z.records!.flatMap((r) => r.targets.map((target) => ({ host: r.name, zone: z.name, type: r.alias ? "ALIAS" : r.type, target, proxied: false }))),
  );
}

/** Public hosted zones: their names count as the entity's own email domains. */
export const hostedDomains = (inv: AwsInventory): string[] => (inv.hostedZones ?? []).filter((z) => !z.private).map((z) => z.name);
