// The projectors of the network tables: DNS zones and host records with the
// platform each record points at, the public addresses, origins and endpoints the clouds
// publish for the checks that span platforms, load balancers down to their targets, API
// gateways with their custom domains and routes, and what Sonar sees of the entity from
// the internet. Rows are the lists the scans published
// (ProviderLinks) and the Attack surface page's view (surface() in src/server/scope.ts); a
// list a scan left out because it couldn't read all of it gives no rows and `unknown` in
// table_status. src/data/project/index.ts puts every module's set together.

import { alibabaEndpointOf, awsEndpointOf, gcpEndpointOf, pointsAtGithubPages, pointsAtGitlabPages, pointsAtVercel } from "../../core/links.ts";
import type {
  AwsApiLink,
  AwsExposureLink,
  AwsLoadBalancerLink,
  AwsOrigin,
  DnsHostRecord,
  LinkKey,
  SurfaceHostRoute,
  SurfaceListener,
} from "../../shared/api.ts";
import type { ProviderId } from "../../shared/providers.ts";
import { displayName } from "../../shared/scope.ts";
import { parseCidr } from "../../shared/cidr.ts";
import { joinOwn } from "../../store/own-addresses.ts";
import type { Account } from "../../store/repo.ts";
import {
  absent,
  appliesTo,
  canonicalIp,
  host,
  isoTime,
  Keyed,
  KeyMaker,
  missing,
  out,
  plural,
  present,
  projector,
  refusedCause,
  tableDef,
  type Status,
} from "./inventory.ts";
import { resourceKeyFinder } from "./keys.ts";
import { byAccount } from "./entity.ts";
import { NOT_SCANNED } from "./core.ts";
import type { EntityInput, EntityProjector, ProjectorSet, TableOutput } from "./types.ts";

// ── DNS ─────────────────────────────────────────────────────────────────────────────

type DnsService = "cloudflare" | "route53" | "alidns" | "clouddns";

/** Where each platform that serves DNS publishes its zones and host records. */
export const DNS_LISTS: Readonly<
  Record<
    "cloudflare" | "aws" | "alibaba" | "gcp",
    {
      zones: "cloudflareZones" | "route53Zones" | "alidnsZones" | "gcpDnsZones";
      records: "cloudflareDns" | "route53Dns" | "alidnsDns" | "gcpDns";
      service: DnsService;
    }
  >
> = {
  cloudflare: { zones: "cloudflareZones", records: "cloudflareDns", service: "cloudflare" },
  aws: { zones: "route53Zones", records: "route53Dns", service: "route53" },
  alibaba: { zones: "alidnsZones", records: "alidnsDns", service: "alidns" },
  gcp: { zones: "gcpDnsZones", records: "gcpDns", service: "clouddns" },
};

const HOST_TYPES = new Set(["A", "AAAA", "CNAME"]);

/** S3 serves a website endpoint for the bucket named after the hostname, so a Route 53 alias to one names it by the record (endpointOf in AWS's DNS checks). */
const S3_WEBSITE = /^s3-website[.-]([a-z0-9-]+\.)?amazonaws\.com$/;

/**
 * The platform whose endpoint a record points at, with the matchers the checks that span platforms use
 * (src/core/links.ts): Vercel and the Pages hosts by CNAME or address, the clouds' endpoints by CNAME (a Route 53
 * alias is one). Null when it is none Keelson recognises.
 */
export function targetOf(type: string, hostname: string, target: string): { platform: string; kind: string; name: string | null } | null {
  if (pointsAtVercel(type, target)) return { platform: "vercel", kind: "vercel", name: null };
  if (pointsAtGithubPages(type, target)) return { platform: "github", kind: "pages", name: null };
  if (pointsAtGitlabPages(type, target)) return { platform: "gitlab", kind: "pages", name: null };
  if (type !== "CNAME") return null;
  if (S3_WEBSITE.test(target)) return { platform: "aws", kind: "s3", name: hostname };
  const aws = awsEndpointOf(target);
  if (aws) return { platform: "aws", ...aws };
  const alibaba = alibabaEndpointOf(target);
  if (alibaba) return { platform: "alibaba", ...alibaba };
  const gcs = gcpEndpointOf(hostname, target);
  return gcs ? { platform: "gcp", ...gcs } : null;
}

/** A record's type as dns_records keeps it: a Route 53 alias is a CNAME as far as where it points goes. */
const recordType = (type: string): string => {
  const t = type.toUpperCase();
  return t === "ALIAS" ? "CNAME" : t;
};

const dns = projector("network", ["dns_zones", "dns_records"], (input, snap) => {
  const lists = DNS_LISTS[input.account.provider as keyof typeof DNS_LISTS];
  const zones = new Keyed("dns_zones");
  const records = new Keyed("dns_records");
  const zoneList: string[] | undefined = snap.links?.[lists.zones];
  const recordList: DnsHostRecord[] | undefined = snap.links?.[lists.records];
  const outputs: TableOutput[] = [];
  if (!zoneList) outputs.push(missing(zones, absent(snap, zones.def)));
  else {
    for (const zone of zoneList) zones.add({ zone: host(zone), dns_service: lists.service });
    outputs.push(out(zones, present(snap, zones.def)));
  }
  if (!recordList) outputs.push(missing(records, absent(snap, records.def)));
  else {
    for (const r of recordList) {
      const type = recordType(r.type);
      if (!HOST_TYPES.has(type)) continue;
      const hostname = host(r.host);
      // An address in its canonical form, so it joins public_addresses.ip; a name lowercase.
      const target = type === "CNAME" ? host(r.target) : (canonicalIp(r.target) ?? host(r.target));
      const to = targetOf(type, hostname, target);
      records.add({
        hostname,
        zone: host(r.zone),
        record_type: type,
        target,
        proxied: r.proxied === true,
        dns_service: lists.service,
        target_platform: to?.platform ?? null,
        target_kind: to?.kind ?? null,
        target_name: to?.name ?? null,
      });
    }
    outputs.push(out(records, present(snap, records.def)));
  }
  return outputs;
});

// ── What a cloud account holds ──────────────────────────────────────────────────────

/** Where each cloud publishes what it holds. */
export const CLOUD_LISTS: Readonly<
  Record<
    "aws" | "alibaba" | "gcp",
    {
      addresses: "awsAddresses" | "alibabaAddresses" | "gcpAddresses";
      exposure: "awsExposure" | "alibabaExposure" | "gcpExposure";
      released: "awsReleased" | "alibabaReleased" | "gcpReleased";
      origins: "awsOrigins" | "alibabaOrigins" | "gcpOrigins";
      endpoints: "awsEndpoints" | "alibabaEndpoints" | "gcpEndpoints";
    }
  >
> = {
  aws: { addresses: "awsAddresses", exposure: "awsExposure", released: "awsReleased", origins: "awsOrigins", endpoints: "awsEndpoints" },
  alibaba: {
    addresses: "alibabaAddresses",
    exposure: "alibabaExposure",
    released: "alibabaReleased",
    origins: "alibabaOrigins",
    endpoints: "alibabaEndpoints",
  },
  gcp: { addresses: "gcpAddresses", exposure: "gcpExposure", released: "gcpReleased", origins: "gcpOrigins", endpoints: "gcpEndpoints" },
};

const CLOUD_TABLES = ["public_addresses", "address_open_rules", "address_ranges", "released_addresses", "origins", "origin_ranges", "endpoints"] as const;

/**
 * `own_addresses`, in the entity pass: what holds each public address, as the pages read it (joinOwn in
 * src/store/own-addresses.ts), since a runner GitHub only names is found among the entity's cloud machines. Kept for
 * every region and source a scan could read, so a refused one makes it partial, not unknown.
 */
const own: EntityProjector = {
  tables: ["own_addresses"],
  *project(input: EntityInput): Iterable<TableOutput & { accountId: string }> {
    const def = tableDef("own_addresses");
    const held = byAccount(
      joinOwn(
        input.accounts.flatMap((a) => {
          const snap = input.scans.get(a.id)?.snap;
          return snap ? [{ id: a.id, name: "", parts: snap }] : [];
        }),
      ),
    );
    for (const a of input.accounts) {
      if (!appliesTo(def, a.provider)) continue;
      const snap = input.scans.get(a.id)?.snap;
      const rows = new Keyed("own_addresses");
      if (!snap) {
        yield { accountId: a.id, ...missing(rows, NOT_SCANNED) };
        continue;
      }
      // Gitea names its runners and nothing else, so either list says the scan kept this.
      if (!snap.addressHolders && !snap.runners) {
        yield { accountId: a.id, ...missing(rows, absent(snap, def)) };
        continue;
      }
      for (const h of held.get(a.id) ?? []) {
        const range = parseCidr(h.ip);
        if (range) rows.add({ cidr: range.text, ip: canonicalIp(h.ip), location: h.region, held_by: h.what, kind: h.kind, exclusive: !h.seen });
      }
      yield { accountId: a.id, ...out(rows, present(snap, def, { regions: true })) };
    }
  },
};

const cloud = projector("network", CLOUD_TABLES, (input, snap) => {
  const lists = CLOUD_LISTS[input.account.provider as keyof typeof CLOUD_LISTS];
  const [addresses, rules, ranges, released, origins, originRanges, endpoints] = CLOUD_TABLES.map((t) => new Keyed(t));
  const links = snap.links ?? {};
  const cause = refusedCause(snap);
  const outputs: TableOutput[] = [];

  // Each address's first entry: what has it, and who its rules let in.
  const exposure: AwsExposureLink[] | undefined = links[lists.exposure];
  const held = new Map<string, AwsExposureLink>();
  for (const e of exposure ?? []) {
    const ip = canonicalIp(e.ip);
    if (ip && !held.has(ip)) held.set(ip, e);
  }

  const listed: string[] | undefined = links[lists.addresses];
  if (!listed) outputs.push(missing(addresses, absent(snap, addresses.def, cause)));
  else {
    for (const ip of [...listed.map(canonicalIp), ...held.keys()]) {
      if (!ip) continue;
      const e = held.get(ip);
      addresses.add({
        ip,
        location: e?.region ?? null,
        resource: e?.resource ?? null,
        rules_read: Array.isArray(e?.open),
        lets_in: e ? (input.book.admits(e.ranges)?.labels ?? null) : null,
      });
    }
    const unread: Status | undefined = exposure
      ? undefined
      : { state: "partial", reason: "What has each address, and whom its rules let in, couldn't be read" };
    outputs.push(out(addresses, present(snap, addresses.def) ?? unread));
  }

  if (!exposure) outputs.push(missing(rules, absent(snap, rules.def, cause)), missing(ranges, absent(snap, ranges.def, cause)));
  else {
    let unread = 0;
    for (const [ip, e] of held) {
      if (!Array.isArray(e.open)) unread++;
      (e.open ?? []).forEach((o, i) =>
        rules.add({ ip, rule_no: i, protocol: String(o.protocol), from_port: o.from ?? null, to_port: o.to ?? null, groups: o.groups ?? [] }),
      );
      for (const x of input.book.admits(e.ranges)?.ranges ?? []) ranges.add({ ip, cidr: x.range, labels: x.labels, whole: x.whole });
    }
    const rulesUnread: Status | undefined = unread
      ? { state: "partial", reason: `The rules of ${plural(unread, "address", "addresses")} couldn't be read` }
      : undefined;
    outputs.push(out(rules, present(snap, rules.def) ?? rulesUnread), out(ranges, present(snap, ranges.def)));
  }

  const gone: { ip: string; at: string }[] | undefined = links[lists.released];
  if (!gone) outputs.push(missing(released, absent(snap, released.def)));
  else {
    for (const r of gone) {
      const ip = canonicalIp(r.ip);
      const at = isoTime(r.at);
      if (ip && at) released.add({ ip, released_at: at });
    }
    outputs.push(out(released, present(snap, released.def)));
  }

  const originList: AwsOrigin[] | undefined = links[lists.origins];
  if (!originList) outputs.push(missing(origins, absent(snap, origins.def, cause)), missing(originRanges, absent(snap, originRanges.def, cause)));
  else {
    for (const o of originList) {
      // A load balancer by its DNS name, an address in its canonical form.
      const name = o.kind === "ip" ? canonicalIp(o.name) : host(o.name);
      if (!name) continue;
      const first = origins.add({
        origin_kind: o.kind,
        name,
        location: o.region,
        resource: o.resource,
        web: o.web,
        admits_cloudflare: o.cloudflare === true ? true : null,
        groups: (o.groups ?? []).map((g) => ({ id: g.id, name: g.name })),
      });
      if (first)
        for (const x of input.book.admits(o.others)?.ranges ?? [])
          originRanges.add({ origin_kind: o.kind, name, cidr: x.range, labels: x.labels, whole: x.whole });
    }
    outputs.push(out(origins, present(snap, origins.def)), out(originRanges, present(snap, originRanges.def)));
  }

  const endpointList = links[lists.endpoints] as readonly { kind: string; name: string }[] | undefined;
  if (!endpointList) outputs.push(missing(endpoints, absent(snap, endpoints.def, cause)));
  else {
    for (const e of endpointList) endpoints.add({ endpoint_kind: e.kind, name: host(e.name) });
    outputs.push(out(endpoints, present(snap, endpoints.def)));
  }
  return outputs;
});

// ── Load balancers ──────────────────────────────────────────────────────────────────

/** Where each cloud with load balancers publishes them, with their routing. */
export const LB_LISTS: Readonly<Record<"aws" | "alibaba", "awsLoadBalancers" | "alibabaLoadBalancers">> = {
  aws: "awsLoadBalancers",
  alibaba: "alibabaLoadBalancers",
};

const ROUTE_ACTIONS = new Set(["forward", "redirect", "fixed-response", "other"]);

/** Listeners whose routes, and routes whose targets, couldn't be read: rows the tables below them don't have. */
function unreadRouting(listeners: number, routes: number, routesTable: boolean): Status | undefined {
  const parts = [
    listeners ? `the routes of ${plural(listeners, "listener", "listeners")}` : "",
    !routesTable && routes ? `the targets of ${plural(routes, "route", "routes")}` : "",
  ].filter(Boolean);
  if (!parts.length) return undefined;
  const text = parts.join(" and ");
  return { state: "partial", reason: `${text[0].toUpperCase()}${text.slice(1)} couldn't be read` };
}

const LB_TABLES = ["load_balancers", "lb_listeners", "lb_routes", "lb_targets", "lb_ranges"] as const;

const loadBalancers = projector("network", LB_TABLES, (input, snap) => {
  const tables = LB_TABLES.map((t) => new Keyed(t));
  const [lbs, listeners, routes, targets, ranges] = tables;
  const list: AwsLoadBalancerLink[] | undefined = snap.links?.[LB_LISTS[input.account.provider as keyof typeof LB_LISTS]];
  if (!list) return tables.map((t) => missing(t, absent(snap, t.def, refusedCause(snap))));
  const keys = new KeyMaker();
  let routesUnread = 0;
  let targetsUnread = 0;
  for (const lb of list) {
    const lbKey = keys.key(`${lb.region}|${lb.name}`);
    const admits = input.book.admits(lb.ranges);
    lbs.add({
      lb_key: lbKey,
      name: lb.name,
      // A CLB has no DNS name and is named by its address.
      dns_name: canonicalIp(lb.dnsName) ?? host(lb.dnsName),
      location: lb.region,
      lb_type: lb.type,
      internet_facing: lb.internetFacing === true,
      web: lb.web ?? null,
      waf: lb.waf ?? null,
      lets_in: admits?.labels ?? null,
    });
    (lb.listeners ?? []).forEach((l, listenerNo) => {
      listeners.add({
        lb_key: lbKey,
        listener_no: listenerNo,
        port: l.port ?? null,
        protocol: l.protocol ?? "",
        routes_read: Array.isArray(l.routes),
        // Absent is "isn't known", never "gets through".
        blocked: typeof l.blocked === "boolean" ? l.blocked : null,
      });
      if (!Array.isArray(l.routes)) routesUnread++;
      (l.routes ?? []).forEach((r, routeNo) => {
        routes.add({
          lb_key: lbKey,
          listener_no: listenerNo,
          route_no: routeNo,
          rule: r.rule,
          hosts: r.hosts ?? [],
          paths: r.paths ?? [],
          conditions: r.conditions ?? [],
          action: ROUTE_ACTIONS.has(r.action) ? r.action : "other",
          authenticates: r.authenticates === true,
          detail: r.detail ?? null,
          targets_read: Array.isArray(r.targets),
        });
        if (!Array.isArray(r.targets)) targetsUnread++;
        (r.targets ?? []).forEach((t, targetNo) =>
          targets.add({
            lb_key: lbKey,
            listener_no: listenerNo,
            route_no: routeNo,
            target_no: targetNo,
            target_kind: t.kind,
            target_id: t.id,
            name: t.name ?? null,
            target_group: t.group ?? "",
            port: t.port ?? null,
            health: t.health ?? null,
            public_ip: canonicalIp(t.publicIp),
            open_on_port: t.openOnPort ?? null,
          }),
        );
      });
    });
    for (const x of admits?.ranges ?? []) ranges.add({ lb_key: lbKey, cidr: x.range, labels: x.labels, whole: x.whole });
  }
  return [
    out(lbs, present(snap, lbs.def)),
    out(listeners, present(snap, listeners.def)),
    out(routes, present(snap, routes.def) ?? unreadRouting(routesUnread, targetsUnread, true)),
    out(targets, present(snap, targets.def) ?? unreadRouting(routesUnread, targetsUnread, false)),
    out(ranges, present(snap, ranges.def)),
  ];
});

// ── API gateways ────────────────────────────────────────────────────────────────────

/**
 * The lists API gateways are published in (AwsApiLink), as the Map reads them (APIS in src/server/map.ts): another
 * cloud's API gateway joins by publishing the same shape and adding its list here.
 */
export const API_LISTS: readonly LinkKey[] = ["awsApis"];

const API_TABLES = ["apis", "api_domains", "api_routes"] as const;

/** An API's target kind as api_routes writes it. */
const targetKind = (kind: AwsApiLink["targets"][number]["kind"]): string => (kind === "loadBalancer" ? "load_balancer" : kind);

const apis = projector("network", API_TABLES, (_input, snap) => {
  const tables = API_TABLES.map((t) => new Keyed(t));
  const [list, domains, routes] = tables;
  const published = API_LISTS.map((key) => snap.links?.[key] as AwsApiLink[] | undefined).filter((l): l is AwsApiLink[] => Array.isArray(l));
  if (!published.length) return tables.map((t) => missing(t, absent(snap, t.def, refusedCause(snap))));
  const finder = resourceKeyFinder(snap.resources?.rows ?? []);
  let twins = 0;
  let unread = 0;
  for (const api of published.flat()) {
    const first = list.add({
      api_id: api.id,
      name: api.name,
      kind: api.kind,
      location: api.region,
      endpoint: api.endpoint ? host(api.endpoint) : null,
      routes_read: typeof api.routesRead === "boolean" ? api.routesRead : null,
      resource_key: finder.find(api.region, api.id, api.kind),
    });
    // Two APIs of one ID: the second's domains and routes can't be told from the first's.
    if (!first) {
      twins++;
      continue;
    }
    if (api.routesRead === false) unread++;
    for (const d of api.domains ?? []) domains.add({ api_id: api.id, domain: host(d.name), base_path: d.path ?? "" });
    for (const t of api.targets ?? [])
      for (const r of t.routes ?? []) routes.add({ api_id: api.id, target_kind: targetKind(t.kind), target_id: t.id, route: r.route, open: r.open === true });
  }
  const dropped: Status | undefined = twins
    ? { state: "partial", reason: `${plural(twins, "API shares", "APIs share")} an ID with one listed before; only the first is kept` }
    : undefined;
  const routesUnread: Status | undefined = unread
    ? { state: "partial", reason: `The routes of ${plural(unread, "API", "APIs")} weren't read: past the first 200 APIs of a region` }
    : undefined;
  return [
    out(list, present(snap, list.def) ?? dropped),
    out(domains, present(snap, domains.def) ?? dropped),
    out(routes, present(snap, routes.def) ?? dropped ?? routesUnread),
  ];
});

// ── Sonar ───────────────────────────────────────────────────────────────────────────

/**
 * What a route does, read back from the words Sonar's view stores for it (actionText in
 * src/providers/internet/checks/routing.ts, which test/data-project-inventory.test.ts runs through this for every
 * action): the view keeps the sentence, not the load balancer's own fields.
 */
export function actionOf(text: string): { kind: "forward" | "redirect" | "fixed-response" | "other"; authenticates: boolean } {
  if (text.startsWith("Signs visitors in, then forwards")) return { kind: "forward", authenticates: true };
  if (text.startsWith("Forwards")) return { kind: "forward", authenticates: false };
  if (text.startsWith("Redirects to ")) return { kind: "redirect", authenticates: false };
  if (text.startsWith("Answers ")) return { kind: "fixed-response", authenticates: false };
  return { kind: "other", authenticates: false };
}

/**
 * The entity's account that holds a load balancer Sonar names by its cloud account's label (AwsLoadBalancerLink.account:
 * the alias the account has at the cloud, which Keelson keeps as the account's name, or its ID without one): by ID,
 * then by name, then by display name, among the entity's accounts on the load balancer's platform. A step that more
 * than one account answers is a guess, so it gives null.
 */
export function holderOf(accounts: readonly Account[], platform: ProviderId, label: string): string | null {
  const candidates = accounts.filter((a) => a.provider === platform);
  for (const same of [(a: Account) => a.id === label, (a: Account) => a.name === label, (a: Account) => displayName(a) === label]) {
    const found = candidates.filter(same);
    if (found.length === 1) return found[0].id;
    if (found.length > 1) return null;
  }
  return null;
}

const SURFACE_TABLES = [
  "surface_domains",
  "surface_hostnames",
  "surface_host_targets",
  "surface_addresses",
  "surface_address_services",
  "surface_address_hosts",
  "surface_lb_hosts",
] as const;

const surface = projector("network", SURFACE_TABLES, (input, snap) => {
  const tables = SURFACE_TABLES.map((t) => new Keyed(t));
  const [domains, hostnames, targets, addresses, services, addressHosts, lbHosts] = tables;
  const view = snap.surface;
  if (!view) return tables.map((t) => missing(t, absent(snap, t.def)));
  const outputs: TableOutput[] = [];

  for (const d of view.domains)
    domains.add({
      domain: host(d.name),
      dns_platform: d.dns ?? null,
      nameservers: d.nameservers ?? null,
      certificates: d.certificates ?? null,
      issuers: d.issuers ?? [],
      caa: d.caa ?? null,
    });
  outputs.push(out(domains, present(snap, domains.def)));

  // Views from before hostnames were followed into the clouds have no route at all.
  const routed = !view.hosts.length || view.hosts.some((h) => h.route !== undefined);
  let routesUnread = 0;
  let targetsUnread = 0;
  for (const h of view.hosts) {
    const hostname = host(h.name);
    const route: SurfaceHostRoute | null = h.route ?? null;
    const lb = route?.loadBalancer ?? null;
    const address = route?.address ?? null;
    const ip = address ? canonicalIp(address.ip) : null;
    const first = hostnames.add({
      hostname,
      domain: host(h.domain),
      found: h.found ?? [],
      points: h.points ?? "",
      served_by: h.servedBy ?? "",
      load_balancer: lb,
      via: lb ? (route?.via ?? []) : null,
      address: ip,
      address_resource: ip ? (address?.resource ?? null) : null,
      address_open: ip ? (address?.open ?? null) : null,
    });
    if (!first || !lb) continue;
    let n = 0;
    for (const l of (route?.listeners ?? []) as SurfaceListener[]) {
      if (!Array.isArray(l.routes)) {
        routesUnread++;
        continue;
      }
      for (const r of l.routes) {
        const action = actionOf(r.action);
        const base = {
          hostname,
          port: l.port ?? null,
          protocol: l.protocol ?? "",
          rule: r.rule,
          match: r.match,
          action: r.action,
          action_kind: action.kind,
          authenticates: action.authenticates,
        };
        if (!Array.isArray(r.targets)) targetsUnread++;
        // A route that forwards nowhere (a redirect, a fixed response) or whose targets couldn't be read is still a way a request can go.
        if (!r.targets?.length) {
          targets.add({ ...base, target_no: n++, target: null, target_port: null, health: null, public_ip: null, direct: null });
          continue;
        }
        for (const t of r.targets)
          targets.add({
            ...base,
            target_no: n++,
            target: t.label,
            target_port: t.port ?? null,
            health: t.health ?? null,
            public_ip: canonicalIp(t.publicIp),
            direct: t.direct === true,
          });
      }
    }
  }
  const unrouted: Status | undefined = routed ? undefined : { state: "partial", reason: "Scanned before Keelson followed hostnames to what serves them" };
  outputs.push(out(hostnames, present(snap, hostnames.def) ?? unrouted));
  outputs.push(
    routed ? out(targets, present(snap, targets.def) ?? unreadRouting(routesUnread, targetsUnread, false)) : missing(targets, absent(snap, targets.def)),
  );

  for (const a of view.addresses) {
    const ip = canonicalIp(a.ip);
    if (!ip) continue;
    const s = a.shodan ?? null;
    const first = addresses.add({
      ip,
      held_by: a.heldBy ?? null,
      is_origin: a.origin === true,
      shodan_seen: s ? s.seen === true : null,
      shodan_ports: s ? (s.ports ?? []) : null,
      shodan_products: s ? (s.products ?? []) : null,
      shodan_vulns: s ? (s.vulns ?? null) : null,
      shodan_last_seen: s?.lastSeen ? isoTime(s.lastSeen) : null,
      shodan_via: s?.via ?? null,
      resource: a.resource ?? null,
      open_to_anyone: a.open ?? null,
      lets_in: input.book.admits(a.ranges)?.labels ?? null,
      // As the page says whose an address is: the tags of people's entries; built-in labels and vendors' lists are said elsewhere.
      known_tags: input.book.ownTagsOf(ip),
    });
    if (!first) continue;
    for (const name of a.hosts ?? []) addressHosts.add({ ip, hostname: host(name) });
    // A repeated port and transport keeps its first product: Shodan names one per port and transport.
    for (const x of s?.services ?? []) {
      const transport = x.transport?.toLowerCase();
      services.add({ ip, port: x.port, transport: transport === "tcp" || transport === "udp" ? transport : "unknown", product: x.product || null });
    }
  }
  // Scans from before Sonar kept what answered on each port kept only the ports of an address Shodan knows.
  const older = view.addresses.some((a) => a.shodan?.seen && !Array.isArray(a.shodan.services));
  const unkept: Status | undefined = older ? { state: "partial", reason: "Scanned before Keelson kept what answered on each port" } : undefined;
  outputs.push(
    out(addresses, present(snap, addresses.def)),
    out(services, present(snap, services.def) ?? unkept),
    out(addressHosts, present(snap, addressHosts.def)),
  );

  if (!view.loadBalancers) outputs.push(missing(lbHosts, absent(snap, lbHosts.def)));
  else {
    for (const lb of view.loadBalancers) {
      // Views stored before Alibaba Cloud have no provider: their load balancers are AWS's.
      const accountId = holderOf(input.entityAccounts, lb.provider ?? "aws", lb.awsAccount);
      // The holder's key for its first load balancer of this name in the region: Sonar names a load balancer by its name,
      // so of two that share one (Alibaba Cloud allows it) the second, "#2" there, can't be told apart from here.
      const lbKey = accountId ? `${lb.region}|${lb.name}` : null;
      const rows: [string[] | undefined, boolean][] = [
        [lb.hosts, false],
        [lb.unpointed, true],
      ];
      for (const [names, unpointed] of rows)
        for (const name of names ?? [])
          lbHosts.add({ lb_name: lb.name, location: lb.region, lb_account_id: accountId, lb_key: lbKey, hostname: host(name), unpointed });
    }
    outputs.push(out(lbHosts, present(snap, lbHosts.def)));
  }
  return outputs;
});

export const projectors: ProjectorSet = {
  account: [dns, cloud, loadBalancers, apis, surface],
  entity: [own],
};
