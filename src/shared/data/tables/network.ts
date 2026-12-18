// The catalog's network tables: DNS zones and host records on every platform that
// serves DNS, the public addresses the clouds hold with who their rules let in, load
// balancers down to their targets, web origins, the endpoints a DNS record can name, and
// what Sonar sees of the entity from the internet. These are the lists the checks that
// span platforms compare; here they can be joined by value inside the entity.

import { PROVIDERS } from "../../providers.ts";
import type { TableDef } from "../types.ts";
import { anyAccount, col, inAccount, letsIn, opt, rangeColumns, sameAccount } from "./core.ts";

/** Platforms whose scans publish DNS zones and host records. */
const DNS_PLATFORMS = ["cloudflare", "aws", "alibaba", "gcp"] as const;
/** Platforms whose scans publish the addresses, origins and endpoints they hold. */
const CLOUD_PLATFORMS = ["aws", "alibaba", "gcp"] as const;
/** Platforms whose scans publish load balancers with their routing. */
const LB_PLATFORMS = ["aws", "alibaba"] as const;
/** Sonar: one account per entity. */
const SONAR = ["internet"] as const;

/** The coverage keys behind DNS: Cloudflare's zones and records, Route 53, Alibaba Cloud DNS and Cloud DNS. */
const DNS_COVERAGE = ["zones", "dnsRecords", "route53", "dns"];
/**
 * What narrows a rule to the ranges that get through: AWS's network ACLs and route tables and Alibaba Cloud's (one
 * source each, networkAcls), Alibaba Cloud's Cloud Firewall, and Google Cloud's firewall policies.
 */
const NARROWING = ["networkAcls", "cloudFirewall", "firewallPolicies"];
/** The same for load balancers, which only AWS and Alibaba Cloud publish: Google Cloud's firewall policies aren't theirs. */
const LB_NARROWING = ["networkAcls", "cloudFirewall"];
/** The coverage keys behind the addresses a cloud account holds. */
const ADDRESS_COVERAGE = ["regions", "networkInterfaces", "instances", "addresses", "loadBalancers", "securityGroups", "firewalls", ...NARROWING];
/** Platforms that say where an entity's own traffic comes from: the clouds, what sends traffic on its behalf, and CI. */
const HOLDER_PLATFORMS = ["cloudflare", "vercel", "aws", "alibaba", "gcp", "github", "gitlab", "gitea"] as const;
/** The coverage keys behind what holds each address, each platform's own. */
const HOLDER_COVERAGE = [
  ...["regions", "networkInterfaces", "natGateways", "instances", "addresses", "loadBalancers", "lightsail", "accelerators"],
  ...["containerGroups", "sql", "gke", "networks"],
  ...["tunnels", "gatewayEgress", "gatewayLocations"],
  ...["runners", "repoRunners", "privateRunners", "hostedRunners"],
];
/** The coverage keys behind who an address's rules let in. */
const RULE_COVERAGE = ["regions", "networkInterfaces", "instances", "securityGroups", "prefixLists", "firewalls", ...NARROWING];
/** The coverage keys behind origins: security groups, prefix lists and firewall rules on load balancers, interfaces and instances. */
const ORIGIN_COVERAGE = ["regions", "securityGroups", "prefixLists", "loadBalancers", "networkInterfaces", "instances", "firewalls", ...NARROWING];
/** The coverage keys behind API gateways: the regions, the APIs with their routes, and the custom domains that map them. */
const API_COVERAGE = ["regions", "apiGateway", "apiDomains"];
/** The coverage keys behind the endpoints a DNS record can name. */
const ENDPOINT_COVERAGE = ["regions", "cloudfront", "apiDomains", "loadBalancers", "s3Buckets", "ossBuckets", "cdn", "buckets"];

const DNS_SERVICES = ["cloudflare", "route53", "alidns", "clouddns"] as const;
const ROUTE_ACTIONS = ["forward", "redirect", "fixed-response", "other"] as const;
const WEB_ACCESS = ["open", "cloudflare", "other"] as const;
/** What a load balancer route sends requests to (AwsTargetLink.kind): AWS target groups' four types, of which Alibaba Cloud's use the first three. */
const TARGET_KINDS = ["instance", "ip", "lambda", "alb"] as const;
/** Platforms an API gateway's tables are for. Only AWS's scans publish them today (filledBy); another cloud joins by publishing the same list. */
const API_PLATFORMS = ["aws", "alibaba", "gcp"] as const;
const API_FILLED_BY = ["aws"] as const;
/** The kinds of API (AwsApiLink.kind): the kind of its resources row. */
const API_KINDS = ["REST API", "HTTP API", "WebSocket API"] as const;
/** What an API's routes send requests to (AwsApiLink.targets[].kind, loadBalancer written load_balancer). */
const API_TARGET_KINDS = ["lambda", "load_balancer", "http"] as const;

/** What the ranges of the network tables are: the ones that get through, not only what a rule says. */
const THROUGH =
  "These are the ranges that get through: security groups as network ACLs, route tables, Cloud Firewall and firewall policies narrow them, so a rule that nobody outside gets past lets in nothing.";
/** What names a group in the network tables. */
const GROUP_NAMES = 'A group may also be a Google Cloud firewall policy\'s rule, named "<policy> rule <priority>".';

/** An API, as apis.api_id names it in the same account. */
const apiId = (source: string) => col("api_id", "text", "The API, as apis.api_id in the same account.", source, { joins: [sameAccount("apis", "api_id")] });

/** A public address, as public_addresses.ip names it in the same account. */
const addressIp = (source: string) =>
  col("ip", "inet", "The address, as public_addresses.ip in the same account.", source, { joins: [sameAccount("public_addresses", "ip")] });

/** A load balancer, as load_balancers.lb_key names it in the same account. */
const lbKey = (source = "computed: <location>|<name>") =>
  col("lb_key", "text", "The load balancer, as load_balancers.lb_key in the same account.", source, { joins: [sameAccount("load_balancers", "lb_key")] });

/** A listener's number within its load balancer, as lb_listeners.listener_no. */
const listenerNo = () => col("listener_no", "integer", "The listener, as lb_listeners.listener_no.", "computed: index in .listeners");

/** A route's number within its listener, as lb_routes.route_no. */
const routeNo = () => col("route_no", "integer", "The route, as lb_routes.route_no.", "computed: index in .listeners[].routes");

/** A hostname Sonar knows, as surface_hostnames.hostname in the same account. */
const sonarHostname = (description: string, source: string) =>
  col("hostname", "text", description, source, { joins: [sameAccount("surface_hostnames", "hostname")] });

export const NETWORK_TABLES: readonly TableDef[] = [
  {
    name: "dns_zones",
    group: "network",
    scope: "account",
    description:
      "The public DNS zones each Cloudflare account, Route 53, Alibaba Cloud DNS and Cloud DNS serve. Their names count as the entity's own domains.",
    columns: [
      col("zone", "text", "The zone's name.", "links:cloudflareZones, route53Zones, alidnsZones, gcpDnsZones []"),
      col("dns_service", "text", "Which service holds it: cloudflare, route53, alidns or clouddns.", "computed: from the list", { values: DNS_SERVICES }),
    ],
    key: ["zone"],
    indexes: [],
    platforms: DNS_PLATFORMS,
    coverage: DNS_COVERAGE,
  },
  {
    name: "dns_records",
    group: "network",
    scope: "account",
    description:
      "Host records (A, AAAA, CNAME, and Route 53 aliases as CNAME) in public zones, with the platform whose endpoint each points at. Join target to load_balancers.dns_name, or to public_addresses.ip with range_contains(CAST(ip AS text), target).",
    columns: [
      col("hostname", "text", "The record's name, lowercase.", "links:cloudflareDns, route53Dns, alidnsDns, gcpDns [].host"),
      col("zone", "text", "The zone it is in, as dns_zones.zone in the same account.", "links:*Dns[].zone", { joins: [sameAccount("dns_zones", "zone")] }),
      col("record_type", "text", "A, AAAA or CNAME. A Route 53 alias is CNAME.", "links:*Dns[].type (ALIAS as CNAME)", { values: ["A", "AAAA", "CNAME"] }),
      col("target", "text", "An address or a name, lowercase.", "links:*Dns[].target", { joins: [anyAccount("load_balancers", "dns_name")] }),
      col("proxied", "boolean", "Cloudflare proxies it. Always false elsewhere.", "links:*Dns[].proxied"),
      col("dns_service", "text", "Which service holds the zone, as dns_zones.dns_service.", "computed: from the list", { values: DNS_SERVICES }),
      opt(
        "target_platform",
        "text",
        "The platform whose endpoint the record points at: vercel, aws, alibaba, gcp, github or gitlab. NULL: none Keelson recognises.",
        "computed: for every record, whichever service holds the zone, with the matchers of src/core/links.ts (pointsAtVercel, pointsAtGithubPages, pointsAtGitlabPages, awsEndpointOf, alibabaEndpointOf, gcpEndpointOf)",
        { values: ["vercel", "aws", "alibaba", "gcp", "github", "gitlab"], role: "platform", nullMeans: "none", joins: [anyAccount("platforms", "platform")] },
      ),
      opt(
        "target_kind",
        "text",
        "What kind of endpoint: vercel, pages, cloudfront, elb, s3, oss, slb, cdn or gcs. NULL with target_platform.",
        "computed: the same matchers",
        { values: ["vercel", "pages", "cloudfront", "elb", "s3", "oss", "slb", "cdn", "gcs"], nullMeans: "none" },
      ),
      opt("target_name", "text", "The endpoint's name (a bucket, a load balancer). NULL when the matcher gives none.", "computed: the same matchers", {
        nullMeans: "none",
      }),
    ],
    key: ["hostname", "record_type", "target"],
    indexes: [["zone"], ["target"]],
    platforms: DNS_PLATFORMS,
    coverage: DNS_COVERAGE,
  },
  {
    name: "public_addresses",
    group: "network",
    scope: "account",
    description: `Public addresses an AWS account, an Alibaba Cloud account or a Google Cloud project holds, with what has each and whom its rules let in. ${THROUGH}`,
    columns: [
      col("ip", "inet", "The public address.", "links:awsAddresses, alibabaAddresses, gcpAddresses []; *Exposure[].ip"),
      opt("location", "text", "Its region. NULL: not in the exposure list.", "links:*Exposure[].region"),
      opt("resource", "text", 'What has it: "instance web-1 (i-…)". NULL: not in the exposure list.', "links:*Exposure[].resource"),
      col("rules_read", "boolean", "Its security groups or firewall rules were read. False: who it lets in is unknown.", "computed: *Exposure[].open is set"),
      letsIn(
        "Labels of whom its rules let in on any port, of the ranges that get through. NULL: no ranges recorded.",
        "computed: AddressBook(entity).admits(links:*Exposure[].ranges).labels",
      ),
    ],
    key: ["ip"],
    indexes: [],
    platforms: CLOUD_PLATFORMS,
    coverage: ADDRESS_COVERAGE,
  },
  {
    name: "own_addresses",
    group: "network",
    scope: "account",
    description:
      "The entity's own public addresses and what each is: a NAT gateway its private machines go out through, an instance, a load balancer, a CI runner, Cloudflare Gateway's dedicated egress. A range that holds one is labelled with it (Own NAT gateway, Own CI runner, Own egress address, Own address, Own network) wherever the entity's rules and allowlists let it in. Unlike public_addresses, it has the addresses of every region that could be read when others couldn't. A runner GitHub or Gitea only names is here when one of the entity's cloud machines has that name, at the addresses that machine goes out through.",
    columns: [
      col("cidr", "cidr", "The address or range, canonical; a single address is /32 or /128.", "snap:addressHolders[].ip"),
      opt("ip", "inet", "The address, to join public_addresses.ip. NULL: it is a range of several.", "snap:addressHolders[].ip", { nullMeans: "none" }),
      col("location", "text", "Its region, or global; empty where the platform has none.", "snap:addressHolders[].region"),
      col("held_by", "text", 'What it is: "NAT gateway egress (nat-…)", "instance web-1 (i-…)", "CI runner build-1".', "snap:addressHolders[].what; runners"),
      col(
        "kind",
        "text",
        "nat (a NAT gateway, Cloud NAT or NAT instance: machines without a public address go out through it), runner (a CI runner connects from it), egress (a platform sends the entity's own traffic from it), address (anything else the account holds) or network (a tunnel's connector or an office connects from it).",
        "snap:addressHolders[].kind",
        { values: ["nat", "runner", "egress", "address", "network"] },
      ),
      col(
        "exclusive",
        "boolean",
        "The platform holds it for this account alone, so a rule that names it lets in nobody else. False: the entity was only seen, or said, to connect from it, and others may too.",
        "snap:addressHolders[].seen",
      ),
    ],
    key: ["cidr"],
    indexes: [],
    platforms: HOLDER_PLATFORMS,
    coverage: HOLDER_COVERAGE,
    entityPass: true,
  },
  {
    name: "address_open_rules",
    group: "network",
    scope: "account",
    description:
      "Inbound rules that let anyone in (0.0.0.0/0 or ::/0) to each public address, one per protocol and port range, as far as the internet gets through network ACLs, route tables, Cloud Firewall and firewall policies.",
    columns: [
      addressIp("links:*Exposure[].ip"),
      col("rule_no", "integer", "Its position in the address's list, from 0.", "computed: index in *Exposure[].open"),
      col("protocol", "text", 'The protocol, as the platform names it ("tcp", "udp"). -1 means all traffic.', "links:*Exposure[].open[].protocol"),
      opt("from_port", "integer", "The first port it opens. NULL: all ports.", "links:*Exposure[].open[].from", { nullMeans: "none" }),
      opt("to_port", "integer", "The last port it opens. NULL: all ports.", "links:*Exposure[].open[].to", { nullMeans: "none" }),
      col(
        "groups",
        "json",
        `The security groups or firewall rules that hold it, by name (by ID without one). ${GROUP_NAMES}`,
        "links:*Exposure[].open[].groups",
      ),
    ],
    key: ["ip", "rule_no"],
    indexes: [],
    platforms: CLOUD_PLATFORMS,
    coverage: RULE_COVERAGE,
  },
  {
    name: "address_ranges",
    group: "network",
    scope: "account",
    description: `Every range the rules of what holds each public address let in, on any port, with whose addresses they are. ${THROUGH}`,
    columns: [addressIp("links:*Exposure[].ip"), ...rangeColumns("links:*Exposure[].ranges[]")],
    key: ["ip", "cidr"],
    indexes: [],
    narrow: true,
    platforms: CLOUD_PLATFORMS,
    coverage: RULE_COVERAGE,
  },
  {
    name: "released_addresses",
    group: "network",
    scope: "account",
    description: "Addresses Keelson saw leave the account, as its latest scan carries them. A DNS record that still points at one is dangling.",
    columns: [
      col("ip", "inet", "An address the account held at an earlier scan and no longer holds.", "links:awsReleased, alibabaReleased, gcpReleased [].ip"),
      col("released_at", "timestamp", "When Keelson first saw it gone.", "links:*Released[].at"),
    ],
    key: ["ip", "released_at"],
    indexes: [],
    platforms: CLOUD_PLATFORMS,
    coverage: ["regions", "networkInterfaces", "instances", "addresses", "loadBalancers"],
    history: true,
  },
  {
    name: "load_balancers",
    group: "network",
    scope: "account",
    description:
      "AWS and Alibaba Cloud load balancers, with who their own groups let in and whether a WAF filters them. Their listeners, routes, targets and ranges are in lb_listeners, lb_routes, lb_targets and lb_ranges.",
    columns: [
      col("lb_key", "text", "<location>|<name>, unique in the account.", "computed: <location>|<name>"),
      col("name", "text", "Its name.", "links:awsLoadBalancers, alibabaLoadBalancers [].name"),
      col("dns_name", "text", "Its DNS name. A CLB's address, since it has no DNS name.", "links:*LoadBalancers[].dnsName"),
      col("location", "text", "Its region.", "links:*LoadBalancers[].region"),
      col("lb_type", "text", "application, network, gateway or classic, or Alibaba Cloud's kinds (alb, nlb, clb).", "links:*LoadBalancers[].type"),
      col("internet_facing", "boolean", "It has a public address or DNS name.", "links:*LoadBalancers[].internetFacing"),
      opt(
        "web",
        "text",
        "Who its own groups let in on 80 and 443: open (anyone), cloudflare (only Cloudflare's ranges) or other. NULL: no groups of its own, or unknown.",
        "links:*LoadBalancers[].web",
        { values: WEB_ACCESS },
      ),
      opt("waf", "boolean", "A WAF filters it. NULL: Keelson can't tell, or it isn't an application load balancer.", "links:*LoadBalancers[].waf"),
      letsIn(
        "Labels of whom its own groups let in, on any port. NULL: no ranges recorded.",
        "computed: AddressBook(entity).admits(links:*LoadBalancers[].ranges).labels",
      ),
    ],
    key: ["lb_key"],
    indexes: [["dns_name"]],
    platforms: LB_PLATFORMS,
    coverage: ["regions", "loadBalancers", "securityGroups", "prefixLists", "waf", ...LB_NARROWING],
  },
  {
    name: "lb_listeners",
    group: "network",
    scope: "account",
    description: "Each load balancer's listeners.",
    columns: [
      lbKey(),
      col("listener_no", "integer", "Its position in the load balancer's list, from 0.", "computed: index in .listeners"),
      opt(
        "port",
        "integer",
        "The port it listens on. NULL: the platform gives none, as for a gateway load balancer.",
        "links:*LoadBalancers[].listeners[].port",
      ),
      col("protocol", "text", 'Its protocol ("HTTPS", "TCP").', "links:*LoadBalancers[].listeners[].protocol"),
      col("routes_read", "boolean", "Its routes were read. False: they couldn't be, and it has no rows in lb_routes.", "computed: .listeners[].routes is set"),
      opt(
        "blocked",
        "boolean",
        "No one outside gets through to it: network ACLs, routes or Cloud Firewall keep the internet from every address it answers on, or the load balancer isn't internet-facing. False: someone on the internet gets through. NULL: it isn't known (they weren't read, or the scan was made before Keelson said so).",
        "links:*LoadBalancers[].listeners[].blocked",
      ),
    ],
    key: ["lb_key", "listener_no"],
    indexes: [],
    narrow: true,
    platforms: LB_PLATFORMS,
    coverage: ["regions", "loadBalancers", "lbAccess", ...LB_NARROWING],
  },
  {
    name: "lb_routes",
    group: "network",
    scope: "account",
    description: "Each listener's routes, in the order the load balancer tries them, the default last.",
    columns: [
      lbKey(),
      listenerNo(),
      col("route_no", "integer", "Its position in the order the load balancer tries them, from 0.", "computed: index in .listeners[].routes"),
      col("rule", "text", "The rule's priority, or default.", "links:*LoadBalancers[].listeners[].routes[].rule"),
      col("hosts", "json", "Host values it matches. []: any host.", "links:*LoadBalancers[].listeners[].routes[].hosts"),
      col("paths", "json", "Path patterns it matches. []: any path.", "links:*LoadBalancers[].listeners[].routes[].paths"),
      col(
        "conditions",
        "json",
        "Its other conditions, by kind; a header only by its name, never its value.",
        "links:*LoadBalancers[].listeners[].routes[].conditions",
      ),
      col("action", "text", "forward, redirect, fixed-response or other.", "links:*LoadBalancers[].listeners[].routes[].action", { values: ROUTE_ACTIONS }),
      col("authenticates", "boolean", "Visitors sign in before it forwards.", "links:*LoadBalancers[].listeners[].routes[].authenticates"),
      opt("detail", "text", "A redirect's destination or a fixed response's status. NULL: none.", "links:*LoadBalancers[].listeners[].routes[].detail", {
        nullMeans: "none",
      }),
      col("targets_read", "boolean", "Its targets were read. False: where it forwards is unknown.", "computed: .routes[].targets is set"),
    ],
    key: ["lb_key", "listener_no", "route_no"],
    indexes: [],
    narrow: true,
    platforms: LB_PLATFORMS,
    coverage: ["regions", "loadBalancers", "lbRouting"],
  },
  {
    name: "lb_targets",
    group: "network",
    scope: "account",
    description: "Where each forwarding route sends requests, and whether each target can be reached without the load balancer.",
    columns: [
      lbKey(),
      listenerNo(),
      routeNo(),
      col("target_no", "integer", "Its position in the route's targets, from 0.", "computed: index in .routes[].targets"),
      col("target_kind", "text", "instance, ip, lambda or alb.", "links:*LoadBalancers[].listeners[].routes[].targets[].kind", { values: TARGET_KINDS }),
      col(
        "target_id",
        "text",
        "Its ID: an instance ID, a private address, a function's or a load balancer's name.",
        "links:*LoadBalancers[].listeners[].routes[].targets[].id",
      ),
      opt("name", "text", "What it is, by name. NULL: none known.", "links:*LoadBalancers[].listeners[].routes[].targets[].name", { nullMeans: "none" }),
      col(
        "target_group",
        "text",
        'Its target group. "" for a classic load balancer\'s instances.',
        "links:*LoadBalancers[].listeners[].routes[].targets[].group",
      ),
      opt("port", "integer", "The port requests reach it on. NULL: the platform gives none.", "links:*LoadBalancers[].listeners[].routes[].targets[].port"),
      opt(
        "health",
        "text",
        'Its health as the load balancer reports it ("healthy"). NULL: not reported.',
        "links:*LoadBalancers[].listeners[].routes[].targets[].health",
      ),
      opt(
        "public_ip",
        "inet",
        "Its public address: with one, it may be reached without the load balancer. NULL: it has none, or Keelson couldn't find what it is.",
        "links:*LoadBalancers[].listeners[].routes[].targets[].publicIp",
        { joins: [sameAccount("public_addresses", "ip")] },
      ),
      opt(
        "open_on_port",
        "boolean",
        "Its groups let anyone reach port. NULL: Keelson can't tell.",
        "links:*LoadBalancers[].listeners[].routes[].targets[].openOnPort",
      ),
    ],
    key: ["lb_key", "listener_no", "route_no", "target_no"],
    indexes: [["target_id"]],
    narrow: true,
    platforms: LB_PLATFORMS,
    coverage: ["regions", "loadBalancers", "lbRouting", "instances", "networkInterfaces", "securityGroups", ...LB_NARROWING],
  },
  {
    name: "lb_ranges",
    group: "network",
    scope: "account",
    description: `Every range a load balancer's own groups let in, on any port, with whose addresses they are. ${THROUGH}`,
    columns: [lbKey(), ...rangeColumns("links:*LoadBalancers[].ranges[]")],
    key: ["lb_key", "cidr"],
    indexes: [],
    narrow: true,
    platforms: LB_PLATFORMS,
    coverage: ["regions", "loadBalancers", "securityGroups", "prefixLists", ...LB_NARROWING],
  },
  {
    name: "origins",
    group: "network",
    scope: "account",
    description: `Web origins (load balancers by DNS name, public addresses) and who their groups or firewall rules let in on 80 and 443, as Cloudflare's ATS-001 rates an exposed origin. One that Keelson can't judge isn't listed. ${THROUGH}`,
    columns: [
      col("origin_kind", "text", "elb (a load balancer, by DNS name) or ip (a public address).", "links:awsOrigins, alibabaOrigins, gcpOrigins [].kind", {
        values: ["elb", "ip"],
      }),
      col("name", "text", "A DNS name or an address.", "links:*Origins[].name"),
      col("location", "text", "Its region.", "links:*Origins[].region"),
      col("resource", "text", 'What it is: "load balancer web-alb", "instance web-1 (i-…)".', "links:*Origins[].resource"),
      col("web", "text", "Who its rules let in on 80 and 443: open (anyone), cloudflare (only Cloudflare's ranges) or other.", "links:*Origins[].web", {
        values: WEB_ACCESS,
      }),
      opt(
        "admits_cloudflare",
        "boolean",
        "True: its rules admit Cloudflare's ranges too. NULL: they don't, or the scan didn't record it.",
        "links:*Origins[].cloudflare",
      ),
      col("groups", "json", `The security groups or firewall rules that decide, as {"id", "name"} objects. ${GROUP_NAMES}`, "links:*Origins[].groups"),
    ],
    key: ["origin_kind", "name"],
    indexes: [],
    platforms: CLOUD_PLATFORMS,
    coverage: ORIGIN_COVERAGE,
  },
  {
    name: "origin_ranges",
    group: "network",
    scope: "account",
    description: `Public ranges outside Cloudflare's that an origin admits on 80 and 443 (at most 50), with whose addresses they are. 0.0.0.0/0 and Cloudflare's ranges aren't listed: origins.web and admits_cloudflare say those. ${THROUGH}`,
    columns: [
      col("origin_kind", "text", "As origins.origin_kind.", "links:*Origins[].kind", { values: ["elb", "ip"] }),
      col("name", "text", "The origin, as origins.name in the same account.", "links:*Origins[].name", { joins: [sameAccount("origins", "name")] }),
      ...rangeColumns("links:*Origins[].others[]"),
    ],
    key: ["origin_kind", "name", "cidr"],
    indexes: [],
    narrow: true,
    platforms: CLOUD_PLATFORMS,
    coverage: ORIGIN_COVERAGE,
  },
  {
    name: "endpoints",
    group: "network",
    scope: "account",
    description: "The endpoints of each cloud account that a DNS record can name: CloudFront domain names, load balancer DNS names, buckets and CDN domains.",
    columns: [
      col("endpoint_kind", "text", "cloudfront, elb, s3, oss, slb, cdn or gcs.", "links:awsEndpoints, alibabaEndpoints, gcpEndpoints [].kind", {
        values: ["cloudfront", "elb", "s3", "oss", "slb", "cdn", "gcs"],
      }),
      col("name", "text", "Its name: a domain name, or a bucket's name.", "links:*Endpoints[].name"),
    ],
    key: ["endpoint_kind", "name"],
    indexes: [],
    platforms: CLOUD_PLATFORMS,
    coverage: ENDPOINT_COVERAGE,
  },
  {
    name: "apis",
    group: "network",
    scope: "account",
    description:
      "API gateways' APIs: AWS API Gateway's REST, HTTP and WebSocket APIs, with the custom domains that map each in api_domains and where its routes send requests in api_routes. Many are public on purpose (webhooks, public data).",
    columns: [
      col("api_id", "text", "Its ID, as the platform gives it.", "links:awsApis[].id"),
      col("name", "text", "Its name.", "links:awsApis[].name"),
      col("kind", "text", "REST API, HTTP API or WebSocket API: the kind of its resources row.", "links:awsApis[].kind", { values: API_KINDS }),
      col("location", "text", "Its region.", "links:awsApis[].region"),
      opt(
        "endpoint",
        "text",
        "Its default endpoint's host while that endpoint answers anyone. NULL: the endpoint is off, or the API is private.",
        "links:awsApis[].endpoint",
        { nullMeans: "none" },
      ),
      opt(
        "routes_read",
        "boolean",
        "Its routes were read. False: past the first 200 APIs of its region, so routes weren't read and it has no rows in api_routes. NULL: a scan from before Keelson said.",
        "links:awsApis[].routesRead",
      ),
      opt(
        "resource_key",
        "text",
        "The API's row in resources, as resources.resource_key in the same account. NULL: none.",
        "computed: resourceKeyFinder(snap:resources.rows).find(region, id, kind)",
        {
          nullMeans: "none",
          joins: [sameAccount("resources", "resource_key")],
        },
      ),
    ],
    key: ["api_id"],
    indexes: [],
    platforms: API_PLATFORMS,
    filledBy: API_FILLED_BY,
    coverage: API_COVERAGE,
  },
  {
    name: "api_domains",
    group: "network",
    scope: "account",
    description: "The custom domains that map each API, with the base path it is mapped at.",
    columns: [
      apiId("links:awsApis[].id"),
      col("domain", "text", "The custom domain, lowercase.", "links:awsApis[].domains[].name"),
      col("base_path", "text", 'The base path it maps the API at, without slashes. "" for the root.', "links:awsApis[].domains[].path"),
    ],
    key: ["api_id", "domain", "base_path"],
    indexes: [["domain"]],
    narrow: true,
    platforms: API_PLATFORMS,
    filledBy: API_FILLED_BY,
    coverage: API_COVERAGE,
  },
  {
    name: "api_routes",
    group: "network",
    scope: "account",
    description:
      "Where each API's routes send requests: a function, a load balancer or an HTTP host, with each route that leads there. At most 50 targets an API, and 24 routes a target, as the scan publishes them.",
    columns: [
      apiId("links:awsApis[].id"),
      col("target_kind", "text", "lambda, load_balancer or http.", "links:awsApis[].targets[].kind (loadBalancer as load_balancer)", {
        values: API_TARGET_KINDS,
      }),
      col(
        "target_id",
        "text",
        "A function's or a load balancer's name, or an HTTP target's host. Never an ARN, a path or a query.",
        "links:awsApis[].targets[].id",
      ),
      col("route", "text", 'The route: "GET /orders", "$connect", "ANY /{proxy+}".', "links:awsApis[].targets[].routes[].route"),
      col("open", "boolean", "Anyone can call it: no authorization and no API key.", "links:awsApis[].targets[].routes[].open"),
    ],
    key: ["api_id", "target_kind", "target_id", "route"],
    indexes: [["target_id"]],
    narrow: true,
    platforms: API_PLATFORMS,
    filledBy: API_FILLED_BY,
    coverage: API_COVERAGE,
  },
  {
    name: "surface_domains",
    group: "network",
    scope: "account",
    description: "Sonar: the entity's domains as the internet sees them, with their certificates and CAA records. Sonar has one account per entity.",
    columns: [
      col("domain", "text", "One of the entity's domains.", "snap:surface.domains[].name"),
      opt("dns_platform", "text", "The platform whose connected account serves its DNS. NULL: none does.", "snap:surface.domains[].dns", {
        values: PROVIDERS,
        role: "platform",
        nullMeans: "none",
        joins: [anyAccount("platforms", "platform")],
      }),
      opt("nameservers", "json", "Its nameservers. NULL: the lookup failed.", "snap:surface.domains[].nameservers"),
      opt("certificates", "integer", "Valid certificates in the logs. NULL: the logs couldn't be read.", "snap:surface.domains[].certificates"),
      col("issuers", "json", "Who issued them, most first.", "snap:surface.domains[].issuers"),
      opt("caa", "json", "Authorities its CAA records allow. []: no CAA. NULL: the lookup failed.", "snap:surface.domains[].caa"),
    ],
    key: ["domain"],
    indexes: [],
    platforms: SONAR,
    coverage: ["related", "certificates", "dns"],
  },
  {
    name: "surface_hostnames",
    group: "network",
    scope: "account",
    description:
      "Sonar: every hostname found under the entity's domains, where it was found, what serves it, and where its requests go in the entity's AWS and Alibaba Cloud accounts.",
    columns: [
      col("hostname", "text", "The hostname, lowercase.", "snap:surface.hosts[].name"),
      col("domain", "text", "The entity's domain it is under, as surface_domains.domain.", "snap:surface.hosts[].domain", {
        joins: [sameAccount("surface_domains", "domain")],
      }),
      col("found", "json", 'Where it was found: "DNS", "Certificate logs", "Shodan".', "snap:surface.hosts[].found"),
      col("points", "text", "What it points at: its records, or the public DNS answer.", "snap:surface.hosts[].points"),
      col("served_by", "text", "What serves it, in words.", "snap:surface.hosts[].servedBy"),
      opt("load_balancer", "text", "The load balancer whose rules decide. NULL: it reaches none.", "snap:surface.hosts[].route.loadBalancer", {
        nullMeans: "none",
      }),
      opt("via", "json", "Load balancers in front of it, in order. NULL: it reaches no load balancer.", "snap:surface.hosts[].route.via", {
        nullMeans: "none",
      }),
      opt(
        "address",
        "inet",
        "An address a cloud account in the entity holds that it points at directly. NULL: none.",
        "snap:surface.hosts[].route.address.ip",
        {
          nullMeans: "none",
          joins: [anyAccount("public_addresses", "ip")],
        },
      ),
      opt("address_resource", "text", "What has that address. NULL: no such address.", "snap:surface.hosts[].route.address.resource", { nullMeans: "none" }),
      opt(
        "address_open",
        "json",
        'What that address lets anyone reach ("tcp 443"). NULL: no such address, or its rules weren\'t read.',
        "snap:surface.hosts[].route.address.open",
      ),
    ],
    key: ["hostname"],
    indexes: [["domain"]],
    platforms: SONAR,
    coverage: ["related", "certificates", "dns", "shodanDns", "amass", "routing"],
  },
  {
    name: "surface_host_targets",
    group: "network",
    scope: "account",
    description: "Sonar: where a request for each hostname can go, through only the routes that match it (routesFor), down to each target.",
    columns: [
      sonarHostname("The hostname, as surface_hostnames.hostname.", "snap:surface.hosts[].name"),
      col("target_no", "integer", "Its position in the hostname's list, from 0.", "computed: index over .route.listeners[].routes[].targets[]"),
      opt("port", "integer", "The listener's port. NULL: the platform gives none.", "snap:surface.hosts[].route.listeners[].port"),
      col("protocol", "text", "The listener's protocol.", "snap:surface.hosts[].route.listeners[].protocol"),
      col("rule", "text", "The rule's priority, or default.", "snap:surface.hosts[].route.listeners[].routes[].rule"),
      col("match", "text", 'What it matches: "api.example.com /admin/*", or "Any request".', "snap:surface.hosts[].route.listeners[].routes[].match"),
      col("action", "text", 'What it does: "Signs visitors in, then forwards to admin".', "snap:surface.hosts[].route.listeners[].routes[].action"),
      col("action_kind", "text", "forward, redirect, fixed-response or other, as lb_routes.action.", "links:*LoadBalancers[].listeners[].routes[].action", {
        values: ROUTE_ACTIONS,
      }),
      col("authenticates", "boolean", "The route signs visitors in before it forwards.", "links:*LoadBalancers[].listeners[].routes[].authenticates"),
      opt(
        "target",
        "text",
        "The target, in words. NULL: the route's targets couldn't be read, or it forwards nowhere.",
        "snap:surface.hosts[].route.listeners[].routes[].targets[].label",
      ),
      opt(
        "target_port",
        "integer",
        "The port requests reach it on. NULL: no target, or the platform gives none.",
        "snap:surface.hosts[].route.listeners[].routes[].targets[].port",
      ),
      opt(
        "health",
        "text",
        "Its health as the load balancer reports it. NULL: no target, or not reported.",
        "snap:surface.hosts[].route.listeners[].routes[].targets[].health",
      ),
      opt(
        "public_ip",
        "inet",
        "The target's public address. NULL: no target, it has none, or Keelson couldn't tell.",
        "snap:surface.hosts[].route.listeners[].routes[].targets[].publicIp",
        { joins: [anyAccount("public_addresses", "ip")] },
      ),
      opt(
        "direct",
        "boolean",
        "It can be reached without the load balancer. NULL: no target.",
        "snap:surface.hosts[].route.listeners[].routes[].targets[].direct",
      ),
    ],
    key: ["hostname", "target_no"],
    indexes: [],
    platforms: SONAR,
    coverage: ["related", "routing"],
  },
  {
    name: "surface_addresses",
    group: "network",
    scope: "account",
    description:
      "Sonar: the addresses the entity holds or points at, what Shodan has seen on each, and who the rules of what holds it let in. Never private addresses or shared platform addresses.",
    columns: [
      col("ip", "inet", "The address.", "snap:surface.addresses[].ip", { joins: [anyAccount("public_addresses", "ip")] }),
      opt("held_by", "text", 'The cloud that holds it in the entity ("AWS"). NULL: only its DNS points at it.', "snap:surface.addresses[].heldBy", {
        nullMeans: "none",
      }),
      col("is_origin", "boolean", "A proxied hostname uses it as its origin.", "snap:surface.addresses[].origin"),
      opt("shodan_seen", "boolean", "Shodan knows it. NULL: Shodan couldn't be asked.", "snap:surface.addresses[].shodan.seen"),
      opt("shodan_ports", "json", "Ports Shodan has seen open. NULL: Shodan couldn't be asked.", "snap:surface.addresses[].shodan.ports"),
      opt("shodan_products", "json", "Products and versions Shodan has seen. NULL: Shodan couldn't be asked.", "snap:surface.addresses[].shodan.products"),
      opt("shodan_vulns", "integer", "CVEs Shodan lists for it. NULL: Shodan couldn't be asked.", "snap:surface.addresses[].shodan.vulns"),
      opt(
        "shodan_last_seen",
        "timestamp",
        "When Shodan last saw it. NULL: Shodan couldn't be asked, or doesn't say.",
        "snap:surface.addresses[].shodan.lastSeen",
      ),
      opt(
        "shodan_via",
        "text",
        "api or internetdb. Which of Shodan's services answered: the full API, with the products on each port, or the free InternetDB. NULL: not asked, Shodan knows nothing of it, or a scan from before Keelson kept it.",
        "snap:surface.addresses[].shodan.via",
        { values: ["api", "internetdb"] },
      ),
      opt(
        "resource",
        "text",
        'What has it in a cloud account of the entity ("instance web-1 (i-…)"). NULL: none does, or it isn\'t known.',
        "snap:surface.addresses[].resource",
      ),
      opt(
        "open_to_anyone",
        "json",
        'What its rules let anyone reach ("tcp 443", "all traffic"). NULL: no cloud account in the entity holds it, or its rules weren\'t read.',
        "snap:surface.addresses[].open",
      ),
      letsIn(
        "Labels of whom the rules of what holds it let in, on any port. NULL: no ranges recorded.",
        "computed: AddressBook(entity).admits(snap:surface.addresses[].ranges).labels",
      ),
      opt(
        "known_tags",
        "json",
        "Tags of the entries people keep in known addresses that hold the address itself, as the Attack surface page shows them; a built-in label or a vendor's list is never one. []: none does. NULL: Keelson couldn't tell.",
        "computed: AddressBook(entity).ownTagsOf(ip)",
        {
          role: "labels",
        },
      ),
    ],
    key: ["ip"],
    indexes: [],
    platforms: SONAR,
    coverage: ["related", "dns", "shodan", "routing"],
  },
  {
    name: "surface_address_services",
    group: "network",
    scope: "account",
    description: "Sonar: each port Shodan reported on an address, with what answered there when Shodan named it.",
    columns: [
      col("ip", "inet", "The address, as surface_addresses.ip.", "snap:surface.addresses[].ip", { joins: [sameAccount("surface_addresses", "ip")] }),
      col("port", "integer", "The port.", "snap:surface.addresses[].shodan.services[].port"),
      col(
        "transport",
        "text",
        "tcp, udp or unknown. Shodan's transport, lowercase; unknown: Shodan didn't say.",
        "snap:surface.addresses[].shodan.services[].transport (null as unknown)",
        { values: ["tcp", "udp", "unknown"] },
      ),
      opt(
        "product",
        "text",
        'What answered, as Shodan named it ("OpenSSH 8.9p1"). NULL: Shodan named none.',
        "snap:surface.addresses[].shodan.services[].product",
        {
          nullMeans: "none",
        },
      ),
    ],
    key: ["ip", "port", "transport"],
    indexes: [],
    narrow: true,
    platforms: SONAR,
    coverage: ["related", "dns", "shodan"],
  },
  {
    name: "surface_address_hosts",
    group: "network",
    scope: "account",
    description: "Sonar: the entity's hostnames that point at each address.",
    columns: [
      col("ip", "inet", "The address, as surface_addresses.ip.", "snap:surface.addresses[].ip", { joins: [sameAccount("surface_addresses", "ip")] }),
      sonarHostname("A hostname of the entity that points at it.", "snap:surface.addresses[].hosts[]"),
    ],
    key: ["ip", "hostname"],
    indexes: [["hostname"]],
    narrow: true,
    platforms: SONAR,
    coverage: ["related", "dns"],
  },
  {
    name: "surface_lb_hosts",
    group: "network",
    scope: "account",
    description:
      "Sonar: the hostnames each of the entity's load balancers names in its rules. Join load_balancers on lb_account_id = load_balancers.account_id AND lb_key = load_balancers.lb_key AND load_balancers.entity_id = entity_id.",
    columns: [
      col("lb_name", "text", "The load balancer's name.", "snap:surface.loadBalancers[].name"),
      col("location", "text", "Its region.", "snap:surface.loadBalancers[].region"),
      opt(
        "lb_account_id",
        "text",
        "The cloud account in the entity that holds it. NULL: not found among the entity's accounts.",
        "computed: snap:surface.loadBalancers[].account, matched among the entity's accounts by ID, then by display name",
        {
          role: "account",
          joins: [anyAccount("accounts", "account_id")],
        },
      ),
      opt("lb_key", "text", "As load_balancers.lb_key in lb_account_id. NULL: lb_account_id is.", "computed: <location>|<lb_name>", {
        joins: [inAccount("load_balancers", "lb_key", "lb_account_id")],
      }),
      sonarHostname("A hostname its rules name.", "snap:surface.loadBalancers[].hosts[] and .unpointed[]"),
      col("unpointed", "boolean", "Its rules name the hostname but no DNS record points at it.", "computed: in snap:surface.loadBalancers[].unpointed"),
    ],
    key: ["lb_name", "location", "hostname"],
    indexes: [],
    platforms: SONAR,
    coverage: ["related", "routing"],
  },
];
