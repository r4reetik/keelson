// Address ranges vendors publish about themselves, as built-in labels of known
// addresses: AWS, Google Cloud, GitHub's webhooks, Zscaler's egress, Datadog's
// synthetic tests… so wherever Keelson reads who a rule lets in, a range out of
// one of them is named by its vendor ("open to GitHub webhooks and the
// internet") without anyone typing it in. Each list comes from the vendor's own
// machine-readable file, at the address its documentation gives, read without a
// credential (src/core/public-ranges.ts); none is copied into Keelson, so none
// goes stale. Netskope is the one vendor that publishes its shared ranges only as a
// table in its documentation, so that page is read for the table. A list that
// couldn't be read labels nothing, and its last good copy stays in use.
//
// Only vendors that publish their own list at a stable address are here. Left
// out on purpose: Microsoft Azure (its service tags file moves to a new address
// every week), GitHub Actions and Codespaces (Azure's shared ranges, which GitHub
// itself advises against allowlisting), and egress addresses that are each
// customer's own (Netskope's dedicated egress addresses, Cloudflare Gateway's),
// which belong on the list people keep.
// As with every label, a vendor's name says whose the addresses are, not that a
// rule is safe: most of these ranges are shared by every one of its customers.

/** A list of a vendor's ranges, and the label Keelson gives them. */
export type PublicListId =
  | "aws"
  | "cloudfront"
  | "route53-health"
  | "ec2-instance-connect"
  | "google"
  | "google-cloud"
  | "googlebot"
  | "oracle"
  | "digitalocean"
  | "linode"
  | "fastly"
  | "zscaler"
  | "netskope"
  | "github"
  | "github-hooks"
  | "atlassian"
  | "okta"
  | "microsoft365"
  | "datadog"
  | "stripe-webhooks"
  | "uptimerobot"
  | "pingdom"
  | "bingbot"
  | "openai"
  | "applebot";

export type PublicListGroup = "cloud" | "edge" | "services" | "monitoring" | "crawlers";

export const PUBLIC_LIST_GROUPS: Record<PublicListGroup, string> = {
  cloud: "Cloud providers",
  edge: "Edge and secure access",
  services: "Software and services",
  monitoring: "Uptime monitoring",
  crawlers: "Crawlers",
};

export interface PublicList {
  id: PublicListId;
  /** The label findings and pages carry. */
  label: string;
  group: PublicListGroup;
  /**
   * A list whose ranges are all inside another's (CloudFront's inside AWS's): an address in both reads as this one
   * alone, and a rule that lets in some of both reads as the wider one alone.
   */
  parent?: PublicListId;
  description: string;
  /** The vendor's page that says what the list is. */
  docs: string;
}

export const PUBLIC_LISTS: PublicList[] = [
  {
    id: "aws",
    label: "AWS",
    group: "cloud",
    description: "Every range AWS publishes: its services, and its customers' instances, load balancers and Elastic IPs, shared by every AWS customer.",
    docs: "https://docs.aws.amazon.com/vpc/latest/userguide/aws-ip-ranges.html",
  },
  {
    id: "cloudfront",
    label: "Amazon CloudFront",
    group: "cloud",
    parent: "aws",
    description: "Where CloudFront reaches origins from (CLOUDFRONT_ORIGIN_FACING): every distribution's, not only yours.",
    docs: "https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/LocationsOfEdgeServers.html",
  },
  {
    id: "route53-health",
    label: "Route 53 health checks",
    group: "cloud",
    parent: "aws",
    description: "Where Route 53's health checkers send their requests from (ROUTE53_HEALTHCHECKS).",
    docs: "https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/route-53-ip-addresses.html",
  },
  {
    id: "ec2-instance-connect",
    label: "EC2 Instance Connect",
    group: "cloud",
    parent: "aws",
    description: "Where EC2 Instance Connect's SSH sessions from the console come from (EC2_INSTANCE_CONNECT).",
    docs: "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-connect-tutorial.html",
  },
  {
    id: "google",
    label: "Google",
    group: "cloud",
    description: "Google's own ranges: its services, its load balancers' and health checks', and the ranges Google Cloud customers use.",
    docs: "https://support.google.com/a/answer/10026322",
  },
  {
    id: "google-cloud",
    label: "Google Cloud",
    group: "cloud",
    parent: "google",
    description: "The ranges Google Cloud customers' resources use, shared by every customer.",
    docs: "https://cloud.google.com/compute/docs/faq#find_ip_range",
  },
  {
    id: "googlebot",
    label: "Googlebot",
    group: "crawlers",
    parent: "google",
    description: "Where Google Search's crawler comes from.",
    docs: "https://developers.google.com/search/docs/crawling-indexing/verifying-googlebot",
  },
  {
    id: "oracle",
    label: "Oracle Cloud",
    group: "cloud",
    description: "Oracle Cloud Infrastructure's public ranges in every region, shared by every customer.",
    docs: "https://docs.oracle.com/en-us/iaas/Content/General/Concepts/addressranges.htm",
  },
  {
    id: "digitalocean",
    label: "DigitalOcean",
    group: "cloud",
    description: "DigitalOcean's public ranges, shared by every customer.",
    docs: "https://docs.digitalocean.com/platform/",
  },
  {
    id: "linode",
    label: "Linode",
    group: "cloud",
    description: "Akamai Cloud's public ranges (formerly Linode), from the geofeed it publishes itself, shared by every customer.",
    // Akamai's documentation doesn't describe the file; the file says what it is (an RFC 8805 geofeed) in its first lines.
    docs: "https://geoip.linode.com/",
  },
  {
    id: "fastly",
    label: "Fastly",
    group: "edge",
    description: "Fastly's edge: where its CDN reaches origins from, for every Fastly customer.",
    docs: "https://www.fastly.com/documentation/reference/api/utils/public-ip-list/",
  },
  {
    id: "zscaler",
    label: "Zscaler",
    group: "edge",
    description:
      "Zscaler's cloud enforcement nodes on every Zscaler cloud: where its customers' traffic leaves for the internet. Every customer's, not only yours.",
    docs: "https://config.zscaler.com/zscaler.net/cenr",
  },
  {
    id: "netskope",
    label: "Netskope",
    group: "edge",
    description:
      "Netskope NewEdge's data centers: where its customers' steered traffic leaves for the internet, and what apps that only accept some addresses see. Every customer's, except one with dedicated egress addresses, which are its own.",
    docs: "https://docs.netskope.com/en/newedge-ip-ranges-for-allowlisting",
  },
  {
    id: "github",
    label: "GitHub",
    group: "services",
    description:
      "GitHub's own services: the website, the API, Git, Packages, Pages and importers. Not GitHub Actions' runners, which are Azure's shared ranges.",
    docs: "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-githubs-ip-addresses",
  },
  {
    id: "github-hooks",
    label: "GitHub webhooks",
    group: "services",
    parent: "github",
    description: "Where GitHub sends webhooks from.",
    docs: "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-githubs-ip-addresses",
  },
  {
    id: "atlassian",
    label: "Atlassian",
    group: "services",
    description: "Jira, Confluence, Bitbucket, Trello and Atlassian's other cloud products, both where they are and where they send requests from.",
    docs: "https://support.atlassian.com/organization-administration/docs/ip-addresses-and-domains-for-atlassian-cloud-products/",
  },
  {
    id: "okta",
    label: "Okta",
    group: "services",
    description: "Where Okta's cells send requests from, for every customer's org.",
    docs: "https://help.okta.com/en-us/content/topics/security/ip-address-allow-listing.htm",
  },
  {
    id: "microsoft365",
    label: "Microsoft 365",
    group: "services",
    description: "Exchange Online, SharePoint, Teams and the services they share, from Microsoft's web service for Microsoft 365 endpoints.",
    docs: "https://learn.microsoft.com/en-us/microsoft-365/enterprise/microsoft-365-ip-web-service",
  },
  {
    id: "datadog",
    label: "Datadog",
    group: "monitoring",
    description: "Where Datadog's synthetic tests and webhooks come from, on every Datadog site.",
    docs: "https://docs.datadoghq.com/api/latest/ip-ranges/",
  },
  {
    id: "stripe-webhooks",
    label: "Stripe webhooks",
    group: "services",
    description: "Where Stripe sends webhooks from.",
    docs: "https://docs.stripe.com/ips",
  },
  {
    id: "uptimerobot",
    label: "UptimeRobot",
    group: "monitoring",
    description: "UptimeRobot's monitoring locations.",
    docs: "https://uptimerobot.com/help/locations/",
  },
  {
    id: "pingdom",
    label: "Pingdom",
    group: "monitoring",
    description: "Pingdom's probe servers.",
    docs: "https://documentation.solarwinds.com/en/success_center/pingdom/content/topics/pingdom-probe-servers-ip-addresses.htm",
  },
  {
    id: "bingbot",
    label: "Bingbot",
    group: "crawlers",
    description: "Where Bing's crawler comes from.",
    docs: "https://www.bing.com/webmasters/help/how-to-verify-bingbot-3905dc26",
  },
  {
    id: "openai",
    label: "OpenAI bots",
    group: "crawlers",
    description: "GPTBot, OAI-SearchBot and ChatGPT-User: OpenAI's crawlers and the requests ChatGPT makes for its users.",
    docs: "https://platform.openai.com/docs/bots",
  },
  {
    id: "applebot",
    label: "Applebot",
    group: "crawlers",
    description: "Where Apple's crawler comes from.",
    docs: "https://support.apple.com/en-us/119829",
  },
];

export const PUBLIC_LIST_BY_ID = Object.fromEntries(PUBLIC_LISTS.map((l) => [l.id, l])) as Record<PublicListId, PublicList>;

/** How a source file is written, which says how it is read (src/core/public-ranges.ts). */
export type PublicFormat =
  | "aws"
  | "google"
  | "oracle"
  | "csv"
  | "fastly"
  | "github"
  | "atlassian"
  | "okta"
  | "zscaler"
  | "netskope"
  | "microsoft365"
  | "datadog"
  | "stripe"
  | "lines";

/** One file a vendor publishes, and the lists read from it. */
export interface PublicSource {
  id: string;
  url: string;
  format: PublicFormat;
  /** Each list it gives, and the fewest ranges a whole copy has: fewer is a broken download, and the last good copy stays. */
  gives: Partial<Record<PublicListId, number>>;
}

const zscaler = (cloud: string, fewest: number): PublicSource => ({
  id: `zscaler-${cloud}`,
  url: `https://config.zscaler.com/api/${cloud}/cenr/json`,
  format: "zscaler",
  gives: { zscaler: fewest },
});
const datadog = (site: string, fewest: number): PublicSource => ({
  id: `datadog-${site}`,
  url: `https://ip-ranges.${site}/`,
  format: "datadog",
  gives: { datadog: fewest },
});
const google = (id: string, url: string, list: PublicListId, fewest: number): PublicSource => ({ id, url, format: "google", gives: { [list]: fewest } });

/**
 * Every file Keelson reads, at the address its vendor's documentation gives. The fewest counts are well under what
 * each held when this was written (2026-12-09), so a vendor trimming its list is still read.
 */
export const PUBLIC_SOURCES: PublicSource[] = [
  {
    id: "aws",
    url: "https://ip-ranges.amazonaws.com/ip-ranges.json",
    format: "aws",
    gives: { aws: 2000, cloudfront: 20, "route53-health": 10, "ec2-instance-connect": 10 },
  },
  google("google", "https://www.gstatic.com/ipranges/goog.json", "google", 40),
  google("google-cloud", "https://www.gstatic.com/ipranges/cloud.json", "google-cloud", 200),
  google("googlebot", "https://developers.google.com/static/search/apis/ipranges/googlebot.json", "googlebot", 50),
  { id: "oracle", url: "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json", format: "oracle", gives: { oracle: 200 } },
  { id: "digitalocean", url: "https://www.digitalocean.com/geo/google.csv", format: "csv", gives: { digitalocean: 200 } },
  { id: "linode", url: "https://geoip.linode.com/", format: "csv", gives: { linode: 1000 } },
  { id: "fastly", url: "https://api.fastly.com/public-ip-list", format: "fastly", gives: { fastly: 10 } },
  zscaler("zscaler.net", 100),
  zscaler("zscalerone.net", 3),
  zscaler("zscalertwo.net", 100),
  zscaler("zscalerthree.net", 100),
  zscaler("zscloud.net", 100),
  zscaler("zscalerbeta.net", 3),
  zscaler("zscalergov.net", 3),
  zscaler("zscalerten.net", 3),
  // Netskope publishes NewEdge's ranges only in this page's first table; its other ranges are behind a customer login.
  { id: "netskope", url: "https://docs.netskope.com/en/newedge-ip-ranges-for-allowlisting", format: "netskope", gives: { netskope: 3 } },
  { id: "github", url: "https://api.github.com/meta", format: "github", gives: { github: 30, "github-hooks": 2 } },
  { id: "atlassian", url: "https://ip-ranges.atlassian.com/", format: "atlassian", gives: { atlassian: 50 } },
  { id: "okta", url: "https://s3.amazonaws.com/okta-ip-ranges/ip_ranges.json", format: "okta", gives: { okta: 500 } },
  {
    id: "microsoft365",
    // The web service asks for a GUID that names the caller's request; a fixed one, made for Keelson, says nothing about who asks.
    url: "https://endpoints.office.com/endpoints/worldwide?clientrequestid=b10c5ed1-bad1-445f-b386-b919946339a7",
    format: "microsoft365",
    gives: { microsoft365: 30 },
  },
  datadog("datadoghq.com", 20),
  datadog("datadoghq.eu", 5),
  datadog("us3.datadoghq.com", 20),
  datadog("us5.datadoghq.com", 20),
  datadog("ap1.datadoghq.com", 20),
  datadog("ap2.datadoghq.com", 20),
  datadog("ddog-gov.com", 3),
  { id: "stripe-webhooks", url: "https://stripe.com/files/ips/ips_webhooks.json", format: "stripe", gives: { "stripe-webhooks": 5 } },
  { id: "uptimerobot", url: "https://uptimerobot.com/inc/files/ips/IPv4andIPv6.txt", format: "lines", gives: { uptimerobot: 50 } },
  { id: "pingdom-ipv4", url: "https://my.pingdom.com/probes/ipv4", format: "lines", gives: { pingdom: 50 } },
  { id: "pingdom-ipv6", url: "https://my.pingdom.com/probes/ipv6", format: "lines", gives: { pingdom: 10 } },
  google("bingbot", "https://www.bing.com/toolbox/bingbot.json", "bingbot", 10),
  google("openai-gptbot", "https://openai.com/gptbot.json", "openai", 5),
  google("openai-searchbot", "https://openai.com/searchbot.json", "openai", 5),
  google("openai-chatgpt-user", "https://openai.com/chatgpt-user.json", "openai", 50),
  google("applebot", "https://search.developer.apple.com/applebot.json", "applebot", 5),
];

/** The files a list is read from. */
export const sourcesOf = (id: PublicListId): PublicSource[] => PUBLIC_SOURCES.filter((s) => s.gives[id] !== undefined);

/** A list as Keelson last read it, ready to label with. */
export interface PublishedList {
  id: PublicListId;
  /** Canonical ranges, from every file of the list that has been read. */
  ranges: string[];
}

/** How a list stands, for the Known addresses page. */
export interface PublicListStatus {
  id: PublicListId;
  label: string;
  group: PublicListGroup;
  description: string;
  docs: string;
  /** The hosts it is read from. */
  hosts: string[];
  count: number;
  /** When its oldest file was last read whole; null until every file has been. */
  updatedAt: string | null;
  /** What went wrong the last time a file of it was read, when something did. */
  error: string | null;
}

/** GET /api/addresses/published/:id: one list's ranges. */
export interface PublishedRangesResponse {
  id: PublicListId;
  label: string;
  ranges: string[];
}

/** A list's status, from what was read of it. */
export function listStatus(id: PublicListId, read: { count: number; updatedAt: string | null; error: string | null }): PublicListStatus {
  const l = PUBLIC_LIST_BY_ID[id];
  const hosts = [...new Set(sourcesOf(id).map((s) => new URL(s.url).hostname))];
  return { id, label: l.label, group: l.group, description: l.description, docs: l.docs, hosts, ...read };
}

const LABELS = new Set(PUBLIC_LISTS.map((l) => l.label.toLowerCase()));

/** A label one of these lists gives. */
export const isPublicLabel = (label: string): boolean => LABELS.has(label.trim().toLowerCase());
