// The catalog's reach and attack paths tables: how each thing on an entity's map is
// reached from outside, and the attack paths into what it holds, as the Map, "How it is
// reached" and the Attack paths page work them out. Each is an entity pass over the
// entity's map (src/server/entity-map.ts), so a thing in one account can be reached
// through another of the entity's, and never through another entity's.

import { ATTACK_RATINGS, FOOTHOLD_KINDS } from "../../attack.ts";
import { MAP_COLUMNS } from "../../map.ts";
import type { TableDef } from "../types.ts";
import { anyAccount, checkId, col, listed, opt, sameAccount, severity } from "./core.ts";

const LAYERS = MAP_COLUMNS.map((c) => c.id);
const VERDICTS = ["internet", "restricted", "internal", "none"] as const;
const CONFIDENCES = ["confirmed", "likely"] as const;
const IMPACTS = ["admin", "data", "host"] as const;
/** Paths name what their identity reaches as resource_identity_data.names does, a database user's name among them. */
const DATA_NAMES = "a database user's name can be a person's, as in resource_identity_data.names.";

/** A thing on the entity's map, as thing_reach.thing_key names it in the same account. */
const thingKey = (description: string, table = "thing_reach") =>
  col("thing_key", "text", description, "computed: the map node's ID (mapStructure in src/server/map.ts)", { joins: [sameAccount(table, "thing_key")] });

export const EXPOSURE_TABLES: readonly TableDef[] = [
  {
    name: "thing_reach",
    group: "exposure",
    scope: "account",
    description:
      "Every thing on the entity's map (its hostnames, entry points, servers, containers, functions, databases, buckets and repositories) with how it is reached from outside, as \"How it is reached\" says it. A thing is in the account that holds it; a hostname no connected account serves is in the entity's Sonar account, and left out when Sonar doesn't watch the entity.",
    columns: [
      col(
        "thing_key",
        "text",
        "The thing's ID on the entity's map, unique in the entity. attack_paths names it the same way.",
        "computed: the map node's ID (mapStructure in src/server/map.ts)",
      ),
      col(
        "layer",
        "text",
        `${listed(LAYERS)} The Map's column it is drawn in: hostnames, entry points (load balancers, CDNs), compute, data, and the repositories what runs is built from.`,
        "computed: MapNode.column",
        { values: LAYERS },
      ),
      col("kind", "text", 'What it is, in its platform\'s words: "EC2 instance", "Application load balancer", "Hostname".', "computed: MapNode.kind"),
      col("name", "text", "Its name, as the Map shows it.", "computed: MapNode.name"),
      opt(
        "location",
        "text",
        'Its region ("Global" for a service global to its account), or for a hostname its DNS zone. NULL: none, such as a repository or a Vercel project.',
        "computed: MapNode.section without its account",
        { nullMeans: "none" },
      ),
      opt("link", "text", "Its console page. NULL: none.", "computed: MapNode.link", { role: "console_link", nullMeans: "none" }),
      opt("resource_key", "text", "Its resource row. NULL: it isn't made from one.", "computed: MapNode.madeFrom.resource, found as resources.resource_key", {
        joins: [sameAccount("resources", "resource_key")],
        nullMeans: "none",
      }),
      opt("workload_key", "text", "The workload it runs as. NULL: it isn't one.", "computed: MapNode.madeFrom.workload, as workloadKeyOf", {
        joins: [sameAccount("workloads", "workload_key")],
        nullMeans: "none",
      }),
      opt("hostname", "text", "For a hostname, the name itself, lowercase. NULL: not a hostname.", "computed: MapNode.madeFrom.hostname", {
        joins: [anyAccount("dns_records", "hostname")],
        nullMeans: "none",
      }),
      opt("ip", "inet", "A public address it holds. NULL: none the map knows of.", "computed: MapNode.madeFrom.ip", {
        joins: [sameAccount("public_addresses", "ip")],
        nullMeans: "none",
      }),
      opt("project_id", "text", "For a Vercel project, its ID. NULL: not a Vercel project.", "computed: MapNode.madeFrom.project", {
        joins: [sameAccount("vercel_projects", "project_id")],
        nullMeans: "none",
      }),
      opt("repository", "text", "For a repository or a Pages site, the repository's name. NULL: neither.", "computed: MapNode.madeFrom.repository", {
        joins: [sameAccount("repositories", "name")],
        nullMeans: "none",
      }),
      col(
        "verdict",
        "text",
        `${listed([...VERDICTS])} internet: anyone can reach it; restricted: only some addresses can; internal: nothing outside connects to it; none: a repository, or a hostname that leads to nothing connected. For a hostname, what its records lead to first.`,
        "computed: reachSummary(graph, thing).verdict (src/shared/reach.ts)",
        { values: VERDICTS },
      ),
      col("summary", "text", "How it is reached, in the sentence the reach dialog starts with.", "computed: reachSummary(graph, thing).summary"),
      col(
        "sources",
        "json",
        'Who can send it a request, by the known addresses\' labels, as the route diagram\'s sources: "Internet", "Cloudflare", "Own NAT gateway", "Own address", "Unknown" (public ranges nobody named), or a tag. A request for a name Cloudflare proxies is anyone\'s. With only the entity\'s own addresses, the verdict is internal. Empty when no public address is let in.',
        "computed: reachSummary(graph, thing).sources",
        { role: "labels" },
      ),
      col(
        "bypass",
        "boolean",
        "A way anyone can take skips something in front of it: Cloudflare's proxy, a load balancer, or an API's custom domain.",
        "computed: reachSummary(graph, thing).bypass",
      ),
    ],
    key: ["thing_key"],
    indexes: [["verdict"], ["resource_key"], ["hostname"]],
    platforms: "all",
    entityPass: true,
  },
  {
    name: "attack_paths",
    group: "exposure",
    scope: "account",
    description:
      "The Attack paths page's paths: for each thing the outside reaches with a way in (an open finding of the checks attack paths read), when its identity reaches something or the way in is sure (attack_path_ways_in.sure), its worst path, in the account that holds the thing. Rated from who can send the request, how sure the way in is and what the identity reaches; no finding's severity changes.",
    columns: [
      thingKey("The thing the path leads into, as thing_reach.thing_key in the same account."),
      severity("rating", `${listed(ATTACK_RATINGS)} The path's rating.`, "computed: rateAttack (src/shared/attack.ts)", { values: ATTACK_RATINGS }),
      col("confidence", "text", "confirmed or likely. confirmed: one of its ways in is.", "computed: rateAttack", { values: CONFIDENCES }),
      col("title", "text", `The path in a line, as the page titles it. It names data its identity reaches, and ${DATA_NAMES}`, "computed: AttackChain.title", {
        pii: true,
      }),
      col(
        "why",
        "text",
        `Why it is rated so, in a few sentences: the way, the way in, and what the identity gives. It names data its identity reaches, and ${DATA_NAMES}`,
        "computed: AttackChain.why",
        { pii: true },
      ),
      col("from_internet", "boolean", "Anyone on the internet can take it.", "computed: AttackChain.open"),
      col(
        "sources",
        "json",
        'Who can send the request, by the known addresses\' labels of its first step ("Internet", "Cloudflare", "Unknown", or a tag). The entity\'s own addresses are never one.',
        "computed: AttackChain.sources",
        { role: "labels" },
      ),
      col("route", "text", 'The way in a few words: "app.example.com → web-alb", "directly, on tcp 22".', "computed: AttackChain.route"),
      col(
        "steps",
        "json",
        `The chain as the page draws it, one object per step: role (source, name, step, thing, identity or impact), name, sub (what it is, or null), platform (or null) and ways_in (the fingerprints of the ways in on that step, as attack_path_ways_in names them). The impact step names data its identity reaches, and ${DATA_NAMES}`,
        "computed: AttackChain.steps",
        { pii: true },
      ),
      col(
        "impact",
        "text",
        `${listed([...IMPACTS])} admin: its identity has administrator access or can give itself more; data: it reaches secrets or data; host: only the thing itself.`,
        "computed: impactOf(AttackChain)",
        { values: IMPACTS },
      ),
      col("platforms", "json", "Every platform its steps are on.", "computed: AttackChain.platforms"),
    ],
    key: ["thing_key"],
    indexes: [["rating"]],
    platforms: "all",
    entityPass: true,
  },
  {
    name: "attack_path_ways_in",
    group: "exposure",
    scope: "account",
    description:
      "The ways in of each attack path: the open findings it is taken through, one row per finding, in the account that holds the path's thing. A finding can be in another account of the entity: join findings on fingerprint alone.",
    columns: [
      thingKey("The path, as attack_paths.thing_key in the same account.", "attack_paths"),
      col("fingerprint", "text", "The finding, as findings.fingerprint in whichever account of the entity holds it.", "computed: Foothold.fingerprint", {
        role: "fingerprint",
        joins: [anyAccount("findings", "fingerprint")],
      }),
      checkId("The finding's check.", "computed: Foothold.checkId"),
      col("title", "text", "The finding's title.", "computed: Foothold.title"),
      severity("severity", "The finding's severity.", "computed: Foothold.severity"),
      col("confidence", "text", "confirmed or likely, as the path counts it (IMDSv1 is always likely).", "computed: Foothold.confidence", {
        values: CONFIDENCES,
      }),
      col(
        "way_in",
        "text",
        `${listed(FOOTHOLD_KINDS)} The kind of way in: a vulnerability attackers exploit, critical or high ones with a fix, remote administration or a database anyone can reach, an API route anyone can call, a stored credential, or IMDSv1.`,
        "computed: FOOTHOLD_CHECKS[check_id]",
        { values: FOOTHOLD_KINDS },
      ),
      opt("on_step", "text", "The step it is on, such as the API in front of a function. NULL: the thing itself.", "computed: Foothold.on", {
        nullMeans: "none",
      }),
      col(
        "sure",
        "boolean",
        "It counts as sure in the rating: confirmed, and a vulnerability attackers exploit, a critical one, or one a public exploit exists for.",
        "computed: footholdStrength(foothold) = 2",
      ),
      opt(
        "exploit_vuln_id",
        "text",
        "The worst vulnerability of its kind in what the thing runs that a public exploit exists for, as the finding's scan recorded it. NULL: none, or not a vulnerability.",
        "computed: Foothold.exploit.id",
        { nullMeans: "none" },
      ),
      opt(
        "public_exploits",
        "json",
        'Which collections hold an exploit for it ("metasploit", "nuclei"). NULL: none, as exploit_vuln_id.',
        "computed: Foothold.exploit.exploits",
        { nullMeans: "none" },
      ),
    ],
    key: ["thing_key", "fingerprint"],
    indexes: [["fingerprint"]],
    narrow: true,
    platforms: "all",
    entityPass: true,
  },
];
