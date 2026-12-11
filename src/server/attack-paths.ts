// Attack paths (src/shared/attack.ts): for each thing on an entity's map, the way
// that matters most from whoever can send it a request, the ways in its open
// findings give (and an API anyone can call in front of it), the identity it runs
// as and what that identity can do, rated together.
//
// It is a reading of the entity's map (src/server/entity-map.ts) and its findings
// as they are now: the structure is made once per set of scans, and the known
// addresses and triage are joined on every request, so a finding marked fixed,
// accepted or a false positive takes its way in off every path at once. Nothing is
// stored and no finding's severity changes. One entity at a time, as the user may
// see it: a path never crosses entities.
//
// A way in that is a vulnerability says which: for the paths a page shows, the
// vulnerabilities of its kind in each image the thing runs (from the image's
// account's index, src/server/images.ts) or inside the server (from what its
// cloud publishes, `HostVulnLink`) are joined on (`withFound`), the worst few
// named and all of them counted, with the image they are in. From the latest
// scans of the same entity only, like the path itself.
//
// Whether a public exploit exists for one of them is known for every path, not
// only the ones shown, because a path's rating reads it: the finding's own scan
// recorded it (per image, or for the server), so no index is read to rate.

import type { Entity, Repo, Scope } from "../store/repo.ts";
import { namedById, type Finding, type ProviderLinks } from "../shared/api.ts";
import { publicExploitText, readPublicExploit, type PublicExploit } from "../shared/exploitation.ts";
import type { HostVulnLink } from "../shared/hosts.ts";
import { shortDigest } from "../shared/images.ts";
import type { MapNode } from "../shared/map.ts";
import { BUILT_IN } from "../shared/known-addresses.ts";
import { pathsInto, pathText, type ReachGraph, type ReachPath } from "../shared/reach.ts";
import { haystack, holdsWords, searchWords } from "../shared/search.ts";
import {
  ATTACK_EVERY,
  ATTACK_PAGE,
  ATTACK_RATINGS,
  attackTitle,
  byStrength,
  byVulnUrgency,
  FOOTHOLD_CHECKS,
  FOOTHOLD_TEXT,
  FOOTHOLD_VULNS,
  footholdCounts,
  identityText,
  impactOf,
  impactsOf,
  listed,
  rateAttack,
  worthAPath,
  type AttackChain,
  type AttackPathsResponse,
  type AttackRating,
  type AttackStep,
  type Foothold,
  type FootholdFound,
  type FootholdVuln,
  type ImpactFilter,
  type StepFoothold,
} from "../shared/attack.ts";
import type { ProviderId } from "../shared/providers.ts";
import { entityMap, entityView, type EntityMap } from "./entity-map.ts";
import { imagesView, imageVulns } from "./images.ts";
import { guardedThings, thingsOf } from "./map.ts";
import { latestScans, scanMeta } from "./scope.ts";

const RANK: Record<AttackRating, number> = { critical: 0, high: 1, medium: 2, low: 3 };

/** The lists clouds publish of what is inside their servers (`HostVulnLink`). A cloud joins by publishing its own and naming it here. */
const HOST_VULNS = ["awsHostVulns"] as const satisfies readonly (keyof ProviderLinks)[];

/**
 * The finding behind a way in on one thing and, for an image's finding, the images it names that the thing runs: what
 * `withFound` reads to say which vulnerabilities the way in is. Kept beside the way in, never sent.
 */
const behind = new WeakMap<Foothold, { finding: Finding; images: string[] }>();

/** The things each open finding that is a way in is about, on the entity's map. */
function footholdsByThing(m: EntityMap, findings: Finding[]): Map<string, Foothold[]> {
  const s = m.structure;
  const out = new Map<string, Foothold[]>();
  for (const f of findings) {
    const kind = FOOTHOLD_CHECKS[f.checkId];
    if (!kind || f.settled) continue;
    const ids = new Set(thingsOf(s, f));
    // A security group's ports are a way into what it guards.
    if (kind === "remote") for (const id of guardedThings(s, f)) ids.add(id);
    // An image finding is about the workloads that run its images, as its paths are (routes/reach.ts).
    const evidence = f.evidence as { exploit?: unknown; image?: { images?: { key?: string; exploit?: unknown }[] } } | null;
    const images = evidence?.image?.images ?? [];
    const vulnerable = kind === "exploited" || kind === "vulnerable";
    const ran = new Map<string, string[]>();
    // The public exploit the scan recorded for each image the finding names, and for a server's finding, for the server.
    const exploitIn = new Map<string, PublicExploit>();
    const inside = vulnerable ? readPublicExploit(evidence?.exploit) : null;
    for (const i of images) {
      if (!i.key) continue;
      const image = `${f.accountId}~${i.key}`;
      const exploit = vulnerable ? readPublicExploit(i.exploit) : null;
      if (exploit) exploitIn.set(image, exploit);
      for (const id of s.images.get(image) ?? []) {
        ids.add(id);
        const list = ran.get(id);
        if (list) list.push(image);
        else ran.set(id, [image]);
      }
    }
    for (const id of ids) {
      // One for each thing: which of the finding's images it is in differs from thing to thing, and so does whether a
      // public exploit exists for what it runs.
      const mine = ran.get(id) ?? [];
      const hold: Foothold = {
        kind,
        fingerprint: f.fingerprint,
        checkId: f.checkId,
        title: f.title,
        severity: f.severity,
        // A request the server can be made to send is a guess about its code, whatever the setting's finding says.
        confidence: kind === "metadata" ? "likely" : (f.confidence ?? "confirmed"),
        on: null,
        resource: f.resource,
        detail: f.detail,
        exploit: images.length ? (mine.map((image) => exploitIn.get(image)).find((x) => x) ?? null) : inside,
      };
      behind.set(hold, { finding: f, images: mine });
      const list = out.get(id);
      if (list) list.push(hold);
      else out.set(id, [hold]);
    }
  }
  return out;
}

/**
 * Joins what each way in is made of onto paths about to be shown: for a vulnerability, the ones of its kind in each
 * image the thing runs, or inside the server, the worst few named and all counted; for a credential in an image, the
 * image. `inView` is the accounts the page's own view holds (null when it isn't known): an image of another account of
 * the entity is linked with the entity's view. Done for a page's paths and not for every path counted, since it reads
 * the images' indexes.
 */
export function withFound(repo: Repo, m: EntityMap, paths: AttackChain[], inView: Set<string> | null): AttackChain[] {
  let images: ReturnType<typeof imagesView> | null = null;
  const inside = new Map<string, HostVulnLink[]>();
  const insideOf = (accountId: string): HostVulnLink[] => {
    let lists = inside.get(accountId);
    if (!lists) {
      const links = m.scans.find((x) => x.account.id === accountId)?.scan.snap.links ?? {};
      inside.set(accountId, (lists = HOST_VULNS.flatMap((k) => links[k] ?? [])));
    }
    return lists;
  };
  const worst = (all: FootholdVuln[]) => [...all].sort(byVulnUrgency).slice(0, FOOTHOLD_VULNS);
  for (const p of paths)
    for (const f of p.footholds) {
      const from = behind.get(f);
      if (!from || f.found) continue;
      const vulnerable = f.kind === "exploited" || f.kind === "vulnerable";
      const found: FootholdFound[] = [];
      for (const id of from.images) {
        images ??= imagesView(repo, m.whole);
        const row = images.byId.get(id);
        if (!row) continue;
        const all = vulnerable ? (imageVulns(repo, images, id, (v) => footholdCounts(f.kind, v)) ?? []) : [];
        // An image the finding names that holds none of them is another build of the repository: not what this is about.
        if (vulnerable && !all.length) continue;
        found.push({
          name: `${row.repository}${row.tags[0] ? `:${row.tags[0]}` : `@${shortDigest(row.digest)}`}`,
          image: id,
          scope: inView?.has(row.accountId) ? null : `e:${m.entityId}`,
          vulns: worst(all),
          total: all.length,
        });
      }
      if (vulnerable && !from.images.length) {
        // Inside a server: what its cloud's scanner or inventory lists for it, where the cloud publishes that.
        const host = insideOf(from.finding.accountId).find((h) => namedById(from.finding.resource, h.resource));
        const seen = new Set<string>();
        const all = (host?.vulns ?? []).flatMap((v): FootholdVuln[] => {
          if (seen.has(v.id) || !footholdCounts(f.kind, v)) return [];
          seen.add(v.id);
          const likely = { epss: v.epss ?? null, percentile: v.percentile ?? null, exploits: v.exploits ?? [] };
          return [{ id: v.id, severity: v.severity, kev: v.kev, pkg: v.pkg, version: v.version, fixedIn: v.fixedIn, url: null, ...likely }];
        });
        if (host && all.length) found.push({ name: host.resource, image: null, scope: null, vulns: worst(all), total: all.length });
      }
      f.found = found;
    }
  return paths;
}

/** The ways in a path gives into its last step: the thing's own, and an API anyone can call that calls it. */
function waysIn(p: ReachPath, own: Foothold[], byThing: Map<string, Foothold[]>): Foothold[] {
  const direct = p.hops.length === 1;
  const mine = own.filter(
    (f) =>
      // A port its rules open is a way in only when the path reaches the thing itself, not through a load balancer.
      (f.kind !== "remote" || direct) &&
      // An API's own finding is a way into what it calls, not into the API.
      f.kind !== "api" &&
      // Metadata without a token is a way in only for a request someone on the internet can make it send.
      (f.kind !== "metadata" || p.open),
  );
  // Only the API that calls it: one in front of a load balancer in front of it is how a public site is reached anyway.
  const caller = p.hops.length > 1 ? p.hops[p.hops.length - 2] : null;
  const before = caller ? (byThing.get(caller.id) ?? []).filter((f) => f.kind === "api").map((f) => ({ ...f, on: caller.name })) : [];
  return [...mine, ...before].sort(byStrength);
}

const sourcesOf = (p: ReachPath) => p.from.map((r) => r.source);
const sourceName = (label: string) => (label === BUILT_IN.internet ? "The internet" : label === BUILT_IN.unknown ? "Addresses nobody named" : label);

/** The platform a name is in: its node on the map is `host:<name>`. */
const nameProvider = (g: ReachGraph, name: string): ProviderId | null => g.nodes.get(`host:${name.toLowerCase()}`)?.provider ?? null;

function stepsOf(g: ReachGraph, p: ReachPath, thing: MapNode, footholds: Foothold[], path: AttackChain["identity"]): AttackStep[] {
  // One badge per kind of way in on a step, however many findings are of that kind.
  const on = (name: string | null): StepFoothold[] => {
    const kinds = new Map<Foothold["kind"], StepFoothold>();
    footholds.forEach((f, at) => {
      if (f.on !== name) return;
      const had = kinds.get(f.kind);
      if (had) had.of.push(at);
      else kinds.set(f.kind, { kind: f.kind, label: FOOTHOLD_TEXT[f.kind].short, of: [at] });
    });
    return [...kinds.values()];
  };
  const steps: AttackStep[] = [
    {
      role: "source",
      name: p.open ? "The internet" : listed(sourcesOf(p).map(sourceName), 2),
      sub: p.open ? "Anyone" : "Only these addresses",
      provider: null,
      footholds: [],
    },
  ];
  const name = p.names[0];
  if (name) {
    const others = p.names.length + p.otherNames.length - 1;
    steps.push({
      role: "name",
      name: name.name,
      sub: [name.proxied ? "Proxied by Cloudflare" : name.via, others > 0 ? `and ${others} more ${others === 1 ? "name" : "names"}` : ""]
        .filter(Boolean)
        .join(" · "),
      provider: nameProvider(g, name.name),
      footholds: [],
    });
  }
  for (const h of p.hops.slice(0, -1))
    steps.push({ role: "step", name: h.name, sub: [h.kind, h.via].filter(Boolean).join(" · "), provider: h.provider, footholds: on(h.name) });
  const last = p.hops.at(-1);
  steps.push({
    role: "thing",
    name: thing.name,
    sub: [thing.kind, last?.via].filter(Boolean).join(" · "),
    provider: thing.provider,
    footholds: on(null),
  });
  if (path) {
    steps.push({ role: "identity", name: path.name, sub: path.kind, provider: thing.provider, footholds: [] });
    const impacts = impactsOf(path);
    if (impacts[0])
      steps.push({
        role: "impact",
        name: impacts[0].text,
        sub: impacts.length > 1 ? `and ${impacts.length - 1} more` : null,
        provider: null,
        footholds: [],
      });
  }
  return steps;
}

function whyOf(p: ReachPath, thing: MapNode, footholds: Foothold[], identity: AttackChain["identity"]): string {
  const route = pathText(p);
  const reach = p.open
    ? `Anyone on the internet can reach ${thing.name}: ${route}.`
    : `Only ${listed(
        sourcesOf(p).map((s) => (s === BUILT_IN.unknown ? "addresses nobody named" : s)),
        3,
      )} can reach ${thing.name}: ${route}.`;
  // A public exploit is said where it is what makes the way in sure (a vulnerability attackers already exploit is sure
  // without one), once for each vulnerability.
  const said = new Set<string>();
  const exploit = (f: Foothold) => {
    if (f.kind !== "vulnerable" || !f.exploit || said.has(f.exploit.id)) return "";
    said.add(f.exploit.id);
    return `, with ${publicExploitText(f.exploit)}`;
  };
  const ways = footholds
    .slice(0, 3)
    .map((f) => `${f.title}${f.on ? ` (on ${f.on})` : ""}${exploit(f)}${f.confidence === "likely" ? ", likely" : ""}`)
    .join("; ");
  const more = footholds.length > 3 ? `, and ${footholds.length - 3} more` : "";
  const as = identity
    ? `Whoever gets in acts as the ${identity.kind} ${identity.name}, which ${identityText(identity)}${identity.limit ? ` (${identity.limit} takes some of its access away)` : ""}.`
    : "Keelson doesn't know an identity it runs as, so what it reaches beyond itself isn't judged.";
  return `${reach} The way in: ${ways}${more}. ${as}`;
}

/** Every attack path into what one entity holds, as this user may see it, worst first. */
export function entityAttackPaths(repo: Repo, m: EntityMap, entity: Entity): AttackChain[] {
  const { view, graph, findings } = entityView(repo, m);
  return pathsFor(graph, view.nodes, footholdsByThing(m, findings), entity);
}

/**
 * The paths one image is a way in on: into the things that run it, through a finding about it. With what each way in
 * is made of, and linked with the entity's own view, since an image's page is opened from any.
 */
export function imageAttackPaths(repo: Repo, m: EntityMap, entity: Entity, imageId: string): AttackChain[] {
  const paths = entityAttackPaths(repo, m, entity).filter((p) => p.footholds.some((f) => behind.get(f)?.images.includes(imageId)));
  return withFound(repo, m, paths, null);
}

function pathsFor(graph: ReachGraph, nodes: MapNode[], byThing: Map<string, Foothold[]>, entity: Entity): AttackChain[] {
  const out: AttackChain[] = [];
  for (const n of nodes) {
    if (n.column === "names" || n.column === "code" || n.outside || !n.accountId) continue;
    const own = byThing.get(n.id) ?? [];
    const identity = n.identity ?? null;
    if (!own.length && !identity) continue;
    // Of every way to it, the one that makes the worst path: open before restricted, then by what it lets in.
    let best: { p: ReachPath; footholds: Foothold[]; rating: AttackRating; confidence: AttackChain["confidence"] } | null = null;
    for (const p of pathsInto(graph, n.id).paths) {
      if (!p.from.length) continue;
      const footholds = waysIn(p, own, byThing);
      if (!worthAPath(footholds, identity)) continue;
      const r = rateAttack(p.open, footholds, identity);
      if (!best || RANK[r.rating] < RANK[best.rating] || (r.rating === best.rating && p.open && !best.p.open)) best = { p, footholds, ...r };
    }
    if (!best) continue;
    const { p, footholds } = best;
    const sources = sourcesOf(p);
    const platforms = [
      ...new Set([p.names[0] ? nameProvider(graph, p.names[0].name) : null, ...p.hops.map((h) => h.provider), n.provider].filter((x): x is ProviderId => !!x)),
    ];
    out.push({
      key: n.id,
      rating: best.rating,
      confidence: best.confidence,
      title: attackTitle({ open: p.open, sources: sources.map(sourceName), thing: n.name, footholds, identity }),
      why: whyOf(p, n, footholds, identity),
      entityId: entity.id,
      entity: entity.name,
      accountId: n.accountId!,
      account: n.account ?? "",
      provider: n.provider,
      thing: { id: n.id, name: n.name, kind: n.kind, place: n.sectionLabel, link: n.link },
      open: p.open,
      sources,
      route: pathText(p),
      steps: stepsOf(graph, p, n, footholds, identity),
      footholds,
      identity,
      impacts: impactsOf(identity),
      platforms,
    });
  }
  return out.sort(
    (a, b) =>
      RANK[a.rating] - RANK[b.rating] ||
      Number(b.confidence === "confirmed") - Number(a.confidence === "confirmed") ||
      Number(b.open) - Number(a.open) ||
      a.thing.name.localeCompare(b.thing.name),
  );
}

export interface AttackQuery {
  q: string;
  /** One thing's path, by its key (a finding's page links to it). */
  thing: string | null;
  rating: AttackRating | null;
  platform: ProviderId | null;
  impact: ImpactFilter | null;
  offset: number;
  every: boolean;
}

const textOf = (p: AttackChain) =>
  haystack([p.title, p.thing.name, p.thing.kind, p.account, p.entity, p.route, p.identity?.name, ...p.footholds.map((f) => `${f.checkId} ${f.title}`)]);

/** The paths into what the accounts in view hold: each entity's, never mixed, filtered and paged. */
export function attackPaths(repo: Repo, scope: Scope, limit: number[] | null, query: AttackQuery): AttackPathsResponse {
  const scans = latestScans(repo, scope);
  const inView = new Set(scope.accounts.map((a) => a.id));
  const all: AttackChain[] = [];
  const maps = new Map<number, EntityMap>();
  for (const id of new Set(scope.accounts.map((a) => a.entityId))) {
    const entity = repo.entities.get(id);
    const m = entity && entityMap(repo, id, limit);
    // Only what the accounts in view hold, though its way in can start in another account of the entity.
    if (m) {
      maps.set(id, m);
      all.push(...entityAttackPaths(repo, m, entity).filter((p) => inView.has(p.accountId)));
    }
  }
  all.sort((a, b) => RANK[a.rating] - RANK[b.rating] || Number(b.open) - Number(a.open) || a.thing.name.localeCompare(b.thing.name));
  const counts = Object.fromEntries(ATTACK_RATINGS.map((r) => [r, 0])) as Record<AttackRating, number>;
  for (const p of all) counts[p.rating]++;
  const words = searchWords(query.q);
  const matches = all.filter(
    (p) =>
      (!query.thing || p.key === query.thing) &&
      (!query.rating || p.rating === query.rating) &&
      (!query.platform || p.platforms.includes(query.platform)) &&
      (!query.impact || impactOf(p) === query.impact) &&
      holdsWords(textOf(p), words),
  );
  const offset = Math.max(0, Math.min(query.offset, Math.max(0, matches.length - 1)));
  const shown = query.every ? matches.slice(0, ATTACK_EVERY) : matches.slice(offset, offset + ATTACK_PAGE);
  // What each way in is made of, for the paths sent and no others.
  for (const [id, m] of maps)
    withFound(
      repo,
      m,
      shown.filter((p) => p.entityId === id),
      inView,
    );
  return {
    scan: scanMeta(scans),
    paths: shown,
    total: matches.length,
    all: all.length,
    counts,
    platforms: [...new Set(all.flatMap((p) => p.platforms))].sort(),
    offset,
  };
}
