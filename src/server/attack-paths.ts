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

import type { Entity, Repo, Scope } from "../store/repo.ts";
import type { Finding } from "../shared/api.ts";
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
  FOOTHOLD_CHECKS,
  FOOTHOLD_TEXT,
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
  type ImpactFilter,
} from "../shared/attack.ts";
import type { ProviderId } from "../shared/providers.ts";
import { entityMap, entityView, type EntityMap } from "./entity-map.ts";
import { guardedThings, thingsOf } from "./map.ts";
import { latestScans, scanMeta } from "./scope.ts";

const RANK: Record<AttackRating, number> = { critical: 0, high: 1, medium: 2, low: 3 };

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
    const images = (f.evidence as { image?: { images?: { key?: string }[] } } | null)?.image?.images ?? [];
    for (const i of images) if (i.key) for (const id of s.images.get(`${f.accountId}~${i.key}`) ?? []) ids.add(id);
    const hold: Foothold = {
      kind,
      fingerprint: f.fingerprint,
      checkId: f.checkId,
      title: f.title,
      severity: f.severity,
      // A request the server can be made to send is a guess about its code, whatever the setting's finding says.
      confidence: kind === "metadata" ? "likely" : (f.confidence ?? "confirmed"),
      on: null,
    };
    for (const id of ids) out.set(id, [...(out.get(id) ?? []), hold]);
  }
  return out;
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
  const on = (name: string | null) => [...new Set(footholds.filter((f) => f.on === name).map((f) => FOOTHOLD_TEXT[f.kind].short))];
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
  const ways = footholds
    .slice(0, 3)
    .map((f) => `${f.title}${f.on ? ` (on ${f.on})` : ""}${f.confidence === "likely" ? ", likely" : ""}`)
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
  for (const id of new Set(scope.accounts.map((a) => a.entityId))) {
    const entity = repo.entities.get(id);
    const m = entity && entityMap(repo, id, limit);
    // Only what the accounts in view hold, though its way in can start in another account of the entity.
    if (m) all.push(...entityAttackPaths(repo, m, entity).filter((p) => inView.has(p.accountId)));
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
  return {
    scan: scanMeta(scans),
    paths: query.every ? matches.slice(0, ATTACK_EVERY) : matches.slice(offset, offset + ATTACK_PAGE),
    total: matches.length,
    all: all.length,
    counts,
    platforms: [...new Set(all.flatMap((p) => p.platforms))].sort(),
    offset,
  };
}
