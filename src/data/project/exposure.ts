// The projectors of the reach and attack paths tables: an entity pass each, over the
// entity's map as the pages make it (entityMapOf in src/server/entity-map.ts), so a
// thing's verdict here is the one "How it is reached" gives, and a path is the one the
// Attack paths page lists. The map is made once per set of scans and kept by the store,
// each entity's newest, so a pass that only triage, the known addresses or the day queued
// reads it again without making it again, however many entities passed in between.
//
// `thing_reach` reads no finding and no account's name: no column holds either.
// `attack_paths` reads the ways in's findings with triage on the writer's day, through
// the pages' own scopeFindings, so "fixed" or an accepted risk ends a path here as there.

import { entityMapOf, type EntityMap, entityView, KEPT_FOR_WRITER } from "../../server/entity-map.ts";
import { entityAttackPaths } from "../../server/attack-paths.ts";
import { latestScans, scopeFindings } from "../../server/scope.ts";
import { type AttackChain, FOOTHOLD_CHECKS, footholdStrength, impactOf } from "../../shared/attack.ts";
import type { MapNode } from "../../shared/map.ts";
import { PROVIDER_INFO } from "../../shared/providers.ts";
import { reachSummary } from "../../shared/reach.ts";
import type { Account, Repo } from "../../store/repo.ts";
import { NOT_SCANNED } from "./core.ts";
import { entityScope, withScans } from "./entity.ts";
import { workloadKeyOf } from "./images.ts";
import { type ResourceKeyFinder, resourceKeyFinder } from "./keys.ts";
import type { EntityInput, EntityProjector, ProjectorSet, Row, TableOutput } from "./types.ts";

/** The checks whose findings are ways in: the only triage attack_paths reads. */
const isFoothold = (checkId: string): boolean => Object.hasOwn(FOOTHOLD_CHECKS, checkId);

/** The entity's map from the scans the pass was given, read through a store that sees only those as the latest. */
function mapOf(input: EntityInput): { repo: Repo; m: EntityMap } {
  const repo = withScans(input.repo, input.scans);
  const scope = entityScope(input.entity, input.accounts);
  return { repo, m: entityMapOf(repo, scope, latestScans(repo, scope), input.now, KEPT_FOR_WRITER) };
}

/**
 * The account a thing's row is in: the one the map gives it, else for a hostname no connected account serves, the
 * entity's Sonar account. Null leaves the thing out.
 */
function accountOf(n: MapNode, sonar: string | null): string | null {
  return n.accountId ?? (n.column === "names" ? sonar : null);
}

/** Where a thing is, without its account: its region, or a hostname's zone. */
function locationOf(n: MapNode): string | null {
  if (n.section.startsWith("zone:")) return n.section.slice("zone:".length) || null;
  const bar = n.section.indexOf("|");
  return (bar < 0 ? "" : n.section.slice(bar + 1)) || null;
}

/** Every account's projection, with an account the pass has no done scan of empty and said so. */
function* perAccount(
  tables: readonly string[],
  accounts: readonly Account[],
  scans: EntityInput["scans"],
  rowsOf: (accountId: string, table: string) => readonly Row[],
): Iterable<TableOutput & { accountId: string }> {
  for (const a of accounts)
    for (const table of tables)
      yield scans.has(a.id) ? { accountId: a.id, table, rows: rowsOf(a.id, table) } : { accountId: a.id, table, rows: [], status: NOT_SCANNED };
}

const thingReach: EntityProjector = {
  tables: ["thing_reach"],
  alsoReads: { addresses: true },
  *project(input: EntityInput): Iterable<TableOutput & { accountId: string }> {
    const { repo, m } = mapOf(input);
    // No column carries a finding: the map is read without any.
    const { view, graph } = entityView(repo, m, []);
    const sonar = input.accounts.find((a) => PROVIDER_INFO[a.provider].perEntity === true && input.scans.has(a.id))?.id ?? null;
    const finders = new Map<string, ResourceKeyFinder>();
    const finderOf = (accountId: string): ResourceKeyFinder => {
      let f = finders.get(accountId);
      if (!f) finders.set(accountId, (f = resourceKeyFinder(input.scans.get(accountId)?.snap.resources?.rows ?? [])));
      return f;
    };
    const rows = new Map<string, Row[]>();
    for (const n of view.nodes) {
      const accountId = accountOf(n, sonar);
      if (!accountId || !input.scans.has(accountId)) continue;
      const said = reachSummary(graph, n.id);
      if (!said) continue;
      const made = n.madeFrom ?? {};
      // What the thing was made from names rows of its own account only: another account's row is that account's thing.
      const own = accountId === n.accountId;
      const resource = own && made.resource ? finderOf(accountId).find(made.resource.region, made.resource.id, made.resource.kind) : null;
      const list = rows.get(accountId) ?? [];
      list.push({
        thing_key: n.id,
        layer: n.column,
        kind: n.kind,
        name: n.name,
        location: locationOf(n),
        link: n.link,
        resource_key: resource,
        workload_key: own && made.workload ? workloadKeyOf(made.workload) : null,
        hostname: made.hostname ?? null,
        ip: own ? (made.ip ?? null) : null,
        project_id: own ? (made.project ?? null) : null,
        repository: own ? (made.repository ?? null) : null,
        verdict: said.verdict,
        summary: said.summary,
        sources: said.sources,
        bypass: said.bypass,
      });
      rows.set(accountId, list);
    }
    yield* perAccount(this.tables, input.accounts, input.scans, (accountId) => rows.get(accountId) ?? []);
  },
};

/** A path's own row: everything but its ways in, which are rows of their own, and its account's name, which no row holds. */
function pathRow(p: AttackChain): Row {
  return {
    thing_key: p.key,
    rating: p.rating,
    confidence: p.confidence,
    title: p.title,
    why: p.why,
    from_internet: p.open,
    sources: p.sources,
    route: p.route,
    steps: p.steps.map((s) => ({
      role: s.role,
      name: s.name,
      sub: s.sub,
      platform: s.provider,
      ways_in: [...new Set(s.footholds.flatMap((sf) => sf.of.map((at) => p.footholds[at].fingerprint)))],
    })),
    impact: impactOf(p),
    platforms: p.platforms,
  };
}

/** A path's ways in, one row per finding (the strongest first, as the path holds them). */
function wayInRows(p: AttackChain): Row[] {
  const seen = new Set<string>();
  const out: Row[] = [];
  for (const f of p.footholds) {
    if (seen.has(f.fingerprint)) continue;
    seen.add(f.fingerprint);
    out.push({
      thing_key: p.key,
      fingerprint: f.fingerprint,
      check_id: f.checkId,
      title: f.title,
      severity: f.severity,
      confidence: f.confidence,
      way_in: f.kind,
      on_step: f.on,
      sure: footholdStrength(f) === 2,
      exploit_vuln_id: f.exploit?.id ?? null,
      public_exploits: f.exploit ? [...f.exploit.exploits] : null,
    });
  }
  return out;
}

const attackPaths: EntityProjector = {
  tables: ["attack_paths", "attack_path_ways_in"],
  alsoReads: { triage: isFoothold, addresses: true, day: true },
  *project(input: EntityInput): Iterable<TableOutput & { accountId: string }> {
    const { repo, m } = mapOf(input);
    // The pages' own rule for which findings are open, on the writer's day; only ways in matter to a path.
    const findings = scopeFindings(repo, m.scans, input.settings, input.today).filter((f) => isFoothold(f.checkId));
    const byAccount = new Map<string, AttackChain[]>();
    for (const p of entityAttackPaths(repo, m, input.entity, findings)) {
      const list = byAccount.get(p.accountId) ?? [];
      list.push(p);
      byAccount.set(p.accountId, list);
    }
    yield* perAccount(this.tables, input.accounts, input.scans, (accountId, table) => {
      const paths = byAccount.get(accountId) ?? [];
      return table === "attack_paths" ? paths.map(pathRow) : paths.flatMap(wayInRows);
    });
  },
};

export const projectors: ProjectorSet = { entity: [thingReach, attackPaths] };
