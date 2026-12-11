// One entity's map structure (src/server/map.ts), made once per set of its scans
// and kept for the app. The Map page, how a thing is reached (routes/reach.ts) and
// the resource finder (src/server/finder.ts) read the same one, so a thing's paths
// on an image's page are the lines the Map draws.
//
// The structure is the whole entity as the user may see it: what an account in view
// leads to can be in another of its accounts. Never another entity's.

import type { Repo, Scope } from "../store/repo.ts";
import { displayName } from "../store/repo.ts";
import type { Finding } from "../shared/api.ts";
import { reachGraph, type ReachGraph } from "../shared/reach.ts";
import type { MapView } from "../shared/map.ts";
import { latestScans, scopeFindings, type AccountScan } from "./scope.ts";
import { imagesView } from "./images.ts";
import { mapStructure, mapView, type MapStructure } from "./map.ts";
import type { EntityScan } from "./locate.ts";

/** Structures kept per app, one per entity and set of scans: a handful of entities are looked at between scans. */
const KEPT = 8;
const kept = new WeakMap<Repo, Map<string, MapStructure>>();

export interface EntityMap {
  entityId: number;
  /** The entity as this user may see it: the view its map, and what is joined onto it, are made from. */
  whole: Scope;
  /** The entity's latest scans, every account the user may see in it. */
  scans: AccountScan[];
  structure: MapStructure;
}

/** The scans in the shape the map and `locate` read. */
export const entityScans = (scans: AccountScan[]): EntityScan[] =>
  scans.map((s) => ({ provider: s.account.provider, accountId: s.account.id, account: displayName(s.account), snap: s.scan.snap }));

/** The entity's map structure as this user may see it; null when they may not see the entity. */
export function entityMap(repo: Repo, entityId: number, limit: number[] | null): EntityMap | null {
  const whole = repo.resolveScope(`e:${entityId}`, limit);
  if (!whole) return null;
  const scans = latestScans(repo, whole);
  // An account's name is on its things, so a new name makes the structure again, as a new scan does.
  const signature = `${entityId}|${scans.map((s) => `${s.account.id}:${s.scan.id}:${displayName(s.account)}`).join(",")}`;
  let cache = kept.get(repo);
  if (!cache) kept.set(repo, (cache = new Map()));
  let structure = cache.get(signature);
  if (!structure) {
    const images = imagesView(repo, whole);
    structure = mapStructure({
      scans: entityScans(scans),
      workloads: images.workloads,
      buildersOf: (id) => images.byId.get(id)?.builtBy ?? [],
    });
    cache.set(signature, structure);
    while (cache.size > KEPT) cache.delete(cache.keys().next().value!);
  }
  return { entityId, whole, scans, structure };
}

/** The entity's map as it reads now (its known addresses and open findings joined), with the graph paths are walked on. */
export function entityView(repo: Repo, m: EntityMap, findings?: Finding[]): { view: MapView; graph: ReachGraph; findings: Finding[] } {
  const all = findings ?? scopeFindings(repo, m.scans, repo.settings.get());
  const view = mapView(m.structure, repo.addresses.book(m.entityId), all);
  return { view, graph: reachGraph(view), findings: all };
}
