// One entity's map structure (src/server/map.ts), made once per set of its scans
// and kept for the app. The Map page, how a thing is reached (routes/reach.ts) and
// the resource finder (src/server/finder.ts) read the same one, so a thing's paths
// on an image's page are the lines the Map draws.
//
// The structure is the whole entity as the user may see it: what an account in view
// leads to can be in another of its accounts. Never another entity's.

import type { Store } from "../store/db.ts";
import type { Repo, Scope } from "../store/repo.ts";
import { displayName } from "../store/repo.ts";
import type { Finding } from "../shared/api.ts";
import { reachGraph, type ReachGraph } from "../shared/reach.ts";
import type { MapView } from "../shared/map.ts";
import { latestScans, scopeFindings, type AccountScan } from "./scope.ts";
import { imagesView } from "./images.ts";
import { mapStructure, mapView, type MapStructure } from "./map.ts";
import type { EntityScan } from "./locate.ts";

/**
 * Structures kept per store: each entity's newest, the one for the set of scans it was last made from (a new set
 * replaces it). Kept by the store, not by a Repo, so the SQL data's writer, which makes a Repo over one store for every
 * batch, finds the structure its last pass made as the pages do. Pages look at a handful of entities between scans
 * (`KEPT`); the writer goes over every entity on a scan, a change to the vendors' lists and each day, then again over one
 * for a triage change, so it keeps more (`KEPT_FOR_WRITER`), or that one entity's map would be made again.
 */
const KEPT = 8;
export const KEPT_FOR_WRITER = 64;
const kept = new WeakMap<Store, Map<number, { signature: string; structure: MapStructure }>>();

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
  return entityMapOf(repo, whole, latestScans(repo, whole));
}

/**
 * The map structure of one entity's view (`whole`, the entity's own scope) from these scans, its latest: made once per
 * set of scans and kept. The SQL data's writer calls it with the entity's scope over the scans its pass was given, and
 * its own clock (`now`, which only says which images were pulled lately; nothing the map draws depends on it), and
 * keeps up to `keep` entities' structures.
 */
export function entityMapOf(repo: Repo, whole: Scope, scans: AccountScan[], now = Date.now(), keep = KEPT): EntityMap {
  const entityId = whole.entity?.id ?? whole.accounts[0]?.entityId ?? 0;
  // An account's name is on its things, so a new name makes the structure again, as a new scan does.
  const signature = `${entityId}|${scans.map((s) => `${s.account.id}:${s.scan.id}:${displayName(s.account)}`).join(",")}`;
  let cache = kept.get(repo.store);
  if (!cache) kept.set(repo.store, (cache = new Map()));
  const found = cache.get(entityId);
  // The entity used last stays longest.
  cache.delete(entityId);
  let structure: MapStructure;
  if (found?.signature === signature) structure = found.structure;
  else {
    const images = imagesView(repo, whole, now);
    structure = mapStructure({
      scans: entityScans(scans),
      workloads: images.workloads,
      buildersOf: (id) => images.byId.get(id)?.builtBy ?? [],
    });
  }
  cache.set(entityId, { signature, structure });
  while (cache.size > keep) cache.delete(cache.keys().next().value!);
  return { entityId, whole, scans, structure };
}

/** The entity's map as it reads now (its known addresses and open findings joined), with the graph paths are walked on. */
export function entityView(repo: Repo, m: EntityMap, findings?: Finding[]): { view: MapView; graph: ReachGraph; findings: Finding[] } {
  const all = findings ?? scopeFindings(repo, m.scans, repo.settings.get());
  const view = mapView(m.structure, repo.addresses.book(m.entityId), all);
  return { view, graph: reachGraph(view), findings: all };
}
