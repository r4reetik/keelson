// The map (src/shared/map.ts): one entity's infrastructure as things and the lines
// between them, for the accounts in view. One entity is drawn at a time, since
// entities are different companies and nothing links them; ?entity=<id> picks
// which, among the entities the view holds.
//
// What a scan decides (src/server/map.ts, `mapStructure`) is made once per set of
// the entity's scans and kept. Who each thing lets in, by the known addresses,
// and its open findings are joined on every request, so an edit to either shows
// at once.

import type { AppContext } from "../env.ts";
import type { Routes } from "../router.ts";
import { displayName } from "../../store/repo.ts";
import { coverage, latestScans, scanMeta, scopeFindings } from "../scope.ts";
import { imagesView } from "../images.ts";
import { mapStructure, mapView, type MapStructure } from "../map.ts";
import type { MapResponse } from "../../shared/map.ts";

/** Structures kept, one per entity and set of scans: a handful of entities are looked at between scans. */
const KEPT = 8;

export function mapRoutes(r: Routes, { repo }: AppContext) {
  // This app's own: scan and entity IDs start over in every database.
  const structures = new Map<string, MapStructure>();
  r.get("/api/map", (c) => {
    const scope = c.get("scope");
    const user = c.get("user");
    const inScope = new Set(scope.accounts.map((a) => a.entityId));
    const entities = repo
      .view(user.entities)
      .entities.filter((e) => inScope.has(e.id))
      .map((e) => ({ id: e.id, name: e.name }));
    const asked = Number(c.req.query("entity"));
    const entity = entities.find((e) => e.id === asked) ?? entities[0] ?? null;
    // The whole entity, as this user may see it: what an account in view leads to can be in another of its accounts.
    const whole = entity && repo.resolveScope(`e:${entity.id}`, user.entities);
    if (!entity || !whole) return c.json({ scan: null, entities, entityId: null, map: null, coverage: [] } satisfies MapResponse);

    const scans = latestScans(repo, whole);
    const shown = scans.filter((s) => scope.accounts.some((a) => a.id === s.account.id));
    // An account's name is on its things, so a new name makes the structure again, as a new scan does.
    const signature = `${entity.id}|${scans.map((s) => `${s.account.id}:${s.scan.id}:${displayName(s.account)}`).join(",")}`;
    let structure = structures.get(signature);
    if (!structure) {
      const images = imagesView(repo, whole);
      structure = mapStructure({
        scans: scans.map((s) => ({ provider: s.account.provider, accountId: s.account.id, account: displayName(s.account), snap: s.scan.snap })),
        workloads: images.workloads,
        buildersOf: (id) => images.byId.get(id)?.builtBy ?? [],
      });
      structures.set(signature, structure);
      while (structures.size > KEPT) structures.delete(structures.keys().next().value!);
    }
    const all = shown.length === scans.length;
    return c.json({
      scan: scanMeta(shown),
      entities,
      entityId: entity.id,
      map: mapView(
        structure,
        repo.addresses.book(entity.id),
        scopeFindings(repo, scans, repo.settings.get()),
        all ? null : new Set(shown.map((s) => s.account.id)),
      ),
      coverage: coverage(shown),
    } satisfies MapResponse);
  });
}
