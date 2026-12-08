// The map (src/shared/map.ts): one entity's infrastructure as things and the lines
// between them, for the accounts in view. One entity is drawn at a time, since
// entities are different companies and nothing links them; ?entity=<id> picks
// which, among the entities the view holds.
//
// What a scan decides (src/server/map.ts, `mapStructure`) is made once per set of
// the entity's scans and kept (src/server/entity-map.ts). Who each thing lets in,
// by the known addresses, and its open findings are joined on every request, so an
// edit to either shows at once.

import type { AppContext } from "../env.ts";
import type { Routes } from "../router.ts";
import { coverage, scanMeta, scopeFindings } from "../scope.ts";
import { mapView } from "../map.ts";
import { entityMap } from "../entity-map.ts";
import type { MapResponse } from "../../shared/map.ts";

export function mapRoutes(r: Routes, { repo }: AppContext) {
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
    const m = entity && entityMap(repo, entity.id, user.entities);
    if (!entity || !m) return c.json({ scan: null, entities, entityId: null, map: null, coverage: [] } satisfies MapResponse);

    const shown = m.scans.filter((s) => scope.accounts.some((a) => a.id === s.account.id));
    const all = shown.length === m.scans.length;
    return c.json({
      scan: scanMeta(shown),
      entities,
      entityId: entity.id,
      map: mapView(
        m.structure,
        repo.addresses.book(entity.id),
        scopeFindings(repo, m.scans, repo.settings.get()),
        all ? null : new Set(shown.map((s) => s.account.id)),
      ),
      coverage: coverage(shown),
    } satisfies MapResponse);
  });
}
