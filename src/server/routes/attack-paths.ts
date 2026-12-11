// Attack paths (src/server/attack-paths.ts): the list for the view, scoped like every
// dashboard route, and the paths one finding, or one image, is a way in on, which
// answer from any view as a finding's own page does: the finding's or the image's
// account says which entity, and an entity the user may not see answers as if it
// didn't exist.

import type { AppContext } from "../env.ts";
import type { Routes } from "../router.ts";
import { notFound } from "../errors.ts";
import { FINGERPRINT } from "../validate.ts";
import { reaches } from "../access.ts";
import { attackPaths, entityAttackPaths, imageAttackPaths, withFound } from "../attack-paths.ts";
import { entityMap } from "../entity-map.ts";
import {
  ATTACK_RATINGS,
  IMPACT_FILTER_TEXT,
  type AttackPathsResponse,
  type AttackRating,
  type FindingPathsResponse,
  type ImpactFilter,
} from "../../shared/attack.ts";
import { PROVIDERS, type ProviderId } from "../../shared/providers.ts";

export function attackPathRoutes(r: Routes, { repo }: AppContext) {
  r.get("/api/attack-paths", (c) => {
    const q = (k: string) => c.req.query(k)?.trim() || null;
    const rating = q("rating");
    const platform = q("platform");
    const impact = q("impact");
    return c.json(
      attackPaths(repo, c.get("scope"), c.get("user").entities, {
        q: (q("q") ?? "").slice(0, 200),
        thing: q("thing"),
        rating: ATTACK_RATINGS.includes(rating as AttackRating) ? (rating as AttackRating) : null,
        platform: (PROVIDERS as readonly string[]).includes(platform ?? "") ? (platform as ProviderId) : null,
        impact: impact && impact in IMPACT_FILTER_TEXT ? (impact as ImpactFilter) : null,
        offset: Math.max(0, Number(q("offset")) || 0),
        every: q("every") === "1",
      }) satisfies AttackPathsResponse,
    );
  });
}

export function findingPathRoutes(r: Routes, { repo }: AppContext) {
  r.get("/api/attack-paths/finding", (c) => {
    const fp = c.req.query("fp")?.trim() ?? "";
    const user = c.get("user");
    if (!FINGERPRINT.test(fp)) throw notFound("Unknown finding");
    const where = repo.findings.locate(fp);
    const account = where && repo.accounts.get(where.accountId);
    if (!where || !account || !reaches(user, account.entityId)) throw notFound("This finding no longer exists.");
    const entity = repo.entities.get(account.entityId);
    const m = entityMap(repo, account.entityId, user.entities);
    const paths = m && entity ? entityAttackPaths(repo, m, entity).filter((p) => p.footholds.some((f) => f.fingerprint === fp)) : [];
    // A finding's page is opened from any view, so an image is linked with its entity's.
    return c.json({ paths: m ? withFound(repo, m, paths, null) : paths } satisfies FindingPathsResponse);
  });

  // The paths into what runs one image, through a finding about it. The image's ID starts with its account's.
  r.get("/api/attack-paths/image", (c) => {
    const id = c.req.query("id")?.trim() ?? "";
    const user = c.get("user");
    const account = id.length <= 1000 && id.includes("~") ? repo.accounts.get(id.slice(0, id.indexOf("~"))) : null;
    if (!account || !reaches(user, account.entityId)) throw notFound("Unknown image");
    const entity = repo.entities.get(account.entityId);
    const m = entityMap(repo, account.entityId, user.entities);
    return c.json({ paths: m && entity ? imageAttackPaths(repo, m, entity, id) : [] } satisfies FindingPathsResponse);
  });
}
