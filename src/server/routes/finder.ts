// The resource finder (src/server/finder.ts): everything the accounts in view have,
// counted by kind and listed fifty at a time, and a lookup of an address, a range or
// a hostname across the entities in view. Scoped like every dashboard route, so it
// finds nothing outside the view it is asked for.

import type { AppContext } from "../env.ts";
import type { Routes } from "../router.ts";
import { finder } from "../finder.ts";
import type { FinderResponse } from "../../shared/finder.ts";

export function finderRoutes(r: Routes, { repo }: AppContext) {
  r.get("/api/finder", (c) => {
    const q = (k: string) => c.req.query(k)?.trim() || null;
    return c.json(
      finder(repo, c.get("scope"), c.get("user").entities, {
        q: (q("q") ?? "").slice(0, 200),
        category: q("category"),
        kind: q("kind"),
        exposed: q("exposed") === "1",
        issues: q("issues") === "1",
        offset: Math.max(0, Number(q("offset")) || 0),
        every: q("every") === "1",
      }) satisfies FinderResponse,
    );
  });
}
