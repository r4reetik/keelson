// The search across the app: GET /api/search?q=…&part=quick|deep, in the scope's accounts.
//
// The palette asks for the two parts at once and shows each as it arrives: "quick"
// is answered from memory, "deep" may read an account's dependencies and images
// from disk the first time after a scan. A search the browser has already replaced
// with the next one is dropped at its next slice (499): nobody reads its answer.

import type { AppContext } from "../env.ts";
import type { Routes } from "../router.ts";
import { Abandoned } from "../images.ts";
import { search, SEARCH_SHOWN, SEARCH_SHOWN_MAX } from "../search.ts";
import { MAX_SEARCH, MIN_SEARCH, SEARCH_PARTS, type SearchPart, type SearchResponse } from "../../shared/search.ts";

export function searchRoutes(r: Routes, { repo }: AppContext) {
  r.get("/api/search", async (c) => {
    const q = (c.req.query("q") ?? "").trim().slice(0, MAX_SEARCH);
    const asked = c.req.query("part");
    const part: SearchPart = (SEARCH_PARTS as readonly string[]).includes(asked ?? "") ? (asked as SearchPart) : "quick";
    // Too little to search for answers with nothing rather than an error: the palette asks as soon as there is enough.
    if (q.length < MIN_SEARCH) return c.json({ q, part, groups: [] } satisfies SearchResponse);
    const shown = Math.min(SEARCH_SHOWN_MAX, Math.max(1, Number(c.req.query("limit")) || SEARCH_SHOWN));
    try {
      return c.json((await search(repo, c.get("scope"), q, { part, shown, signal: c.req.raw.signal })) satisfies SearchResponse);
    } catch (e) {
      if (e instanceof Abandoned) return new Response(null, { status: 499 });
      throw e;
    }
  });
}
