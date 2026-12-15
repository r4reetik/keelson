// Saved SQL queries and dashboards: listing, saving, changing, undoing the last
// save, deleting and restoring, sharing with an entity or every entity, and importing
// and exporting a dashboard. They don't need the data plane: a dashboard can be made
// before SQL is turned on. Anything the user can't see answers 404, never 403, so a
// hidden item can't be told from a missing one. Who sees and who
// changes an item is SavedRepo's to say (src/store/saved.ts).

import type { Context } from "hono";
import type { AppContext, AppEnv } from "../env.ts";
import type { Routes } from "../router.ts";
import { badRequest, HttpError, notFound } from "../errors.ts";
import { requirePermission } from "../middleware.ts";
import { ownEntity, unlimitedOnly } from "../access.ts";
import { requireJson, validateDashboardBody, validateSavedQuery, validateSharing, validateUndo } from "../validate.ts";
import type { SessionUser } from "../../shared/api.ts";
import type {
  DashboardDto,
  DashboardsResponse,
  DashboardSummary,
  SavedItemMeta,
  SavedQueriesResponse,
  SavedQueryDto,
  SavedQuerySummary,
  Visibility,
} from "../../shared/data/api.ts";
import type { CatalogNames } from "../../shared/data/catalog.ts";
import { exportEnvelope, readEnvelope, resharedDefinition, type DashboardDefinition } from "../../shared/data/dashboard.ts";
import { MSG } from "../../shared/data/messages.ts";
import { staleNamesIn } from "../../shared/data/sql-text.ts";
import { STARTERS, starterOf, type StarterDashboard } from "../../shared/data/starters.ts";
import { allowed, refusal } from "../../shared/roles.ts";
import { MAX_ITEMS_PER_OWNER, type SavedItem, type SavedItemHead, type SavedItems } from "../../store/saved.ts";

const ID = /^[1-9]\d{0,15}$/;

/**
 * How many items' problems are kept worked out. Each is a few sentences at most; enough for every item of a large
 * team, so a list doesn't work any out again until an item is saved again or the catalog's names change.
 */
const MAX_WORKED = 20_000;

/** An item as a list shows it: a head, which SavedItems.heads reads without the body. */
const headOf = (item: SavedItem<unknown>): SavedItemHead => {
  const { body: _body, previous, ...head } = item;
  return { ...head, hasPrevious: previous !== null };
};

/** A file name made from a title: lowercase letters, digits and dashes. */
const slugOf = (title: string): string =>
  title
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 80)
    .replace(/-+$/, "") || "dashboard";

export function savedRoutes(r: Routes, ctx: AppContext): void {
  const { repo } = ctx;
  const saved = repo.saved;
  const query = r.with(requirePermission("query"));
  const share = r.with(requirePermission("share"));

  /**
   * What an item's SQL says about this Keelson's names, worked out once per version of the item (and of the catalog's
   * names) rather than on every request. Working it out reads every word of up to 100,000 characters of SQL per query
   * or widget, and the lists, which the search palette asks for every time it opens, cover hundreds of items: done on
   * every request, one person's own items held the server for seconds. `make` reads what it needs only on a miss, and
   * gives null when the item has gone meanwhile.
   */
  const worked = new Map<string, { names: CatalogNames; stamp: string; value: unknown }>();
  const once = <T>(key: string, stamp: string, make: () => T | null): T | null => {
    const hit = worked.get(key);
    worked.delete(key);
    if (hit && hit.names === saved.names && hit.stamp === stamp) {
      worked.set(key, hit);
      return hit.value as T;
    }
    const names = saved.names;
    const value = make();
    if (value === null) return null;
    worked.set(key, { names, stamp, value });
    // The one used longest ago goes first.
    if (worked.size > MAX_WORKED) worked.delete(worked.keys().next().value!);
    return value;
  };
  /** A version of an item: its ID alone could be used again once a deleted item is purged. */
  const stampOf = (item: { createdAt: string; updatedAt: string }): string => `${item.createdAt}|${item.updatedAt}`;

  const queryProblems = (head: SavedItemHead, sql?: string): string[] | null =>
    once(`query:${head.id}`, stampOf(head), () => {
      const text = sql ?? saved.queries.get(head.id)?.body.sql;
      return text === undefined ? null : staleNamesIn(text, saved.names);
    });

  /** What every item says about who it is for and what the user may do with it (SavedItemMeta). */
  const meta = (user: SessionUser, item: SavedItemHead, problems: string[]): SavedItemMeta => {
    const entityName = item.entityId === null ? null : (repo.entities.get(item.entityId)?.name ?? null);
    const owner = item.ownerId === null ? null : repo.users.get(item.ownerId);
    // An item the user no longer sees (one they just gave back to its owner) offers them nothing: every change to it answers 404.
    const canEdit = saved.visible(user, { ...item, deletedAt: null }) && saved.changeRight(user, item) === "yes";
    return {
      visibility: item.visibility,
      entityId: item.entityId,
      entityName,
      owner: owner ? owner.name || owner.username : null,
      mine: saved.mine(user, item),
      canEdit,
      canShare: canEdit && allowed(user, "share") && ctx.auth.required,
      canUndo: canEdit && item.hasPrevious,
      audience:
        item.visibility === "private"
          ? ""
          : item.visibility === "entity"
            ? `everyone who can see ${entityName ?? "that entity"}`
            : ctx.auth.required
              ? "everyone who can see every entity"
              : "everyone who can open Keelson",
      createdAt: item.createdAt,
      updatedAt: item.updatedAt,
      updatedBy: item.updatedBy,
      problems,
    };
  };

  const querySummary = (user: SessionUser, head: SavedItemHead, problems: string[]): SavedQuerySummary => ({
    ...meta(user, head, problems),
    id: head.id,
    title: head.title,
    description: head.description,
  });
  const queryDto = (user: SessionUser, q: SavedItem<{ sql: string; params: SavedQueryDto["params"] }>): SavedQueryDto => {
    const head = headOf(q);
    return { ...querySummary(user, head, queryProblems(head, q.body.sql)!), sql: q.body.sql, params: q.body.params };
  };

  /** Each widget's problems, every problem once in the order the widgets come, and how many widgets there are. */
  interface DashboardWork {
    all: string[];
    byWidget: Record<string, string[]>;
    widgets: number;
  }
  const problemsOf = (def: DashboardDefinition): DashboardWork => {
    const all = new Set<string>();
    const byWidget: Record<string, string[]> = {};
    for (const w of def.widgets) {
      if (w.kind === "text" || !w.sql) continue;
      const found = staleNamesIn(w.sql, saved.names);
      if (!found.length) continue;
      byWidget[w.id] = found;
      for (const p of found) all.add(p);
    }
    return { all: [...all], byWidget, widgets: def.widgets.length };
  };
  const dashboardWork = (head: SavedItemHead, def?: DashboardDefinition): DashboardWork | null =>
    once(`dashboard:${head.id}`, stampOf(head), () => {
      const body = def ?? saved.dashboards.get(head.id)?.body;
      return body === undefined ? null : problemsOf(body);
    });

  const dashboardSummary = (user: SessionUser, head: SavedItemHead, work: DashboardWork): DashboardSummary => ({
    ...meta(user, head, work.all),
    id: String(head.id),
    builtin: false,
    title: head.title,
    description: head.description,
    widgets: work.widgets,
  });
  const dashboardDto = (user: SessionUser, d: SavedItem<DashboardDefinition>): DashboardDto => {
    const head = headOf(d);
    const work = dashboardWork(head, d.body)!;
    return { ...dashboardSummary(user, head, work), definition: d.body, widgetProblems: work.byWidget };
  };
  const summaryOf = (dto: DashboardDto): DashboardSummary => {
    const { definition: _definition, widgetProblems: _widgetProblems, ...summary } = dto;
    return summary;
  };

  /** A built-in starter as every user sees it: for every entity, no owner, and nothing to change. */
  const builtinDto = (s: StarterDashboard): DashboardDto => {
    const problems = once(`builtin:${s.slug}`, "", () => problemsOf(s.definition))!;
    return {
      visibility: "instance",
      entityId: null,
      entityName: null,
      owner: null,
      mine: false,
      canEdit: false,
      canShare: false,
      canUndo: false,
      audience: "",
      createdAt: "",
      updatedAt: "",
      updatedBy: null,
      problems: problems.all,
      id: `builtin:${s.slug}`,
      builtin: true,
      title: s.title,
      description: s.description,
      widgets: s.definition.widgets.length,
      definition: s.definition,
      widgetProblems: problems.byWidget,
    };
  };

  /** Who a new item is for: its maker's alone, or, without sign-in, everyone's. */
  const newItemFor = (user: SessionUser): { ownerId: number | null; visibility: Visibility; entityId: null } =>
    ctx.auth.required ? { ownerId: user.id, visibility: "private", entityId: null } : { ownerId: null, visibility: "instance", entityId: null };
  const by = (user: SessionUser): string | null => user.username || null;

  /** One kind of item's routes: queries and dashboards differ only in their bodies and DTOs. */
  function itemRoutes<B>(o: {
    base: string;
    kind: "query" | "dashboard";
    items: SavedItems<B>;
    gone: string;
    changed: string;
    /** Refusing a new item past MAX_ITEMS_PER_OWNER. */
    full: string;
    /** What MSG.restoreFull calls these items. */
    plural: "saved queries" | "dashboards";
    nothingToUndo: string;
    dto: (user: SessionUser, item: SavedItem<B>) => SavedQueryDto | DashboardDto;
    /** A built-in, read like any item and changed by nobody: every change to one answers 404. */
    builtin?: (id: string) => DashboardDto | null;
    draft: (body: Record<string, unknown>, update: boolean) => { title: string; description: string; body: B; updatedAt: string | null };
    /** The body an item keeps when who it is shared with changes, or null to keep its own (resharedDefinition). */
    reshared?: (from: SavedItem<B>, to: { visibility: Visibility; entityId: number | null }) => B | null;
  }): void {
    /** An item the user sees, or 404; deleted ones only for restoring. */
    const find = (c: Context<AppEnv>, deleted = false): SavedItem<B> => {
      const raw = c.req.param("id") ?? "";
      const item = ID.test(raw) ? o.items.get(Number(raw), { deleted }) : null;
      if (!item || !saved.visible(c.get("user"), { ...item, deletedAt: null })) throw notFound(o.gone);
      if (!deleted && item.deletedAt) throw notFound(o.gone);
      return item;
    };
    /** An item the user sees and may change: 404 when they don't see it, 403 code "role" when they lack `share`. */
    const changeable = (c: Context<AppEnv>, deleted = false): SavedItem<B> => {
      const item = find(c, deleted);
      const user = c.get("user");
      if (saved.changeRight(user, item) !== "yes") throw new HttpError(403, refusal(user, "share"), "role");
      return item;
    };

    query.post(o.base, async (c) => {
      const user = c.get("user");
      const d = o.draft(await requireJson(c), false);
      const item = o.items.create({ ...newItemFor(user), title: d.title, description: d.description, body: d.body, by: by(user) });
      if (item === "full") throw new HttpError(409, o.full, "query");
      return c.json(o.dto(user, item), 201);
    });

    r.get(`${o.base}/:id`, (c) => {
      const raw = c.req.param("id") ?? "";
      if (o.builtin && raw.startsWith("builtin:")) {
        const b = o.builtin(raw);
        if (!b) throw notFound(o.gone);
        return c.json(b);
      }
      return c.json(o.dto(c.get("user"), find(c)));
    });

    query.put(`${o.base}/:id`, async (c) => {
      const user = c.get("user");
      const item = changeable(c);
      const d = o.draft(await requireJson(c), true);
      const done = o.items.update(item.id, { title: d.title, description: d.description, body: d.body }, d.updatedAt!, by(user));
      if (done === null) throw notFound(o.gone);
      if (done === "conflict") throw new HttpError(409, o.changed, "conflict");
      return c.json(o.dto(user, done));
    });

    query.post(`${o.base}/:id/undo`, async (c) => {
      const user = c.get("user");
      const item = changeable(c);
      const done = o.items.undo(item.id, validateUndo(await requireJson(c), o.kind), by(user));
      if (done === null) throw notFound(o.gone);
      if (done === "conflict") throw new HttpError(409, o.changed, "conflict");
      if (done === "nothing") throw badRequest(o.nothingToUndo);
      return c.json(o.dto(user, done));
    });

    query.delete(`${o.base}/:id`, (c) => {
      const item = changeable(c);
      if (!o.items.remove(item.id)) throw notFound(o.gone);
      return c.json({ ok: true });
    });

    query.post(`${o.base}/:id/restore`, (c) => {
      const item = changeable(c, true);
      const back = o.items.restore(item.id);
      if (back === "full") {
        // The count is the item's owner's, and whoever restores it may be someone else it is shared with, or an admin.
        const whose = item.ownerId === null ? "nobody's" : item.ownerId === c.get("user").id ? "yours" : "theirs";
        throw new HttpError(409, MSG.restoreFull(o.plural, MAX_ITEMS_PER_OWNER, whose), "query");
      }
      if (!back) throw notFound(o.gone);
      return c.json(o.dto(c.get("user"), back));
    });

    share.put(`${o.base}/:id/sharing`, async (c) => {
      const user = c.get("user");
      const item = changeable(c);
      if (!ctx.auth.required) throw new HttpError(400, MSG.sharedWithoutSignIn, "query");
      const to = validateSharing(await requireJson(c));
      let ownerId = item.ownerId;
      if (to.visibility === "entity") ownEntity(repo, c, to.entityId!);
      else if (to.visibility === "instance") {
        if (user.entities !== null) throw unlimitedOnly("share with every entity");
      } else {
        const owner = item.ownerId === null ? null : repo.users.get(item.ownerId);
        ownerId = saved.privateOwner(item, owner, user);
      }
      // A shared item keeps its owner; one that has none (its owner was removed) stays without one. What its new audience
      // may run is worked out from the item as it is when the change is written, in the same transaction.
      const reshared = o.reshared;
      const audience = { visibility: to.visibility, entityId: to.entityId };
      const done = o.items.share(item.id, { ...audience, ownerId, ...(reshared ? { body: (cur: SavedItem<B>) => reshared(cur, audience) } : {}) }, by(user));
      if (done === "full") throw new HttpError(409, o.full, "query");
      if (!done) throw notFound(o.gone);
      return c.json(o.dto(user, done));
    });
  }

  // Lists send no SQL: the search palette and the Open dialog ask for them every time they open, and an item's SQL comes
  // with it when it is opened (GET /api/queries/:id).
  r.get("/api/queries", (c) => {
    const user = c.get("user");
    const queries: SavedQuerySummary[] = [];
    for (const head of saved.queries.heads(user)) {
      if (!saved.visible(user, head)) continue;
      const problems = queryProblems(head);
      if (problems) queries.push(querySummary(user, head, problems));
    }
    return c.json({ queries } satisfies SavedQueriesResponse);
  });
  itemRoutes({
    base: "/api/queries",
    kind: "query",
    items: saved.queries,
    gone: MSG.queryGone,
    changed: MSG.queryChanged,
    full: MSG.queriesFull(MAX_ITEMS_PER_OWNER),
    plural: "saved queries",
    nothingToUndo: "There's no earlier version of this query to go back to.",
    dto: queryDto,
    draft: (body, update) => {
      const v = validateSavedQuery(body, { update });
      return { title: v.title, description: v.description, body: { sql: v.sql, params: v.params }, updatedAt: v.updatedAt };
    },
  });

  r.get("/api/dashboards", (c) => {
    const user = c.get("user");
    const own: DashboardSummary[] = [];
    for (const head of saved.dashboards.heads(user)) {
      if (!saved.visible(user, head)) continue;
      const work = dashboardWork(head);
      if (work) own.push(dashboardSummary(user, head, work));
    }
    return c.json({ dashboards: [...STARTERS.map((s) => summaryOf(builtinDto(s))), ...own] } satisfies DashboardsResponse);
  });

  // Importing makes a new private dashboard from an exported file, with its widgets' problems listed.
  query.post("/api/dashboards/import", async (c) => {
    const user = c.get("user");
    const read = readEnvelope(await requireJson(c));
    if (!read.ok) throw new HttpError(400, read.message, "query");
    const v = validateDashboardBody(read.value as unknown as Record<string, unknown>, { update: false });
    const item = saved.dashboards.create({ ...newItemFor(user), title: v.title, description: v.description, body: v.definition, by: by(user) });
    if (item === "full") throw new HttpError(409, MSG.dashboardsFull(MAX_ITEMS_PER_OWNER), "query");
    return c.json(dashboardDto(user, item), 201);
  });

  r.get("/api/dashboards/:id/export", (c) => {
    const raw = c.req.param("id") ?? "";
    let d: { title: string; description: string; definition: DashboardDefinition; fromEntity?: boolean } | null = null;
    const s = raw.startsWith("builtin:") ? starterOf(raw) : null;
    if (s) d = s;
    else if (ID.test(raw)) {
      const item = saved.dashboards.get(Number(raw));
      if (item && saved.visible(c.get("user"), item))
        d = { title: item.title, description: item.description, definition: item.body, fromEntity: item.visibility === "entity" };
    }
    if (!d) throw notFound(MSG.dashboardGone);
    const envelope = exportEnvelope(d, new Date().toISOString());
    return new Response(JSON.stringify(envelope, null, 2), {
      headers: {
        "content-type": "application/json; charset=utf-8",
        "content-disposition": `attachment; filename="keelson-dashboard-${slugOf(d.title)}.json"`,
      },
    });
  });
  itemRoutes({
    base: "/api/dashboards",
    kind: "dashboard",
    items: saved.dashboards,
    gone: MSG.dashboardGone,
    changed: MSG.dashboardChanged,
    full: MSG.dashboardsFull(MAX_ITEMS_PER_OWNER),
    plural: "dashboards",
    nothingToUndo: "There's no earlier version of this dashboard to go back to.",
    dto: dashboardDto,
    builtin: (id) => {
      const s = starterOf(id);
      return s ? builtinDto(s) : null;
    },
    draft: (body, update) => {
      const v = validateDashboardBody(body, { update });
      return { title: v.title, description: v.description, body: v.definition, updatedAt: v.updatedAt };
    },
    // Shared with an entity, a dashboard's SQL reads only that entity; moved elsewhere, it keeps reading only that one.
    reshared: (from, to) => resharedDefinition(from, to, from.body),
  });
}
