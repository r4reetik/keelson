// Known addresses: the address ranges people name with tags (src/shared/known-addresses.ts),
// so findings and inventory say whose addresses a rule lets in. Everyone signed in
// reads the entries for every entity and those of the entities they may see, and
// those entities' own public addresses, which scans find and nobody keeps by hand.
// Changing them needs `addresses` (a manager); an entry for every entity reaches
// every entity's evaluations, so someone limited to some entities changes only
// their own entities' entries, as they add accounts only to them.

import type { Context } from "hono";
import type { AppContext, AppEnv } from "../env.ts";
import type { Routes } from "../router.ts";
import { requirePermission } from "../middleware.ts";
import { knownAddressIds, knownAddressInput, knownAddressList, param, requireJson, type CleanKnownAddress } from "../validate.ts";
import { badRequest, conflict, notFound } from "../errors.ts";
import { ownEntity, reaches, unlimitedOnly, viewOf } from "../access.ts";
import { log } from "../../log.ts";
import { can } from "../../shared/roles.ts";
import {
  BUILT_IN_LABELS,
  OWN_LABELS,
  cleanTags,
  MAX_ENTRIES,
  type KnownAddressesChange,
  type KnownAddressesResponse,
  type KnownAddressRow,
  type OwnAddressesResponse,
  type OwnAddressRow,
} from "../../shared/known-addresses.ts";
import type { NewKnownAddress } from "../../store/repo.ts";
import { PUBLIC_LIST_BY_ID, type PublicListId, type PublishedRangesResponse } from "../../shared/public-ranges.ts";

export function addressRoutes(r: Routes, { repo }: AppContext) {
  const keep = r.with(requirePermission("addresses"));
  const by = (c: Context<AppEnv>) => c.get("user").username || null;
  const who = (c: Context<AppEnv>) => by(c) || "Someone";

  /** Entries this user may see: the ones for every entity, and their entities' own. */
  const visible = (c: Context<AppEnv>): KnownAddressRow[] => repo.addresses.list().filter((e) => e.entityId === null || reaches(c.get("user"), e.entityId));

  /** What the entities this user sees hold themselves, each entity's own accounts' addresses. */
  const own = (c: Context<AppEnv>): OwnAddressRow[] =>
    viewOf(repo, c).entities.flatMap((e) => repo.addresses.ownAddresses(e.id).map((h) => ({ ...h, entityId: e.id })));

  const list = (c: Context<AppEnv>): KnownAddressesResponse => {
    const user = c.get("user");
    const keeps = can(user.role, "addresses");
    const counts: Record<string, number> = Object.fromEntries(Object.values(OWN_LABELS).map((label) => [label, 0]));
    for (const h of own(c)) counts[OWN_LABELS[h.kind]]++;
    return {
      entries: visible(c),
      builtIn: BUILT_IN_LABELS,
      published: repo.addresses.publishedStatus(),
      own: counts,
      editable: { everyone: keeps && !user.entities, entities: keeps ? viewOf(repo, c).entities.map((e) => e.id) : [] },
    };
  };

  /** Refuses a target the user may not change: every entity when they are limited, or an entity they can't see. */
  const mayChange = (c: Context<AppEnv>, entityId: number | null) => {
    if (entityId === null) {
      if (c.get("user").entities) throw unlimitedOnly("change the known addresses for every entity");
    } else ownEntity(repo, c, entityId);
  };

  const entry = (c: Context<AppEnv>, id: number): KnownAddressRow => {
    const e = repo.addresses.get(id);
    if (!e || (e.entityId !== null && !reaches(c.get("user"), e.entityId))) throw notFound("That entry no longer exists.");
    return e;
  };

  const count = (n: number) => `${n} ${n === 1 ? "known address" : "known addresses"}`;
  const where = (entityId: number | null) => (entityId === null ? "every entity" : (repo.entities.get(entityId)?.name ?? "an entity"));
  const same = (a: string[], b: string[]) => a.length === b.length && a.every((t, i) => t === b[i]);

  r.get("/api/addresses", (c) => c.json(list(c) satisfies KnownAddressesResponse));

  /** The addresses behind "Own NAT gateway" and the other labels of the entity's own: what each is, in which account. */
  r.get("/api/addresses/own", (c) => c.json({ addresses: own(c) } satisfies OwnAddressesResponse));

  /** One vendor's list as Keelson last read it: public data, the same for everyone. */
  r.get("/api/addresses/published/:id", (c) => {
    const id = param(c, "id");
    const l = Object.hasOwn(PUBLIC_LIST_BY_ID, id) ? PUBLIC_LIST_BY_ID[id as PublicListId] : null;
    if (!l) throw notFound("Keelson reads no list by that name.");
    return c.json({ id: l.id, label: l.label, ranges: repo.addresses.publishedRanges(l.id) } satisfies PublishedRangesResponse);
  });

  /**
   * Adds entries, or imports a list: { entries: [{ cidr, tags, note?, entityId }], replace? }. An entry for a range the
   * list already has for that entity gets the new tags beside its own, and the note only when one is given; with
   * `replace`, its tags and note become exactly the ones sent (undoing an earlier change).
   */
  keep.post("/api/addresses", async (c) => {
    const body = await requireJson(c);
    const entries = knownAddressList(body.entries, repo.addresses.tags());
    const replace = body.replace === true;
    for (const e of entries) mayChange(c, e.entityId);
    const fresh = entries.filter((e) => !repo.addresses.find(e.cidr, e.entityId)).length;
    if (repo.addresses.count() + fresh > MAX_ENTRIES) throw badRequest(`The list can hold at most ${MAX_ENTRIES} entries. Remove some before adding more.`);
    const change: Omit<KnownAddressesChange, "list"> = { added: [], before: [], unchanged: 0 };
    repo.addresses.batch(() => {
      for (const e of entries) {
        const existing = repo.addresses.find(e.cidr, e.entityId);
        const next: NewKnownAddress = {
          cidr: e.cidr,
          entityId: e.entityId,
          tags: existing && !replace ? cleanTags([...existing.tags, ...e.tags]) : e.tags,
          note: e.note === undefined ? (replace ? null : (existing?.note ?? null)) : e.note,
        };
        if (existing && same(existing.tags, next.tags) && existing.note === next.note) change.unchanged++;
        else if (existing) {
          change.before.push(existing);
          repo.addresses.put(next, by(c));
        } else change.added.push(repo.addresses.put(next, by(c)));
      }
    });
    if (change.added.length || change.before.length)
      log.info(
        `${who(c)} added ${count(change.added.length)} and changed ${change.before.length}` +
          ` (${[...new Set(entries.map((e) => where(e.entityId)))].join(", ")})`,
      );
    return c.json({ list: list(c), ...change } satisfies KnownAddressesChange);
  });

  /** Changes one entry: its range, its tags, its note, or which entity it applies to. */
  keep.put("/api/addresses/:id", async (c) => {
    const before = entry(c, Number(param(c, "id")));
    mayChange(c, before.entityId);
    const next: CleanKnownAddress = knownAddressInput(await requireJson(c), repo.addresses.tags());
    mayChange(c, next.entityId);
    const clash = repo.addresses.find(next.cidr, next.entityId);
    if (clash && clash.id !== before.id) throw conflict(`${next.cidr} is already in the list for ${where(next.entityId)}. Edit that entry instead.`);
    repo.addresses.update(before.id, { ...next, note: next.note === undefined ? before.note : next.note }, by(c));
    log.info(`${who(c)} changed the known address ${before.cidr}${next.cidr === before.cidr ? "" : ` to ${next.cidr}`}`);
    return c.json({ list: list(c), added: [], before: [before], unchanged: 0 } satisfies KnownAddressesChange);
  });

  /** Removes entries: { ids }. The answer holds them as they were, so the page can put them back. */
  keep.post("/api/addresses/remove", async (c) => {
    const ids = knownAddressIds((await requireJson(c)).ids);
    const gone = ids.map((id) => entry(c, id));
    for (const e of gone) mayChange(c, e.entityId);
    repo.addresses.remove(ids);
    log.info(`${who(c)} removed ${count(gone.length)}`);
    return c.json({ list: list(c), added: [], before: gone, unchanged: 0 } satisfies KnownAddressesChange);
  });
}
