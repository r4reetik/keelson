// How a thing is reached (src/shared/reach.ts), for the pages that show one: an
// image's workloads, a finding's resource, a resource's row, a zone's names, a
// project, the things built from a repository, the thing that holds an address.
// Each is found on its entity's map (src/server/entity-map.ts), so its paths are
// the lines the Map draws, across every account of the entity the user may see.
//
// Like a finding's own page, it answers from any view: the thing's account says
// which entity, and an entity the user may not see answers as if it didn't exist.

import type { AppContext } from "../env.ts";
import type { Routes } from "../router.ts";
import { notFound } from "../errors.ts";
import { FINGERPRINT } from "../validate.ts";
import { ownAccount, reaches } from "../access.ts";
import { entityMap, entityView } from "../entity-map.ts";
import { thingsOf } from "../map.ts";
import { reachOf, VERDICT_RANK, type ReachResponse, type ThingReach } from "../../shared/reach.ts";

/** Things answered for at once: a zone can hold hundreds of names, and a page shows the ones that matter first. */
const MAX_THINGS = 60;

export function reachRoutes(r: Routes, { repo }: AppContext) {
  r.get("/api/reach", (c) => {
    const q = (k: string) => c.req.query(k)?.trim() || null;
    const user = c.get("user");
    const fp = q("finding");
    let accountId = q("account");
    let finding: { accountId: string; zone: string | null; resource: string; evidence: unknown } | null = null;
    if (fp) {
      if (!FINGERPRINT.test(fp)) throw notFound("Unknown finding");
      const where = repo.findings.locate(fp);
      const account = where && repo.accounts.get(where.accountId);
      if (!where || !account || !reaches(user, account.entityId)) throw notFound("This finding no longer exists.");
      const f = repo.findings.forScan(where.scanId, repo.settings.get().slaDays).find((x) => x.fingerprint === fp);
      if (!f) throw notFound("This finding no longer exists.");
      finding = f;
      accountId = account.id;
    }
    if (!accountId) throw notFound("Say which account the thing is in.");
    const account = ownAccount(repo, c, accountId);
    const entity = repo.entities.get(account.entityId);
    const m = entityMap(repo, account.entityId, user.entities);
    if (!m || !entity) throw notFound("Unknown account");
    const { graph } = entityView(repo, m);
    const s = m.structure;
    const id = account.id;

    // Which things on the map the request names, with what to say when it names none.
    let ids: string[] = [];
    let none = "It isn't something a request reaches, so it has no paths of its own.";
    const image = q("image");
    const zone = q("zone")?.toLowerCase();
    const node = q("node");
    const host = q("host")?.toLowerCase().replace(/\.$/, "");
    const address = q("address");
    const project = q("project");
    const repoName = q("repo");
    const kind = q("kind");
    const rid = q("id");
    if (finding) {
      ids = thingsOf(s, finding);
      // An image finding names its images: how their workloads are reached is how the finding is.
      const images = (finding.evidence as { image?: { images?: { key?: string }[] } } | null)?.image?.images ?? [];
      for (const i of images) if (i.key) ids.push(...(s.images.get(`${id}~${i.key}`) ?? []));
      none =
        "Keelson can't place what this finding is about on the entity's map: it is about a setting, an identity or a rule, not something a request reaches.";
    } else if (image) {
      if (!image.startsWith(`${id}~`)) throw notFound("Unknown image");
      ids = s.images.get(image) ?? [];
      none =
        "Nothing Keelson reads runs this image, so no request reaches it. Keelson reads ECS services, EKS workloads it was let into, Elastic Container Instance groups, Function Compute functions and Cloud Run services.";
    } else if (zone) {
      ids = s.drafts.filter((d) => d.node.section === `zone:${zone}`).map((d) => d.node.id);
      none = "No names of this zone are in the entity's DNS.";
    } else if (host) {
      ids = [`host:${host}`];
      none = "This name isn't in the entity's DNS, and nothing Keelson reads serves it.";
    } else if (address) {
      const held = s.addresses.get(address);
      ids = held ? [held] : [];
      none = "Nothing in the entity's connected accounts holds this address.";
    } else if (project) {
      ids = [`proj:${id}:${project}`];
    } else if (repoName) {
      const target = `repo:${id}:${repoName.toLowerCase()}`;
      ids = [...new Set(s.edges.filter((e) => e.kind === "built" && e.to === target).map((e) => e.from))];
      none = "Nothing Keelson reads is built from this repository: no workload, image or project names it.";
    } else if (node) {
      ids = [node];
    } else if (kind && rid) {
      const region = q("region") ?? "Global";
      ids = [`res:${id}:${region}:${kind}:${rid}`];
    } else throw notFound("Say which thing to follow.");

    // A thing of another entity's is never named: every ID here is one of this entity's map.
    const things = [...new Set(ids)]
      .map((x) => reachOf(graph, x))
      .filter((t): t is ThingReach => !!t)
      .sort((a, b) => VERDICT_RANK[a.verdict] - VERDICT_RANK[b.verdict] || a.thing.name.localeCompare(b.thing.name));
    return c.json({
      entityId: entity.id,
      entity: entity.name,
      things: things.slice(0, MAX_THINGS),
      more: Math.max(0, things.length - MAX_THINGS),
      note: things.length ? null : none,
    } satisfies ReachResponse);
  });
}
