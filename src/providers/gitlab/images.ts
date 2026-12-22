// Container images on GitLab: every project's container registry repositories
// and every tag of each, and Trivy's scan of them.
//
// GitLab's registry takes a pull only with a token as the password. A scanner
// never gets the token an account is read with (src/core/trivy.ts), so images in
// private and internal projects are pulled with the registry token, a second one
// that can only read registries. Without it they are listed with the project that
// builds them and where they run, marked as not scanned, and are a coverage gap of
// their own (registryToken). A public project's images are pulled without a login.

import type { GitlabClient, Json } from "./client.ts";
import { NO_REGISTRY_TOKEN } from "./sources.ts";
import type { GitlabInventory, GitlabProject, Related } from "./types.ts";
import { pickImages, scanImages, type RegistryImage } from "../../core/images.ts";
import type { ProgressEvent } from "../../core/types.ts";
import type { AccountCache } from "../../store/repo.ts";
import type { ImagesSnapshot } from "../../shared/images.ts";

const PRIVATE = "GitLab's registry gives this image only to a token. Add a registry token to the GitLab credential on the Accounts page to have it scanned.";

/**
 * Every project's registry repositories, each tag as an image, every one of them: the tags come a page at a time, and
 * each costs a request for its digest. Null when a list couldn't be read.
 */
export async function readRegistry(client: GitlabClient, projects: GitlabProject[]): Promise<{ images: RegistryImage[]; repositories: number } | null> {
  const images = new Map<string, RegistryImage>();
  let repositories = 0;
  for (const p of projects.filter((x) => x.registry && !x.archived)) {
    const repos = await client.list<Json>("registry", `/projects/${p.id}/registry/repositories`, { absentOn: [403, 404], max: Number.POSITIVE_INFINITY });
    if (!repos) return null;
    for (const r of repos) {
      // "registry.gitlab.com/group/project/name": the host is the instance's registry, the rest is the repository.
      const location = String(r?.location ?? "");
      const slash = location.indexOf("/");
      if (slash < 1) continue;
      repositories++;
      const host = location.slice(0, slash).toLowerCase();
      const repository = location.slice(slash + 1).toLowerCase();
      const tags = await client.list<Json>("registry", `/projects/${p.id}/registry/repositories/${Number(r.id)}/tags`, {
        absentOn: [404],
        max: Number.POSITIVE_INFINITY,
      });
      if (!tags) return null;
      for (const tag of [...new Set(tags.map((t) => String(t?.name ?? "")).filter(Boolean))]) {
        let detail: Json;
        try {
          detail = await client.raw(`/projects/${p.id}/registry/repositories/${Number(r.id)}/tags/${encodeURIComponent(tag)}`);
        } catch {
          // A tag deleted since it was listed, or one whose manifest is gone: there is nothing to say about it.
          continue;
        }
        const digest = String(detail?.digest ?? "");
        if (!/^sha256:[a-f0-9]{64}$/.test(digest)) continue;
        const key = `${host}/${repository}@${digest}`;
        const seen = images.get(key);
        if (seen) {
          seen.tags.push(tag);
          continue;
        }
        const open = p.visibility === "public";
        images.set(key, {
          registry: host,
          repository,
          region: null,
          digest,
          tags: [tag],
          pushedAt: typeof detail.created_at === "string" ? detail.created_at : null,
          pulledAt: null,
          public: open,
          // The registry's path says which project builds the image: it is that project's own.
          linkedRepo: p.fullPath.toLowerCase(),
          ...(open || client.hasRegistryToken ? {} : { unreadable: PRIVATE }),
        });
      }
    }
  }
  return { images: [...images.values()], repositories };
}

/** Picks and scans the group's images, and records the result on the inventory for the checks and the snapshot. */
export async function scanGitlabImages(
  client: GitlabClient,
  inv: GitlabInventory,
  o: { cache: AccountCache; toolDir: string | null; related: Partial<Related>; onProgress: (p: ProgressEvent) => void; previous?: ImagesSnapshot | null },
): Promise<void> {
  o.onProgress({ phase: "Reading container registries" });
  const listed = await readRegistry(client, inv.projects);
  const workloads = [...(o.related.awsWorkloads ?? []), ...(o.related.alibabaWorkloads ?? []), ...(o.related.gcpWorkloads ?? [])];
  const hidden = !!listed?.images.some((i) => !i.public);
  if (hidden) client.note("registryToken", client.hasRegistryToken, new Error(NO_REGISTRY_TOKEN));
  // The same function for every image, so its scopes are asked once.
  const login = client.hasRegistryToken ? async () => (await client.registryAccess()).login : null;
  const targets = pickImages({
    registry: listed?.images ?? [],
    workloads,
    ownWorkloads: [],
    login: (img) => (img.public ? null : login),
    foreign: () => "entity",
    now: inv.now,
  });
  const { snapshot, scans, later } = await scanImages(targets, {
    repositories: listed?.repositories ?? 0,
    cache: o.cache,
    toolDir: o.toolDir,
    onProgress: o.onProgress,
    // Only the registry token is a login here, so a pull refused with one is its gap. An unreachable host is that image's own.
    note: (source, ok, err) => {
      if (source === "pull") {
        if (!ok) client.note("registryToken", false, err);
      } else if (source !== "network") client.note(source, ok, err);
    },
    now: inv.now,
    previous: o.previous,
  });
  inv.images = { snapshot, scans, workloads, later };
  inv.unreadable = [...client.coverage.values()].filter((c) => !c.ok).map((c) => c.key);
}
