// Container images on Google Cloud: which of the project's Artifact Registry images
// a scan looks at, the registry login Trivy pulls them with, and the workloads known
// in the entity that say which images run and how exposed they are.
//
// The login is an access token Keelson asks Google for with read-only scopes only
// (cloud-platform.read-only and devstorage.read_only), valid for an hour, given to
// Trivy for one registry host as the oauth2accesstoken user. It can read what the
// service account can read and change nothing; the key itself never reaches Trivy.
// Pulling needs artifactregistry.repositories.downloadArtifacts, which is optional:
// without it the images are listed and the pull is a coverage gap.

import type { GcpClient } from "./client.ts";
import type { GcpInventory } from "./types.ts";
import { workloadLinks } from "./views.ts";
import { pickImages, scanImages, type Foreign, type RegistryImage } from "../../core/images.ts";
import type { Related } from "../../core/types.ts";
import type { ProgressEvent } from "../../core/types.ts";
import type { AccountCache } from "../../store/repo.ts";
import { ecrHost, registryKind, type ImageRef, type ImagesSnapshot } from "../../shared/images.ts";

/** The scopes of the token Trivy pulls with: both read-only. */
export const PULL_SCOPE = "https://www.googleapis.com/auth/cloud-platform.read-only https://www.googleapis.com/auth/devstorage.read_only";

/** Whose registry an image is in, as this project sees it. */
export function foreignFor(projectId: string, related: Partial<Related>): (ref: ImageRef) => Foreign {
  const projects = new Set([projectId, ...(related.gcpProjects ?? []).map((p) => p.id)]);
  return (ref) => {
    const kind = registryKind(ref.registry);
    if (kind === "gar") return projects.has(ref.repository.split("/")[0]) ? "entity" : "private";
    if (kind === "ecr") return related.awsAccounts?.includes(ecrHost(ref.registry)?.account ?? "") ? "entity" : "private";
    if (kind === "acr") return related.alibabaAccounts?.length ? "entity" : "private";
    if (kind === "ghcr") return related.githubOrgs?.includes(ref.repository.split("/")[0]) ? "entity" : "public";
    if (kind === "gitlab") return related.gitlabGroups?.some((g) => ref.repository.startsWith(`${g.group}/`)) ? "entity" : "public";
    return "public";
  };
}

/** The project's Artifact Registry images, in the shape the shared pipeline picks from. */
export function registryImages(inv: GcpInventory): RegistryImage[] {
  const open = new Set((inv.registries ?? []).filter((r) => r.publicRoles.some((p) => p.member === "allUsers")).map((r) => `${r.location}/${r.name}`));
  return (inv.registryImages ?? []).map((img) => {
    const slash = img.name.indexOf("/");
    return {
      registry: img.name.slice(0, slash),
      repository: img.name.slice(slash + 1),
      region: img.location,
      digest: img.digest,
      tags: img.tags,
      pushedAt: img.uploaded ? new Date(img.uploaded).toISOString() : null,
      pulledAt: img.pulled ? new Date(img.pulled).toISOString() : null,
      public: open.has(`${img.location}/${img.repository}`),
    };
  });
}

/** Picks and scans the project's images, and records the result on the inventory for the checks and the snapshot. */
export async function scanGcpImages(
  client: GcpClient,
  inv: GcpInventory,
  o: { cache: AccountCache; toolDir: string | null; related: Partial<Related>; onProgress: (p: ProgressEvent) => void; previous?: ImagesSnapshot | null },
): Promise<void> {
  const own = workloadLinks(inv) ?? [];
  const workloads = [...own, ...(o.related.gcpWorkloads ?? []), ...(o.related.awsWorkloads ?? []), ...(o.related.alibabaWorkloads ?? [])];
  // One login for every Artifact Registry host, asked for only when an image is scanned.
  const login = async () => ({ username: "oauth2accesstoken", password: await client.tokens.token(PULL_SCOPE) });
  const targets = pickImages({
    registry: registryImages(inv),
    workloads,
    ownWorkloads: own,
    login: () => login,
    foreign: foreignFor(inv.projectId, o.related),
    now: inv.now,
  });
  const { snapshot, scans, later } = await scanImages(targets, {
    repositories: (inv.registries ?? []).filter((r) => r.format === "DOCKER").length,
    cache: o.cache,
    toolDir: o.toolDir,
    onProgress: o.onProgress,
    note: (source, ok, err) => client.note(source === "pull" ? "imagePull" : source === "network" ? "registryNetwork" : source, ok, err),
    now: inv.now,
    previous: o.previous,
  });
  inv.containerImages = { snapshot, scans, workloads, later };
  inv.unreadable = [...client.coverage.values()].filter((c) => !c.ok).map((c) => c.key);
}
