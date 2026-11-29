// Container images: what Trivy found in the Artifact Registry images that are in
// use, and in the images the project's Cloud Run services run from public
// registries. The checks are the shared ones (src/core/image-checks.ts) with Google
// Cloud's prefix, plus repositories anyone can pull from.

import { defineChecks, list } from "./define.ts";
import { imageCheckMeta, reportImages } from "../../../core/image-checks.ts";
import { imageName } from "../../../shared/images.ts";
import type { GcpSourceKey } from "../sources.ts";
import { GLOBAL } from "../types.ts";

const META = imageCheckMeta<"GCM", GcpSourceKey>(
  "GCM",
  { images: ["registries", "imagePull", "registryNetwork", "trivy"], kev: ["kev"] },
  {
    scanning: "https://cloud.google.com/artifact-analysis/docs/container-scanning-overview",
    secrets: "https://cloud.google.com/build/docs/securing-builds/use-secrets",
  },
);

export default defineChecks(
  {
    ...META,
    "GCR-001": {
      category: "Attack surface",
      severity: "medium",
      docs: "https://cloud.google.com/artifact-registry/docs/access-control#public",
      requires: ["registries"],
      title: "Artifact Registry repository anyone can pull from",
      why: "The repository gives a role to allUsers or allAuthenticatedUsers. Anyone can pull its images and read everything built into them: application code, configuration, and any credential left in a layer.",
      fix: "Remove allUsers and allAuthenticatedUsers from the repository's permissions in Artifact Registry, unless it is meant to publish images to the world; then check each image for credentials before it is pushed.",
    },
  },
  ({ inv, d, related }, report) => {
    for (const r of inv.registries ?? [])
      report("GCR-001", {
        zone: r.location,
        resource: r.name,
        pass: !r.publicRoles.length,
        detail: r.publicRoles.length ? list(r.publicRoles.map((p) => `${p.member} ${p.role}`)) : "",
        link: d.registry(r.location, r.name),
      });
    if (!inv.containerImages) return;
    reportImages(
      "GCM",
      {
        ...inv.containerImages,
        builds: related.githubImageBuilds ?? [],
        repos: related.githubRepos?.map((r) => r.repo),
        now: inv.now,
        where: (e) => {
          // Artifact Registry's path is project/repository/image.
          const [, repo] = e.repository.split("/");
          return e.own
            ? { zone: e.region ?? GLOBAL, resource: e.repository, link: repo ? d.registry(e.region ?? "", repo) : null }
            : { zone: GLOBAL, resource: imageName(e), link: null };
        },
      },
      report,
    );
  },
);
