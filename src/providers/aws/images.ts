// Container images on AWS: which of the account's ECR images a scan looks at, the
// registry login Trivy pulls them with, and the workloads known in the entity
// that say which images run and how exposed they are.
//
// The login comes from ecr:GetAuthorizationToken: valid for 12 hours, able to do
// only what the access key's user can, and the only credential Trivy is given.
// Pulling needs three read actions SecurityAudit doesn't grant (the token,
// ecr:BatchGetImage and ecr:GetDownloadUrlForLayer); without them the images are
// listed and the pull is a coverage gap. Images the account's services run from a
// public registry (Docker Hub, ECR Public…) are scanned too, without a login.
//
// An index's build attestation is read here too, for what it says built the image
// (../../core/provenance.ts): its manifest with ecr:BatchGetImage, and the one
// layer that holds its provenance statement through the link
// ecr:GetDownloadUrlForLayer signs for it. Both are among those three actions, so
// no permission is added; no layer of an image is ever asked for this way.

import { type AwsClient, AwsError } from "./client.ts";
import type { AwsInventory, AwsRepoImage, Related } from "./types.ts";
import { registryImages, workloadLinks } from "./views.ts";
import { pickImages, scanImages, type Foreign } from "../../core/images.ts";
import { request } from "../../core/net.ts";
import {
  attestationOf,
  indexParts,
  keepProvenance,
  keptProvenance,
  PROVENANCE_KEY,
  PROVENANCE_PER_SCAN,
  provenanceFrom,
  provenanceKey,
  pruneProvenance,
} from "../../core/provenance.ts";
import type { RegistryLogin } from "../../core/trivy.ts";
import type { ProgressEvent } from "../../core/types.ts";
import type { AccountCache } from "../../store/repo.ts";
import { ecrHost, registryKind, type ImageRef, type ImagesSnapshot } from "../../shared/images.ts";

/** Whose registry an image is in, as this account sees it. */
export function foreignFor(accountId: string, related: Partial<Related>): (ref: ImageRef) => Foreign {
  return (ref) => {
    const kind = registryKind(ref.registry);
    if (kind === "ecr") {
      const owner = ecrHost(ref.registry)?.account;
      // The account's own images come from its repositories' lists; a sibling's are that account's to scan.
      return owner === accountId || related.awsAccounts?.includes(owner ?? "") ? "entity" : "private";
    }
    if (kind === "ghcr") return related.githubOrgs?.includes(ref.repository.split("/")[0]) ? "entity" : "public";
    // gitlab.com's registry: an image under one of the entity's groups is the entity's own.
    if (kind === "gitlab") return related.gitlabGroups?.some((g) => ref.repository.startsWith(`${g.group}/`)) ? "entity" : "public";
    if (kind === "acr") return related.alibabaAccounts?.length ? "entity" : "private";
    return "public";
  };
}

const INDEX_TYPES = ["application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json"];
const MANIFEST_TYPES = ["application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"];
const LAYER_TIMEOUT_MS = 30_000;

/** An index with a build attestation: where it is, and the attestation manifest to read for it. */
interface Attested {
  region: string;
  repository: string;
  image: AwsRepoImage;
  statement: string;
}

/**
 * Reads each index's manifest and folds its parts into it. An image built for several platforms, or with build
 * attestations (Docker's default since BuildKit 0.11), is pushed as an index: ECR lists the index under its tag and each
 * part as an untagged image of its own, pulled whenever the index is. Scanned as they are listed, every such image
 * would be scanned twice and its attestation refused as "not an image" (on the first real registry, 100 of 800 images
 * were attestations). The manifest is JSON that names the parts; no layer of an image is read. Without permission for
 * it the list stays as it is, and what isn't an image is dropped when Trivy says so. With a cache, each index's build
 * attestation is then read for what it says built the image (`readProvenance`).
 */
export async function foldIndexes(client: AwsClient, inv: AwsInventory, cache?: AccountCache): Promise<void> {
  let allowed = true;
  const work: Promise<void>[] = [];
  const attested: Attested[] = [];
  for (const r of inv.regions)
    for (const repo of r.repositories ?? []) {
      const indexes = (repo.images ?? []).filter((i) => i.index);
      if (!indexes.length) continue;
      work.push(
        (async () => {
          const parts = new Map<string, string>();
          for (let n = 0; n < indexes.length && allowed; n += 100) {
            let body: { images?: { imageId?: { imageDigest?: string }; imageManifest?: string }[] } | null = null;
            try {
              body = await client.rpc("ecr", r.name, "BatchGetImage", {
                repositoryName: repo.name,
                imageIds: indexes.slice(n, n + 100).map((i) => ({ imageDigest: i.digest })),
                acceptedMediaTypes: INDEX_TYPES,
              });
            } catch {
              // The same permission pulling needs: its absence is reported where the pull fails.
              allowed = false;
            }
            for (const img of body?.images ?? []) {
              const index = indexes.find((i) => i.digest === img.imageId?.imageDigest);
              let manifests: unknown = [];
              try {
                manifests = JSON.parse(String(img.imageManifest ?? "{}")).manifests ?? [];
              } catch {
                /* an unreadable manifest: the index stays an image like any other */
              }
              if (!index || !Array.isArray(manifests)) continue;
              const listed = indexParts(manifests);
              for (const m of listed) parts.set(m.digest, index.digest);
              const platforms = listed.filter((m) => m.platform).map((m) => m.platform!);
              if (platforms.length) index.platforms = [...new Set(platforms)];
              const statement = attestationOf(listed);
              if (statement) attested.push({ region: r.name, repository: repo.name, image: index, statement });
            }
          }
          if (!parts.size) return;
          // A part pulled is its index pulled; a part with a tag of its own stays an image.
          for (const part of repo.images ?? []) {
            const index = indexes.find((i) => i.digest === parts.get(part.digest));
            if (index && part.pulledAt && (!index.pulledAt || part.pulledAt > index.pulledAt)) index.pulledAt = part.pulledAt;
          }
          repo.images = (repo.images ?? []).filter((i) => i.tags.length || !parts.has(i.digest));
        })(),
      );
    }
  await Promise.all(work);
  if (cache) await readProvenance(client, inv, cache, attested, allowed);
}

/**
 * What each index's build attestation says built it: the source repository, the commit and the images the build pulled
 * (../../core/provenance.ts, which drops the rest of the statement as it reads it). What was read before comes from the
 * account's cache, by the index's digest, since an attestation named by a digest never changes. Of the others, the
 * newest are read, a bounded number a scan: the attestation's manifest, then the one layer that holds its provenance
 * statement, through the link ECR signs for it. A refusal means the pull permissions are missing, which is reported
 * where the pull fails: nothing is read, and nothing fails.
 */
async function readProvenance(client: AwsClient, inv: AwsInventory, cache: AccountCache, attested: Attested[], allowed: boolean): Promise<void> {
  const keyOf = (region: string, repository: string, digest: string) =>
    provenanceKey({ registry: `${inv.accountId}.dkr.ecr.${region}.amazonaws.com`, repository, digest });
  const have = new Set(cache.keys(PROVENANCE_KEY));
  const listed = new Set<string>();
  for (const r of inv.regions)
    for (const repo of r.repositories ?? [])
      for (const image of repo.images ?? []) {
        if (!image.index) continue;
        const key = keyOf(r.name, repo.name, image.digest);
        listed.add(key);
        const kept = have.has(key) ? keptProvenance(cache, key) : undefined;
        if (kept) image.provenance = kept;
        else if (kept === undefined) have.delete(key);
      }
  pruneProvenance(cache, listed);
  const unread = attested
    .filter((a) => !have.has(keyOf(a.region, a.repository, a.image.digest)))
    .sort((a, b) => (b.image.pushedAt ?? "").localeCompare(a.image.pushedAt ?? ""))
    .slice(0, PROVENANCE_PER_SCAN);
  const groups = new Map<string, Attested[]>();
  for (const a of unread) {
    const group = `${a.region}/${a.repository}`;
    groups.set(group, [...(groups.get(group) ?? []), a]);
  }
  const read = async (list: Attested[]) => {
    const { region, repository } = list[0];
    for (let n = 0; n < list.length && allowed; n += 100) {
      const batch = list.slice(n, n + 100);
      let body: { images?: { imageId?: { imageDigest?: string }; imageManifest?: string }[] } | null = null;
      try {
        body = await client.rpc("ecr", region, "BatchGetImage", {
          repositoryName: repository,
          imageIds: batch.map((a) => ({ imageDigest: a.statement })),
          acceptedMediaTypes: MANIFEST_TYPES,
        });
      } catch {
        allowed = false;
      }
      for (const img of body?.images ?? []) {
        const a = batch.find((x) => x.statement === img.imageId?.imageDigest);
        if (!a || !allowed) continue;
        try {
          const provenance = await provenanceFrom(JSON.parse(String(img.imageManifest ?? "")), (layer) =>
            statementLayer(client, region, repository, layer.digest),
          );
          keepProvenance(cache, keyOf(region, repository, a.image.digest), provenance);
          if (provenance) a.image.provenance = provenance;
        } catch (e) {
          // Without ecr:GetDownloadUrlForLayer no statement can be read: the scan doesn't go on asking. Anything else is
          // this one's own (the network, a manifest that isn't JSON), and the next scan asks again.
          if (e instanceof AwsError && e.denied) allowed = false;
        }
      }
    }
  };
  // A few repositories at a time: each statement is three requests, and the client already paces the signed ones.
  const queue = [...groups.values()];
  await Promise.all(
    Array.from({ length: Math.min(4, queue.length) }, async () => {
      for (let list = queue.shift(); list; list = queue.shift()) await read(list);
    }),
  );
}

/**
 * The bytes of the layer that holds an attestation's provenance statement. ECR hands out a link to its own storage,
 * signed in its query and valid for a short while: it is followed only to AWS, over HTTPS, with no header of Keelson's
 * (the access key signs nothing here), and never put in an error or a log.
 */
async function statementLayer(client: AwsClient, region: string, repository: string, digest: string): Promise<Uint8Array> {
  const body = await client.rpc("ecr", region, "GetDownloadUrlForLayer", { repositoryName: repository, layerDigest: digest });
  let link: URL | null = null;
  try {
    link = new URL(String(body?.downloadUrl ?? ""));
  } catch {
    /* no link, or not one */
  }
  if (link?.protocol !== "https:" || !/\.amazonaws\.com(\.cn)?$/.test(link.hostname)) throw new Error("ECR's link to the layer doesn't lead to AWS.");
  const res = await request(link, { redirect: "manual", signal: AbortSignal.timeout(LAYER_TIMEOUT_MS) });
  if (!res.ok) throw new Error(`ECR's storage answered ${res.status} for the layer.`);
  return new Uint8Array(await res.arrayBuffer());
}

/** Picks and scans the account's images, and records the result on the inventory for the checks and the snapshot. */
export async function scanAwsImages(
  client: AwsClient,
  inv: AwsInventory,
  o: { cache: AccountCache; toolDir: string | null; related: Partial<Related>; onProgress: (p: ProgressEvent) => void; previous?: ImagesSnapshot | null },
): Promise<void> {
  o.onProgress({ phase: "Reading image indexes" });
  await foldIndexes(client, inv, o.cache);
  const own = workloadLinks(inv) ?? [];
  const workloads = [...own, ...(o.related.awsWorkloads ?? []), ...(o.related.alibabaWorkloads ?? []), ...(o.related.gcpWorkloads ?? [])];
  // One login per region, asked for only when an image there is scanned.
  const logins = new Map<string, () => Promise<RegistryLogin | null>>();
  const loginFor = (region: string) => {
    if (!logins.has(region))
      logins.set(region, async () => {
        const body = await client.rpc("ecr", region, "GetAuthorizationToken");
        const token = Buffer.from(String(body?.authorizationData?.[0]?.authorizationToken ?? ""), "base64").toString("utf8");
        const at = token.indexOf(":");
        if (at < 1) throw new Error("ECR didn't return a registry login.");
        return { username: token.slice(0, at), password: token.slice(at + 1) };
      });
    return logins.get(region)!;
  };
  const targets = pickImages({
    registry: registryImages(inv),
    workloads,
    ownWorkloads: own,
    login: (img) => loginFor(img.region ?? ""),
    foreign: foreignFor(inv.accountId, o.related),
    now: inv.now,
  });
  const { snapshot, scans, later } = await scanImages(targets, {
    repositories: inv.regions.reduce((n, r) => n + (r.repositories?.length ?? 0), 0),
    cache: o.cache,
    toolDir: o.toolDir,
    onProgress: o.onProgress,
    note: (source, ok, err) => client.note(source === "pull" ? "imagePull" : source === "network" ? "registryNetwork" : source, ok, err),
    now: inv.now,
    previous: o.previous,
  });
  inv.images = { snapshot, scans, workloads, later };
  inv.unreadable = [...client.coverage.values()].filter((c) => !c.ok).map((c) => c.key);
}
