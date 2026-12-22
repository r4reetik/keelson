// Container images on GitHub: every one of the organization's packages in GitHub
// Container Registry (ghcr.io), every version of each, and Trivy's scan of them.
//
// GitHub gives neither the list nor a pull to a GitHub App, whatever permission it
// has: both take a personal access token (classic) with read:packages. When the
// credential carries one (the packages token), every package that person can read is
// listed, and private ones are pulled with it. Without it Keelson still asks as the
// App, and what is missing is a coverage gap of its own (packagesToken). Public
// packages are always pulled without a login. An image the entity's workloads run
// from ghcr.io/<organization> that the list doesn't show is looked at too.
//
// GitHub lists the per-platform parts of a multi-platform image, and its build
// attestations, as untagged versions of their own, and doesn't say which is which.
// So a package's manifests are read from ghcr.io (a public one's as anyone may, with
// an anonymous pull token; a private one's with the packages token), and each index's parts are folded
// into it, as AWS's are; an untagged version that is no index's part is an earlier
// build whose tag moved on, and is scanned. A manifest is named by its digest and
// never changes, so each is read once and kept in the account's cache. Without the
// packages token a private package's untagged versions are left out: neither their
// manifests nor their layers could be read.
//
// An index's build attestation is read the same way, for what it says built the
// image (../../core/provenance.ts): its manifest, then the one layer that holds
// its provenance statement, which ghcr.io serves by sending the reader on to
// GitHub's own storage.

import { type GithubClient, GithubError } from "./client.ts";
import { NO_PACKAGES } from "./sources.ts";
import type { GithubInventory, Related } from "./types.ts";
import { request } from "../../core/net.ts";
import { ImageFinder, pickImages, scanImages, type RegistryImage } from "../../core/images.ts";
import {
  attestationOf,
  indexParts,
  type IndexPart,
  keepProvenance,
  keptProvenance,
  PROVENANCE_KEY,
  PROVENANCE_PER_SCAN,
  provenanceFrom,
  provenanceKey,
  pruneProvenance,
} from "../../core/provenance.ts";
import type { ProgressEvent } from "../../core/types.ts";
import type { AccountCache } from "../../store/repo.ts";
import { parseImageRef, type ImagesSnapshot } from "../../shared/images.ts";

const REGISTRY = "ghcr.io";
const TIMEOUT_MS = 30_000;
const INDEX_TYPES = ["application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json"];
const MANIFEST_TYPES = [...INDEX_TYPES, "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"];
/** Where a version's manifest is kept, by package and digest: what an index names, or nothing for a single image. */
const MANIFEST_KEY = "ghcrman:";
/** Where ghcr.io sends the reader of a layer: GitHub's own storage (pkg-containers.githubusercontent.com when this was written). */
const BLOB_HOSTS = /(^|\.)githubusercontent\.com$/;
const PRIVATE =
  "GitHub's registry doesn't let a GitHub App pull private packages. Add a packages token to the GitHub credential on the Accounts page to have this image scanned.";
/** A login for ghcr.io: the packages token, for private packages only. */
type Login = { username: string; password: string };

/** Every page of a list, by GitHub's next links. A link back to a page already read fails rather than loop. */
async function everyPage(client: GithubClient, first: string): Promise<any[]> {
  const items: any[] = [];
  const seen = new Set<string>();
  for (let next: string | null = first; next; ) {
    if (seen.has(next)) throw new GithubError(0, "GitHub linked back to a page of the list it had already given.");
    seen.add(next);
    const page: { body: unknown; next: string | null } = await client.packagesPage(next);
    items.push(...(Array.isArray(page.body) ? page.body : []));
    next = page.next;
  }
  return items;
}

/**
 * Every one of the organization's container packages, each version as an image: every tagged one, and a public
 * package's untagged ones (folded into their indexes later, by `foldIndexes`), and a private one's when the packages
 * token can pull it. Null when the list couldn't be read.
 */
export async function readPackages(client: GithubClient): Promise<{ images: RegistryImage[]; packages: number } | null> {
  const org = client.org;
  // Asked page by page here, not through client.list(): a refusal is an answer of its own.
  let packages: any[];
  try {
    packages = await everyPage(client, `/orgs/${org}/packages?package_type=container&per_page=100`);
    if (!client.hasPackagesToken && !packages.length) client.note("packagesToken", false, new GithubError(0, NO_PACKAGES));
    client.note("packages", true);
  } catch (e) {
    // Real organizations answer an App 400 "Invalid argument". That is what the packages token is for, and a gap of its
    // own: the images known from the entity's workloads are still looked at, so no check is skipped for it.
    if (!client.hasPackagesToken && [400, 403, 404, 422].includes((e as GithubError).status)) {
      client.note("packagesToken", false, e);
      return null;
    }
    client.note("packages", false, e);
    return null;
  }
  const images: RegistryImage[] = [];
  for (const p of packages) {
    const name = String(p?.name ?? "");
    if (!name) continue;
    let versions: any[];
    try {
      versions = await everyPage(client, `/orgs/${org}/packages/container/${encodeURIComponent(name)}/versions?per_page=100`);
    } catch (e) {
      client.note("packages", false, e);
      return null;
    }
    const isPublic = p.visibility === "public";
    for (const v of versions) {
      const tags: string[] = Array.isArray(v?.metadata?.container?.tags) ? v.metadata.container.tags.map(String) : [];
      if (!/^sha256:[a-f0-9]{64}$/.test(String(v?.name ?? ""))) continue;
      // An untagged version is the per-platform part of another, an attestation, or what an overwritten tag left
      // behind. Only their manifests can tell which, and a private package's take the packages token.
      if (!tags.length && !isPublic && !client.hasPackagesToken) continue;
      images.push({
        registry: REGISTRY,
        repository: `${org}/${name}`.toLowerCase(),
        region: null,
        digest: String(v.name),
        tags,
        pushedAt: typeof v.updated_at === "string" ? v.updated_at : typeof v.created_at === "string" ? v.created_at : null,
        pulledAt: null,
        public: isPublic,
        linkedRepo: typeof p.repository?.full_name === "string" ? p.repository.full_name.toLowerCase() : null,
        ...(isPublic || client.hasPackagesToken ? {} : { unreadable: PRIVATE }),
      });
    }
  }
  return { images, packages: packages.length };
}

/**
 * A version's manifest, as much of it as folding needs: the parts an index names, none for a single image. An
 * attestation's part also says which image it is about, on manifests read since Keelson reads attestations.
 */
interface KeptManifest {
  parts: IndexPart[];
}

/** ghcr.io's pull token for one package: an anonymous one for a public package, with no credential of Keelson's; else asked for with the packages token. */
async function pullToken(repository: string, login: Login | null): Promise<string> {
  const res = await request(`https://${REGISTRY}/token?scope=${encodeURIComponent(`repository:${repository}:pull`)}`, {
    ...(login ? { headers: { authorization: `Basic ${Buffer.from(`${login.username}:${login.password}`).toString("base64")}` } } : {}),
    redirect: "manual",
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!res.ok) throw new Error(`ghcr.io answered ${res.status} for a pull token`);
  const token = ((await res.json()) as { token?: unknown })?.token;
  if (typeof token !== "string" || !token) throw new Error("ghcr.io didn't give a pull token");
  return token;
}

/** One manifest by its digest, as the registry gives it: JSON that names an index's parts or a manifest's layers, never a layer. */
async function fetchManifest(repository: string, digest: string, token: string): Promise<{ type: string; body: { manifests?: unknown; layers?: unknown } }> {
  const res = await request(`https://${REGISTRY}/v2/${repository}/manifests/${digest}`, {
    headers: { accept: MANIFEST_TYPES.join(", "), authorization: `Bearer ${token}` },
    redirect: "manual",
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!res.ok) throw new Error(`ghcr.io answered ${res.status} for a manifest`);
  const body = (await res.json()) as { mediaType?: string; manifests?: unknown; layers?: unknown };
  return { type: res.headers.get("content-type")?.split(";")[0] ?? body?.mediaType ?? "", body };
}

/** What folding keeps of a version's manifest: the parts an index names. */
async function readManifest(repository: string, digest: string, token: string): Promise<KeptManifest> {
  const { type, body } = await fetchManifest(repository, digest, token);
  return { parts: INDEX_TYPES.includes(type) && Array.isArray(body?.manifests) ? indexParts(body.manifests) : [] };
}

/**
 * The bytes of the layer that holds an attestation's provenance statement. ghcr.io answers a layer with a redirect to
 * GitHub's storage, its link signed in its query: it is followed once, only to GitHub over HTTPS, without the pull
 * token, and never put in an error.
 */
async function statementLayer(repository: string, digest: string, token: string): Promise<Uint8Array> {
  let res = await request(`https://${REGISTRY}/v2/${repository}/blobs/${digest}`, {
    headers: { authorization: `Bearer ${token}` },
    redirect: "manual",
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (res.status >= 300 && res.status < 400) {
    let link: URL | null = null;
    try {
      link = new URL(res.headers.get("location") ?? "");
    } catch {
      /* no address, or not one */
    }
    if (link?.protocol !== "https:" || !BLOB_HOSTS.test(link.hostname))
      throw new Error("ghcr.io sent the layer's reader somewhere that isn't GitHub's storage");
    res = await request(link, { redirect: "manual", signal: AbortSignal.timeout(TIMEOUT_MS) });
  }
  if (!res.ok) throw new Error(`ghcr.io answered ${res.status} for a layer`);
  return new Uint8Array(await res.arrayBuffer());
}

/**
 * Folds each package's indexes (a private one's only with `login`): an untagged version that an index names is that index's part, not an image of
 * its own, and the index learns the platforms it was built for. Only packages with untagged versions are read, each
 * manifest once (it is kept by digest). A package whose manifests can't be read stays as listed, and what isn't an
 * image is dropped once Trivy says so.
 *
 * An index with a build attestation also learns what it says built it (`provenance`): read once and kept by the index's
 * digest, the newest first and a bounded number a scan. One that can't be read is asked for again by the next scan.
 */
export async function foldIndexes(images: RegistryImage[], cache: AccountCache, login: Login | null = null): Promise<RegistryImage[]> {
  const byRepository = new Map<string, RegistryImage[]>();
  for (const img of images)
    if (img.registry === REGISTRY && (img.public || login) && img.digest) byRepository.set(img.repository, [...(byRepository.get(img.repository) ?? []), img]);
  const used = new Set<string>();
  const parts = new Set<RegistryImage>();
  const tokens = new Map<string, Promise<string>>();
  const attested: { image: RegistryImage; statement: string }[] = [];
  for (const [repository, list] of byRepository) {
    if (!list.some((i) => !i.tags.length)) continue;
    for (const img of list) used.add(`${MANIFEST_KEY}${repository}@${img.digest}`);
    let token: Promise<string> | null = null;
    const partOf = new Map<string, RegistryImage>();
    for (const img of list) {
      const key = `${MANIFEST_KEY}${repository}@${img.digest}`;
      let kept = cache.get<KeptManifest>(key);
      if (!kept)
        try {
          token ??= pullToken(repository, list[0].public ? null : login);
          tokens.set(repository, token);
          kept = await readManifest(repository, img.digest!, await token);
          cache.put(key, kept);
        } catch {
          // Without its manifest the version stays an image of its own.
          continue;
        }
      const platforms = kept.parts.filter((m) => !m.attestation && m.platform).map((m) => m.platform!);
      for (const m of kept.parts) partOf.set(m.digest, img);
      if (platforms.length) img.platforms = [...new Set(platforms)];
      const statement = attestationOf(kept.parts);
      if (statement) attested.push({ image: img, statement });
    }
    // A part with a tag of its own stays an image.
    for (const img of list) if (!img.tags.length && partOf.has(img.digest!)) parts.add(img);
  }
  for (const key of cache.keys(MANIFEST_KEY)) if (!used.has(key)) cache.delete(key);

  // What each index's build attestation says built it. A part is never asked: its index speaks for it.
  const have = new Set(cache.keys(PROVENANCE_KEY));
  const keyOf = (img: RegistryImage) => provenanceKey({ registry: REGISTRY, repository: img.repository, digest: img.digest! });
  pruneProvenance(cache, new Set(images.filter((i) => i.digest && !parts.has(i)).map(keyOf)));
  let reads = 0;
  for (const { image, statement } of attested.sort((a, b) => (b.image.pushedAt ?? "").localeCompare(a.image.pushedAt ?? ""))) {
    if (parts.has(image)) continue;
    const key = keyOf(image);
    let provenance = have.has(key) ? keptProvenance(cache, key) : undefined;
    if (provenance === undefined) {
      if (reads++ >= PROVENANCE_PER_SCAN) continue;
      try {
        let token = tokens.get(image.repository);
        if (!token) tokens.set(image.repository, (token = pullToken(image.repository, image.public ? null : login)));
        const pull = await token;
        provenance = await provenanceFrom((await fetchManifest(image.repository, statement, pull)).body, (layer) =>
          statementLayer(image.repository, layer.digest, pull),
        );
        keepProvenance(cache, key, provenance);
      } catch {
        // The registry or the network, this time: the image stays without one, and the next scan asks again.
        continue;
      }
    }
    if (provenance) image.provenance = provenance;
  }
  return images.filter((i) => !parts.has(i));
}

/** Picks and scans the organization's images, and records the result on the inventory for the checks and the snapshot. */
export async function scanGithubImages(
  client: GithubClient,
  inv: GithubInventory,
  o: { cache: AccountCache; toolDir: string | null; related: Partial<Related>; onProgress: (p: ProgressEvent) => void; previous?: ImagesSnapshot | null },
): Promise<void> {
  o.onProgress({ phase: "Reading container packages" });
  const listed = await readPackages(client);
  const workloads = [...(o.related.awsWorkloads ?? []), ...(o.related.alibabaWorkloads ?? []), ...(o.related.gcpWorkloads ?? [])];
  // The list was read with it, so the token is good; without a list there is nothing to fold.
  const packages = client.hasPackagesToken ? () => client.packagesLogin() : null;
  const registry = listed ? await foldIndexes(listed.images, o.cache, packages && (await packages())) : [];
  // Images the entity runs from this organization's namespace that the package list doesn't show.
  const prefix = `${inv.login.toLowerCase()}/`;
  const known = new ImageFinder(registry);
  for (const w of workloads)
    for (const c of w.containers) {
      const ref = parseImageRef(c.image);
      if (!ref || ref.registry !== REGISTRY || !ref.repository.startsWith(prefix)) continue;
      if (known.find(ref)) continue;
      const added: RegistryImage = {
        registry: REGISTRY,
        repository: ref.repository,
        region: null,
        digest: ref.digest,
        tags: ref.tag ? [ref.tag] : [],
        pushedAt: null,
        pulledAt: null,
        public: null,
      };
      registry.push(added);
      known.add(added);
    }
  const targets = pickImages({ registry, workloads, ownWorkloads: [], login: (img) => (img.public ? null : packages), foreign: () => "entity", now: inv.now });
  const { snapshot, scans, later } = await scanImages(targets, {
    repositories: listed?.packages ?? 0,
    cache: o.cache,
    toolDir: o.toolDir,
    onProgress: o.onProgress,
    // A refused pull is that image's own (a package made private since it was listed, or one the token's owner can't read),
    // and so is a host Keelson can't reach: each image says so.
    note: (source, ok, err) => source !== "pull" && source !== "network" && client.note(source, ok, err),
    now: inv.now,
    previous: o.previous,
  });
  inv.images = { snapshot, scans, workloads, later };
  inv.unreadable = [...client.coverage.values()].filter((c) => !c.ok).map((c) => c.key);
}
