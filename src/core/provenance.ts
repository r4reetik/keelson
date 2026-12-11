// Build attestations: what BuildKit says built an image, read from the registry
// that holds it and reduced as it is read.
//
// An image built with attestations (Docker's default since BuildKit 0.11) is
// pushed as an index: beside each platform's image sits an attestation manifest,
// whose layers are in-toto statements. One of them is SLSA provenance
// (https://slsa.dev/provenance/v0.2 or /v1): where the build's source came from,
// at which commit, and which images it pulled. With `mode=max` the same statement
// also holds the build's arguments, the names of its secrets, the Dockerfile and
// every step of the build, and its list of downloads can carry signed links. So
// only three things ever leave this file: the source repository (host and path
// only), the commit, and the names and digests of the images the build pulled.
//
// It is the build's own statement, signed by nobody, like an image's labels:
// enough to say which repository builds an image, not proof of it. Each registry
// reads the bytes its own way (src/providers/aws/images.ts, .../github/images.ts);
// what they share is here. A statement is named by its digest and never changes,
// so what was reduced from it is kept in the account's cache, by the index's
// digest, and read once.

import { createHash } from "node:crypto";
import { cleanSource } from "./images.ts";
import type { AccountCache } from "../store/repo.ts";
import { imageName, parseImageRef, type ImageProvenance } from "../shared/images.ts";

type Json = any;

/** Where an index's reduced provenance is kept: "imgprov:<registry>/<repository>@<the index's digest>". */
export const PROVENANCE_KEY = "imgprov:";
/** Bump when what is kept changes shape, so every statement is read again. */
export const PROVENANCE_FORMAT = 1;
/**
 * The largest statement read. One with every build step (`mode=max`) was about 100 KB on a real image; anything near
 * this size isn't a statement worth holding in memory, and is recorded as having none.
 */
export const MAX_STATEMENT_BYTES = 8 * 1024 * 1024;
/**
 * Statements a scan reads for the first time, the newest images first: each costs a few requests, and a registry of
 * thousands of builds must not make its first scan slow. The rest are read by the scans after it; one read is kept.
 */
export const PROVENANCE_PER_SCAN = 200;
/** The images kept of one build: a build with more stages than this is rare, and a snapshot holds every image's. */
export const MAX_IMAGES = 8;
const SLSA = "https://slsa.dev/provenance/";
const PREDICATE = "in-toto.io/predicate-type";
const DIGEST = /^sha256:[a-f0-9]{64}$/;
/** What BuildKit pulls to build with, never to build on: the Dockerfile frontend and the scanners that write the SBOM. */
const TOOLS = new Set([
  "docker.io/docker/dockerfile",
  "docker.io/docker/dockerfile-upstream",
  "docker.io/docker/buildkit-syft-scanner",
  "docker.io/docker/scout-sbom-indexer",
]);

/** One entry of an index: an image for a platform, or the attestation manifest that is about one. */
export interface IndexPart {
  digest: string;
  /** "linux/arm64"; null for an attestation. */
  platform: string | null;
  attestation: boolean;
  /** The image an attestation is about (vnd.docker.reference.digest). Absent on entries kept before Keelson read it. */
  of?: string | null;
}

/** An index's entries, from its manifest's `manifests`. */
export function indexParts(manifests: unknown): IndexPart[] {
  return (Array.isArray(manifests) ? manifests : [])
    .filter((m: Json) => typeof m?.digest === "string")
    .map((m: Json) => {
      const attestation = m.annotations?.["vnd.docker.reference.type"] === "attestation-manifest" || m.platform?.os === "unknown";
      const of = m.annotations?.["vnd.docker.reference.digest"];
      return {
        digest: String(m.digest),
        platform: !attestation && m.platform?.os && m.platform?.architecture ? `${m.platform.os}/${m.platform.architecture}` : null,
        attestation,
        ...(attestation && typeof of === "string" && DIGEST.test(of) ? { of } : {}),
      };
    });
}

/**
 * The attestation manifest to read of an index: the one about the image Trivy scans (linux/amd64, else the index's
 * first Linux image), else the first. Every platform's statement names the same source and commit. Null without one.
 */
export function attestationOf(parts: IndexPart[]): string | null {
  const statements = parts.filter((p) => p.attestation && DIGEST.test(p.digest));
  if (!statements.length) return null;
  const images = parts.filter((p) => !p.attestation && p.platform);
  const scanned = images.find((p) => p.platform === "linux/amd64") ?? images.find((p) => p.platform!.startsWith("linux/")) ?? images[0];
  return (statements.find((s) => scanned && s.of === scanned.digest) ?? statements[0]).digest;
}

/** The layer of an attestation manifest that holds SLSA provenance. The SBOM beside it, often megabytes, is never asked for. */
export function provenanceLayer(manifest: unknown): { digest: string; size: number | null } | null {
  const layers = Array.isArray((manifest as Json)?.layers) ? (manifest as Json).layers : [];
  const layer = layers.find(
    (l: Json) => typeof l?.annotations?.[PREDICATE] === "string" && l.annotations[PREDICATE].startsWith(SLSA) && DIGEST.test(String(l?.digest ?? "")),
  );
  if (!layer) return null;
  const size = Number(layer.size);
  return { digest: String(layer.digest), size: Number.isFinite(size) && size >= 0 ? size : null };
}

const str = (x: unknown): string | null => (typeof x === "string" && x ? x : null);
const arr = (x: unknown): Json[] => (Array.isArray(x) ? x : []);
/** A commit as hex. BuildKit adds "-dirty" when the checkout had changes; anything else (a branch, a tag) isn't a commit. */
function commit(x: unknown): string | null {
  const s =
    typeof x === "string"
      ? x
          .trim()
          .replace(/-dirty$/, "")
          .toLowerCase()
      : "";
  return /^[0-9a-f]{7,64}$/.test(s) ? s : null;
}
/** A git remote reduced to host and path, without its query and fragment ("#refs/tags/v1", "#<commit>:<folder>"). */
function remote(x: unknown): string | null {
  const s = str(x)?.trim().split(/[?#]/)[0];
  return s && s.length <= 300 ? cleanSource(s.replace(/^git:\/\//, "https://")) : null;
}
const decode = (s: string): string => {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
};

/** An image a build pulled, from its package URL ("pkg:docker/alpine@3.24?platform=linux%2Famd64"). Null for anything else. */
function pulledImage(dep: Json): { name: string; repository: string; digest: string | null } | null {
  const uri = str(dep?.uri);
  if (!uri?.startsWith("pkg:docker/")) return null;
  const [path, query = ""] = uri.slice("pkg:docker/".length).split("#")[0].split("?");
  const at = path.lastIndexOf("@");
  const version = at < 0 ? "" : decode(path.slice(at + 1));
  // The version is the tag the Dockerfile named; an image named by its digest alone has none.
  const tag = version && !version.includes(":") ? version : null;
  const ref = parseImageRef(`${decode(at < 0 ? path : path.slice(0, at))}${tag ? `:${tag}` : ""}`);
  if (!ref) return null;
  const qualifier = new URLSearchParams(query).get("digest");
  const sha = str(dep?.digest?.sha256);
  const digest = sha && /^[a-f0-9]{64}$/.test(sha) ? `sha256:${sha}` : qualifier && DIGEST.test(qualifier) ? qualifier : DIGEST.test(version) ? version : null;
  const repository = imageName(ref);
  return { name: `${repository}${tag ? `:${tag}` : ""}`, repository, digest };
}

/**
 * A provenance statement reduced to what Keelson keeps: the source repository, the commit and the images the build
 * pulled. Everything else of it is dropped here: its build arguments and labels, the names of its secrets, the
 * Dockerfile and build steps (`mode=max`), and every dependency that isn't an image (a download's address can carry a
 * signed link). Null for a statement that isn't SLSA provenance.
 */
export function reduceProvenance(statement: unknown): ImageProvenance | null {
  const doc = statement as Json;
  if (!str(doc?.predicateType)?.startsWith(SLSA) || !doc.predicate || typeof doc.predicate !== "object") return null;
  const p = doc.predicate;
  // v1 moved everything: the build's definition, and BuildKit's own notes under the run's metadata.
  const v1 = p.buildDefinition != null && typeof p.buildDefinition === "object";
  const vcs = (v1 ? p.runDetails?.metadata?.buildkit_metadata : p.metadata?.["https://mobyproject.org/buildkit@v1#metadata"])?.vcs;
  const config = v1 ? p.buildDefinition.externalParameters?.configSource : p.invocation?.configSource;
  const request = v1 ? p.buildDefinition.externalParameters?.request : p.invocation?.parameters;
  const deps = arr(v1 ? p.buildDefinition.resolvedDependencies : p.materials);

  // A checkout the build ran in says where it came from; a build straight from a git address names it as its context.
  // Any other context (a folder that isn't a checkout, an archive) names no repository.
  const context = str(config?.uri);
  const fromGit =
    !!context && (/\.git(#|$)/.test(context) || /^(git|ssh):\/\/|^git@/.test(context) || !!str(config?.digest?.sha1) || !!str(config?.digest?.gitCommit));
  const source = remote(vcs?.source) ?? (fromGit ? remote(context) : null);
  const pinned = fromGit && remote(context) === source;
  const revision =
    commit(vcs?.revision) ??
    (pinned
      ? (commit(config?.digest?.sha1) ??
        commit(config?.digest?.gitCommit) ??
        commit(deps.find((d) => !str(d?.uri)?.startsWith("pkg:") && remote(d?.uri) === source)?.digest?.sha1) ??
        commit(context!.split("#")[1]?.split(":")[0]))
      : null);

  // The frontend a Dockerfile's "# syntax=" line names is a tool too, whatever it is called. Read to compare, never kept.
  const tools = new Set(TOOLS);
  for (const named of [request?.args?.source, request?.args?.cmdline]) {
    const ref = typeof named === "string" ? parseImageRef(named) : null;
    if (ref) tools.add(imageName(ref));
  }
  const images: ImageProvenance["images"] = [];
  for (const dep of deps) {
    const image = pulledImage(dep);
    if (!image || tools.has(image.repository) || image.name.length > 200) continue;
    const same = images.find((i) => i.name === image.name);
    if (same) same.digest ??= image.digest;
    else if (images.length < MAX_IMAGES) images.push({ name: image.name, digest: image.digest });
  }
  return source || revision || images.length ? { source, revision, images } : null;
}

/** A statement's bytes, checked against the digest its manifest names it by, as JSON. A signed one is unwrapped. */
export function parseStatement(bytes: Uint8Array, digest: string): unknown {
  if (bytes.byteLength > MAX_STATEMENT_BYTES) throw new Error("The attestation's statement is larger than Keelson reads.");
  if (`sha256:${createHash("sha256").update(bytes).digest("hex")}` !== digest) throw new Error("The attestation's statement isn't the one its manifest names.");
  let doc = JSON.parse(Buffer.from(bytes).toString("utf8"));
  // A DSSE envelope carries the statement as base64. Its signature isn't checked: Keelson doesn't know whose to expect.
  if (typeof doc?.payload === "string" && typeof doc?.payloadType === "string") doc = JSON.parse(Buffer.from(doc.payload, "base64").toString("utf8"));
  return doc;
}

/**
 * What an attestation manifest's provenance says, given a way to fetch one layer's bytes. Null when the manifest holds no
 * provenance, a statement too large to read, or bytes that aren't the statement it names. Throws only when the bytes
 * couldn't be had (a refusal, the network), so nothing is kept and the next scan asks again.
 */
export async function provenanceFrom(
  manifest: unknown,
  blob: (layer: { digest: string; size: number }) => Promise<Uint8Array>,
): Promise<ImageProvenance | null> {
  const layer = provenanceLayer(manifest);
  // A layer that doesn't say its size isn't asked for: nothing would bound what comes back.
  if (!layer || layer.size == null || layer.size > MAX_STATEMENT_BYTES) return null;
  const bytes = await blob({ digest: layer.digest, size: layer.size });
  try {
    return reduceProvenance(parseStatement(bytes, layer.digest));
  } catch {
    // Not the bytes its manifest names, or not a statement: nothing to learn from it, now or later.
    return null;
  }
}

export const provenanceKey = (image: { registry: string; repository: string; digest: string }): string =>
  `${PROVENANCE_KEY}${image.registry}/${image.repository}@${image.digest}`;

/** What was kept for an index: its provenance, null when its attestation has none, undefined when it wasn't read yet. */
export function keptProvenance(cache: AccountCache, key: string): ImageProvenance | null | undefined {
  const kept = cache.get<{ format?: number; provenance?: ImageProvenance | null }>(key);
  return kept?.format === PROVENANCE_FORMAT ? (kept.provenance ?? null) : undefined;
}

export function keepProvenance(cache: AccountCache, key: string, provenance: ImageProvenance | null): void {
  cache.put(key, { format: PROVENANCE_FORMAT, provenance });
}

/** Drops what was kept for indexes the registry no longer lists. */
export function pruneProvenance(cache: AccountCache, listed: Set<string>): void {
  for (const key of cache.keys(PROVENANCE_KEY)) if (!listed.has(key)) cache.delete(key);
}
