// Runs Aqua Security's Trivy, when it is installed, to scan a container image
// straight from its registry: the packages in it, their known vulnerabilities, and
// credentials left in its files. KEELSON_TRIVY names the binary ("off" never runs
// it), else `trivy` on the PATH; the Docker image carries it.
//
// Trivy pulls the image's layers itself, reads them and keeps nothing of them:
// its cache (the tool folder Keelson was given) holds what it found in each
// layer, so an image it has seen is not downloaded again. Nothing of Keelson's
// environment reaches it. It gets a registry login that expires within hours, or
// for GitHub's and GitLab's registries a token that can only pull; never
// the credential an account is scanned with. The login is in a Docker configuration file written
// for that one run and that one registry host: Trivy offers a login given
// through TRIVY_USERNAME and TRIVY_PASSWORD to every registry it contacts, the
// ones it downloads its database from included. Besides the image's registry it
// asks only for its vulnerability database (and its Java index, about 1 GB, the
// first time an image holds JAR files), from the public registries Aqua
// publishes them to. Two processes can't share its cache, so images are scanned
// one at a time: every command that opens the cache waits its turn (`inTurn`),
// which is what lets the background reader finish its image while a new scan
// starts.
//
// Every 15 minutes Keelson reads the manifest the database is published under
// (not the database) from the same registries, to download a newer one as soon
// as Aqua publishes it (src/scanner-tools.ts).
//
// An image named by its digest never changes, so it is pulled once. Trivy then
// writes its own bill of materials for what it read (`sbom`), and on later scans
// matches that against its current database (`match`), which contacts nothing
// and takes a fraction of a second.

import { accessSync, constants } from "node:fs";
import { mkdir, rename, rm, writeFile } from "node:fs/promises";
import { totalmem } from "node:os";
import { delimiter, join } from "node:path";
import { diskFullMessage, tempFolder, tempRoot } from "./temp.ts";
import { type DatabaseCheck, runChild, scannerCpus, shortChain } from "./anchore.ts";
import { own, ownRequest } from "./net.ts";
import { env } from "../env.ts";

/** How long one image may take, and how long a scan spends on images in all. Tests lower them. */
export const trivyLimits = { imageSeconds: 900, dbSeconds: 1200, totalSeconds: 1800 };
/** Matching a stored list of packages against the database takes well under a second; this is only a ceiling. */
const MATCH_SECONDS = 120;

export class TrivyError extends Error {
  /** The registry refused the login or the pull. */
  denied = false;
  /** The registry has no such image. */
  missing = false;
  /** The image has no build for the platform asked for (an arm64-only image asked for as amd64). */
  noPlatform = false;
  /** What the reference names isn't an image: a build attestation kept beside one, for example. */
  notImage = false;
  /** The failure is about this image or its registry, not about Trivy: other images can still be scanned. */
  image = false;
  /** The disk where Trivy unpacks layers is full: no image can be read until there is room. */
  diskFull = false;
  /**
   * The registry's host couldn't be reached from where Keelson runs (no connection, or its name doesn't resolve): none
   * of its images can be pulled, and each try costs minutes of Trivy's retries.
   */
  unreachable: string | null = null;
}

/** A registry login for one scan. It reaches Trivy through its environment and is never stored or logged. */
export interface RegistryLogin {
  username: string;
  password: string;
}

/** Trivy's binary: KEELSON_TRIVY (a path, or "off"), else `trivy` on the PATH; null when there is none. */
export function trivyPath(vars: NodeJS.ProcessEnv = process.env): string | null {
  const set = env("TRIVY", vars);
  if (set === "off") return null;
  const candidates = set ? [set] : (vars.PATH ?? "").split(delimiter).map((dir) => join(dir, "trivy"));
  return (
    candidates.find((p) => {
      try {
        accessSync(p, constants.X_OK);
        return true;
      } catch {
        return false;
      }
    }) ?? null
  );
}

/** Where Trivy keeps its database and what it found in each layer: the tool folder, or a temporary one for this process. */
let fallbackDir: string | null = null;
export async function trivyCacheDir(toolDir: string | null): Promise<string> {
  const dir = toolDir ? join(toolDir, "trivy") : (fallbackDir ??= join(tempRoot(), `keelson-trivy-${process.pid}`));
  await mkdir(dir, { recursive: true, mode: 0o700 });
  return dir;
}

/**
 * No update check and no usage reports (Trivy sends both in one request, skipped only when both are off): the only
 * requests left are the registry's and the database's. For an ECR host Trivy also asks the AWS SDK for a login; with
 * the instance metadata service off it finds no credentials, so it can't borrow the role of the machine Keelson runs on.
 */
const QUIET = {
  TRIVY_SKIP_VERSION_CHECK: "true",
  TRIVY_DISABLE_TELEMETRY: "true",
  TRIVY_NO_PROGRESS: "true",
  AWS_EC2_METADATA_DISABLED: "true",
  // A soft ceiling on Trivy's memory (a quarter of the machine's, at most 2 GB): past it Go collects garbage harder
  // instead of growing, so a large image doesn't push a laptop into swapping.
  GOMEMLIMIT: `${Math.max(256, Math.min(2048, Math.round(totalmem() / 4 / 1_048_576)))}MiB`,
};

/** What a failed pull says, without Trivy's chain of wrappers: the registry's own answer when there is one. */
export function trivyFailure(message: string): TrivyError {
  const flat = message.replace(/\s+/g, " ");
  // "remote error: GET https://ghcr.io/token?…: DENIED: requested access to the resource is denied"
  const registry = /(?:GET|HEAD|POST) https?:\/\/[^\s]+: (?:unexpected status code (\d{3})[^:]*:?|([A-Z_]{4,}):) ?(.{0,160})/.exec(flat);
  const code = registry?.[2] ?? registry?.[1] ?? "";
  const e = new TrivyError(registry ? `The registry answered ${code}${registry[3] ? `: ${registry[3].trim()}` : ""}`.slice(0, 240) : shortChain(flat));
  e.denied = /^(UNAUTHORIZED|DENIED|401|403)$/.test(code) || /no basic auth credentials|authentication required|unauthorized/i.test(flat);
  e.missing = /^(MANIFEST_UNKNOWN|NAME_UNKNOWN|404)$/.test(code);
  // Learned on real registries: an index lists build attestations beside its images, and an image built only for
  // arm64 has nothing for Trivy's default, linux/amd64.
  e.notImage = /unsupported artifact type|attestation\.manifest/i.test(flat);
  e.noPlatform = /no child with platform/i.test(flat);
  if (e.notImage) e.message = "This isn't an image: it is a build attestation kept beside one.";
  else if (e.noPlatform) e.message = "The image has no build for the platform Keelson asked for.";
  // Learned on a real Container Registry instance whose internet access had an allowlist: Go's
  // 'Get "https://<host>/v2/": dial tcp <address>:443: connect: operation timed out', after minutes of retries.
  const net =
    !registry &&
    /dial tcp \S+ (?:connect: )?(?:operation timed out|i\/o timeout|connection refused|no route to host|network is unreachable)|dial tcp: lookup ([^\s:]+?)(?: on \S+)?: no such host|TLS handshake timeout/i.exec(
      flat,
    );
  if (net) {
    const host = /(?:Get|Head) "https?:\/\/([^/"]+)/.exec(flat)?.[1] ?? net[1] ?? "the registry";
    const why = /proxyconnect/i.test(flat)
      ? "the proxy of the network chosen for this platform couldn't be connected to"
      : net[1]
        ? "its name doesn't resolve here"
        : /refused/i.test(net[0])
          ? "the connection was refused"
          : /unreachable|no route/i.test(net[0])
            ? "there is no route to it"
            : "the connection timed out";
    e.unreachable = host;
    e.message = `Keelson couldn't connect to ${host} from where it runs: ${why}.`;
  }
  // Unpacking a layer needs room where temporary files go: a full disk stops every image, so it stays Trivy's own gap,
  // and says which folder filled. "The Docker host's disk" sent someone to a disk with 100 GB free, past a 1 GB /tmp.
  const full = diskFullMessage("Trivy", flat);
  e.diskFull = !!full;
  if (full) e.message = full;
  // A layer Trivy couldn't download or unpack is that image's own: the next image may read fine. Learned on a real
  // ECR scan, where "failed to analyze layer" counted as Trivy failing and the cause after it was cut off.
  const layer = !e.diskFull && /failed to analyze layer|unable to get uncompressed layer|failed to get (?:the )?layer|unexpected EOF/i.test(flat);
  e.image =
    !!registry || e.denied || e.missing || e.notImage || e.noPlatform || !!net || layer || /remote error|unable to find the specified image/i.test(flat);
  return e;
}

/** One command on Trivy's cache at a time, in the order they were asked for. */
let turn: Promise<unknown> = Promise.resolve();
function inTurn<T>(work: () => Promise<T>): Promise<T> {
  const mine = turn.then(work, work);
  turn = mine.catch(() => {});
  return mine;
}

/**
 * `pull`: the command contacts a platform's registry, so it goes through the network chosen for that platform. Every
 * other command either contacts nothing or downloads Trivy's own database, which takes the default route.
 */
async function run(bin: string, args: string[], seconds: number, extra: Record<string, string> = {}, pull = false): Promise<string> {
  try {
    const child = () => runChild("Trivy", bin, args, { seconds, env: { ...QUIET, ...extra }, fail: (m) => new TrivyError(m) });
    return await (pull ? child() : own(child));
  } catch (e) {
    throw trivyFailure((e as Error).message);
  }
}

/**
 * Where Trivy downloads its vulnerability database from, in the order it tries them (its own defaults, which Keelson
 * never changes: no TRIVY_ variable reaches it). The tag is the database's schema version.
 */
export const TRIVY_DB_REPOSITORIES = ["mirror.gcr.io/aquasec/trivy-db", "ghcr.io/aquasecurity/trivy-db"];

/**
 * Aqua builds a database every six hours and pushes it a few minutes after it is built. A manifest made more than an
 * hour after this copy was built holds a newer one; within the hour it is this copy, pushed.
 */
const PUSHED_WITHIN_MS = 3600_000;
const REGISTRY_TIMEOUT_MS = 20_000;

/**
 * A registry's anonymous pull token, from the challenge it answered with (`Bearer realm="…",service="…",scope="…"`).
 * Only a realm on the registry's own host is asked: the challenge is the registry's word, and nothing is sent elsewhere.
 */
async function anonymousToken(host: string, challenge: string): Promise<string> {
  const param = (name: string) => new RegExp(`${name}="([^"]*)"`, "i").exec(challenge)?.[1];
  const realm = param("realm");
  const url = realm ? new URL(realm) : null;
  if (url?.protocol !== "https:" || url.host !== host) throw new Error(`${host} asked for a sign-in Keelson doesn't give`);
  for (const k of ["service", "scope"]) {
    const v = param(k);
    if (v) url.searchParams.set(k, v);
  }
  const res = await ownRequest(url, { headers: { accept: "application/json" }, signal: AbortSignal.timeout(REGISTRY_TIMEOUT_MS) });
  if (!res.ok) throw new Error(`${host} answered ${res.status} when asked for a pull token`);
  const body = (await res.json()) as { token?: unknown; access_token?: unknown };
  const token = body?.token ?? body?.access_token;
  if (typeof token !== "string" || !token) throw new Error(`${host} gave no pull token`);
  return token;
}

/**
 * When the newest database in a repository was pushed, and its layer's digest, from the manifest alone: two small GETs
 * at most (the manifest, and an anonymous token when the registry asks for one), never the database itself.
 */
export async function publishedTrivyDb(repository: string, tag: string): Promise<{ created: string; digest: string }> {
  const host = repository.split("/")[0];
  const url = `https://${host}/v2/${repository.slice(host.length + 1)}/manifests/${tag}`;
  const headers: Record<string, string> = { accept: "application/vnd.oci.image.manifest.v1+json" };
  let res = await ownRequest(url, { headers, signal: AbortSignal.timeout(REGISTRY_TIMEOUT_MS) });
  if (res.status === 401) {
    headers.authorization = `Bearer ${await anonymousToken(host, res.headers.get("www-authenticate") ?? "")}`;
    res = await ownRequest(url, { headers, signal: AbortSignal.timeout(REGISTRY_TIMEOUT_MS) });
  }
  if (!res.ok) throw new Error(`${host} answered ${res.status} for ${repository}:${tag}`);
  const manifest = (await res.json()) as { annotations?: Record<string, unknown>; layers?: { digest?: unknown }[] };
  const created = manifest?.annotations?.["org.opencontainers.image.created"];
  const digest = manifest?.layers?.[0]?.digest;
  if (typeof created !== "string" || Number.isNaN(Date.parse(created)) || typeof digest !== "string")
    throw new Error(`${host}'s manifest for ${repository}:${tag} doesn't say when it was made`);
  return { created: new Date(created).toISOString(), digest };
}

/**
 * Compares this copy's build date with when the newest database was pushed to the first repository Trivy downloads from
 * that answers. Trivy itself looks for a newer one only a day after its copy was built (its `NextUpdate`), though Aqua
 * publishes four a day.
 */
export function trivyDbCheck(built: string | null, published: { created: string; digest: string }): DatabaseCheck {
  const newer = !built || Date.parse(published.created) - Date.parse(built) > PUSHED_WITHIN_MS;
  return { built, published: published.created, newer, id: published.digest };
}

/**
 * How scans find and run Trivy. The mock replaces it (dev/mock/trivy.ts), so tests and the mock dev server never run the
 * real one or pull an image.
 */
export const trivy = {
  path: (): string | null => trivyPath(),
  /**
   * The installed version, when its vulnerability database was built and that database's schema (the tag it is
   * published under); nulls when it can't tell.
   */
  async version(bin: string, toolDir: string | null): Promise<{ version: string | null; dbUpdated: string | null; dbSchema: number | null }> {
    try {
      const out = JSON.parse(await run(bin, ["version", "--format", "json", "--cache-dir", await trivyCacheDir(toolDir)], 30));
      const db = out?.VulnerabilityDB;
      return {
        version: String(out?.Version ?? "") || null,
        dbUpdated: typeof db?.UpdatedAt === "string" ? db.UpdatedAt : null,
        dbSchema: Number.isInteger(db?.Version) ? db.Version : null,
      };
    } catch {
      return { version: null, dbUpdated: null, dbSchema: null };
    }
  },
  /**
   * Whether Aqua has published a newer vulnerability database than this copy, from the registries' manifests (Keelson's
   * own requests, on the default network). Throws when Trivy can't say what it has or no registry answers.
   */
  async dbCheck(bin: string, toolDir: string | null): Promise<DatabaseCheck> {
    const local = await trivy.version(bin, toolDir);
    if (!local.version) throw new TrivyError("Trivy didn't say which database it has.");
    // Without a database Trivy names no schema: 2 is the one current releases read.
    const tag = String(local.dbSchema ?? 2);
    const failures: string[] = [];
    for (const repository of TRIVY_DB_REPOSITORIES)
      try {
        return trivyDbCheck(local.dbUpdated ? new Date(local.dbUpdated).toISOString() : null, await publishedTrivyDb(repository, tag));
      } catch (e) {
        failures.push((e as Error).message);
      }
    throw new TrivyError(`No registry said which database is the newest: ${failures.join("; ")}`);
  },
  /**
   * Downloads the newest vulnerability database even when this copy's `NextUpdate` hasn't come (Trivy would skip it): into
   * a folder of its own beside the cache, then swapped in at once, in turn with every other command on the cache. Scans
   * keep the copy they have while it downloads, and a failed download leaves it in place.
   */
  async refreshDb(bin: string, toolDir: string | null): Promise<void> {
    const dir = await trivyCacheDir(toolDir);
    const staging = `${dir}.next`;
    await rm(staging, { recursive: true, force: true });
    await mkdir(staging, { recursive: true, mode: 0o700 });
    try {
      await run(bin, ["image", "--download-db-only", "--quiet", "--cache-dir", staging, "--timeout", `${trivyLimits.dbSeconds}s`], trivyLimits.dbSeconds + 30);
      await inTurn(async () => {
        const live = join(dir, "db");
        const previous = join(dir, "db.previous");
        await rm(previous, { recursive: true, force: true });
        await rename(live, previous).catch((e: NodeJS.ErrnoException) => {
          if (e.code !== "ENOENT") throw e;
        });
        try {
          await rename(join(staging, "db"), live);
        } catch (e) {
          await rename(previous, live).catch(() => {});
          throw e;
        }
        await rm(previous, { recursive: true, force: true });
      });
    } finally {
      await rm(staging, { recursive: true, force: true }).catch(() => {});
    }
  },
  /**
   * Trivy's JSON report for one image, pulled from its registry (never from a local Docker): every package, their known
   * vulnerabilities, and the credentials its secret scanner finds in files. `platform` picks a build of an image made
   * for several ("linux/arm64").
   */
  async image(bin: string, ref: string, login: RegistryLogin | null, toolDir: string | null, platform: string | null = null): Promise<string> {
    // The login goes in a Docker configuration for this run, under the image's registry host only, and is deleted after.
    const docker = await tempFolder("registry");
    try {
      const host = ref.split("/")[0];
      const auths = login ? { [host]: { auth: Buffer.from(`${login.username}:${login.password}`).toString("base64") } } : {};
      await writeFile(join(docker, "config.json"), JSON.stringify({ auths }), { mode: 0o600 });
      const cache = await trivyCacheDir(toolDir);
      return await inTurn(() =>
        run(
          bin,
          [
            "image",
            "--format",
            "json",
            "--quiet",
            "--scanners",
            "vuln,secret",
            "--list-all-pkgs",
            "--image-src",
            "remote",
            "--cache-dir",
            cache,
            "--timeout",
            `${trivyLimits.imageSeconds}s`,
            // As many layers at a time as it has cores to work on them.
            "--parallel",
            String(scannerCpus()),
            // Trivy asks for linux/amd64 unless told otherwise.
            ...(platform ? ["--platform", platform] : []),
            ref,
          ],
          trivyLimits.imageSeconds + 30,
          { DOCKER_CONFIG: docker },
          true,
        ),
      );
    } finally {
      await rm(docker, { recursive: true, force: true }).catch(() => {});
    }
  },
  /**
   * Trivy's own bill of materials (CycloneDX) for a report it made, without contacting anything. The report is written to
   * a file for it, so the caller hands over only the report's packages, never the image's configuration.
   */
  async sbom(bin: string, report: string): Promise<string> {
    const dir = await tempFolder("sbom");
    try {
      const file = join(dir, "report.json");
      await writeFile(file, report, { mode: 0o600 });
      return await run(bin, ["convert", "--format", "cyclonedx", "--quiet", file], MATCH_SECONDS);
    } finally {
      await rm(dir, { recursive: true, force: true }).catch(() => {});
    }
  },
  /**
   * Trivy's JSON report for a bill of materials it made earlier: the same packages matched against today's database.
   * Nothing is pulled and no registry is contacted, so there is no login, and the database is the one already downloaded.
   */
  async match(bin: string, sbom: string, toolDir: string | null): Promise<string> {
    const dir = await tempFolder("sbom");
    try {
      const file = join(dir, "image.cdx.json");
      await writeFile(file, sbom, { mode: 0o600 });
      const cache = await trivyCacheDir(toolDir);
      return await inTurn(() =>
        run(
          bin,
          [
            "sbom",
            "--format",
            "json",
            "--quiet",
            "--skip-db-update",
            "--skip-java-db-update",
            "--offline-scan",
            "--cache-dir",
            cache,
            "--timeout",
            `${MATCH_SECONDS}s`,
            file,
          ],
          MATCH_SECONDS + 30,
        ),
      );
    } finally {
      await rm(dir, { recursive: true, force: true }).catch(() => {});
    }
  },
  /** Downloads Trivy's vulnerability database, or refreshes it when a newer one is published. No login is involved. */
  async updateDb(bin: string, toolDir: string | null): Promise<void> {
    const dir = await trivyCacheDir(toolDir);
    await inTurn(() =>
      run(bin, ["image", "--download-db-only", "--quiet", "--cache-dir", dir, "--timeout", `${trivyLimits.dbSeconds}s`], trivyLimits.dbSeconds + 30),
    );
  },
};
