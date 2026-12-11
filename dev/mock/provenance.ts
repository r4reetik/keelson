// Build attestations for the mock registries: the in-toto statements BuildKit
// pushes beside an image, and the manifest that names them. One is written the
// way `mode=max` writes it (SLSA v1, with the build's arguments, its secrets'
// names, its steps and a Dockerfile), one the way `mode=min` does (SLSA v0.2),
// so the tests can check that only the source repository, the commit and the
// images the build pulled are ever kept. Every value here is fictional.

import { createHash } from "node:crypto";

/** What a statement holds that must never be stored: each is in the `mode=max` statement below. */
export const MOCK_PROVENANCE_SECRETS = {
  /** A build argument's value. */
  arg: "mock-provenance-build-arg-DO-NOT-STORE",
  /** A token in the address of the git remote the build ran in. */
  token: "mock-provenance-remote-token-DO-NOT-STORE",
  /** A signed link among the build's downloads. */
  link: "mock-provenance-signed-link-DO-NOT-STORE",
  /** A step of the build, as `mode=max` records it. */
  step: "mock-provenance-build-step-DO-NOT-STORE",
  /** An environment variable of a step. */
  env: "mock-provenance-step-env-DO-NOT-STORE",
  /** The name of a secret the build mounted. */
  secretId: "mock-provenance-secret-id-DO-NOT-STORE",
  /** A label the build set. */
  label: "mock-provenance-label-DO-NOT-STORE",
  /** The Dockerfile, which `mode=max` embeds in base64: as it stands in the statement. */
  dockerfile: Buffer.from("FROM node:18\nRUN echo mock-provenance-dockerfile-DO-NOT-STORE\n").toString("base64"),
};

export interface MockBuild {
  /** "org/name" on github.com. */
  repo: string;
  revision: string;
  /** The images the build pulled, as "name@tag", with the digest each resolved to. */
  images: { purl: string; digest: string }[];
  /** The image the statement is about. */
  subject: string;
}

const sha = (digest: string) => ({ sha256: digest.replace(/^sha256:/, "") });
const TOOLS = [
  { uri: "pkg:docker/docker/dockerfile@1", digest: { sha256: "d0".repeat(32) } },
  { uri: "pkg:docker/docker/buildkit-syft-scanner@stable-1", digest: { sha256: "d1".repeat(32) } },
];

/** A statement with everything `mode=max` records, SLSA v1: the remote carries a token, as some CI systems' checkouts do. */
export function maxStatement(b: MockBuild): string {
  const s = MOCK_PROVENANCE_SECRETS;
  return JSON.stringify({
    _type: "https://in-toto.io/Statement/v0.1",
    predicateType: "https://slsa.dev/provenance/v1",
    subject: [{ name: "pkg:docker/mock/web@1.4.2?platform=linux%2Farm64", digest: sha(b.subject) }],
    predicate: {
      buildDefinition: {
        buildType: "https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md",
        externalParameters: {
          configSource: { path: "Dockerfile" },
          request: {
            frontend: "dockerfile.v0",
            args: { "build-arg:NPM_TOKEN": s.arg, "label:maintainer": s.label },
            secrets: [{ id: s.secretId }],
            locals: [{ name: "context" }, { name: "dockerfile" }],
          },
        },
        internalParameters: {
          buildConfig: {
            llbDefinition: [{ id: "step0", op: { Op: { exec: { meta: { args: ["/bin/sh", "-c", `echo ${s.step}`], env: [`API_KEY=${s.env}`] } } } } }],
          },
          builderPlatform: "linux/amd64",
        },
        resolvedDependencies: [
          ...b.images.map((i) => ({ uri: `pkg:docker/${i.purl}?platform=linux%2Farm64`, digest: sha(i.digest) })),
          ...TOOLS,
          { uri: `https://release-assets.mock.example/tini?sig=${s.link}`, digest: { sha256: "d2".repeat(32) } },
        ],
      },
      runDetails: {
        builder: { id: `https://github.com/${b.repo}/actions/runs/1` },
        metadata: {
          invocationID: "mock-invocation",
          startedOn: "2026-11-01T00:00:00Z",
          finishedOn: "2026-11-01T00:01:00Z",
          buildkit_metadata: {
            vcs: {
              source: `https://x-access-token:${s.token}@github.com/${b.repo}.git`,
              revision: b.revision,
              "localdir:context": ".",
              "localdir:dockerfile": ".",
            },
            source: { infos: [{ filename: "Dockerfile", data: s.dockerfile }] },
            layers: {},
          },
          buildkit_completeness: { request: true, resolvedDependencies: true },
        },
      },
    },
  });
}

/** A statement as `mode=min` writes it, SLSA v0.2: the checkout's remote in its SSH form, and a checkout with changes. */
export function minStatement(b: MockBuild): string {
  return JSON.stringify({
    _type: "https://in-toto.io/Statement/v0.1",
    predicateType: "https://slsa.dev/provenance/v0.2",
    subject: [{ name: "pkg:docker/ghcr.io/mock-org/web@2.0.0?platform=linux%2Famd64", digest: sha(b.subject) }],
    predicate: {
      builder: { id: "" },
      buildType: "https://mobyproject.org/buildkit@v1",
      materials: [...b.images.map((i) => ({ uri: `pkg:docker/${i.purl}?platform=linux%2Famd64`, digest: sha(i.digest) })), ...TOOLS],
      invocation: {
        configSource: { entryPoint: "Dockerfile" },
        parameters: { frontend: "dockerfile.v0", locals: [{ name: "context" }, { name: "dockerfile" }] },
        environment: { platform: "linux/amd64" },
      },
      metadata: {
        buildInvocationID: "mock-invocation",
        buildStartedOn: "2026-11-01T00:00:00Z",
        buildFinishedOn: "2026-11-01T00:01:00Z",
        completeness: { parameters: false, environment: true, materials: false },
        reproducible: false,
        "https://mobyproject.org/buildkit@v1#metadata": {
          vcs: { source: `git@github.com:${b.repo}.git`, revision: `${b.revision}-dirty`, "localdir:context": ".", "localdir:dockerfile": "." },
        },
      },
    },
  });
}

export const digestOf = (text: string): string => `sha256:${createHash("sha256").update(text).digest("hex")}`;

/** The SBOM BuildKit pushes beside the provenance, megabytes on a real image: a layer Keelson must never ask for. */
export const MOCK_SBOM_LAYER = `sha256:${"5b".repeat(32)}`;

/** An attestation manifest as BuildKit pushes it: an SBOM layer and the provenance statement, each named by its predicate. */
export function attestationManifest(statement: string, predicate: string): Record<string, unknown> {
  return {
    schemaVersion: 2,
    mediaType: "application/vnd.oci.image.manifest.v1+json",
    artifactType: "application/vnd.docker.attestation.manifest.v1+json",
    config: { mediaType: "application/vnd.oci.empty.v1+json", digest: `sha256:${"44".repeat(32)}`, size: 2 },
    layers: [
      {
        mediaType: "application/vnd.in-toto+json",
        digest: MOCK_SBOM_LAYER,
        size: 2_800_000,
        annotations: { "in-toto.io/predicate-type": "https://spdx.dev/Document" },
      },
      {
        mediaType: "application/vnd.in-toto+json",
        digest: digestOf(statement),
        size: Buffer.byteLength(statement),
        annotations: { "in-toto.io/predicate-type": predicate },
      },
    ],
  };
}
