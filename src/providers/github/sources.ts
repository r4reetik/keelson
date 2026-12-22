// Every GitHub data source a scan reads. Like the other providers' registries,
// each has a coverage label, the App permission that grants it (as GitHub's App
// settings name it), and an optional probe for the Add accounts flow.

import type { GithubClient } from "./client.ts";
import { toolNeed } from "../../shared/tools.ts";

export interface GithubSource {
  label: string;
  /** The App permission that grants it, as the App's settings page words it. */
  permission: string;
  /** A cheap request that proves the App can read this source in an organization (Add accounts). */
  probe?: (client: GithubClient) => Promise<unknown>;
}

/** GitHub refuses an App the packages list, whatever its permissions (seen on real organizations, 2026). */
const PACKAGES_TOKEN = "a packages token beside the App: a personal access token (classic) with only the read:packages scope";
/** An App that can't read packages is refused, or given an empty list. */
export const NO_PACKAGES = "GitHub gave the App no packages, which is also what it answers when an App can't read them.";
const ORG_ADMIN = "Organization permissions → Administration: Read-only";
const REPO_ADMIN = "Repository permissions → Administration: Read-only";

const DEFS = {
  orgSettings: {
    label: "Organization settings",
    permission: ORG_ADMIN,
    probe: (c) => c.orgSettings(),
  },
  members: {
    label: "Organization owners",
    permission: "Organization permissions → Members: Read-only",
    probe: (c) => c.raw(`/orgs/${c.org}/members?role=admin&per_page=1`),
  },
  actions: { label: "Actions permissions", permission: ORG_ADMIN, probe: (c) => c.raw(`/orgs/${c.org}/actions/permissions`) },
  orgHooks: {
    label: "Organization webhooks",
    permission: "Organization permissions → Webhooks: Read-only",
    probe: (c) => c.raw(`/orgs/${c.org}/hooks?per_page=1`),
  },
  // Its own source, which no check requires: the Apps GitHub does describe are still judged.
  emptyApps: {
    label: "Installed GitHub Apps that GitHub gives no details for",
    permission: "a look at the organization's Settings → GitHub Apps page: no permission makes GitHub tell Keelson more about them",
  },
  installations: { label: "Installed GitHub Apps", permission: ORG_ADMIN, probe: (c) => c.raw(`/orgs/${c.org}/installations?per_page=1`) },
  forkPrs: { label: "Workflow policy for fork pull requests", permission: ORG_ADMIN },
  runners: {
    label: "Self-hosted runners and runner groups",
    permission: "Organization permissions → Self-hosted runners: Read-only",
    probe: (c) => c.raw(`/orgs/${c.org}/actions/runner-groups?per_page=1`),
  },
  // No check requires it: it names the organization's own addresses where a rule or an allowlist lets them in.
  hostedRunners: {
    label: "GitHub-hosted larger runners and their static address ranges",
    permission: ORG_ADMIN,
  },
  repos: {
    label: "Repositories",
    permission: "Repository permissions → Metadata: Read-only (always granted)",
    probe: (c) => c.raw("/installation/repositories?per_page=1"),
  },
  codeSecurity: { label: "Code security settings", permission: REPO_ADMIN },
  protection: { label: "Branch protection", permission: REPO_ADMIN },
  rules: { label: "Rulesets that apply to default branches", permission: "Repository permissions → Metadata: Read-only (always granted)" },
  deployKeys: { label: "Deploy keys", permission: REPO_ADMIN },
  repoHooks: { label: "Repository webhooks", permission: "Repository permissions → Webhooks: Read-only" },
  pages: { label: "GitHub Pages sites", permission: "Repository permissions → Pages: Read-only" },
  repoRunners: { label: "Public repositories' own self-hosted runners", permission: REPO_ADMIN },
  // Apart from the public ones, which a check judges: these only name addresses.
  privateRunners: { label: "Private repositories' own self-hosted runners", permission: REPO_ADMIN },
  releases: { label: "Whether public repositories publish releases", permission: "None: a public repository's releases are public" },
  immutableReleases: { label: "Whether releases are immutable", permission: REPO_ADMIN },
  dependabotSetup: { label: "Whether Dependabot alerts are on", permission: REPO_ADMIN },
  codeScanningSetup: { label: "Whether code scanning has run", permission: "Repository permissions → Code scanning alerts: Read-only" },
  dependabot: {
    label: "Dependabot alerts",
    permission: "Repository permissions → Dependabot alerts: Read-only",
    probe: (c) => c.raw(`/orgs/${c.org}/dependabot/alerts?per_page=1`),
  },
  codeScanning: {
    label: "Code scanning alerts",
    permission: "Repository permissions → Code scanning alerts: Read-only",
    probe: (c) => c.raw(`/orgs/${c.org}/code-scanning/alerts?per_page=1`),
  },
  manifests: {
    label: "Manifest and lock files and workflows, for each repository's SBOM and workflow checks (never the code)",
    permission: "Repository permissions → Contents: Read-only",
  },
  syft: {
    label: "Software bill of materials (Anchore Syft)",
    permission: toolNeed("syft"),
  },
  grype: {
    label: "Known vulnerabilities in dependencies (Anchore Grype)",
    permission: toolNeed("grype"),
  },
  grant: {
    label: "Dependency licenses (Anchore Grant)",
    permission: toolNeed("grant"),
  },
  zizmor: {
    label: "Risky patterns in workflows and composite actions (zizmor)",
    permission: toolNeed("zizmor"),
  },
  packages: {
    label: "Container packages in GitHub Container Registry, and their tags",
    permission: PACKAGES_TOKEN,
    probe: async (c) => {
      const { body } = await c.packagesPage(`/orgs/${c.org}/packages?package_type=container&per_page=1`);
      if (!c.hasPackagesToken && !(Array.isArray(body) && body.length)) throw new Error(NO_PACKAGES);
    },
  },
  // Its own source, which no check requires: without the token, the images the entity's workloads run are still judged.
  packagesToken: {
    label: "Every container package in GitHub Container Registry, private ones included",
    permission: PACKAGES_TOKEN,
  },
  trivy: {
    label: "Packages, vulnerabilities and stored credentials in container images (Aqua Trivy)",
    permission: toolNeed("trivy"),
  },
  kev: {
    label: "CISA's catalog of known exploited vulnerabilities",
    permission: "None: a public file, read from www.cisa.gov without a credential",
  },
  secretScanning: {
    label: "Secret scanning alerts",
    permission: "Repository permissions → Secret scanning alerts: Read-only",
    probe: (c) => c.raw(`/orgs/${c.org}/secret-scanning/alerts?per_page=1&hide_secret=true`),
  },
} satisfies Record<string, GithubSource>;

export type GithubSourceKey = keyof typeof DEFS;
export const GITHUB_SOURCES: Record<GithubSourceKey, GithubSource> = DEFS;
export const GITHUB_SOURCE_KEYS = Object.keys(DEFS) as GithubSourceKey[];
