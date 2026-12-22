// A fetch replacement that serves a small, fictional GitHub API, so GitHub scans
// run end to end without network access (tests and `npm run dev -- --mock`). It
// chains onto whatever fetch is installed, so it works with the other mocks.
//
// The mock App has its own RSA key, made when this module loads, and the mock
// checks the JWT Keelson signs with it as GitHub would. The App is installed on
// one organization, "mock-org" (whose Pages site docs.mock.example also sits in
// the Cloudflare mock), and on a personal account that Keelson doesn't offer. As
// with the other mocks, the data is deliberately imperfect so every check family
// has something to find, and dates are relative to now on the mocks' clock (./clock.ts).

import { createHash, createPublicKey, createVerify, generateKeyPairSync } from "node:crypto";
import { MOCK_OWN } from "./addresses.ts";
import { installMockAnchore } from "./anchore.ts";
import { installMockZizmor, type MockZizmorOptions } from "./zizmor.ts";
import { installMockTrivy, MOCK_DIGEST, type MockTrivyOptions } from "./trivy.ts";
import { mockNow } from "./clock.ts";
import { attestationManifest, digestOf, minStatement } from "./provenance.ts";

const DAY = 86_400_000;
const iso = (daysAgo: number) => new Date(mockNow() - daysAgo * DAY).toISOString();

export const MOCK_GITHUB_APP_ID = "424242";
const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const PEM = privateKey.export({ type: "pkcs1", format: "pem" }).toString();
const PUBLIC = createPublicKey(privateKey);
/** The credential as Add accounts sends it: App ID and private key, joined. */
export const MOCK_GITHUB_TOKEN = `${MOCK_GITHUB_APP_ID}:${PEM}`;
/** The same key pasted into a one-line input, which drops the line breaks. */
export const MOCK_GITHUB_TOKEN_ONE_LINE = `${MOCK_GITHUB_APP_ID}:${PEM.replace(/\n/g, "")}`;
/** A personal access token (classic) with only read:packages, and one that can do more. Not in GitHub's format: they are made up. */
export const MOCK_GITHUB_PACKAGES_TOKEN = "mock-packages-token-0123456789";
export const MOCK_GITHUB_BROAD_TOKEN = "mock-broad-token-0123456789";
/** What each one's scopes are, as GitHub's x-oauth-scopes header says. */
const PACKAGES_SCOPES: Record<string, string> = {
  [MOCK_GITHUB_PACKAGES_TOKEN]: "read:packages",
  [MOCK_GITHUB_BROAD_TOKEN]: "read:packages, repo",
};
/** The App with a packages token beside it, as Add accounts sends it. */
export const mockGithubCredential = (packagesToken: string) =>
  JSON.stringify({ method: "app", appId: MOCK_GITHUB_APP_ID, privateKey: PEM.trim(), packagesToken });
export const MOCK_GITHUB_CREDENTIAL = mockGithubCredential(MOCK_GITHUB_PACKAGES_TOKEN);
export const MOCK_GITHUB_ORG_ID = 1000001;
export const MOCK_GITHUB_ACCOUNT = `gh_${MOCK_GITHUB_ORG_ID}`;
const INSTALLATION = 9001;
const INSTALLATION_TOKEN = "mock-installation-token-0123456789";
/** A leaked secret's value as GitHub would send it without hide_secret. The scanner must never store it. */
export const MOCK_LEAKED_SECRET = "mock-leaked-secret-value-SECRET";

interface MockOptions {
  onRequest?: (url: URL, init?: RequestInit) => void;
  /** Paths (regex) that answer 403, to simulate a permission the App wasn't given. */
  deny?: RegExp[];
  /** Options for the mock Syft, Grype and Grant (dev/mock/anchore.ts), installed with the API. */
  anchore?: Parameters<typeof installMockAnchore>[0];
  /** Options for the mock Trivy (dev/mock/trivy.ts), installed with the API. */
  trivy?: MockTrivyOptions;
  /** Options for the mock zizmor (dev/mock/zizmor.ts), installed with the API. */
  zizmor?: MockZizmorOptions;
  /** Permissions the installation was granted, instead of the usual ones. */
  granted?: Record<string, string>;
  /** Lists (regex on the path) that hold an entry with nothing in it (null), as a real organization's installed Apps did. */
  empty?: RegExp[];
}

/** What the organization granted the App: more than Keelson asks for, and write where it shouldn't be, so the token request is tested. */
const GRANTED = {
  metadata: "read",
  administration: "write",
  repository_hooks: "read",
  pages: "read",
  vulnerability_alerts: "read",
  security_events: "read",
  secret_scanning_alerts: "read",
  organization_administration: "read",
  members: "read",
  organization_hooks: "read",
  organization_self_hosted_runners: "read",
  contents: "write",
};

const installations = [
  {
    id: INSTALLATION,
    app_id: Number(MOCK_GITHUB_APP_ID),
    target_type: "Organization",
    account: { login: "mock-org", id: MOCK_GITHUB_ORG_ID, type: "Organization" },
    repository_selection: "all",
    permissions: GRANTED,
  },
  {
    id: 9002,
    app_id: Number(MOCK_GITHUB_APP_ID),
    target_type: "User",
    account: { login: "mock-person", id: 2000002, type: "User" },
    repository_selection: "all",
    permissions: { metadata: "read" },
  },
];

const org = {
  login: "mock-org",
  id: MOCK_GITHUB_ORG_ID,
  name: "Mock Org",
  plan: { name: "team" },
  two_factor_requirement_enabled: false,
  default_repository_permission: "write",
  members_can_create_public_repositories: true,
  members_can_fork_private_repositories: true,
  members_can_change_repo_visibility: true,
  members_can_delete_repositories: true,
};

// Fork pull requests: on public repositories only accounts new to GitHub wait for approval (GitHub's default);
// on private ones they run workflows with secrets and no approval.
const FORK_PR_APPROVAL = { approval_policy: "first_time_contributors_new_to_github" };
const FORK_PR_PRIVATE = {
  run_workflows_from_fork_pull_requests: true,
  send_write_tokens_to_workflows: false,
  send_secrets_and_variables: true,
  require_approval_for_fork_pr_workflows: false,
};

// The default group is closed to public repositories; "build-farm" is open to "web", and its runner keeps state between jobs.
const RUNNER_GROUPS = [
  { id: 1, name: "Default", visibility: "all", default: true, inherited: false, allows_public_repositories: false, restricted_to_workflows: false },
  { id: 2, name: "build-farm", visibility: "selected", default: false, inherited: false, allows_public_repositories: true, restricted_to_workflows: false },
];
const GROUP_REPOS: Record<number, string[]> = { 2: ["web", "api"] };
const RUNNERS = [
  { id: 1, name: "mock-build-1", os: "Linux", status: "online", busy: false, ephemeral: false, runner_group_id: 2, labels: [] },
  { id: 2, name: "mock-deploy-1", os: "Linux", status: "online", busy: false, ephemeral: false, runner_group_id: 1, labels: [] },
];
// GitHub's larger runner, whose jobs come from addresses no other customer has; and a range it no longer uses.
const HOSTED_RUNNERS = [
  {
    id: 1,
    name: "linux-large",
    status: "Ready",
    public_ip_enabled: true,
    public_ips: [
      { enabled: true, prefix: MOCK_OWN.githubRunners.split("/")[0], length: 30 },
      { enabled: false, prefix: "198.51.100.116", length: 31 },
    ],
  },
  { id: 2, name: "linux-arm", status: "Ready", public_ip_enabled: false, public_ips: [] },
];
// "handbook" has an ephemeral runner of its own, and "infra" one on the AWS account's private instance whose ID its name ends in.
const REPO_RUNNERS: Record<string, unknown[]> = {
  infra: [{ id: 4, name: "linux-i-0worker0000000001", os: "Linux", status: "online", busy: false, ephemeral: false, labels: [] }],
  handbook: [{ id: 3, name: "mock-docs-1", os: "Linux", status: "online", busy: false, ephemeral: true, labels: [] }],
};
// "handbook" publishes releases, and they can still change; "web" publishes none.
const RELEASES: Record<string, unknown[]> = { handbook: [{ id: 1, tag_name: "v1.0.0", draft: false, prerelease: false }] };

const repo = (name: string, o: Record<string, unknown> = {}) => ({
  id: name.length * 1000,
  name,
  full_name: `mock-org/${name}`,
  private: true,
  visibility: "private",
  archived: false,
  fork: false,
  size: 1200,
  default_branch: "main",
  pushed_at: iso(3),
  has_pages: false,
  ...o,
});

const security = (o: { scanning: boolean; push: boolean; updates: boolean }) => ({
  advanced_security: { status: "disabled" },
  secret_scanning: { status: o.scanning ? "enabled" : "disabled" },
  secret_scanning_push_protection: { status: o.push ? "enabled" : "disabled" },
  dependabot_security_updates: { status: o.updates ? "enabled" : "disabled" },
});

const REPOS = [
  // Public, unprotected, secret scanning off, with a Pages site on docs.mock.example and an http webhook.
  repo("web", { private: false, visibility: "public", has_pages: true, security_and_analysis: security({ scanning: false, push: false, updates: false }) }),
  // Protected by an organization ruleset; push protection off, a deploy key that can push.
  repo("api", { security_and_analysis: security({ scanning: true, push: false, updates: true }) }),
  // Classic protection that allows force pushes and lets administrators past it.
  repo("infra", { security_and_analysis: security({ scanning: true, push: true, updates: true }) }),
  repo("old-site", { archived: true, pushed_at: iso(800) }),
  repo("scratch", { size: 0, pushed_at: null, security_and_analysis: security({ scanning: true, push: true, updates: true }) }),
  repo("handbook", { private: false, visibility: "public", security_and_analysis: security({ scanning: true, push: true, updates: true }) }),
];

const PROTECTION: Record<string, unknown> = {
  // An approval survives new commits.
  infra: {
    required_pull_request_reviews: { required_approving_review_count: 1, dismiss_stale_reviews: false, require_last_push_approval: false },
    enforce_admins: { enabled: false },
    allow_force_pushes: { enabled: true },
    allow_deletions: { enabled: false },
  },
  handbook: {
    required_pull_request_reviews: { required_approving_review_count: 1, dismiss_stale_reviews: true, require_last_push_approval: false },
    enforce_admins: { enabled: true },
    allow_force_pushes: { enabled: false },
    allow_deletions: { enabled: false },
  },
};

const RULES: Record<string, unknown[]> = {
  api: [
    {
      type: "pull_request",
      parameters: { required_approving_review_count: 2, dismiss_stale_reviews_on_push: true, require_last_push_approval: true },
      ruleset_source_type: "Organization",
      ruleset_id: 7,
    },
    { type: "non_fast_forward", ruleset_source_type: "Organization", ruleset_id: 7 },
    { type: "deletion", ruleset_source_type: "Organization", ruleset_id: 7 },
  ],
};

const KEYS: Record<string, unknown[]> = {
  api: [
    { id: 1, title: "deploy-bot", key: "ssh-ed25519 AAAAmockpublickey", read_only: false, created_at: iso(400) },
    { id: 2, title: "mirror", key: "ssh-ed25519 AAAAmockpublickey2", read_only: true, created_at: iso(100) },
  ],
};

const HOOKS: Record<string, unknown[]> = {
  web: [
    {
      id: 31,
      active: true,
      events: ["push"],
      config: { url: "http://ci.mock.example/github?token=mock-hook-secret", insecure_ssl: "0", content_type: "json" },
    },
  ],
};
const ORG_HOOKS = [
  {
    id: 21,
    active: true,
    events: ["*"],
    config: { url: "https://siem.mock.example/ingest/github?key=mock-hook-secret", insecure_ssl: "1", content_type: "json" },
  },
];

const PAGES: Record<string, unknown> = { web: { url: "https://api.github.com/repos/mock-org/web/pages", cname: "docs.mock.example", https_enforced: false } };

const OTHER_APPS = [
  { id: INSTALLATION, app_id: Number(MOCK_GITHUB_APP_ID), app_slug: "keelson-mock-org", repository_selection: "all", permissions: GRANTED },
  {
    id: 9101,
    app_id: 777,
    app_slug: "mock-ci",
    repository_selection: "all",
    permissions: { metadata: "read", contents: "write", workflows: "write", checks: "write" },
  },
  { id: 9102, app_id: 778, app_slug: "mock-linter", repository_selection: "selected", permissions: { metadata: "read", pull_requests: "write" } },
];

const OWNERS = ["owner-a", "owner-b", "owner-c", "owner-d"].map((login, i) => ({ login, id: 5000 + i }));

const at = (name: string) => ({ name, full_name: `mock-org/${name}` });
const DEPENDABOT = [
  {
    number: 1,
    state: "open",
    repository: at("api"),
    dependency: { package: { name: "mock-xml-parser" } },
    security_advisory: { ghsa_id: "GHSA-mock-0001-0001", severity: "critical" },
    security_vulnerability: { severity: "critical" },
    created_at: iso(20),
  },
  {
    number: 2,
    state: "open",
    repository: at("web"),
    dependency: { package: { name: "mock-router" } },
    security_advisory: { ghsa_id: "GHSA-mock-0002-0002", severity: "high" },
    security_vulnerability: { severity: "high" },
    created_at: iso(40),
  },
  {
    number: 3,
    state: "open",
    repository: at("infra"),
    dependency: { package: { name: "mock-colors" } },
    security_advisory: { ghsa_id: "GHSA-mock-0003-0003", severity: "low" },
    security_vulnerability: { severity: "low" },
    created_at: iso(10),
  },
];
const CODE_SCANNING = [
  {
    number: 4,
    state: "open",
    repository: at("api"),
    rule: { id: "js/sql-injection", description: "Database query built from user-controlled sources", security_severity_level: "high" },
    tool: { name: "CodeQL" },
    created_at: iso(15),
  },
];
const SECRET_SCANNING = [
  {
    number: 1,
    state: "open",
    repository: at("web"),
    secret_type: "mock_cloud_api_token",
    secret_type_display_name: "Mock Cloud API Token",
    secret: MOCK_LEAKED_SECRET,
    validity: "active",
    push_protection_bypassed: true,
    created_at: iso(5),
  },
];

// What the repositories hold, as far as Keelson reads them: manifests, lock files, workflows and Dockerfiles, plus
// one source file that Keelson must never fetch. "web" is an npm workspace monorepo (two apps sharing a lock file)
// with a vulnerable XML parser that attackers exploit, a GPL package and a workflow that uses an action by its tag;
// "api" is a Go service with a Python worker that installs a malicious package and a package without a pinned
// version; "infra" has scripts installed without a lock file. "web" also has two workflows anyone can start: one
// builds a pull request's code with an OIDC token for the AWS role "github-deploy" (dev/mock/aws.ts), the other
// writes a new issue's title into a script.
/** A GitHub Actions expression, as a workflow file writes it. */
const E = (expr: string) => `\${{ ${expr} }}`;
const lock = (packages: Record<string, unknown>) => JSON.stringify({ name: "mock-web", lockfileVersion: 3, requires: true, packages }, null, 2);
export const MOCK_SOURCE_FILE = "apps/site/src/server.ts";
export const MOCK_SOURCE_CONTENT = "const secret = 'mock-source-code-SECRET';";
const FILES: Record<string, Record<string, string>> = {
  web: {
    "package.json": JSON.stringify({ name: "mock-web", private: true, workspaces: ["apps/*", "packages/*"], devDependencies: { "mock-test-runner": "2.0.0" } }),
    "package-lock.json": lock({
      "": { name: "mock-web", workspaces: ["apps/*", "packages/*"], devDependencies: { "mock-test-runner": "2.0.0" } },
      "apps/site": { name: "@mock/site", version: "1.0.0", dependencies: { "mock-router": "1.4.0", "mock-xml-parser": "0.9.1" } },
      "packages/ui": { name: "@mock/ui", version: "1.0.0", dependencies: { "mock-router": "1.4.0", "mock-readline": "3.0.0" } },
      "node_modules/@mock/site": { resolved: "apps/site", link: true },
      "node_modules/@mock/ui": { resolved: "packages/ui", link: true },
      "node_modules/mock-router": { version: "1.4.0", license: "MIT", dependencies: { "mock-path-match": "^0.2.0" } },
      "node_modules/mock-path-match": { version: "0.2.0", license: "MIT" },
      "node_modules/mock-xml-parser": { version: "0.9.1", license: "Apache-2.0" },
      "node_modules/mock-readline": { version: "3.0.0", license: "GPL-3.0-only" },
      "node_modules/mock-test-runner": { version: "2.0.0", dev: true, license: "MIT" },
    }),
    "apps/site/package.json": JSON.stringify({ name: "@mock/site", version: "1.0.0", dependencies: { "mock-router": "1.4.0", "mock-xml-parser": "0.9.1" } }),
    "apps/site/Dockerfile": "FROM node:20-alpine AS build\nFROM gcr.io/distroless/nodejs20\n",
    [MOCK_SOURCE_FILE]: MOCK_SOURCE_CONTENT,
    "packages/ui/package.json": JSON.stringify({ name: "@mock/ui", version: "1.0.0", dependencies: { "mock-router": "1.4.0", "mock-readline": "3.0.0" } }),
    "node_modules/mock-router/package.json": JSON.stringify({ name: "mock-router", version: "1.4.0" }),
    ".github/workflows/ci.yml": [
      "name: ci",
      "on: push",
      "jobs:",
      "  build:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - uses: actions/checkout@v4",
      "      - uses: mock-actions/cache@0123456789abcdef0123456789abcdef01234567 # v3",
      "      - uses: mock-actions/deploy@v2",
      "",
    ].join("\n"),
    // Builds the site's image and pushes it to Amazon ECR and to GitHub's registry.
    ".github/workflows/deploy.yml": [
      "name: deploy",
      "on:",
      "  push:",
      "    branches: [main]",
      "env:",
      "  REGISTRY: ghcr.io",
      `  IMAGE_NAME: ${E("github.repository")}`,
      "jobs:",
      "  image:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      `      - run: docker build -t 111122223333.dkr.ecr.eu-west-1.amazonaws.com/web:${E("github.sha")} apps/site`,
      `      - run: docker push 111122223333.dkr.ecr.eu-west-1.amazonaws.com/web:${E("github.sha")}`,
      "      - run: docker tag web $REGISTRY/$IMAGE_NAME:latest && docker push $REGISTRY/$IMAGE_NAME:latest",
      "",
    ].join("\n"),
    // A preview build for every pull request, forks included, that opted out of actions/checkout's protection.
    ".github/workflows/preview.yml": [
      "name: preview",
      "on:",
      "  pull_request_target:",
      "    types: [opened, synchronize]",
      "permissions:",
      "  contents: read",
      "  id-token: write",
      "  pull-requests: write",
      "jobs:",
      "  build:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - uses: actions/checkout@v4",
      "        with:",
      `          ref: ${E("github.event.pull_request.head.sha")}`,
      "          allow-unsafe-pr-checkout: true",
      "      - name: Build",
      "        run: npm ci && npm run build",
      "        env:",
      `          PREVIEW_TOKEN: ${E("secrets.PREVIEW_TOKEN")}`,
      "      - uses: aws-actions/configure-aws-credentials@0123456789abcdef0123456789abcdef01234567 # v4",
      "        with:",
      "          role-to-assume: arn:aws:iam::111122223333:role/github-deploy",
      "          aws-region: eu-west-1",
      "",
    ].join("\n"),
    // Thanks whoever opens an issue, by its title: the title is written into the script.
    ".github/workflows/triage.yml": [
      "name: triage",
      "on:",
      "  issues:",
      "    types: [opened]",
      "jobs:",
      "  thank:",
      "    runs-on: ubuntu-latest",
      "    permissions:",
      "      issues: write",
      "    steps:",
      "      - name: Thank the reporter",
      "        run: |",
      `          echo "Thanks for reporting: ${E("github.event.issue.title")}"`,
      `          gh issue comment ${E("github.event.issue.number")} --body "Thanks, we'll look at it."`,
      "        env:",
      `          GH_TOKEN: ${E("github.token")}`,
      "",
    ].join("\n"),
    // The next four hold what zizmor (dev/mock/zizmor.ts) finds beyond Keelson's own reading of workflows.
    // Labels a pull request by its title, on the event that runs with the repository's token: the title ends up in
    // GITHUB_ENV, and the job saves a cache every other workflow restores.
    ".github/workflows/pr-labels.yml": [
      "name: pr labels",
      "on:",
      "  pull_request_target:",
      "    types: [opened, edited]",
      "permissions:",
      "  pull-requests: write",
      "jobs:",
      "  label:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - uses: mock-actions/cache@0123456789abcdef0123456789abcdef01234567 # v3",
      "      - name: Read the title",
      '        run: echo "TITLE=$(gh pr view "$PR" --json title -q .title)" >> "$GITHUB_ENV"',
      "        env:",
      `          PR: ${E("github.event.pull_request.number")}`,
      `          GH_TOKEN: ${E("github.token")}`,
      "      - run: node scripts/label.js",
      "",
    ].join("\n"),
    // Merges Dependabot's pull requests, taking github.actor's word for whose they are.
    ".github/workflows/automerge.yml": [
      "name: automerge",
      "on: pull_request_target",
      "permissions:",
      "  contents: write",
      "  pull-requests: write",
      "jobs:",
      "  merge:",
      "    if: github.actor == 'dependabot[bot]'",
      "    runs-on: ubuntu-latest",
      "    steps:",
      '      - run: gh pr merge --auto --squash "$PR_URL"',
      "        env:",
      `          PR_URL: ${E("github.event.pull_request.html_url")}`,
      `          GH_TOKEN: ${E("github.token")}`,
      "",
    ].join("\n"),
    // Publishes a release from a build container it signs in to with a password in the file. The password is made up.
    ".github/workflows/publish.yml": [
      "name: publish",
      "on:",
      "  release:",
      "    types: [published]",
      "jobs:",
      "  package:",
      "    runs-on: ubuntu-latest",
      "    container:",
      "      image: registry.mock.example/build/node:20",
      "      credentials:",
      "        username: ci",
      "        password: mock-registry-password",
      "    steps:",
      "      - uses: actions/checkout@v4",
      "      - uses: action/checkout@v4",
      "      - uses: mock-actions/cache@0123456789abcdef0123456789abcdef01234567 # v3",
      "      - if: contains('refs/tags/v1 refs/tags/v2', github.ref)",
      "        run: npm publish",
      "        env:",
      `          NODE_AUTH_TOKEN: ${E("fromJSON(secrets.PUBLISH).npm")}`,
      "",
    ].join("\n"),
    // A composite action the workflows share, which turns the retired set-env command back on.
    ".github/actions/setup/action.yml": [
      "name: setup",
      "description: Sets up the build",
      "runs:",
      "  using: composite",
      "  steps:",
      '      - run: echo "::set-env name=NODE_ENV::production"',
      "        shell: bash",
      "        env:",
      "          ACTIONS_ALLOW_UNSECURE_COMMANDS: true",
      "",
    ].join("\n"),
  },
  api: {
    "go.mod": "module example.com/mock/api\n\ngo 1.22\n\nrequire (\n\tmock.example/httpkit v1.2.0\n\tmock.example/log v0.3.0 // indirect\n)\n",
    "go.sum": "mock.example/httpkit v1.2.0 h1:mock=\nmock.example/log v0.3.0 h1:mock=\n",
    "main.go": "package main",
    "worker/requirements.txt": "mock-celery==4.0.0\nmock-colorz==1.0.0\nmock-requests>=2.0\n",
    "worker/Dockerfile": "FROM python:3.12-slim\n",
    // The registry comes from a login step and the repository from a variable, as in AWS's sample workflow.
    ".github/workflows/release.yml": [
      "name: release",
      "on: workflow_dispatch",
      "env:",
      "  ECR_REPOSITORY: api",
      "jobs:",
      "  image:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - id: login-ecr",
      "        uses: aws-actions/amazon-ecr-login@0123456789abcdef0123456789abcdef01234567 # v2",
      "      - env:",
      `          ECR_REGISTRY: ${E("steps.login-ecr.outputs.registry")}`,
      `          IMAGE_TAG: ${E("github.sha")}`,
      "        run: |",
      "          docker build -t $ECR_REGISTRY/$ECR_REPOSITORY:$IMAGE_TAG .",
      "          docker push $ECR_REGISTRY/$ECR_REPOSITORY:$IMAGE_TAG",
      "",
    ].join("\n"),
  },
  infra: {
    "scripts/package.json": JSON.stringify({ name: "mock-infra-scripts", dependencies: { "mock-cli": "^1.0.0" } }),
    "scripts/deploy.js": "console.log('deploy')",
  },
};
// Container packages: the site's public image, linked to its repository, and a private one GitHub won't let an App pull.
const PACKAGES = [
  {
    id: 501,
    name: "web",
    package_type: "container",
    visibility: "public",
    version_count: 3,
    html_url: "https://github.com/orgs/mock-org/packages/container/package/web",
    repository: { full_name: "mock-org/web", private: false },
    updated_at: iso(3),
  },
  { id: 502, name: "internal-tools", package_type: "container", visibility: "private", version_count: 1, updated_at: iso(40) },
];
/** The web package's untagged versions: the current image's one platform and its build attestation, and an earlier build. */
export const MOCK_GHCR_DIGEST = {
  webAmd64: `sha256:${"07".repeat(32)}`,
  webAttestation: `sha256:${"0b".repeat(32)}`,
  webOld: MOCK_DIGEST.ghcrWebOld,
};
/** ghcr.io's anonymous pull token for the public package: anyone gets one, and it is not the App's. */
export const MOCK_GHCR_TOKEN = "mock-ghcr-anonymous-pull-token";
/** Its pull token for the private package, given only for the packages token. */
export const MOCK_GHCR_PRIVATE_TOKEN = "mock-ghcr-private-pull-token";
/**
 * The web package's build attestation, as `mode=min` writes it: the checkout it was built in (its remote in the SSH
 * form, with changes not committed) and the image the build pulled.
 */
export const MOCK_GHCR_PROVENANCE = {
  repo: "mock-org/web",
  revision: "89abcdef0123456789abcdef0123456789abcdef",
  images: [{ purl: "node@22-alpine", digest: `sha256:${"2e".repeat(32)}` }],
  subject: MOCK_GHCR_DIGEST.webAmd64,
};
const GHCR_STATEMENT = minStatement(MOCK_GHCR_PROVENANCE);
export const MOCK_GHCR_STATEMENT_LAYER = digestOf(GHCR_STATEMENT);
/** Where ghcr.io sends the reader of a layer: GitHub's storage, by a link signed in its query. */
export const MOCK_GHCR_STORAGE = "pkg-containers.githubusercontent.com";
const STORAGE_SIGNATURE = "mock-signed-blob-link";
const version = (id: number, name: string, days: number, tags: string[]) => ({
  id,
  name,
  updated_at: iso(days),
  metadata: { package_type: "container", container: { tags } },
});
const PACKAGE_VERSIONS: Record<string, unknown[]> = {
  web: [
    version(9003, MOCK_DIGEST.ghcrWeb, 3, ["latest", "2.0.0"]),
    // The image above was pushed as an index: its one platform's part and its build attestation are untagged versions.
    version(9002, MOCK_GHCR_DIGEST.webAmd64, 3, []),
    version(9004, MOCK_GHCR_DIGEST.webAttestation, 3, []),
    // The build before it, untagged when "latest" moved on.
    version(9001, MOCK_GHCR_DIGEST.webOld, 30, []),
  ],
  "internal-tools": [
    version(9101, MOCK_DIGEST.ghcrTools, 40, ["1.0"]),
    // A private package's untagged version: only the packages token can read its manifest, and so tell what it is.
    version(9100, MOCK_DIGEST.ghcrToolsOld, 60, []),
  ],
};

/**
 * Switches for tests: `registry` adds this many private packages ("bulk-0"…), the first with this many versions, the
 * rest with one, each tagged; GitHub answers a hundred a page.
 */
export const mockGithub = { registry: null as { packages: number; versions: number } | null };
const bulkPackages = () =>
  Array.from({ length: mockGithub.registry?.packages ?? 0 }, (_, n) => ({
    id: 600 + n,
    name: `bulk-${n}`,
    package_type: "container",
    visibility: "private",
    updated_at: iso(10),
  }));
const bulkVersions = (name: string): unknown[] | null => {
  const n = /^bulk-(\d+)$/.exec(name);
  if (!n || !mockGithub.registry) return null;
  const repo = Number(n[1]);
  return Array.from({ length: repo === 0 ? mockGithub.registry.versions : 1 }, (_, i) =>
    version(10_000 + i, `sha256:${repo.toString(16).padStart(8, "0")}${i.toString(16).padStart(56, "0")}`, 10 + (i % 300), [`b${i}`]),
  );
};

/**
 * ghcr.io as Keelson reads it: an anonymous pull token for a public package (for the private one, only to the packages token), its manifests by digest, and the one layer
 * that holds its build attestation's provenance, which it serves by sending the reader on to GitHub's storage. GET only.
 */
function ghcr(url: URL, init?: RequestInit): Response {
  const json = (body: unknown, status = 200, type = "application/json") => new Response(JSON.stringify(body), { status, headers: { "content-type": type } });
  const denied = () => json({ errors: [{ code: "DENIED", message: "requested access to the resource is denied" }] }, 401);
  if ((init?.method || "GET") !== "GET") return json({ errors: [{ code: "UNSUPPORTED" }] }, 405);
  // GitHub's storage takes the signed link as it is: a pull token sent along would be a credential on another host.
  if (url.hostname === MOCK_GHCR_STORAGE) {
    if (new Headers(init?.headers).get("authorization")) return json({ message: "Only one auth mechanism allowed" }, 400);
    return url.pathname === `/blobs/${MOCK_GHCR_STATEMENT_LAYER}` && url.searchParams.get("sig") === STORAGE_SIGNATURE
      ? new Response(GHCR_STATEMENT, { headers: { "content-type": "application/octet-stream" } })
      : json({ message: "Not found" }, 404);
  }
  if (url.pathname === "/token" && url.searchParams.get("scope") === "repository:mock-org/internal-tools:pull") {
    const basic = `Basic ${Buffer.from(`mock-reader:${MOCK_GITHUB_PACKAGES_TOKEN}`).toString("base64")}`;
    return new Headers(init?.headers).get("authorization") === basic ? json({ token: MOCK_GHCR_PRIVATE_TOKEN }) : denied();
  }
  if (url.pathname === "/token") return url.searchParams.get("scope") === "repository:mock-org/web:pull" ? json({ token: MOCK_GHCR_TOKEN }) : denied();
  const inner = /^\/v2\/mock-org\/internal-tools\/manifests\/(sha256:[a-f0-9]{64})$/.exec(url.pathname);
  if (inner) {
    if (new Headers(init?.headers).get("authorization") !== `Bearer ${MOCK_GHCR_PRIVATE_TOKEN}`) return denied();
    return json(
      { schemaVersion: 2, mediaType: "application/vnd.oci.image.manifest.v1+json", config: {}, layers: [] },
      200,
      "application/vnd.oci.image.manifest.v1+json",
    );
  }
  const blob = /^\/v2\/mock-org\/web\/blobs\/(sha256:[a-f0-9]{64})$/.exec(url.pathname);
  if (blob) {
    if (new Headers(init?.headers).get("authorization") !== `Bearer ${MOCK_GHCR_TOKEN}`) return denied();
    if (blob[1] !== MOCK_GHCR_STATEMENT_LAYER) return json({ errors: [{ code: "BLOB_UNKNOWN" }] }, 404);
    return new Response(null, { status: 307, headers: { location: `https://${MOCK_GHCR_STORAGE}/blobs/${blob[1]}?sig=${STORAGE_SIGNATURE}` } });
  }
  const m = /^\/v2\/mock-org\/web\/manifests\/(sha256:[a-f0-9]{64})$/.exec(url.pathname);
  if (!m || new Headers(init?.headers).get("authorization") !== `Bearer ${MOCK_GHCR_TOKEN}`) return denied();
  if (m[1] === MOCK_GHCR_DIGEST.webAttestation)
    return json(attestationManifest(GHCR_STATEMENT, "https://slsa.dev/provenance/v0.2"), 200, "application/vnd.oci.image.manifest.v1+json");
  const single = { schemaVersion: 2, mediaType: "application/vnd.oci.image.manifest.v1+json", config: {}, layers: [] };
  if (m[1] === MOCK_DIGEST.ghcrWeb)
    return json(
      {
        schemaVersion: 2,
        mediaType: "application/vnd.oci.image.index.v1+json",
        manifests: [
          { mediaType: "application/vnd.oci.image.manifest.v1+json", digest: MOCK_GHCR_DIGEST.webAmd64, platform: { architecture: "amd64", os: "linux" } },
          {
            mediaType: "application/vnd.oci.image.manifest.v1+json",
            digest: MOCK_GHCR_DIGEST.webAttestation,
            platform: { architecture: "unknown", os: "unknown" },
            annotations: { "vnd.docker.reference.type": "attestation-manifest", "vnd.docker.reference.digest": MOCK_GHCR_DIGEST.webAmd64 },
          },
        ],
      },
      200,
      "application/vnd.oci.image.index.v1+json",
    );
  if (Object.values(MOCK_GHCR_DIGEST).includes(m[1])) return json(single, 200, "application/vnd.oci.image.manifest.v1+json");
  return json({ errors: [{ code: "MANIFEST_UNKNOWN" }] }, 404);
}
const blobSha = (text: string) =>
  createHash("sha1")
    .update(`blob ${Buffer.byteLength(text)}\0${text}`)
    .digest("hex");
const LANGUAGES: Record<string, Record<string, number>> = {
  web: { TypeScript: 52000, CSS: 8000, Dockerfile: 300 },
  api: { Go: 41000, Python: 9000 },
  infra: { JavaScript: 1200, HCL: 5400 },
};

/** Checks the App's JWT as GitHub does: signed with the App's key, issued for this App, not expired. */
function validJwt(auth: string): boolean {
  const [h, p, sig] = auth.replace(/^Bearer /, "").split(".");
  if (!h || !p || !sig) return false;
  try {
    if (!createVerify("RSA-SHA256").update(`${h}.${p}`).verify(PUBLIC, sig, "base64url")) return false;
    const claims = JSON.parse(Buffer.from(p, "base64url").toString());
    const now = Date.now() / 1000;
    return String(claims.iss) === MOCK_GITHUB_APP_ID && claims.exp > now && claims.iat <= now && claims.exp - claims.iat <= 600;
  } catch {
    return false;
  }
}

/** A page of a list, with a Link header like GitHub's when there is more. Small pages, so pagination is exercised. */
function pageOf(url: URL, items: unknown[], wrap?: string): Response {
  const per = Math.min(Number(url.searchParams.get("per_page") || 30), 4);
  const page = Number(url.searchParams.get("page") || 1);
  const slice = items.slice((page - 1) * per, page * per);
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (page * per < items.length) {
    const next = new URL(url);
    next.searchParams.set("page", String(page + 1));
    headers.link = `<${next}>; rel="next", <${url.origin}${url.pathname}?page=${Math.ceil(items.length / per)}>; rel="last"`;
  }
  return new Response(JSON.stringify(wrap ? { total_count: items.length, [wrap]: slice } : slice), { status: 200, headers });
}

export function installMockGithub(o: MockOptions = {}): () => void {
  const paged = (url: URL, items: unknown[], wrap?: string) =>
    pageOf(url, o.empty?.some((re) => re.test(url.pathname)) ? [items[0], null, ...items.slice(1)] : items, wrap);
  const real = globalThis.fetch;
  const restoreAnchore = installMockAnchore(o.anchore);
  const restoreTrivy = installMockTrivy(o.trivy);
  const restoreZizmor = installMockZizmor(o.zizmor);
  const granted = o.granted ?? GRANTED;
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(typeof input === "string" || input instanceof URL ? input : input.url);
    if (url.hostname === "ghcr.io" || url.hostname === MOCK_GHCR_STORAGE) {
      o.onRequest?.(url, init);
      return ghcr(url, init);
    }
    if (url.hostname !== "api.github.com") return real(input as string, init);
    o.onRequest?.(url, init);
    const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    const fail = (status: number, message: string) => json({ message, documentation_url: "https://docs.github.com/rest", status: String(status) }, status);
    const auth = String(new Headers(init?.headers).get("authorization") || "");
    const method = init?.method || "GET";
    const path = url.pathname;

    // Requests as the App itself: listing installations and asking for an installation token.
    if (path.startsWith("/app/")) {
      if (!validJwt(auth)) return fail(401, "A JSON web token could not be decoded");
      if (method === "GET" && path === "/app/installations")
        return paged(
          url,
          installations.map((i) => (i.id === INSTALLATION ? { ...i, permissions: granted } : i)),
        );
      const m = /^\/app\/installations\/(\d+)\/access_tokens$/.exec(path);
      if (method === "POST" && m) {
        const found = installations.find((i) => i.id === Number(m[1]));
        if (!found) return fail(404, "Not Found");
        const inst = found.id === INSTALLATION ? { ...found, permissions: granted } : found;
        const asked = (JSON.parse(String(init?.body ?? "{}")).permissions ?? {}) as Record<string, string>;
        // GitHub refuses a permission the installation doesn't have.
        if (Object.keys(asked).some((k) => !(inst.permissions as Record<string, string>)[k]))
          return fail(422, "The permissions requested are not granted to this installation.");
        // Like GitHub's, the token can read only what it was asked for: one without contents can't list files.
        const token = asked.contents ? `${INSTALLATION_TOKEN}-contents` : INSTALLATION_TOKEN;
        return json({ token, expires_at: new Date(Date.now() + 3600_000).toISOString(), permissions: asked }, 201);
      }
      return fail(404, "Not Found");
    }

    // The packages token: who it belongs to and what it can do, and the packages. Nothing else is asked with it.
    const scopes = PACKAGES_SCOPES[auth.replace(/^Bearer /, "")];
    if (scopes) {
      if (method !== "GET") return fail(405, "The mock only reads");
      if (path === "/user")
        return new Response(JSON.stringify({ login: "mock-reader" }), {
          status: 200,
          headers: { "content-type": "application/json", "x-oauth-scopes": scopes },
        });
      if (path === "/orgs/mock-org/packages") return paged(url, url.searchParams.get("package_type") === "container" ? [...PACKAGES, ...bulkPackages()] : []);
      const versions = /^\/orgs\/mock-org\/packages\/container\/([^/]+)\/versions$/.exec(path);
      const name = versions ? decodeURIComponent(versions[1]) : "";
      const all = PACKAGE_VERSIONS[name] ?? bulkVersions(name);
      return all ? paged(url, all) : fail(404, "Not Found");
    }

    if (auth !== `Bearer ${INSTALLATION_TOKEN}` && auth !== `Bearer ${INSTALLATION_TOKEN}-contents`) return fail(401, "Bad credentials");
    if (/^\/repos\/[^/]+\/[^/]+\/git\//.test(url.pathname) && !auth.endsWith("-contents")) return fail(403, "Resource not accessible by integration");
    if (method !== "GET") return fail(405, "The mock only reads");
    if (o.deny?.some((re) => re.test(path))) return fail(403, "Resource not accessible by integration");

    if (path === "/installation/repositories") return paged(url, REPOS, "repositories");
    if (path === "/orgs/mock-org") return json(org);
    if (path === "/orgs/mock-org/members") return paged(url, url.searchParams.get("role") === "admin" ? OWNERS : [...OWNERS, { login: "dev-a", id: 6000 }]);
    if (path === "/orgs/mock-org/actions/permissions") return json({ enabled_repositories: "all", allowed_actions: "all" });
    if (path === "/orgs/mock-org/actions/permissions/workflow") return json({ default_workflow_permissions: "write", can_approve_pull_request_reviews: true });
    if (path === "/orgs/mock-org/actions/permissions/fork-pr-contributor-approval") return json(FORK_PR_APPROVAL);
    if (path === "/orgs/mock-org/actions/permissions/fork-pr-workflows-private-repos") return json(FORK_PR_PRIVATE);
    if (path === "/orgs/mock-org/actions/runner-groups") return paged(url, RUNNER_GROUPS, "runner_groups");
    const group = /^\/orgs\/mock-org\/actions\/runner-groups\/(\d+)\/repositories$/.exec(path);
    if (group)
      return paged(
        url,
        (GROUP_REPOS[Number(group[1])] ?? []).map((name) => REPOS.find((x) => x.name === name)),
        "repositories",
      );
    if (path === "/orgs/mock-org/actions/runners") return paged(url, RUNNERS, "runners");
    if (path === "/orgs/mock-org/actions/hosted-runners") return paged(url, HOSTED_RUNNERS, "runners");
    if (path === "/orgs/mock-org/hooks") return paged(url, ORG_HOOKS);
    // As on real organizations: an App isn't given the packages, whatever its permissions.
    if (path.startsWith("/orgs/mock-org/packages")) return fail(400, "Invalid argument.");
    if (path === "/orgs/mock-org/installations") return paged(url, OTHER_APPS, "installations");
    if (path === "/orgs/mock-org/dependabot/alerts") return paged(url, DEPENDABOT);
    if (path === "/orgs/mock-org/code-scanning/alerts") return paged(url, CODE_SCANNING);
    if (path === "/orgs/mock-org/secret-scanning/alerts")
      return paged(
        url,
        // Like GitHub, the value is left out only when asked to.
        url.searchParams.get("hide_secret") === "true" ? SECRET_SCANNING.map(({ secret: _s, ...a }) => a) : SECRET_SCANNING,
      );

    const m = /^\/repos\/mock-org\/([^/]+)(\/.*)?$/.exec(path);
    const r = m && REPOS.find((x) => x.name === decodeURIComponent(m[1]));
    if (!m || !r) return fail(404, "Not Found");
    const rest = m[2] ?? "";
    if (!rest) return json(r);
    if (rest === `/branches/${r.default_branch}/protection`) return PROTECTION[r.name] ? json(PROTECTION[r.name]) : fail(404, "Branch not protected");
    if (rest === `/rules/branches/${r.default_branch}`) return json(RULES[r.name] ?? []);
    if (rest === "/keys") return paged(url, KEYS[r.name] ?? []);
    if (rest === "/hooks") return paged(url, HOOKS[r.name] ?? []);
    if (rest === "/pages") return PAGES[r.name] ? json(PAGES[r.name]) : fail(404, "Not Found");
    if (rest === "/actions/runners") return paged(url, REPO_RUNNERS[r.name] ?? [], "runners");
    if (rest === "/releases") return paged(url, RELEASES[r.name] ?? []);
    if (rest === "/immutable-releases") return fail(404, "Not Found");
    if (rest === "/languages") return json(LANGUAGES[r.name] ?? {});
    if (rest === `/git/trees/${r.default_branch}`) {
      if (r.size === 0) return fail(409, "Git Repository is empty.");
      const files = Object.entries(FILES[r.name] ?? { "README.md": "# mock" });
      return json({
        sha: `tree-${r.name}`,
        truncated: false,
        tree: files.map(([p, text]) => ({ path: p, mode: "100644", type: "blob", sha: blobSha(text), size: Buffer.byteLength(text) })),
      });
    }
    const blob = /^\/git\/blobs\/([0-9a-f]{40})$/.exec(rest);
    if (blob) {
      const text = Object.values(FILES[r.name] ?? {}).find((t) => blobSha(t) === blob[1]);
      return text == null
        ? fail(404, "Not Found")
        : json({ sha: blob[1], size: Buffer.byteLength(text), encoding: "base64", content: Buffer.from(text).toString("base64") });
    }
    // Dependabot alerts are on everywhere but "web"; code scanning has run on "api" only, and private repositories without Code Security say so.
    if (rest === "/vulnerability-alerts") return r.name === "web" ? fail(404, "Vulnerability alerts are disabled.") : new Response(null, { status: 204 });
    if (rest === "/code-scanning/analyses") {
      if (r.name === "api") return json([{ id: 1, tool: { name: "CodeQL" }, created_at: iso(2) }]);
      return r.private ? fail(403, "Code Security must be enabled for this repository to use code scanning.") : fail(404, "no analysis found");
    }
    return fail(404, `No mock for ${path}`);
  }) as typeof fetch;
  return () => {
    globalThis.fetch = real;
    restoreAnchore();
    restoreTrivy();
    restoreZizmor();
  };
}
