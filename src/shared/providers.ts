// The platforms Keelson scans. Every account belongs to exactly one provider, and
// an entity can hold accounts from several. Adding a provider starts here; see
// "Adding a provider" in CONTRIBUTING.md for the rest.
//
// Everything the UI and the server say about a provider comes from PROVIDER_INFO,
// so no screen has to branch on a provider's name.

export const PROVIDERS = ["cloudflare", "vercel", "aws", "alibaba", "gcp", "googleworkspace", "github", "gitlab", "gitea", "internet"] as const;
export type ProviderId = (typeof PROVIDERS)[number];

/** One input of a provider's credential. Most providers have one; AWS and Alibaba Cloud have a key ID and a secret, a GitHub App its ID and private key. */
export interface CredentialField {
  label: string;
  /** Hidden while typing. A key ID is shown, a secret isn't. */
  secret: boolean;
  placeholder?: string;
  /** A file people download and paste whole (a Google service account's JSON key): it can also be chosen from disk. */
  file?: { accept: string };
  /** May be left empty: the provider then reads only what needs no credential. */
  optional?: boolean;
}

/**
 * How the Add accounts catalog groups platforms. A new provider picks one (and only rarely needs a new group), so
 * the catalog grows without anyone laying it out by hand.
 */
export const PLATFORM_CATEGORIES = {
  cloud: { label: "Cloud", description: "Identities, networks, storage, databases and workloads" },
  edge: { label: "Edge and hosting", description: "DNS, CDN, WAF and where your sites are deployed" },
  code: { label: "Code", description: "Repositories, their settings, alerts and dependencies" },
  workspace: { label: "Workplace", description: "Who works in the company, how they sign in, and what they share" },
  outside: { label: "From the internet", description: "What anyone can see of an entity from outside" },
} as const;
export type PlatformCategory = keyof typeof PLATFORM_CATEGORIES;

export interface ProviderInfo {
  id: ProviderId;
  label: string;
  /** Its group in the Add accounts catalog. */
  category: PlatformCategory;
  /** Other words people search the catalog with: products, former names, the company. */
  keywords: string[];
  /** What the provider calls an account, singular and plural ("account", "team"). */
  account: string;
  accounts: string;
  /** What one scanned resource is called in the provider's inventory page, and what a finding's `zone` holds. */
  resource: string;
  /** What Keelson checks there, for the platform choice. */
  blurb: string;
  /** The same in a sentence: "It checks …". */
  covers: string;
  /** What the credential is called, in the provider's words ("API token", "access key"). */
  credential: string;
  /** The credential's inputs, in order. Several are joined with ":" before they're sent (CREDENTIAL_SEPARATOR). */
  fields: CredentialField[];
  /** Whether the provider can issue a credential that only reads. Where it can't, Keelson's GET-only rule is the protection. */
  readOnlyCredential: boolean;
  /** What kind of credential an account uses, when the provider has several (a user's or an account's): shown on the Accounts page. */
  credentialKinds?: { user?: string; account?: string };
  /** What the provider calls the place its settings are changed: "dashboard", "console". */
  dashboard: string;
  /** The only place the credential is sent. */
  apiHost: string;
  /**
   * One host of that API that always exists, asked (without a credential) to test that a network reaches the platform.
   * Null for a platform people host themselves: its address is part of each credential (`selfHosted`).
   */
  checkHost: string | null;
  /**
   * The platform runs on the user's own servers, at an address they enter with the credential (Gitea). There is no one
   * API host: each account's requests go to its own instance, which the Networks page tests instead of `checkHost`.
   */
  selfHosted?: boolean;
  /** Hostname endings of the provider's dashboard and docs, to name where a link goes. */
  sites: string[];
  /** What to do when a valid credential reaches no account. */
  noAccounts: string;
  /** What a credential needs to read a source it can't: completes "…skipped until the <credential> …". */
  needsToRead: string;
  /** What an account ID looks like, for the error when one doesn't. */
  idHint: string;
  /** IDs that are compared lowercase. */
  lowercaseIds: boolean;
  /** The regional threat detection service whose state the Regions page shows ("GuardDuty"), when the platform has one Keelson reads. */
  threatDetection?: string;
  /**
   * Keelson makes one account per entity instead of reading accounts from the credential (the internet as seen
   * from outside). Add accounts lists the entities to watch, each account stays in its entity, and it is scanned
   * after the entity's other accounts, whose latest scans it reads.
   */
  perEntity?: boolean;
}

export const CREDENTIAL_SEPARATOR = ":";

export const PROVIDER_INFO: Record<ProviderId, ProviderInfo> = {
  cloudflare: {
    id: "cloudflare",
    category: "edge",
    keywords: ["workers", "zero trust", "waf", "dns", "cdn", "r2", "pages"],
    label: "Cloudflare",
    account: "account",
    accounts: "accounts",
    resource: "zone",
    blurb: "Zones, DNS, WAF, Zero Trust, Workers and more",
    covers: "zones, DNS, the WAF, Zero Trust and Workers",
    credential: "API token",
    fields: [{ label: "API token", secret: true }],
    credentialKinds: { user: "User token", account: "Account token" },
    dashboard: "dashboard",
    readOnlyCredential: true,
    apiHost: "api.cloudflare.com",
    checkHost: "api.cloudflare.com",
    sites: ["cloudflare.com"],
    noAccounts: "Edit the token in Cloudflare and include at least one account.",
    needsToRead: "gets the permissions",
    idHint: "A Cloudflare account ID is 32 hexadecimal characters.",
    lowercaseIds: true,
  },
  vercel: {
    id: "vercel",
    category: "edge",
    keywords: ["next.js", "nextjs", "hosting", "deployments", "firewall"],
    label: "Vercel",
    account: "team",
    accounts: "teams",
    resource: "project",
    blurb: "Projects, deployment protection, secrets, firewall and domains",
    covers: "deployment protection, secrets, the firewall and domains",
    credential: "access token",
    fields: [{ label: "Access token", secret: true }],
    dashboard: "dashboard",
    readOnlyCredential: false,
    apiHost: "api.vercel.com",
    checkHost: "api.vercel.com",
    sites: ["vercel.com"],
    noAccounts: "Create a token scoped to the team you want to scan, or to Full Account.",
    needsToRead: "belongs to someone whose role can read them",
    idHint: "That isn't a Vercel team or account ID.",
    lowercaseIds: false,
  },
  aws: {
    id: "aws",
    category: "cloud",
    keywords: ["amazon", "amazon web services", "iam", "s3", "ec2", "route 53", "cloudfront"],
    label: "AWS",
    account: "account",
    accounts: "accounts",
    resource: "region",
    blurb: "IAM, S3, security groups, databases, CloudFront, load balancers and Route 53",
    covers: "IAM, S3, security groups, databases, CloudFront, load balancers and Route 53",
    credential: "access key",
    fields: [
      { label: "Access key ID", secret: false, placeholder: "AKIA…" },
      { label: "Secret access key", secret: true },
    ],
    credentialKinds: { user: "IAM user key", account: "Root user key" },
    threatDetection: "GuardDuty",
    dashboard: "console",
    readOnlyCredential: true,
    apiHost: "*.amazonaws.com",
    checkHost: "sts.amazonaws.com",
    sites: ["aws.amazon.com", "amazonaws.com"],
    noAccounts: "Check that the access key is active and belongs to an IAM user in the account you want to scan.",
    needsToRead: "gets the permissions",
    idHint: "An AWS account ID is 12 digits.",
    lowercaseIds: false,
  },
  alibaba: {
    id: "alibaba",
    category: "cloud",
    keywords: ["aliyun", "alicloud", "ram", "oss", "ecs", "slb", "alb"],
    label: "Alibaba Cloud",
    account: "account",
    accounts: "accounts",
    resource: "region",
    blurb: "RAM, OSS, security groups, ECS, databases, load balancers and Alibaba Cloud DNS",
    covers: "RAM, OSS, security groups, ECS, databases, load balancers and Alibaba Cloud DNS",
    credential: "AccessKey",
    fields: [
      { label: "AccessKey ID", secret: false, placeholder: "LTAI…" },
      { label: "AccessKey secret", secret: true },
    ],
    credentialKinds: { user: "RAM user AccessKey", account: "Main account AccessKey" },
    dashboard: "console",
    // A RAM user given Keelson's read-only policy can only read configuration.
    readOnlyCredential: true,
    apiHost: "*.aliyuncs.com",
    checkHost: "sts.aliyuncs.com",
    sites: ["alibabacloud.com", "aliyun.com", "aliyuncs.com"],
    noAccounts: "Check that the AccessKey is enabled and belongs to a RAM user in the account you want to scan.",
    needsToRead: "gets the permissions",
    idHint: "An Alibaba Cloud account ID is 16 digits.",
    lowercaseIds: false,
  },
  gcp: {
    id: "gcp",
    category: "cloud",
    keywords: [
      "google",
      "google cloud platform",
      "gcp",
      "iam",
      "gcs",
      "cloud storage",
      "compute engine",
      "gke",
      "cloud run",
      "cloud sql",
      "bigquery",
      "cloud dns",
    ],
    label: "Google Cloud",
    account: "project",
    accounts: "projects",
    resource: "region",
    blurb: "IAM, service accounts, Cloud Storage, firewalls, Compute Engine, Cloud SQL, GKE, Cloud Run and Cloud DNS",
    covers: "IAM and service accounts, Cloud Storage, firewall rules, Compute Engine, Cloud SQL, GKE, Cloud Run, functions, KMS and Cloud DNS",
    credential: "service account key",
    fields: [{ label: "Service account key (JSON)", secret: true, placeholder: '{"type": "service_account", …}', file: { accept: ".json,application/json" } }],
    dashboard: "console",
    // A service account given Keelson's custom role can only read configuration.
    readOnlyCredential: true,
    apiHost: "*.googleapis.com",
    checkHost: "oauth2.googleapis.com",
    sites: ["cloud.google.com", "console.cloud.google.com"],
    noAccounts:
      "The service account can see no project. Grant it Keelson's role on the projects to scan, or on their folder or organization, and enable the Cloud Resource Manager API in its own project.",
    needsToRead: "gets the permissions, and its project has the API enabled",
    idHint: "A Google Cloud project ID in Keelson is gcp_ followed by the project's number.",
    lowercaseIds: false,
  },
  googleworkspace: {
    id: "googleworkspace",
    category: "workspace",
    keywords: ["google", "gsuite", "g suite", "gmail", "drive", "admin console", "2-step verification", "2sv", "mfa", "cloud identity", "directory"],
    label: "Google Workspace",
    account: "organization",
    accounts: "organizations",
    resource: "organizational unit",
    blurb: "Sign-in and 2-Step Verification, administrators, Gmail, Drive sharing, groups and third-party apps",
    covers: "how people sign in, 2-Step Verification, administrators, Gmail, Drive and Calendar sharing, Chat, groups and third-party apps",
    credential: "service account key with domain-wide delegation",
    fields: [
      { label: "Super administrator's email", secret: false, placeholder: "admin@example.com" },
      { label: "Service account key (JSON)", secret: true, placeholder: '{"type": "service_account", …}', file: { accept: ".json,application/json" } },
    ],
    dashboard: "Admin console",
    // Domain-wide delegation is granted read-only scopes, so the token Keelson asks for can only read.
    readOnlyCredential: true,
    apiHost: "admin.googleapis.com and cloudidentity.googleapis.com",
    checkHost: "oauth2.googleapis.com",
    sites: ["admin.google.com", "support.google.com", "workspace.google.com"],
    noAccounts:
      "Google refused to act as that administrator. Check that the service account's client ID is listed under domain-wide delegation in the Admin console with Keelson's scopes, and that the email is a super administrator's.",
    needsToRead: "is granted the scope under domain-wide delegation, and acts as a super administrator",
    idHint: "A Google Workspace ID in Keelson is gws_ followed by the customer ID (C…).",
    lowercaseIds: false,
  },
  github: {
    id: "github",
    category: "code",
    keywords: ["git", "repositories", "actions", "dependabot", "sbom", "dependencies"],
    label: "GitHub",
    account: "organization",
    accounts: "organizations",
    resource: "repository",
    blurb: "Organization settings, branch protection, code security alerts, Actions and webhooks",
    covers: "organization settings, branch protection, code security alerts, Actions and webhooks",
    credential: "GitHub App",
    fields: [
      { label: "App ID", secret: false, placeholder: "1234567" },
      { label: "Private key", secret: true, placeholder: "-----BEGIN RSA PRIVATE KEY-----…" },
    ],
    dashboard: "settings",
    // The App is given read permissions only, and Keelson asks GitHub for a token limited to reading on every scan.
    readOnlyCredential: true,
    apiHost: "api.github.com",
    checkHost: "api.github.com",
    sites: ["github.com"],
    noAccounts: "Install the GitHub App on the organizations you want to scan, from the App's settings under Install App.",
    needsToRead: "gets the read permission",
    idHint: "A GitHub organization ID in Keelson is gh_ followed by its number.",
    lowercaseIds: false,
  },
  gitlab: {
    id: "gitlab",
    category: "code",
    keywords: ["git", "gitlab.com", "self-managed", "self-hosted", "merge requests", "ci", "pipelines", "container registry", "pages", "sbom", "dependencies"],
    label: "GitLab",
    account: "group",
    accounts: "groups",
    resource: "project",
    blurb: "Group settings, protected branches, webhooks, deploy keys and tokens, dependencies, CI includes and container images",
    covers: "group settings, protected branches, webhooks, deploy keys and tokens, dependencies, CI includes and container images",
    credential: "access token",
    fields: [
      { label: "Instance address", secret: false, placeholder: "https://gitlab.com" },
      { label: "Access token", secret: true, placeholder: "glpat-…" },
    ],
    dashboard: "settings",
    // The read_api scope reads everything Keelson asks for and can change nothing.
    readOnlyCredential: true,
    apiHost: "gitlab.com or your own GitLab instance",
    // gitlab.com for most, but a group on a self-managed instance is asked at its own address, which comes with the credential.
    checkHost: null,
    selfHosted: true,
    sites: ["gitlab.com"],
    noAccounts:
      "The token reaches no top-level group as at least a Reporter. Use a group access token of the group you want to scan, or a personal access token of one of its Owners.",
    needsToRead: "gets the read_api scope, and belongs to someone with the role it needs",
    idHint: "A GitLab group ID in Keelson is gl_, eight characters for the instance, and the group's number.",
    lowercaseIds: true,
  },
  gitea: {
    id: "gitea",
    category: "code",
    keywords: ["git", "self-hosted", "on-prem", "forgejo", "repositories", "branch protection", "webhooks"],
    label: "Gitea",
    account: "organization",
    accounts: "organizations",
    resource: "repository",
    blurb: "Self-hosted Git: organization access, branch protection, webhooks, deploy keys and mirrors",
    covers: "who can reach an organization's repositories, branch protection, webhooks, deploy keys and mirrors",
    credential: "access token",
    fields: [
      { label: "Instance address", secret: false, placeholder: "https://git.example.com" },
      { label: "Access token", secret: true },
    ],
    dashboard: "settings",
    // A token is given read scopes only, so it can change nothing whoever it belongs to.
    readOnlyCredential: true,
    apiHost: "your Gitea instance",
    checkHost: null,
    selfHosted: true,
    // Each instance has its own address, so no link can be told as Gitea's by where it goes.
    sites: [],
    noAccounts: "The token's user belongs to no organization. Use a token of someone who is an owner of the organizations you want to scan.",
    needsToRead: "gets the scope, and belongs to someone who may read it",
    idHint: "A Gitea organization ID in Keelson is gt_, eight characters for the instance, and the organization's number.",
    lowercaseIds: true,
  },
  internet: {
    id: "internet",
    category: "outside",
    keywords: ["sonar", "shodan", "attack surface", "external", "certificate", "crt.sh", "amass"],
    label: "Internet",
    account: "entity",
    accounts: "entities",
    resource: "domain",
    blurb: "Sonar: what your domains and addresses expose, from certificate logs and Shodan",
    covers: "what the entity's domains and addresses expose, from certificate transparency logs and Shodan",
    credential: "Shodan API key",
    fields: [{ label: "Shodan API key (optional)", secret: true, optional: true }],
    dashboard: "Shodan account",
    // Shodan keys can't write anything, and Keelson only searches with it.
    readOnlyCredential: true,
    apiHost: "api.shodan.io",
    checkHost: "api.shodan.io",
    sites: ["shodan.io", "crt.sh"],
    noAccounts: "Create an entity first by adding an account on another platform.",
    needsToRead: "belongs to a Shodan plan that includes it",
    idHint: "An internet account ID in Keelson is ext_ followed by its entity's number.",
    lowercaseIds: true,
    perEntity: true,
  },
};

export const isProvider = (v: unknown): v is ProviderId => typeof v === "string" && (PROVIDERS as readonly string[]).includes(v);

/** Account IDs as each provider issues them: Cloudflare's are 32 hex characters, Vercel's are team or user IDs, AWS's are 12 digits, Alibaba Cloud's 16, Google Cloud's are gcp_ and the project's number, Google Workspace's gws_ and the customer ID, GitHub's are gh_ and the organization's number, GitLab's are gl_, its instance and the group's number, Gitea's are gt_, its instance and the organization's number, and the internet's are ext_ and the entity's number. */
export const ACCOUNT_ID_PATTERN: Record<ProviderId, RegExp> = {
  cloudflare: /^[0-9a-f]{32}$/,
  vercel: /^(team_)?[A-Za-z0-9]{8,40}$/,
  aws: /^\d{12}$/,
  // The account's UID (the main account's ID), as GetCallerIdentity and the console show it.
  alibaba: /^\d{16}$/,
  // Project numbers are plain numbers, which would pass for AWS's; the prefix keeps them apart. Project IDs can't be
  // used: legacy ones carry a domain and a colon.
  gcp: /^gcp_\d{6,20}$/,
  // The Workspace customer ID, which every Admin console and API names the organization by.
  googleworkspace: /^gws_C[0-9A-Za-z]{5,16}$/,
  // GitHub's organization IDs are plain numbers, which would pass for AWS's; the prefix keeps them apart.
  github: /^gh_\d{1,20}$/,
  // Group numbers are only unique within an instance, so the ID also says which instance (a hash of its address).
  gitlab: /^gl_[0-9a-f]{8}_\d{1,12}$/,
  // Organization numbers start at 1 on every instance, so the ID also says which instance (a hash of its address).
  gitea: /^gt_[0-9a-f]{8}_\d{1,12}$/,
  // One per entity, named after it (accountIdForEntity).
  internet: /^ext_\d{1,9}$/,
};

/** The account that watches an entity from the internet (PROVIDER_INFO.internet.perEntity). */
export const accountIdForEntity = (entityId: number) => `ext_${entityId}`;
export const entityOfAccountId = (id: string): number | null => (/^ext_(\d{1,9})$/.test(id) ? Number(id.slice(4)) : null);

/** The provider an account ID can belong to, judged by its shape. The strictest shapes are tried first: 12 digits would also pass as a Vercel user ID. */
const BY_STRICTEST_ID: ProviderId[] = ["cloudflare", "aws", "alibaba", "gcp", "googleworkspace", "github", "gitlab", "gitea", "internet", "vercel"];
export const providerForId = (id: string): ProviderId | null => BY_STRICTEST_ID.find((p) => ACCOUNT_ID_PATTERN[p].test(id)) ?? null;

/** Providers that are platforms with accounts of their own, not the per-entity view from outside (Sonar). */
export const PLATFORMS: readonly ProviderId[] = PROVIDERS.filter((p) => !PROVIDER_INFO[p].perEntity);

/** "Cloudflare", "Cloudflare and Vercel", "Cloudflare, Vercel and AWS". Without a list, every platform (not Sonar's internet). */
export function providerList(providers: readonly ProviderId[] = PLATFORMS, last = "and"): string {
  const labels = providers.map((p) => PROVIDER_INFO[p].label);
  return labels.length < 2 ? labels.join("") : `${labels.slice(0, -1).join(", ")} ${last} ${labels[labels.length - 1]}`;
}

/**
 * What a finding's `zone` is called for the providers in view. One platform uses its own word ("Zone",
 * "Project", "Region"); a view that mixes platforms says "Location", the one word that covers them all.
 */
export function zoneWord(providers: readonly string[]): string {
  const words = [...new Set((providers.length ? providers.filter(isProvider) : (["cloudflare"] as ProviderId[])).map((p) => PROVIDER_INFO[p].resource))];
  const text = words.length === 1 ? words[0] : LOCATION;
  return text[0].toUpperCase() + text.slice(1);
}

/** The generic word for where in an account a finding is: a zone, a project or a region. */
export const LOCATION = "location";

/** Whether a platform matches what someone typed in the catalog's search: its name, words, category or what it checks. */
export function matchesProvider(p: ProviderId, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  const info = PROVIDER_INFO[p];
  const text = [info.label, info.blurb, info.covers, PLATFORM_CATEGORIES[info.category].label, ...info.keywords].join(" ").toLowerCase();
  return q.split(/\s+/).every((word) => text.includes(word));
}

/** The provider whose dashboard or docs a link goes to, by its address. */
export function providerOfUrl(url: string): ProviderId | null {
  try {
    const h = new URL(url).hostname;
    return PROVIDERS.find((p) => PROVIDER_INFO[p].sites.some((s) => h === s || h.endsWith(`.${s}`))) ?? null;
  } catch {
    return null;
  }
}
