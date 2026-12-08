// Workload identity federation: who outside Google Cloud can act as the project's
// service accounts, or use its roles directly. A pool's provider trusts an issuer
// (GitHub Actions, GitLab CI…) and may narrow which of its tokens it accepts with an
// attribute condition; IAM bindings then name pool identities by their attributes.
// Both are turned into the subjects GitHub's and GitLab's tokens carry, and judged
// with the same helpers as AWS's and Alibaba Cloud's roles (src/core/github-trust.ts,
// src/core/gitlab-trust.ts). The XP- checks compare with the entity's GitHub
// organizations and GitLab groups, and are skipped when it has none; XP-054 with the
// jobs of the GitHub workflows that someone outside can start and make run their
// code or text.

import { defineChecks, list } from "./define.ts";
import { jobChain, jobList, jobSeverity, judgeGithubTrust, outsiderJobs, pushReasons, type GithubTrustVerdict } from "../../../core/github-trust.ts";
import { judgeGitlabTrust } from "../../../core/gitlab-trust.ts";
import { GLOBAL, type GcpBinding, type GcpIdentityProvider, type GcpInventory } from "../types.ts";

const GITHUB_ISSUER = "https://token.actions.githubusercontent.com";
/** Issuers whose tokens anyone can get, for their own repositories or projects: a provider for one must narrow them. */
const SHARED_ISSUERS = [GITHUB_ISSUER, "https://gitlab.com", "https://app.terraform.io", "https://api.bitbucket.org", "https://token.buildkite.com"];
const DOCS = "https://cloud.google.com/iam/docs/workload-identity-federation-with-deployment-pipelines#conditions";

/** Values a CEL condition compares a claim with: assertion.repository_owner == 'org', attribute.repository in ['a/b'], assertion.sub.startsWith('repo:org/'). */
export function conditionValues(cel: string | null): Record<string, { equals: string[]; prefixes: string[] }> {
  const out: Record<string, { equals: string[]; prefixes: string[] }> = {};
  if (!cel) return out;
  const add = (claim: string, kind: "equals" | "prefixes", v: string) => {
    out[claim] ??= { equals: [], prefixes: [] };
    out[claim][kind].push(v);
  };
  for (const m of cel.matchAll(/(?:assertion|attribute)\.([a-z_]+)\s*==\s*['"]([^'"]+)['"]/g)) add(m[1], "equals", m[2]);
  for (const m of cel.matchAll(/['"]([^'"]+)['"]\s*==\s*(?:assertion|attribute)\.([a-z_]+)/g)) add(m[2], "equals", m[1]);
  for (const m of cel.matchAll(/(?:assertion|attribute)\.([a-z_]+)\s+in\s+\[([^\]]*)\]/g))
    for (const v of m[2].matchAll(/['"]([^'"]+)['"]/g)) add(m[1], "equals", v[1]);
  for (const m of cel.matchAll(/(?:assertion|attribute)\.([a-z_]+)\.startsWith\(\s*['"]([^'"]+)['"]\s*\)/g)) add(m[1], "prefixes", m[2]);
  return out;
}

/** The claim an attribute is mapped from: "attribute.repository" → "repository" when it maps assertion.repository. */
const claimOf = (p: GcpIdentityProvider, attribute: string): string => {
  const expr = p.mapping[attribute] ?? p.mapping[attribute === "subject" ? "google.subject" : `attribute.${attribute}`] ?? "";
  return /^assertion\.([a-z_]+)$/.exec(expr.trim())?.[1] ?? attribute;
};

type Kind = "github" | "gitlab";
const kindOfIssuer = (issuer: string, gitlabHosts: Set<string>): Kind | null =>
  issuer === GITHUB_ISSUER ? "github" : gitlabHosts.has(issuer.replace(/^https:\/\//, "")) ? "gitlab" : null;

/** The subjects a provider's condition admits, for GitHub or GitLab; empty when it names no owner or group. */
function conditionSubjects(p: GcpIdentityProvider, kind: Kind): string[] {
  const c = conditionValues(p.condition);
  const out: string[] = [];
  if (kind === "github") {
    for (const v of c.repository_owner?.equals ?? []) out.push(`repo:${v.toLowerCase()}/*`);
    for (const v of c.repository?.equals ?? []) out.push(`repo:${v.toLowerCase()}:*`);
    for (const v of c.sub?.equals ?? []) out.push(v.toLowerCase());
    for (const v of c.sub?.prefixes ?? []) out.push(`${v.toLowerCase()}*`);
    // Limited by a numeric ID: not open, but no name to compare with the entity's organizations.
    for (const v of [...(c.repository_owner_id?.equals ?? []), ...(c.repository_id?.equals ?? [])]) out.push(`id:${v}`);
  } else {
    for (const v of c.namespace_path?.equals ?? []) out.push(`project_path:${v.toLowerCase()}/*`);
    for (const v of c.project_path?.equals ?? []) out.push(`project_path:${v.toLowerCase()}:*`);
    for (const v of c.sub?.equals ?? []) out.push(v.toLowerCase());
    for (const v of c.sub?.prefixes ?? []) out.push(`${v.toLowerCase()}*`);
    for (const v of [...(c.namespace_id?.equals ?? []), ...(c.project_id?.equals ?? [])]) out.push(`id:${v}`);
  }
  return out;
}

/** The subjects a binding's pool identity can have: the whole pool, one attribute's value, or one subject. Null when the member isn't of this pool. */
function memberSubjects(member: string, pool: string, p: GcpIdentityProvider, kind: Kind): string[] | "pool" | null {
  const m = new RegExp(`^principal(Set)?://iam\\.googleapis\\.com/projects/\\d+/locations/global/workloadIdentityPools/${pool}/(.+)$`).exec(member);
  if (!m) return null;
  const rest = m[2];
  if (rest === "*") return "pool";
  const subject = /^subject\/(.+)$/.exec(rest)?.[1];
  if (subject) return claimOf(p, "subject") === "sub" ? [subject.toLowerCase()] : "pool";
  const attr = /^attribute\.([a-z_]+)\/(.+)$/.exec(rest);
  if (!attr) return "pool";
  const claim = claimOf(p, attr[1]);
  const v = attr[2].toLowerCase();
  if (kind === "github") {
    if (claim === "repository") return [`repo:${v}:*`];
    if (claim === "repository_owner") return [`repo:${v}/*`];
  } else {
    if (claim === "project_path") return [`project_path:${v}:*`];
    if (claim === "namespace_path") return [`project_path:${v}/*`];
  }
  // Any other attribute (a ref, an actor, a workflow) doesn't say whose repository: the provider's condition decides.
  return "pool";
}

interface Grant {
  /** "service account deploy@…" or "project". */
  target: string;
  roles: string[];
  admin: boolean;
  link: string;
  kind: Kind;
  host: string;
  verdict: GithubTrustVerdict;
  /** The subjects as people read them. */
  subjects: string[];
}

/** Every grant to a GitHub or GitLab pool identity: on service accounts (to act as them) and on the project itself. */
export function federatedGrants(
  inv: GcpInventory,
  related: {
    githubOrgs: string[] | null;
    githubRepos: { repo: string; defaultBranch: string; reviewed: boolean }[] | null;
    gitlabGroups: { host: string; group: string }[] | null;
    gitlabProjects: { host: string; repo: string; defaultBranch: string; reviewed: boolean }[] | null;
  },
  isAdmin: (email: string) => boolean,
  links: { serviceAccount: (e: string) => string; iam: string },
): Grant[] {
  const gitlabHosts = new Set(["gitlab.com", ...(related.gitlabGroups ?? []).map((g) => g.host)]);
  const providers = (inv.identityProviders ?? []).filter((p) => !p.disabled);
  const out: Grant[] = [];
  const consider = (target: string, bindings: GcpBinding[], roleFilter: (role: string) => boolean, admin: boolean, link: string) => {
    for (const p of providers) {
      const kind = kindOfIssuer(p.issuer, gitlabHosts);
      if (!kind) continue;
      const fromCondition = conditionSubjects(p, kind);
      const roles: string[] = [];
      const subjects = new Set<string>();
      for (const b of bindings) {
        if (!roleFilter(b.role) || b.condition) continue;
        for (const member of b.members) {
          const s = memberSubjects(member, p.pool, p, kind);
          if (!s) continue;
          roles.push(b.role);
          if (s === "pool") {
            // The whole pool: whatever the condition lets in; with no condition, any repository at all.
            if (!fromCondition.length) subjects.add("*");
            else for (const x of fromCondition) subjects.add(x);
          } else for (const x of s) subjects.add(x);
        }
      }
      if (!roles.length) continue;
      const list = subjects.has("*") ? [] : [...subjects];
      const host = p.issuer.replace(/^https:\/\//, "");
      const verdict =
        kind === "github"
          ? judgeGithubTrust(list, related.githubOrgs, related.githubRepos)
          : judgeGitlabTrust(
              list,
              related.gitlabGroups?.filter((g) => g.host === host) ?? null,
              related.gitlabProjects?.filter((x) => x.host === host) ?? null,
            );
      out.push({ target, roles: [...new Set(roles)], admin, link, kind, host, verdict, subjects: list });
    }
  };
  for (const s of inv.serviceAccounts ?? [])
    if (s.iam && !s.disabled)
      consider(
        `service account ${s.email}`,
        s.iam,
        (r) => r === "roles/iam.workloadIdentityUser" || r === "roles/iam.serviceAccountTokenCreator",
        isAdmin(s.email),
        links.serviceAccount(s.email),
      );
  if (inv.projectIam) consider("project", inv.projectIam, () => true, false, links.iam);
  return out;
}

export default defineChecks(
  {
    "GCI-019": {
      category: "Identity & access",
      severity: "high",
      docs: DOCS,
      requires: ["federation"],
      title: "Workload identity provider accepts any token its issuer signs",
      why: "The provider trusts an issuer that signs tokens for anyone's repositories or projects (GitHub Actions, GitLab.com, Terraform Cloud…) and has no attribute condition. Every one of those tokens becomes an identity in your pool: any grant to the pool, or to an attribute an outsider can set, is open to them. Google requires a condition on new providers for this reason.",
      fix: "Edit the provider in IAM & Admin → Workload Identity Federation and add an attribute condition naming your organization, for example assertion.repository_owner == 'your-org' for GitHub or assertion.namespace_path == 'your-group' for GitLab.",
    },
    "GCI-020": {
      category: "Identity & access",
      severity: "critical",
      docs: DOCS,
      requires: ["federation", "serviceAccounts", "iam"],
      title: "CI in any repository can act as this service account or use the project's roles",
      why: "A grant names the whole workload identity pool, or an attribute that doesn't say whose repository a job runs in, and the provider doesn't limit tokens to your organization. A workflow in anyone's repository can get a token from GitHub or GitLab and use the grant.",
      fix: "1. Add an attribute condition to the provider naming your organization or group. 2. Replace the grant to the whole pool with one to your repository: principalSet://…/attribute.repository/your-org/your-repo, or to a protected branch's subject.",
    },
    "XP-045": {
      spans: ["github"],
      category: "Identity & access",
      severity: "high",
      docs: "https://docs.github.com/en/actions/security-for-github-actions/security-hardening-your-deployments/configuring-openid-connect-in-google-cloud-platform",
      requires: ["federation", "serviceAccounts", "iam"],
      title: "Google Cloud trusts GitHub repositories outside the entity",
      why: "GitHub Actions in a GitHub organization that isn't one of the entity's can act as this service account, or use the project's roles, through workload identity federation. That organization's members, and anyone who gets write access to its repositories, get the access.",
      fix: "1. If the organization is yours, add it to this entity in Keelson. 2. If it is a vendor's, confirm they still need it and limit the grant to the repository and branch they use. 3. Otherwise remove it from the provider's condition and the grant.",
    },
    "XP-046": {
      spans: ["github"],
      category: "Identity & access",
      severity: "high",
      docs: "https://docs.github.com/en/actions/security-for-github-actions/security-hardening-your-deployments/about-security-hardening-with-openid-connect#example-subject-claims",
      requires: ["federation", "serviceAccounts", "iam"],
      title: "Anyone who can push to the repository can act in Google Cloud",
      why: "The grant trusts GitHub Actions from a repository in the entity, from any branch or pull request, or from a default branch that takes changes without review. Anyone with write access, or a stolen token or deploy key that has it, can push a workflow and act as the service account.",
      fix: "1. Grant the subject of the protected default branch (principal://…/subject/repo:org/repo:ref:refs/heads/main) or of a GitHub environment with required reviewers, not the whole repository. 2. Require a reviewed pull request on that branch in GitHub.",
    },
    "XP-054": {
      spans: ["github"],
      category: "Identity & access",
      severity: "critical",
      docs: "https://docs.github.com/en/actions/security-for-github-actions/security-hardening-your-deployments/configuring-openid-connect-in-google-cloud-platform",
      requires: ["federation", "serviceAccounts", "iam"],
      title: "A workflow anyone can start can act in Google Cloud",
      why: "A job in one of the entity's GitHub workflows starts on an event someone without write access can cause (a pull request to pull_request_target, a comment, an issue), runs their code or puts their text in a script, and may ask GitHub for an OIDC token. This grant accepts that token, so whoever opens the pull request or writes the comment can act as the service account, or use the project's roles, without anyone reviewing the change.",
      fix: "1. Fix the workflow, as its own finding (GAC-006 or GAC-007) says, so the job never runs an outsider's code or text. 2. Give id-token: write only to jobs that run on the default branch after review, or in a GitHub environment with required reviewers. 3. Grant only that environment's subject (principal://…/subject/repo:org/repo:environment:production).",
    },
    "XP-047": {
      spans: ["gitlab"],
      category: "Identity & access",
      severity: "high",
      docs: "https://docs.gitlab.com/ci/cloud_services/google_cloud/",
      requires: ["federation", "serviceAccounts", "iam"],
      title: "Google Cloud trusts GitLab projects outside the entity",
      why: "GitLab CI in a group that isn't one of the entity's can act as this service account, or use the project's roles, through workload identity federation. That group's members, and anyone who gets into its projects, get the access.",
      fix: "1. If the group is yours, add it to this entity in Keelson. 2. If it is a vendor's, confirm they still need it and limit the grant to the project and branch they use. 3. Otherwise remove it from the provider's condition and the grant.",
    },
    "XP-048": {
      spans: ["gitlab"],
      category: "Identity & access",
      severity: "high",
      docs: "https://docs.gitlab.com/ci/secrets/id_token_authentication/",
      requires: ["federation", "serviceAccounts", "iam"],
      title: "Anyone who can push to the GitLab project can act in Google Cloud",
      why: "The grant trusts GitLab CI from a project in the entity, from any branch, or from a default branch that takes changes without a merge request. Anyone who can push can run a pipeline that acts as the service account.",
      fix: "1. Narrow the provider's condition or the grant to the protected default branch (assertion.ref == 'main' with assertion.ref_protected == 'true'). 2. Protect that branch in GitLab so changes need an approved merge request.",
    },
  },
  ({ inv, d, related }, report) => {
    if (!inv.identityProviders) return;
    const g = { zone: GLOBAL, link: d.federation };
    for (const p of inv.identityProviders) {
      if (p.disabled || !SHARED_ISSUERS.includes(p.issuer)) continue;
      report("GCI-019", {
        ...g,
        resource: `${p.pool}/${p.provider}`,
        pass: !!p.condition,
        detail: p.condition ? "" : `Trusts ${p.issuer} with no attribute condition`,
      });
    }

    const admins = new Set(
      (inv.serviceAccounts ?? [])
        .filter((s) =>
          [...(inv.projectIam ?? []), ...(inv.inheritedIam ?? [])].some(
            (b) =>
              !b.condition &&
              b.members.includes(`serviceAccount:${s.email}`) &&
              (b.role === "roles/owner" || b.role === "roles/editor" || /Admin$|\.admin$/.test(b.role)),
          ),
        )
        .map((s) => s.email),
    );
    for (const grant of federatedGrants(inv, related, (e) => admins.has(e), { serviceAccount: d.serviceAccount, iam: d.iam })) {
      const where = { zone: GLOBAL, resource: grant.target, link: grant.link };
      const v = grant.verdict;
      const how = `${grant.kind === "github" ? "GitHub Actions" : `GitLab CI (${grant.host})`}`;
      const admin = grant.admin ? ", and the service account has administrator access" : grant.target === "project" ? ` with ${list(grant.roles)}` : "";
      report("GCI-020", { ...where, pass: !v.open.length, detail: v.open.length ? `${how} from any repository can use it${admin}` : "" });
      if (v.open.length) continue;
      if (grant.kind === "github" && related.githubOidcJobs) {
        const jobs = outsiderJobs(grant.subjects, related.githubOidcJobs, (a) => a.cloud === "gcp" && grant.target === `service account ${a.id}`);
        report("XP-054", {
          ...where,
          pass: !jobs.length,
          severity: jobs.length ? jobSeverity(jobs) : undefined,
          confidence: jobs.length ? "likely" : undefined,
          detail: jobs.length ? `GitHub Actions jobs anyone can start can use it: ${jobList(jobs)}${admin}` : "",
          evidence: jobs.length ? { chain: jobChain(jobs) } : null,
        });
      }
      const outsideId = grant.kind === "github" ? "XP-045" : "XP-047";
      const pushId = grant.kind === "github" ? "XP-046" : "XP-048";
      if (v.outside)
        report(outsideId, {
          ...where,
          pass: !v.outside.length,
          severity: v.outside.length && grant.admin ? "critical" : undefined,
          confidence: v.outside.length ? "likely" : undefined,
          detail: v.outside.length
            ? `${grant.kind === "github" ? "GitHub organization" : "GitLab group"}${v.outside.length === 1 ? "" : "s"} ${list(v.outside)} can use it${admin}`
            : "",
        });
      if (!v.trusted) continue;
      const reasons = pushReasons(v);
      report(pushId, {
        ...where,
        pass: !reasons.length,
        severity: reasons.length && grant.admin ? "critical" : undefined,
        detail: reasons.length ? `${how} can use it from ${reasons.join(", and from ")}${admin}` : "",
      });
    }
  },
);
