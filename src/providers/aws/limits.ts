// What an identity can really do once the limits AWS puts on top of its own
// policies are applied: a Deny in those policies, its permission boundary, and
// the organization's service control policies. Each limit takes actions away and
// none adds any, so an identity is an administrator only when its policies grant
// everything (or all of IAM) and no limit takes back an action that lets it grant
// itself more. Its escalation paths are what is left. Pure: the inventory gives
// what each identity's policies and boundary allow (AwsIdentityPower), and the
// organization's policies come from this scan or another account's (./organization.ts).

import { dataAction, pathsFrom, TAKEOVER, WITH_PASS_ROLE } from "./policy.ts";
import type { AwsAdmin, AwsEscalation, AwsIdentityPower, AwsInventory, AwsLimited, AwsOrgLimits, AwsRole } from "./types.ts";
import type { Related } from "../../core/types.ts";
import { DATA_KINDS, MOST_DATA_NAMES, type DataReach, type IdentityReach } from "../../shared/attack.ts";

interface Judged {
  admin: boolean;
  paths: string[];
  /** The policies the paths come from. */
  via: string;
  /** What takes away administrator access, or some paths, when something does. */
  limit: string | null;
  /** What its policies alone would give it, when a limit took all of it away. */
  wouldHave: string | null;
}

const and = (xs: string[]) => (xs.length <= 1 ? (xs[0] ?? "") : `${xs.slice(0, -1).join(", ")} and ${xs[xs.length - 1]}`);

/** Why an action is taken away from an identity, or null when nothing takes it away. */
function limits(p: AwsIdentityPower, scp: Record<string, string> | null): (action: string) => string | null {
  // Service control policies don't apply to roles AWS made for its own services.
  const scps = p.serviceLinked ? null : scp;
  return (a) => {
    if (p.denies[a]?.length) return `a Deny in ${and(p.denies[a])}`;
    if (p.boundary && (!p.boundary.allow.includes(a) || p.boundary.deny.includes(a))) return `its permission boundary ${p.boundary.name}`;
    return scps?.[a] ? `the organization's policy ${scps[a]}` : null;
  };
}

/** How one identity's policies, boundary and the organization's service control policies (by action, the policy) add up. */
export function judgePower(p: AwsIdentityPower, scp: Record<string, string> | null): Judged {
  const limitOf = limits(p, scp);
  const grantsFor = p.ownGrants ?? p.grants;
  const can = (a: string) => !!p.grants[a]?.length && !limitOf(a);
  const canOwn = (a: string) => !!grantsFor[a]?.length && !limitOf(a);
  const admin = !!p.adminVia && TAKEOVER.every(can);
  const raw = pathsFrom((a) => !!grantsFor[a]?.length);
  const paths = admin ? [] : pathsFrom(canOwn);
  const actionsOf = (path: string) => (path.startsWith("iam:PassRole with ") ? ["iam:PassRole", path.slice("iam:PassRole with ".length)] : [path]);
  const via = [...new Set(paths.flatMap(actionsOf).flatMap((a) => grantsFor[a] ?? []))];

  const reasons = new Set<string>();
  if (p.adminVia && !admin) for (const a of TAKEOVER) if (p.grants[a]?.length && limitOf(a)) reasons.add(limitOf(a)!);
  if (!admin) for (const a of new Set(raw.filter((x) => !paths.includes(x)).flatMap(actionsOf))) if (limitOf(a)) reasons.add(limitOf(a)!);
  const limit = reasons.size ? and([...reasons]) : null;
  const wouldHave =
    !admin && !paths.length && limit
      ? p.adminVia
        ? `administrator access through ${p.adminVia}`
        : `${and(raw)}, through ${and([...new Set(raw.flatMap(actionsOf).flatMap((a) => grantsFor[a] ?? []))])}`
      : null;
  return { admin, paths, via: via.join(", "), limit, wouldHave };
}

/**
 * What someone acting as an identity gets (src/shared/attack.ts): administrator access, a way to give itself more, and
 * the data its policies let it read or change, each kind taken away by the same limits as escalation (a Deny without a
 * condition, its permission boundary, the organization's service control policies). Administrator access reaches every
 * kind. Conclusions only: the names its policies give, never a policy.
 */
export function identityReach(p: AwsIdentityPower, scp: Record<string, string> | null): IdentityReach {
  const j = judgePower(p, scp);
  const limitOf = limits(p, scp);
  const taken = new Set<string>();
  const data: DataReach[] = [];
  for (const kind of DATA_KINDS) {
    const names = j.admin ? ["*"] : (p.data?.[kind] ?? []);
    if (!names.length) continue;
    const why = j.admin ? null : limitOf(dataAction(kind));
    if (why) {
      taken.add(why);
      continue;
    }
    const all = names.includes("*");
    data.push({ kind, all, names: all ? [] : names.slice(0, MOST_DATA_NAMES), more: all ? 0 : Math.max(0, names.length - MOST_DATA_NAMES) });
  }
  if (j.limit) taken.add(j.limit);
  return { kind: "IAM role", name: p.name, admin: j.admin, escalates: j.paths.length > 0, limit: taken.size ? and([...taken]) : null, data };
}

/**
 * Who holds administrator access, who can escalate and who would but for a limit, from every identity's power. Roles keep
 * everything the inventory read about them; only `admin` and `limit` follow the judgement.
 */
export function judgeAll(
  powers: AwsIdentityPower[],
  roles: AwsRole[],
  scp: Record<string, string> | null,
): { admins: AwsAdmin[]; roles: AwsRole[]; escalations: AwsEscalation[]; limited: AwsLimited[] } {
  const admins: AwsAdmin[] = [];
  const escalations: AwsEscalation[] = [];
  const limited: AwsLimited[] = [];
  const byRole = new Map<string, { j: Judged; p: AwsIdentityPower }>();
  for (const p of powers) {
    const j = judgePower(p, scp);
    if (p.kind === "role") byRole.set(p.name, { j, p });
    if (j.admin) {
      if (p.kind === "user") admins.push({ user: p.name, via: p.adminVia ?? "" });
      continue;
    }
    if (p.serviceLinked) continue;
    if (j.paths.length) escalations.push({ kind: p.kind, name: p.name, via: j.via, paths: j.paths, ...(j.limit ? { limit: j.limit } : {}) });
    else if (j.wouldHave && j.limit) limited.push({ kind: p.kind, name: p.name, wouldHave: j.wouldHave, limit: j.limit });
  }
  return {
    admins,
    roles: roles.map((r) => {
      const b = byRole.get(r.name);
      // `limit` says what took administrator access away from a role whose policies grant it.
      return b ? { ...r, admin: b.j.admin, limit: !b.j.admin && b.p.adminVia ? b.j.limit : null } : r;
    }),
    escalations,
    limited,
  };
}

/** The services a resource control policy can protect, by the action that stands for each when reading one. */
export const RCP_SERVICES: Record<string, string> = {
  s3: "s3:GetObject",
  sts: "sts:AssumeRole",
  kms: "kms:Decrypt",
  sqs: "sqs:SendMessage",
  secretsmanager: "secretsmanager:GetSecretValue",
};

/**
 * The organization's policies as they apply to this account: from its own reading (a management account or a delegated
 * administrator), else from the list another account in the entity published. Null when unknown, and for the management
 * account, which neither kind of policy applies to.
 */
export function orgLimitsFor(inv: AwsInventory, related: Partial<Related>): AwsOrgLimits | null {
  const org = inv.organization;
  if (!org || org.managementAccount === inv.accountId) return null;
  const list = org.policies ?? (related.unknown?.includes("awsOrgPolicies") ? null : related.awsOrgPolicies);
  const entry = list?.find((e) => e.account === inv.accountId);
  if (!entry) return null;
  return { scp: Object.fromEntries(entry.scp.map((s) => [s.action, s.by])), rcp: Object.fromEntries(entry.rcp.map((s) => [s.service, s.by])) };
}

/**
 * The inventory as checks see it once the organization's policies are applied: who is an administrator, who can escalate
 * and who is limited, judged again with the service control policies, and `orgLimits` for the resource control policies.
 * Unchanged when they're unknown, or when the identities' powers weren't kept (fixtures that give the conclusions directly).
 */
export function withOrgLimits(inv: AwsInventory, related: Partial<Related>): AwsInventory {
  const limits = orgLimitsFor(inv, related);
  if (!limits) return inv;
  if (!inv.iamPowers || !inv.roles) return { ...inv, orgLimits: limits };
  const j = judgeAll(inv.iamPowers, inv.roles, limits.scp);
  return {
    ...inv,
    orgLimits: limits,
    admins: inv.admins ? j.admins : inv.admins,
    roles: j.roles,
    escalations: inv.escalations ? j.escalations : inv.escalations,
    limited: inv.limited ? j.limited : inv.limited,
  };
}

/** An action that is only dangerous with iam:PassRole, for the evidence. */
export const runsCode = (action: string) => WITH_PASS_ROLE.includes(action);
