// The AWS organization an account belongs to, and the service control and resource
// control policies that apply to each of its accounts. Every account can say which
// organization it is in and which account manages it (DescribeOrganization); only the
// management account, or a delegated administrator, can read the policies and where
// they are attached. That account reduces each policy to the escalation actions it
// takes away and the services it closes to anyone outside the organization, works
// out what reaches each member account through the root and its organizational units,
// and publishes that (awsOrgPolicies), so a member account's scan in the same entity
// judges its identities and resource policies with them (./limits.ts). No document is
// kept, and the management account itself is left out: neither kind of policy applies
// to it.

import { AwsError, type AwsClient, type Json } from "./client.ts";
import { HOME_REGION } from "./sources.ts";
import { LIMITED, orgOnly, reduceLimit, statementsOf } from "./policy.ts";
import { RCP_SERVICES } from "./limits.ts";
import type { AwsOrganization } from "./types.ts";
import type { AwsOrgPolicyLink } from "../../shared/api.ts";
import type { AccountCache } from "../../store/cache.ts";

const MAX_PAGES = 50;
/** How long a member account's refusal to list the organization is remembered before it is asked again. */
const ASK_AGAIN_MS = 7 * 24 * 60 * 60 * 1000;
/** Accounts and organizational units read below the root: an organization larger than this is read in part, which only leaves limits out. */
const MAX_NODES = 2000;

type PolicyType = "SERVICE_CONTROL_POLICY" | "RESOURCE_CONTROL_POLICY";
interface Reduced {
  name: string;
  /** SCP: the escalation actions it allows and denies. */
  allow: string[];
  deny: string[];
  /** RCP: the services it closes to anyone outside the organization. */
  closes: string[];
}

const call = (c: AwsClient, action: string, params: Json = {}) => c.rpc("organizations", HOME_REGION, action, params);

/** Every item of a paged Organizations list. */
async function all(c: AwsClient, action: string, key: string, params: Json = {}): Promise<Json[]> {
  const out: Json[] = [];
  let next: string | undefined;
  for (let page = 0; page < MAX_PAGES; page++) {
    const r = await call(c, action, { ...params, ...(next ? { NextToken: next } : {}) });
    out.push(...(r?.[key] ?? []));
    next = r?.NextToken;
    if (!next) break;
  }
  return out;
}

const and = (xs: string[]) => (xs.length <= 1 ? (xs[0] ?? "") : `${xs.slice(0, -1).join(", ")} and ${xs[xs.length - 1]}`);

/**
 * The organization this account is in, or null when it is in none. Its policies are read when this account may read
 * them (the management account, or a delegated administrator); a member account that may not has `policies: null`,
 * which is not a gap: the management account's scan publishes them. Any other failure is thrown (a coverage gap).
 *
 * Only the management account is sure to be able to; another account tries in case it is a delegated administrator,
 * and a refusal is remembered (by organization) for a week, so a member account doesn't leave a denied ListRoots in its
 * CloudTrail every day.
 */
export async function readOrganization(c: AwsClient, accountId: string, cache?: AccountCache, now = Date.now()): Promise<AwsOrganization | null> {
  let org: Json;
  try {
    org = (await call(c, "DescribeOrganization"))?.Organization;
  } catch (e) {
    if (e instanceof AwsError && /AWSOrganizationsNotInUseException/.test(e.code)) return null;
    throw e;
  }
  if (!org?.Id) return null;
  const managementAccount = String(org.MasterAccountId ?? "");
  const member = accountId !== managementAccount;
  const refusedKey = `orgrefused:${org.Id}`;
  const refusedAt = member ? cache?.get<number>(refusedKey) : null;
  if (refusedAt != null && now - refusedAt < ASK_AGAIN_MS) return { id: org.Id, managementAccount, policies: null };
  let roots: Json[];
  try {
    roots = await all(c, "ListRoots", "Roots");
  } catch (e) {
    // Only the management account and delegated administrators may list the organization; a member account learns its
    // limits from the management account's scan.
    if (member && e instanceof AwsError && e.denied) {
      cache?.put(refusedKey, now);
      return { id: org.Id, managementAccount, policies: null };
    }
    throw e;
  }
  if (member) cache?.delete(refusedKey);
  return { id: org.Id, managementAccount, policies: await readPolicies(c, roots, managementAccount) };
}

async function readPolicies(c: AwsClient, roots: Json[], managementAccount: string): Promise<AwsOrgPolicyLink[]> {
  const enabled = (type: PolicyType) => roots.some((r: Json) => (r.PolicyTypes ?? []).some((p: Json) => p.Type === type && p.Status === "ENABLED"));
  /** Policy ID → what it amounts to, and target ID → the policies attached there, of each type. */
  const attached = new Map<string, Reduced[]>();
  const rcpAttached = new Map<string, Reduced[]>();
  for (const type of ["SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY"] as const) {
    if (!enabled(type)) continue;
    for (const p of await all(c, "ListPolicies", "Policies", { Filter: type })) {
      const content = (await call(c, "DescribePolicy", { PolicyId: p.Id }))?.Policy?.Content as string | undefined;
      const st = statementsOf(content);
      const limit = reduceLimit(st);
      const reduced: Reduced = { name: String(p.Name ?? p.Id), allow: limit.allow, deny: limit.deny, closes: [] };
      if (type === "RESOURCE_CONTROL_POLICY") {
        const actions = Object.values(RCP_SERVICES);
        const closed = new Set(orgOnly(st, actions));
        reduced.closes = Object.keys(RCP_SERVICES).filter((s) => closed.has(RCP_SERVICES[s]));
      }
      const into = type === "SERVICE_CONTROL_POLICY" ? attached : rcpAttached;
      for (const t of await all(c, "ListTargetsForPolicy", "Targets", { PolicyId: p.Id })) into.set(t.TargetId, [...(into.get(t.TargetId) ?? []), reduced]);
    }
  }

  // The tree, from each root down: every account with the chain of nodes above it (root first).
  const chains = new Map<string, string[]>();
  let nodes = 0;
  const walk = async (parent: string, above: string[]): Promise<void> => {
    if (nodes > MAX_NODES) return;
    const chain = [...above, parent];
    for (const a of await all(c, "ListAccountsForParent", "Accounts", { ParentId: parent })) {
      nodes++;
      if ((a.State ?? a.Status) === "ACTIVE" && a.Id !== managementAccount) chains.set(a.Id, chain);
    }
    for (const ou of await all(c, "ListOrganizationalUnitsForParent", "OrganizationalUnits", { ParentId: parent })) {
      nodes++;
      await walk(ou.Id, chain);
    }
  };
  for (const r of roots) await walk(r.Id, []);

  const out: AwsOrgPolicyLink[] = [];
  for (const [account, chain] of chains) {
    const levels = [...chain, account];
    const scp: AwsOrgPolicyLink["scp"] = [];
    if (enabled("SERVICE_CONTROL_POLICY"))
      for (const action of LIMITED) {
        // An action passes a level when a policy attached there allows it and none denies it; each level must pass.
        for (const level of levels) {
          const here = attached.get(level) ?? [];
          const denier = here.find((p) => p.deny.includes(action));
          if (denier) {
            scp.push({ action, by: denier.name });
            break;
          }
          if (!here.some((p) => p.allow.includes(action))) {
            // A level with no policy at all can't be read as a refusal: AWS requires one at every level.
            if (here.length) scp.push({ action, by: and(here.map((p) => p.name)) });
            break;
          }
        }
      }
    const rcp: AwsOrgPolicyLink["rcp"] = [];
    for (const service of Object.keys(RCP_SERVICES)) {
      const by = levels.flatMap((l) => rcpAttached.get(l) ?? []).find((p) => p.closes.includes(service));
      if (by) rcp.push({ service, by: by.name });
    }
    if (scp.length || rcp.length) out.push({ account, scp, rcp });
  }
  return out.sort((a, b) => a.account.localeCompare(b.account));
}
