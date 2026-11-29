// What a Google Workspace scan shares and shows: its domains, customer ID, users and
// groups for other platforms' checks (Google Cloud administrators without 2-Step
// Verification, groups with outsiders that hold cloud roles), and one row per user,
// group and domain on the Resources page, where an organizational unit stands in
// for a region.

import { countBySeverity } from "../../shared/severity.ts";
import type { ProviderLinks, ResourceRow, ResourcesView } from "../../shared/api.ts";
import type { Result } from "../../core/types.ts";
import { dash } from "./checks/define.ts";
import { ROOT, type WorkspaceInventory } from "./types.ts";

export function workspaceLinks(inv: WorkspaceInventory): ProviderLinks {
  return {
    workspaceCustomers: [inv.customerId],
    ...(inv.domains ? { workspaceDomains: inv.domains } : {}),
    ...(inv.users
      ? {
          workspaceUsers: inv.users.map((u) => ({
            email: u.email,
            admin: u.admin,
            twoSv: u.twoSv,
            enforced: u.enforced,
            suspended: u.suspended || u.archived,
            lastLogin: u.lastLogin ? new Date(u.lastLogin).toISOString() : null,
          })),
        }
      : {}),
    // A group whose members weren't all read can't say how many are outsiders: leaving the list out keeps checks from passing it.
    ...(inv.groups && !inv.groups.some((g) => g.partial)
      ? { workspaceGroups: inv.groups.map((g) => ({ email: g.email, outsiders: g.outsiders, members: g.members })) }
      : {}),
  };
}

/** The organization's domains: its people's addresses, so they are the entity's internal email domains. */
export const ownedDomains = (inv: WorkspaceInventory): string[] => inv.domains ?? [inv.domain];

export function resourceView(inv: WorkspaceInventory, failures: Result[]): ResourcesView {
  const rows: ResourceRow[] = [];
  const counts = (zone: string, resource: string) => countBySeverity(failures.filter((f) => f.zone === zone && f.resource === resource));
  for (const u of inv.users ?? [])
    rows.push({
      kind: u.admin === "super" ? "Super administrator" : u.admin ? "Administrator" : "User",
      group: "Identity",
      id: u.email,
      name: u.name ? `${u.name} (${u.email})` : u.email,
      region: u.ou,
      exposure: null,
      facts: [
        u.suspended ? "Suspended" : u.archived ? "Archived" : null,
        u.twoSv ? "2-Step Verification" : "No 2-Step Verification",
        u.enforced ? "Enforced" : null,
        u.lastLogin ? `Last sign-in ${new Date(u.lastLogin).toISOString().slice(0, 10)}` : "Never signed in",
      ].filter((x): x is string => !!x),
      link: dash.user(u.id),
      findings: counts(u.ou, u.email),
    });
  for (const g of inv.groups ?? [])
    rows.push({
      kind: "Group",
      group: "Identity",
      id: g.email,
      name: g.name ? `${g.name} (${g.email})` : g.email,
      region: ROOT,
      exposure: g.outsiders ? `${g.outsiders} members outside the organization` : null,
      facts: [`${g.members} members`, ...(g.outsideDomains.length ? [`Outside: ${g.outsideDomains.slice(0, 3).join(", ")}`] : [])],
      link: dash.groups,
      findings: counts(ROOT, g.email),
    });
  for (const domain of inv.domains ?? [])
    rows.push({
      kind: "Domain",
      group: "Edge",
      id: domain,
      name: domain,
      region: ROOT,
      exposure: null,
      facts: domain === inv.domain ? ["Primary domain"] : [],
      link: dash.users,
      findings: counts(ROOT, domain),
    });

  const byOu = new Map<string, number>();
  for (const r of rows) byOu.set(r.region, (byOu.get(r.region) ?? 0) + 1);
  return {
    rows,
    regions: [...byOu].map(([name, resources]) => ({ name, label: null, resources })).sort((a, b) => a.name.localeCompare(b.name)),
    emptyRegions: 0,
    skippedRegions: [],
    place: "organizational unit",
  };
}
