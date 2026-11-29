// Reads one Google Workspace organization into a WorkspaceInventory, through the
// Admin SDK (directory and reports) and the Cloud Identity Policy API. Every read is
// a GET, made with the token for that source's read-only scope. Users are reduced to
// the facts the checks read, groups' members to how many are outside the
// organization, and the OAuth token log to which apps were given which risky scopes.

import { WorkspaceError, accountIdOf, type Json, type WorkspaceClient } from "./client.ts";
import type { ProgressEvent } from "../../core/types.ts";
import { ROOT, type WorkspaceApp, type WorkspaceGroup, type WorkspaceInventory, type WorkspaceSetting, type WorkspaceUser } from "./types.ts";

const D = "https://admin.googleapis.com/admin/directory/v1";
/** Groups whose members are read; the rest keep their member count and are marked partial. */
export const MAX_GROUPS = 500;
const TOKEN_DAYS = 30;

/** Scopes that let an app read or change mail, files, calendars, contacts, the directory or Google Cloud. drive.file (only files the app made or was given) isn't one. */
export const RISKY_SCOPE =
  /^https:\/\/mail\.google\.com\/?$|\/auth\/(gmail\.(readonly|modify|metadata|insert|compose|send|settings\.[a-z]+)|drive(\.readonly)?$|drive\.metadata(\.readonly)?$|admin\.|cloud-platform|calendar(\.readonly|\.events)?$|contacts(\.readonly)?$|directory\.readonly|apps\.groups|script\.(projects|deployments))/;

const time = (s: unknown): number | null => {
  const t = Date.parse(String(s ?? ""));
  // Google says 1970-01-01 for "never".
  return Number.isFinite(t) && t > 86_400_000 ? t : null;
};

/** The customer the administrator belongs to, with its primary domain and name. Works with the customer scope, or the users scope alone. */
export async function customerOf(c: WorkspaceClient): Promise<{ id: string; domain: string; name: string }> {
  try {
    const cu = await c.get("customer", `${D}/customers/my_customer`);
    c.note("customer", true);
    return {
      id: String(cu.id),
      domain: String(cu.customerDomain ?? "").toLowerCase(),
      name: String(cu.postalAddress?.organizationName || cu.customerDomain || cu.id),
    };
  } catch (e) {
    c.note("customer", false, e);
    const u = await c.get("users", `${D}/users/${encodeURIComponent(c.subject)}?projection=basic&fields=customerId,primaryEmail`);
    const domain = String(u.primaryEmail ?? c.subject)
      .split("@")[1]
      .toLowerCase();
    if (!u.customerId) throw new WorkspaceError(404, "Google didn't say which Workspace organization the administrator belongs to.");
    return { id: String(u.customerId), domain, name: domain };
  }
}

export async function collectWorkspace(c: WorkspaceClient, onProgress: (p: ProgressEvent) => void = () => {}): Promise<WorkspaceInventory> {
  onProgress({ phase: "Reading the organization" });
  const customer = await customerOf(c);
  const inv: WorkspaceInventory = {
    accountId: accountIdOf(customer.id),
    customerId: customer.id,
    domain: customer.domain,
    name: customer.name,
    now: Date.now(),
    subject: c.subject,
    unreadable: [],
    domains: null,
    orgUnits: null,
    users: null,
    roles: null,
    assignments: null,
    groups: null,
    settings: null,
    apps: null,
  };

  const [domains, ous, users, roles, assignments, groups] = await Promise.all([
    c.read<Json>("domains", `${D}/customer/my_customer/domains`),
    c.list<Json>("orgUnits", `${D}/customer/my_customer/orgunits?type=all`, "organizationUnits"),
    c.list<Json>(
      "users",
      `${D}/users?customer=my_customer&maxResults=500&projection=basic&viewType=admin_view&fields=nextPageToken,users(id,primaryEmail,name/fullName,orgUnitPath,isAdmin,isDelegatedAdmin,isEnrolledIn2Sv,isEnforcedIn2Sv,lastLoginTime,creationTime,suspended,archived)`,
      "users",
    ),
    c.list<Json>("roles", `${D}/customer/my_customer/roles?maxResults=100`, "items"),
    c.list<Json>("roles", `${D}/customer/my_customer/roleassignments?maxResults=200`, "items"),
    c.list<Json>("groups", `${D}/groups?customer=my_customer&maxResults=200`, "groups"),
  ]);

  if (domains) {
    const names = [
      ...(domains.domains ?? [])
        .filter((d: Json) => d.verified !== false)
        .flatMap((d: Json) => [d.domainName, ...(d.domainAliases ?? []).map((a: Json) => a.domainAliasName)]),
    ];
    inv.domains = [...new Set([customer.domain, ...names].filter(Boolean).map((d) => String(d).toLowerCase()))].sort();
  }
  // Organizational units by ID, and the root's ID (a child's parent at "/"), which the Policy API names settings by.
  const ouPath = new Map<string, string>();
  let rootId: string | null = null;
  if (ous) {
    for (const o of ous) {
      ouPath.set(String(o.orgUnitId ?? "").replace(/^id:/, ""), String(o.orgUnitPath ?? ""));
      if (o.parentOrgUnitPath === "/" && o.parentOrgUnitId) rootId = String(o.parentOrgUnitId).replace(/^id:/, "");
    }
    inv.orgUnits = [ROOT, ...[...ouPath.values()].sort()];
  }
  if (users) {
    inv.users = users.map(
      (u): WorkspaceUser => ({
        id: String(u.id ?? ""),
        email: String(u.primaryEmail ?? "").toLowerCase(),
        name: String(u.name?.fullName ?? ""),
        ou: String(u.orgUnitPath || ROOT),
        admin: u.isAdmin ? "super" : u.isDelegatedAdmin ? "delegated" : null,
        twoSv: !!u.isEnrolledIn2Sv,
        enforced: !!u.isEnforcedIn2Sv,
        lastLogin: time(u.lastLoginTime),
        created: time(u.creationTime),
        suspended: !!u.suspended,
        archived: !!u.archived,
      }),
    );
  }
  if (roles && assignments) {
    inv.roles = roles.map((r) => ({
      id: String(r.roleId),
      name: String(r.roleName ?? ""),
      superAdmin: !!r.isSuperAdminRole,
      system: !!r.isSystemRole,
      privileges: (r.rolePrivileges ?? []).length,
    }));
    inv.assignments = assignments.map((a) => ({
      roleId: String(a.roleId),
      assignee: String(a.assignedTo ?? ""),
      type: String(a.assigneeType ?? "user"),
      scope: String(a.scopeType ?? "CUSTOMER"),
    }));
  }

  onProgress({ phase: "Reading groups" });
  if (groups) inv.groups = await readGroups(c, groups, new Set(inv.domains ?? [customer.domain]));

  onProgress({ phase: "Reading settings" });
  const groupEmail = new Map((groups ?? []).map((g) => [String(g.id), String(g.email ?? "").toLowerCase()]));
  inv.settings = await readSettings(c, (orgUnit, group) => {
    if (group) return groupEmail.get(group.replace(/^groups\//, "")) ?? group;
    const id = orgUnit?.replace(/^orgUnits\//, "") ?? "";
    // Without sub-units every policy is the organization's; without the root's ID, a known unit's is still its own.
    if (!orgUnit || id === rootId || !ouPath.size) return ROOT;
    return ouPath.get(id) ?? (rootId ? `organizational unit ${id}` : ROOT);
  });

  onProgress({ phase: "Reading third-party app access" });
  inv.apps = await readApps(c, inv.now);

  inv.unreadable = [...c.coverage.values()].filter((x) => !x.ok).map((x) => x.key);
  return inv;
}

/** Each group's member count and how many members are outside the organization's domains. */
async function readGroups(c: WorkspaceClient, groups: Json[], domains: Set<string>): Promise<WorkspaceGroup[]> {
  // The largest groups are the ones most likely granted access somewhere; read those first.
  const sorted = [...groups].sort((a, b) => Number(b.directMembersCount ?? 0) - Number(a.directMembersCount ?? 0));
  return Promise.all(
    sorted.map(async (g, n): Promise<WorkspaceGroup> => {
      const base = { id: String(g.id), email: String(g.email ?? "").toLowerCase(), name: String(g.name ?? ""), members: Number(g.directMembersCount ?? 0) };
      if (n >= MAX_GROUPS || !base.members) return { ...base, outsiders: 0, outsideDomains: [], partial: n >= MAX_GROUPS };
      try {
        const members = await c.pages(
          "groups",
          `${D}/groups/${encodeURIComponent(base.id)}/members?maxResults=200&fields=nextPageToken,members(email,type,status)`,
          "members",
          5000,
        );
        const outside = members.filter((m) => m.type !== "CUSTOMER" && m.email && !domains.has(String(m.email).split("@")[1]?.toLowerCase()));
        return {
          ...base,
          members: members.length,
          outsiders: outside.length,
          outsideDomains: [...new Set(outside.map((m) => String(m.email).split("@")[1].toLowerCase()))].sort(),
          partial: false,
        };
      } catch {
        return { ...base, outsiders: 0, outsideDomains: [], partial: true };
      }
    }),
  );
}

/** Every policy of the Cloud Identity Policy API, with what it applies to. */
async function readSettings(c: WorkspaceClient, targetOf: (orgUnit: string | null, group: string | null) => string): Promise<WorkspaceSetting[] | null> {
  const list = await c.list<Json>("policies", "https://cloudidentity.googleapis.com/v1/policies?pageSize=100", "policies");
  return (
    list?.map((p) => {
      const q = p.policyQuery ?? {};
      const group = q.group ? String(q.group) : null;
      return {
        type: String(p.setting?.type ?? "").replace(/^settings\//, ""),
        value: (p.setting?.value ?? {}) as Record<string, unknown>,
        target: targetOf(q.orgUnit ? String(q.orgUnit) : null, group),
        group: !!group,
        sortOrder: Number(q.sortOrder ?? 0) || 0,
        origin: String(p.type ?? "ADMIN"),
      };
    }) ?? null
  );
}

/** Third-party apps people authorized in the last 30 days that asked for risky scopes, from the OAuth token audit log. */
async function readApps(c: WorkspaceClient, now: number): Promise<WorkspaceApp[] | null> {
  const start = new Date(now - TOKEN_DAYS * 86_400_000).toISOString();
  const items = await c.list<Json>(
    "tokens",
    `https://admin.googleapis.com/admin/reports/v1/activity/users/all/applications/token?eventName=authorize&maxResults=1000&startTime=${start}`,
    "items",
    20_000,
  );
  if (!items) return null;
  const apps = new Map<string, { name: string; scopes: Set<string>; users: Set<string> }>();
  for (const item of items)
    for (const ev of item.events ?? []) {
      const params = new Map<string, Json>((ev.parameters ?? []).map((p: Json) => [String(p.name), p]));
      const clientId = String(params.get("client_id")?.value ?? "");
      if (!clientId) continue;
      const scopes: string[] = (params.get("scope")?.multiValue ?? []).map(String);
      const a = apps.get(clientId) ?? { name: String(params.get("app_name")?.value ?? clientId), scopes: new Set(), users: new Set() };
      for (const s of scopes) if (RISKY_SCOPE.test(s)) a.scopes.add(s);
      a.users.add(String(item.actor?.email ?? item.actor?.profileId ?? ""));
      apps.set(clientId, a);
    }
  return [...apps]
    .map(([clientId, a]) => ({ name: a.name, clientId, riskyScopes: [...a.scopes].sort(), users: a.users.size }))
    .sort((x, y) => y.users - x.users || x.name.localeCompare(y.name));
}
