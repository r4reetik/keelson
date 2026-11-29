// Every Google Workspace data source a scan reads. Each has a coverage label, the
// OAuth scope domain-wide delegation must grant for it (from
// src/shared/googleworkspace.ts, which is also the list Keelson asks people to
// paste) and an optional probe for the Add accounts flow.

import { WORKSPACE_SCOPES, type WorkspaceScopeSource } from "../../shared/googleworkspace.ts";
import type { WorkspaceClient } from "./client.ts";

export interface WorkspaceSource {
  label: string;
  /** The scope that reads it, as the Admin console lists it. */
  permission: string;
  probe?: (c: WorkspaceClient) => Promise<unknown>;
}

const D = "https://admin.googleapis.com/admin/directory/v1";

const LABELS: Record<WorkspaceScopeSource, { label: string; probe?: WorkspaceSource["probe"] }> = {
  customer: { label: "The organization and its primary domain", probe: (c) => c.get("customer", `${D}/customers/my_customer`) },
  domains: { label: "Verified domains and aliases", probe: (c) => c.get("domains", `${D}/customer/my_customer/domains`) },
  orgUnits: { label: "Organizational units", probe: (c) => c.get("orgUnits", `${D}/customer/my_customer/orgunits?type=all`) },
  users: {
    label: "Users: administrators, 2-Step Verification, last sign-in and suspension",
    probe: (c) => c.get("users", `${D}/users?customer=my_customer&maxResults=1`),
  },
  roles: { label: "Admin roles and who holds them", probe: (c) => c.get("roles", `${D}/customer/my_customer/roles?maxResults=1`) },
  groups: {
    label: "Groups and how many of their members are outside the organization",
    probe: (c) => c.get("groups", `${D}/groups?customer=my_customer&maxResults=1`),
  },
  policies: {
    label: "Security, Gmail, Drive, Calendar, Chat, Groups and Marketplace settings (Cloud Identity Policy API)",
    probe: (c) => c.get("policies", "https://cloudidentity.googleapis.com/v1/policies?pageSize=1"),
  },
  tokens: {
    label: "Third-party apps people gave access to their data in the last 30 days (OAuth token audit log)",
    probe: (c) => c.get("tokens", "https://admin.googleapis.com/admin/reports/v1/activity/users/all/applications/token?maxResults=1"),
  },
};

export type WorkspaceSourceKey = WorkspaceScopeSource;
export const WORKSPACE_SOURCES = Object.fromEntries(
  Object.entries(LABELS).map(([k, v]) => [k, { ...v, permission: `${WORKSPACE_SCOPES[k as WorkspaceSourceKey]} (domain-wide delegation)` }]),
) as Record<WorkspaceSourceKey, WorkspaceSource>;
export const WORKSPACE_SOURCE_KEYS = Object.keys(LABELS) as WorkspaceSourceKey[];
