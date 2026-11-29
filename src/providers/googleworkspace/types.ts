// What a Google Workspace scan collects about one organization. Users keep their
// email, name, organizational unit and the facts the checks read (administrator,
// 2-Step Verification, last sign-in); a group keeps how many members are outside the
// organization's domains, never who. Settings are kept as the Cloud Identity Policy
// API gives them: one value per setting for the whole organization, and the
// organizational units and groups that set it differently. A field that is null
// couldn't be read (its source is in `unreadable`).

import type { WorkspaceSourceKey } from "./sources.ts";

/** A finding's zone for what applies to the whole organization: the root organizational unit. */
export const ROOT = "/";

export interface WorkspaceUser {
  id: string;
  email: string;
  name: string;
  /** Organizational unit path ("/", "/Sales"). */
  ou: string;
  admin: "super" | "delegated" | null;
  twoSv: boolean;
  /** Workspace requires 2-Step Verification of them. */
  enforced: boolean;
  lastLogin: number | null;
  created: number | null;
  suspended: boolean;
  archived: boolean;
}

export interface WorkspaceRole {
  id: string;
  name: string;
  superAdmin: boolean;
  system: boolean;
  /** How many privileges it grants. */
  privileges: number;
}

export interface WorkspaceGroup {
  id: string;
  email: string;
  name: string;
  members: number;
  /** Members whose accounts are outside the organization's domains: how many, and their domains. */
  outsiders: number;
  outsideDomains: string[];
  /** Members couldn't all be read (too many groups, or the read failed): `outsiders` is a floor. */
  partial: boolean;
}

/** A setting as one policy sets it: for the whole organization, an organizational unit or a group. */
export interface WorkspaceSetting {
  /** The setting's type without "settings/": "security.password", "gmail.auto_forwarding". */
  type: string;
  value: Record<string, unknown>;
  /** "/" for the whole organization, an organizational unit's path, or a group's email. */
  target: string;
  /** Whether the target is a group (which overrides organizational units). */
  group: boolean;
  /** Higher wins among policies for the same target (the Policy API's reducer). */
  sortOrder: number;
  /** ADMIN for what an administrator saved, SYSTEM for Google's default. */
  origin: string;
}

/** A third-party app people authorized, from the OAuth token audit log. */
export interface WorkspaceApp {
  name: string;
  clientId: string;
  /** The scopes it asked for that reach mail, files, calendars, contacts or the directory. */
  riskyScopes: string[];
  /** How many people authorized it in the window read. */
  users: number;
}

export interface WorkspaceInventory {
  accountId: string;
  customerId: string;
  /** The primary domain. */
  domain: string;
  name: string;
  now: number;
  /** The administrator Keelson acts as. */
  subject: string;
  unreadable: WorkspaceSourceKey[];
  domains: string[] | null;
  orgUnits: string[] | null;
  users: WorkspaceUser[] | null;
  roles: WorkspaceRole[] | null;
  /** User IDs and group IDs that hold each admin role. */
  assignments: { roleId: string; assignee: string; type: string; scope: string }[] | null;
  groups: WorkspaceGroup[] | null;
  settings: WorkspaceSetting[] | null;
  apps: WorkspaceApp[] | null;
}
