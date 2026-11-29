// What Keelson asks of a Google Workspace organization: the OAuth scopes a super
// administrator grants its service account under domain-wide delegation, by the
// data source each one reads. Every scope here is read-only. The Add accounts flow
// shows them comma-separated, ready to paste into the Admin console
// (workspaceScopes); src/providers/googleworkspace/sources.ts names each source's
// scope from the same list.
//
// Keelson asks Google for one token per scope, so a scope the Admin console didn't
// grant leaves only its sources unread (a coverage gap) instead of failing the
// whole scan. Never add a scope that can change anything or read mail and files
// (admin.directory.user, gmail.*, drive, admin.directory.user.security, which
// can delete users' OAuth tokens, or apps.groups.settings, which can change groups).

const AUTH = "https://www.googleapis.com/auth/";

export const WORKSPACE_SCOPES = {
  customer: `${AUTH}admin.directory.customer.readonly`,
  domains: `${AUTH}admin.directory.domain.readonly`,
  orgUnits: `${AUTH}admin.directory.orgunit.readonly`,
  users: `${AUTH}admin.directory.user.readonly`,
  roles: `${AUTH}admin.directory.rolemanagement.readonly`,
  groups: `${AUTH}admin.directory.group.readonly`,
  policies: `${AUTH}cloud-identity.policies.readonly`,
  tokens: `${AUTH}admin.reports.audit.readonly`,
} as const;

export type WorkspaceScopeSource = keyof typeof WORKSPACE_SCOPES;

/** The scopes to paste into the Admin console, in one line. */
export const workspaceScopes = (): string => [...new Set(Object.values(WORKSPACE_SCOPES))].join(",");

/** The APIs the service account's project must have enabled. */
export const WORKSPACE_APIS = ["admin.googleapis.com", "cloudidentity.googleapis.com"] as const;
