// A fictional Google Workspace organization for tests and the mock dev server: a
// super administrator without 2-Step Verification, an organizational unit where
// enforcement is turned off, automatic forwarding allowed, Drive files shareable
// with anyone, a group with outside members, a third-party app with full Gmail
// access, and the rest set the way a careful administrator would. It answers only
// GET, checks the token Google's mocked endpoint (./google.ts) issued for the
// scope each API needs, and acts only for the administrator delegation names.

import { installMockGoogleAuth, mockServiceAccount, readToken } from "./google.ts";
import { WORKSPACE_SCOPES } from "../../src/shared/googleworkspace.ts";
import { MOCK_GCP_DOMAIN } from "./gcp.ts";
import { mockNow } from "./clock.ts";

export const MOCK_WORKSPACE_CUSTOMER = "C0mock123";
export const MOCK_WORKSPACE_ACCOUNT = `gws_${MOCK_WORKSPACE_CUSTOMER}`;
const DOMAIN = MOCK_GCP_DOMAIN;
export const MOCK_WORKSPACE_ADMIN = `ana@${DOMAIN}`;
const { json: KEY_JSON } = mockServiceAccount(
  "workspace-reader@mock-admin-tools.iam.gserviceaccount.com",
  "mock-admin-tools",
  "mockworkspacekey01",
  "100000000000000000002",
);
/** The credential as the vault stores it: the administrator's email, then the service account's JSON key. */
export const MOCK_WORKSPACE_TOKEN = `${MOCK_WORKSPACE_ADMIN}:${KEY_JSON}`;

export interface MockWorkspaceOptions {
  onRequest?: (url: URL, init?: RequestInit) => void;
  /** Scopes domain-wide delegation didn't grant. */
  notGranted?: string[];
}

const DAY = 86_400_000;
const ago = (days: number) => new Date(mockNow() - days * DAY).toISOString();
const ROOT_OU = "03mockroot";

const USERS = [
  {
    id: "1",
    primaryEmail: MOCK_WORKSPACE_ADMIN,
    name: { fullName: "Ana Admin" },
    orgUnitPath: "/IT",
    isAdmin: true,
    isEnrolledIn2Sv: false,
    isEnforcedIn2Sv: false,
    lastLoginTime: ago(1),
    creationTime: ago(900),
  },
  {
    id: "2",
    primaryEmail: `sam@${DOMAIN}`,
    name: { fullName: "Sam Ops" },
    orgUnitPath: "/IT",
    isAdmin: true,
    isEnrolledIn2Sv: true,
    isEnforcedIn2Sv: true,
    lastLoginTime: ago(2),
    creationTime: ago(800),
  },
  {
    id: "3",
    primaryEmail: `lee@${DOMAIN}`,
    name: { fullName: "Lee Helpdesk" },
    orgUnitPath: "/IT",
    isDelegatedAdmin: true,
    isEnrolledIn2Sv: true,
    isEnforcedIn2Sv: true,
    lastLoginTime: ago(140),
    creationTime: ago(700),
  },
  {
    id: "4",
    primaryEmail: `kim@${DOMAIN}`,
    name: { fullName: "Kim Sales" },
    orgUnitPath: "/Sales",
    isEnrolledIn2Sv: false,
    isEnforcedIn2Sv: false,
    lastLoginTime: ago(3),
    creationTime: ago(400),
  },
  {
    id: "5",
    primaryEmail: `jo@${DOMAIN}`,
    name: { fullName: "Jo Sales" },
    orgUnitPath: "/Sales",
    isEnrolledIn2Sv: true,
    isEnforcedIn2Sv: false,
    lastLoginTime: ago(4),
    creationTime: ago(300),
  },
  {
    id: "6",
    primaryEmail: `former@${DOMAIN}`,
    name: { fullName: "Former Employee" },
    orgUnitPath: "/",
    isEnrolledIn2Sv: true,
    isEnforcedIn2Sv: true,
    lastLoginTime: ago(260),
    creationTime: ago(1200),
  },
  {
    id: "7",
    primaryEmail: `gone@${DOMAIN}`,
    name: { fullName: "Suspended" },
    orgUnitPath: "/",
    suspended: true,
    isEnrolledIn2Sv: false,
    lastLoginTime: ago(400),
    creationTime: ago(1300),
  },
];

const policy = (type: string, value: unknown, orgUnit = ROOT_OU, extra: Record<string, unknown> = {}) => ({
  name: `policies/${type}-${orgUnit}`,
  customer: `customers/${MOCK_WORKSPACE_CUSTOMER}`,
  policyQuery: { orgUnit: `orgUnits/${orgUnit}`, sortOrder: 1, ...extra },
  setting: { type: `settings/${type}`, value },
  type: "ADMIN",
});

const POLICIES = [
  policy("security.two_step_verification_enforcement", { enforcedFrom: "2025-03-01T00:00:00Z" }),
  // Sales was given an exception "for now".
  policy("security.two_step_verification_enforcement", {}, "03mocksales"),
  policy("security.two_step_verification_enrollment", { allowEnrollment: true }),
  policy("security.two_step_verification_enforcement_factor", { allowedSignInFactorSet: "ALL" }),
  policy("security.password", { minimumLength: 8, allowedStrength: "STRONG", allowReuse: false, enforceRequirementsAtLogin: false }),
  policy("security.less_secure_apps", { allowLessSecureApps: false }),
  policy("security.super_admin_account_recovery", { enableAccountRecovery: true }),
  policy("security.session_controls", { webSessionDuration: "1209600s" }),
  policy("security.advanced_protection_program", { enableAdvancedProtectionSelfEnrollment: true, securityCodeOption: "CODES_NOT_ALLOWED" }),
  policy("api_controls.google_services", { services: [] }),
  policy("api_controls.internal_apps", { trustInternalApps: false }),
  policy("groups_for_business.groups_sharing", {
    collaborationCapability: "DOMAIN_USERS_ONLY",
    ownersCanAllowExternalMembers: true,
    createGroupsAccessLevel: "USERS_IN_DOMAIN",
    viewTopicsDefaultAccessLevel: "GROUP_MEMBERS",
    ownersCanAllowIncomingMailFromPublic: false,
  }),
  policy("gmail.auto_forwarding", { enableAutoForwarding: true }),
  policy("gmail.per_user_outbound_gateway", { allowUsersToUseExternalSmtpServers: false }),
  policy("gmail.spoofing_and_authentication", {
    detectDomainNameSpoofing: true,
    domainNameSpoofingConsequence: "SPAM_FOLDER",
    detectEmployeeNameSpoofing: true,
    employeeNameSpoofingConsequence: "NO_ACTION",
    detectDomainSpoofingFromUnauthenticatedSenders: true,
    domainSpoofingConsequence: "QUARANTINE",
    detectUnauthenticatedEmails: true,
    unauthenticatedEmailConsequence: "WARNING",
    detectGroupsSpoofing: true,
    groupsSpoofingConsequence: "SPAM_FOLDER",
  }),
  policy("gmail.imap_access", { enableImapAccess: true }),
  policy("gmail.pop_access", { enablePopAccess: false }),
  policy("drive_and_docs.external_sharing", {
    externalSharingMode: "ALLOWED",
    warnForExternalSharing: false,
    allowPublishingFiles: true,
    accessCheckerSuggestions: "RECIPIENTS_ONLY",
  }),
  policy("drive_and_docs.shared_drive_creation", {
    allowNonMemberAccess: false,
    allowManagersToOverrideSettings: false,
    allowedPartiesForDownloadPrintCopy: "ALL",
  }),
  policy("calendar.primary_calendar_max_allowed_external_sharing", { maxAllowedExternalSharing: "EXTERNAL_ALL_INFO_READ_ONLY" }),
  policy("calendar.external_invitations", { warnOnInvite: true }),
  policy("chat.external_chat_restriction", { allowExternalChat: true, externalChatRestriction: "NO_RESTRICTION" }),
  policy("chat.chat_apps_access", { enableApps: true, enableWebhooks: true }),
  policy("workspace_marketplace.apps_access_options", { accessLevel: "ALLOW_ALL" }),
  ...["Leaked password", "Suspicious login", "Government-backed attacks"].map((displayName) =>
    policy("rule.system_defined_alerts", { displayName, state: "ACTIVE", action: { alertCenterAction: { recipients: [{ allSuperAdmins: true }] } } }),
  ),
  policy("rule.system_defined_alerts", { displayName: "Suspicious programmatic login", state: "INACTIVE", action: { alertCenterAction: { recipients: [] } } }),
];

const ROUTES: Record<string, { scope: string; body: () => unknown }> = {
  "/admin/directory/v1/customers/my_customer": {
    scope: WORKSPACE_SCOPES.customer,
    body: () => ({ id: MOCK_WORKSPACE_CUSTOMER, customerDomain: DOMAIN, postalAddress: { organizationName: "Mock Shop" } }),
  },
  "/admin/directory/v1/customer/my_customer/domains": {
    scope: WORKSPACE_SCOPES.domains,
    body: () => ({ domains: [{ domainName: DOMAIN, verified: true, isPrimary: true, domainAliases: [{ domainAliasName: "mock-shop-mail.example" }] }] }),
  },
  "/admin/directory/v1/customer/my_customer/orgunits": {
    scope: WORKSPACE_SCOPES.orgUnits,
    body: () => ({
      organizationUnits: [
        { orgUnitId: "id:03mockit", orgUnitPath: "/IT", parentOrgUnitId: `id:${ROOT_OU}`, parentOrgUnitPath: "/" },
        { orgUnitId: "id:03mocksales", orgUnitPath: "/Sales", parentOrgUnitId: `id:${ROOT_OU}`, parentOrgUnitPath: "/" },
      ],
    }),
  },
  "/admin/directory/v1/users": { scope: WORKSPACE_SCOPES.users, body: () => ({ users: USERS }) },
  "/admin/directory/v1/customer/my_customer/roles": {
    scope: WORKSPACE_SCOPES.roles,
    body: () => ({ items: [{ roleId: "91", roleName: "_SEED_ADMIN_ROLE", isSuperAdminRole: true, isSystemRole: true, rolePrivileges: [] }] }),
  },
  "/admin/directory/v1/customer/my_customer/roleassignments": {
    scope: WORKSPACE_SCOPES.roles,
    body: () => ({ items: [{ roleId: "91", assignedTo: "1", assigneeType: "user", scopeType: "CUSTOMER" }] }),
  },
  "/admin/directory/v1/groups": {
    scope: WORKSPACE_SCOPES.groups,
    body: () => ({
      groups: [
        { id: "g1", email: `contractors@${DOMAIN}`, name: "Contractors", directMembersCount: 3 },
        { id: "g2", email: `developers@${DOMAIN}`, name: "Developers", directMembersCount: 2 },
      ],
    }),
  },
  "/admin/directory/v1/groups/g1/members": {
    scope: WORKSPACE_SCOPES.groups,
    body: () => ({
      members: [
        { email: `kim@${DOMAIN}`, type: "USER" },
        { email: "dev1@agency.example", type: "USER" },
        { email: "dev2@agency.example", type: "USER" },
      ],
    }),
  },
  "/admin/directory/v1/groups/g2/members": {
    scope: WORKSPACE_SCOPES.groups,
    body: () => ({
      members: [
        { email: `sam@${DOMAIN}`, type: "USER" },
        { email: `jo@${DOMAIN}`, type: "USER" },
      ],
    }),
  },
  "/v1/policies": { scope: WORKSPACE_SCOPES.policies, body: () => ({ policies: POLICIES }) },
  "/admin/reports/v1/activity/users/all/applications/token": {
    scope: WORKSPACE_SCOPES.tokens,
    body: () => ({
      items: [
        {
          actor: { email: `kim@${DOMAIN}` },
          events: [
            {
              name: "authorize",
              parameters: [
                { name: "app_name", value: "Mock Mail Merge" },
                { name: "client_id", value: "424242.apps.googleusercontent.com" },
                { name: "scope", multiValue: ["https://mail.google.com/", "openid"] },
              ],
            },
          ],
        },
        {
          actor: { email: `jo@${DOMAIN}` },
          events: [
            {
              name: "authorize",
              parameters: [
                { name: "app_name", value: "Mock Scheduler" },
                { name: "client_id", value: "515151.apps.googleusercontent.com" },
                { name: "scope", multiValue: ["https://www.googleapis.com/auth/calendar.events.readonly"] },
              ],
            },
          ],
        },
      ],
    }),
  },
};

export function installMockWorkspace(o: MockWorkspaceOptions = {}): () => void {
  const restoreAuth = installMockGoogleAuth({
    onRequest: o.onRequest,
    admins: USERS.filter((u) => u.isAdmin).map((u) => u.primaryEmail),
    delegated: (_sub, scope) => Object.values(WORKSPACE_SCOPES).includes(scope as never) && !o.notGranted?.includes(scope),
  });
  const real = globalThis.fetch;
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(typeof input === "string" || input instanceof URL ? input : input.url);
    if (url.hostname !== "admin.googleapis.com" && url.hostname !== "cloudidentity.googleapis.com") return real(input as string, init);
    o.onRequest?.(url, init);
    const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    if ((init?.method || "GET") !== "GET") return json({ error: { code: 405, message: "Method not allowed (mock)." } }, 405);
    const token = readToken(new Headers(init?.headers).get("authorization"));
    if (!token?.sub) return json({ error: { code: 401, message: "Login Required." } }, 401);
    const single = /^\/admin\/directory\/v1\/users\/([^/]+)$/.exec(url.pathname);
    if (single) {
      if (token.scope !== WORKSPACE_SCOPES.users) return json({ error: { code: 403, message: "Request had insufficient authentication scopes." } }, 403);
      const u = USERS.find((x) => x.primaryEmail === decodeURIComponent(single[1]));
      return u ? json({ ...u, customerId: MOCK_WORKSPACE_CUSTOMER }) : json({ error: { code: 404, message: "Resource Not Found: userKey" } }, 404);
    }
    const route = ROUTES[url.pathname];
    if (!route) return json({ error: { code: 404, message: `Not found (mock): ${url.pathname}` } }, 404);
    if (token.scope !== route.scope) return json({ error: { code: 403, message: "Request had insufficient authentication scopes." } }, 403);
    return json(route.body());
  }) as typeof fetch;
  return () => {
    globalThis.fetch = real;
    restoreAuth();
  };
}
