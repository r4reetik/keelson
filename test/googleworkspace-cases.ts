// A well-configured Google Workspace organization, and one failing case per
// Workspace check. The type is Record<WorkspaceCheckId, …>, so a new check without a
// case doesn't compile, and test/googleworkspace-checks.test.ts asserts each case
// really makes its check fail.

import type { WorkspaceCheckId } from "../src/providers/googleworkspace/checks/index.ts";
import type { WorkspaceInventory, WorkspaceSetting, WorkspaceUser } from "../src/providers/googleworkspace/types.ts";

export const NOW = Date.parse("2026-06-01T00:00:00Z");
const days = (n: number) => NOW + n * 86_400_000;

export const user = (extra: Partial<WorkspaceUser> = {}): WorkspaceUser => ({
  id: "u1",
  email: "alice@example.com",
  name: "Alice Admin",
  ou: "/Admins",
  admin: "super",
  twoSv: true,
  enforced: true,
  lastLogin: days(-1),
  created: days(-400),
  suspended: false,
  archived: false,
  ...extra,
});

export const setting = (type: string, value: Record<string, unknown>, target = "/", extra: Partial<WorkspaceSetting> = {}): WorkspaceSetting => ({
  type,
  value,
  target,
  group: false,
  sortOrder: 1,
  origin: "ADMIN",
  ...extra,
});

/** Every setting the checks read, the way a careful administrator sets them. */
export const GOOD: Record<string, Record<string, unknown>> = {
  "security.two_step_verification_enforcement": { enforcedFrom: "2025-01-01T00:00:00Z" },
  "security.two_step_verification_enrollment": { allowEnrollment: true },
  "security.two_step_verification_enforcement_factor": { allowedSignInFactorSet: "ALL" },
  "security.password": { minimumLength: 14, allowedStrength: "STRONG", allowReuse: false, enforceRequirementsAtLogin: true },
  "security.less_secure_apps": { allowLessSecureApps: false },
  "security.super_admin_account_recovery": { enableAccountRecovery: false },
  "security.session_controls": { webSessionDuration: "43200s" },
  "security.advanced_protection_program": { enableAdvancedProtectionSelfEnrollment: true, securityCodeOption: "CODES_NOT_ALLOWED" },
  "api_controls.google_services": { services: [{ serviceId: "gmail", isEnabled: false }] },
  "api_controls.internal_apps": { trustInternalApps: false },
  "groups_for_business.groups_sharing": {
    collaborationCapability: "DOMAIN_USERS_ONLY",
    ownersCanAllowExternalMembers: false,
    createGroupsAccessLevel: "ADMIN_ONLY",
    viewTopicsDefaultAccessLevel: "GROUP_MEMBERS",
    ownersCanAllowIncomingMailFromPublic: false,
  },
  "gmail.auto_forwarding": { enableAutoForwarding: false },
  "gmail.per_user_outbound_gateway": { allowUsersToUseExternalSmtpServers: false },
  "gmail.spoofing_and_authentication": {
    detectDomainNameSpoofing: true,
    domainNameSpoofingConsequence: "SPAM_FOLDER",
    detectEmployeeNameSpoofing: true,
    employeeNameSpoofingConsequence: "WARNING",
    detectDomainSpoofingFromUnauthenticatedSenders: true,
    domainSpoofingConsequence: "QUARANTINE",
    detectUnauthenticatedEmails: true,
    unauthenticatedEmailConsequence: "WARNING",
    detectGroupsSpoofing: true,
    groupsSpoofingConsequence: "SPAM_FOLDER",
  },
  "gmail.email_attachment_safety": {
    enableEncryptedAttachmentProtection: true,
    encryptedAttachmentProtectionConsequence: "SPAM_FOLDER",
    enableAttachmentWithScriptsProtection: true,
    scriptAttachmentProtectionConsequence: "QUARANTINE",
    enableAnomalousAttachmentProtection: true,
    anomalousAttachmentProtectionConsequence: "WARNING",
  },
  "gmail.links_and_external_images": { enableShortenerScanning: true, enableExternalImageScanning: true, enableAggressiveWarningsOnUntrustedLinks: true },
  "gmail.pop_access": { enablePopAccess: false },
  "gmail.imap_access": { enableImapAccess: false },
  "gmail.mail_delegation": { enableMailDelegation: false },
  "gmail.enhanced_pre_delivery_message_scanning": { enableImprovedSuspiciousContentDetection: true },
  "drive_and_docs.external_sharing": {
    externalSharingMode: "ALLOWLISTED_DOMAINS",
    warnForExternalSharing: true,
    allowPublishingFiles: false,
    accessCheckerSuggestions: "RECIPIENTS_ONLY",
    allowedPartiesForDistributingContent: "ELIGIBLE_INTERNAL_USERS",
  },
  "drive_and_docs.shared_drive_creation": {
    allowNonMemberAccess: false,
    allowManagersToOverrideSettings: false,
    allowedPartiesForDownloadPrintCopy: "EDITORS_ONLY",
  },
  "drive_and_docs.drive_for_desktop": { allowDriveForDesktop: true, restrictToAuthorizedDevices: true },
  "calendar.primary_calendar_max_allowed_external_sharing": { maxAllowedExternalSharing: "EXTERNAL_FREE_BUSY_ONLY" },
  "calendar.secondary_calendar_max_allowed_external_sharing": { maxAllowedExternalSharing: "EXTERNAL_FREE_BUSY_ONLY" },
  "calendar.external_invitations": { warnOnInvite: true },
  "chat.external_chat_restriction": { allowExternalChat: true, externalChatRestriction: "TRUSTED_DOMAINS" },
  "chat.chat_external_spaces": { enabled: false },
  "chat.chat_file_sharing": { externalFileSharing: "NO_FILES", internalFileSharing: "ALLOW_ALL_FILES" },
  "chat.chat_apps_access": { enableApps: true, enableWebhooks: false },
  "workspace_marketplace.apps_access_options": { accessLevel: "ALLOW_LISTED_APPS" },
};

const ALERTS = [
  "Leaked password",
  "Suspicious login",
  "Suspicious programmatic login",
  "User suspended due to suspicious activity",
  "Government-backed attacks",
  "Gmail potential employee spoofing",
  "User granted Admin privilege",
];
const alert = (displayName: string, state = "ACTIVE", recipients: unknown[] = [{ allSuperAdmins: true }]) =>
  setting("rule.system_defined_alerts", { displayName, state, action: { alertCenterAction: { recipients } } });

/** The settings with Google's admin-console "security keys only" rule for the super administrators' unit. */
const settings = (over: Record<string, Record<string, unknown>> = {}, extra: WorkspaceSetting[] = []) => [
  ...Object.entries({ ...GOOD, ...over }).map(([type, value]) => setting(type, value)),
  setting("security.two_step_verification_enforcement_factor", { allowedSignInFactorSet: "PASSKEY_ONLY" }, "/Admins"),
  ...ALERTS.map((a) => alert(a)),
  ...extra,
];

export function workspaceInventory(extra: Partial<WorkspaceInventory> = {}): WorkspaceInventory {
  return {
    accountId: "gws_C01abc23d",
    customerId: "C01abc23d",
    domain: "example.com",
    name: "Example",
    now: NOW,
    subject: "alice@example.com",
    unreadable: [],
    domains: ["example.com", "example.org"],
    orgUnits: ["/", "/Admins", "/Sales"],
    users: [
      user(),
      user({ id: "u2", email: "bob@example.com", name: "Bob Backup" }),
      user({ id: "u3", email: "carol@example.com", name: "Carol", ou: "/Sales", admin: null }),
      user({ id: "u4", email: "dan@example.com", name: "Dan", ou: "/Sales", admin: "delegated" }),
    ],
    roles: [{ id: "r1", name: "_SEED_ADMIN_ROLE", superAdmin: true, system: true, privileges: 100 }],
    assignments: [{ roleId: "r1", assignee: "u1", type: "user", scope: "CUSTOMER" }],
    groups: [{ id: "g1", email: "sales@example.com", name: "Sales", members: 12, outsiders: 0, outsideDomains: [], partial: false }],
    settings: settings(),
    apps: [{ name: "Calendly", clientId: "123.apps.googleusercontent.com", riskyScopes: [], users: 4 }],
    ...extra,
  };
}

const withSetting = (type: string, value: Record<string, unknown>) => workspaceInventory({ settings: settings({ [type]: { ...GOOD[type], ...value } }) });
const withUser = (u: Partial<WorkspaceUser>) =>
  workspaceInventory({ users: [...workspaceInventory().users!.slice(0, 2), user({ id: "u9", email: "eve@example.com", ou: "/Sales", ...u })] });

export const WORKSPACE_CASES: Record<WorkspaceCheckId, () => WorkspaceInventory> = {
  "GWA-001": () => withSetting("security.two_step_verification_enforcement", { enforcedFrom: null }),
  "GWA-002": () => withSetting("security.two_step_verification_enrollment", { allowEnrollment: false }),
  "GWA-003": () =>
    workspaceInventory({
      settings: settings({}, []).filter((s) => !(s.type === "security.two_step_verification_enforcement_factor" && s.target === "/Admins")),
    }),
  "GWA-004": () => withSetting("security.password", { minimumLength: 8 }),
  "GWA-005": () => withSetting("security.less_secure_apps", { allowLessSecureApps: true }),
  "GWA-006": () => withSetting("security.super_admin_account_recovery", { enableAccountRecovery: true }),
  "GWA-007": () => withSetting("security.session_controls", { webSessionDuration: "1209600s" }),
  "GWA-008": () => withSetting("security.advanced_protection_program", { securityCodeOption: "ALLOWED_WITHOUT_REMOTE_ACCESS" }),
  "GWA-009": () => withSetting("api_controls.google_services", { services: [{ serviceId: "gmail", isEnabled: true }] }),
  "GWA-010": () => withSetting("api_controls.internal_apps", { trustInternalApps: true }),
  "GWU-001": () => workspaceInventory({ users: [user({ twoSv: false, enforced: false }), user({ id: "u2", email: "bob@example.com" })] }),
  "GWU-002": () => withUser({ admin: "delegated", twoSv: false, enforced: false }),
  "GWU-003": () => withUser({ admin: null, twoSv: false, enforced: false }),
  "GWU-004": () => workspaceInventory({ users: [user()] }),
  "GWU-005": () => withUser({ admin: "delegated", lastLogin: days(-200) }),
  "GWU-006": () => withUser({ admin: null, lastLogin: days(-200) }),
  "GWG-001": () => withSetting("groups_for_business.groups_sharing", { collaborationCapability: "ANYONE_CAN_ACCESS" }),
  "GWG-002": () => withSetting("groups_for_business.groups_sharing", { ownersCanAllowExternalMembers: true }),
  "GWG-003": () => withSetting("groups_for_business.groups_sharing", { createGroupsAccessLevel: "ANYONE_CAN_CREATE" }),
  "GWG-004": () => withSetting("groups_for_business.groups_sharing", { viewTopicsDefaultAccessLevel: "DOMAIN_USERS" }),
  "GWG-005": () =>
    workspaceInventory({
      groups: [{ id: "g1", email: "partners@example.com", name: "Partners", members: 4, outsiders: 2, outsideDomains: ["vendor.example.net"], partial: false }],
    }),
  "GWG-006": () => withSetting("groups_for_business.groups_sharing", { ownersCanAllowIncomingMailFromPublic: true }),
  "GWM-001": () => withSetting("gmail.auto_forwarding", { enableAutoForwarding: true }),
  "GWM-002": () => withSetting("gmail.per_user_outbound_gateway", { allowUsersToUseExternalSmtpServers: true }),
  "GWM-003": () => withSetting("gmail.spoofing_and_authentication", { employeeNameSpoofingConsequence: "NO_ACTION" }),
  "GWM-004": () => withSetting("gmail.email_attachment_safety", { enableAttachmentWithScriptsProtection: false }),
  "GWM-005": () => withSetting("gmail.links_and_external_images", { enableShortenerScanning: false }),
  "GWM-006": () => withSetting("gmail.imap_access", { enableImapAccess: true }),
  "GWM-007": () => withSetting("gmail.mail_delegation", { enableMailDelegation: true }),
  "GWM-008": () => withSetting("gmail.enhanced_pre_delivery_message_scanning", { enableImprovedSuspiciousContentDetection: false }),
  "GWF-001": () => withSetting("drive_and_docs.external_sharing", { externalSharingMode: "ALLOWED", warnForExternalSharing: false }),
  "GWF-002": () => withSetting("drive_and_docs.external_sharing", { allowPublishingFiles: true }),
  "GWF-003": () => withSetting("drive_and_docs.external_sharing", { accessCheckerSuggestions: "RECIPIENTS_OR_AUDIENCE_OR_PUBLIC" }),
  "GWF-004": () => withSetting("drive_and_docs.shared_drive_creation", { allowNonMemberAccess: true }),
  "GWF-005": () => withSetting("drive_and_docs.shared_drive_creation", { allowedPartiesForDownloadPrintCopy: "ALL" }),
  "GWF-006": () => withSetting("drive_and_docs.external_sharing", { allowedPartiesForDistributingContent: "ALL_ELIGIBLE_USERS" }),
  "GWF-007": () => withSetting("drive_and_docs.drive_for_desktop", { restrictToAuthorizedDevices: false }),
  "GWC-001": () => withSetting("calendar.primary_calendar_max_allowed_external_sharing", { maxAllowedExternalSharing: "EXTERNAL_ALL_INFO_READ_ONLY" }),
  "GWC-002": () => withSetting("calendar.secondary_calendar_max_allowed_external_sharing", { maxAllowedExternalSharing: "EXTERNAL_ALL_INFO_READ_WRITE" }),
  "GWC-003": () => withSetting("calendar.external_invitations", { warnOnInvite: false }),
  "GWC-004": () => withSetting("chat.external_chat_restriction", { externalChatRestriction: "NO_RESTRICTION" }),
  "GWC-005": () => withSetting("chat.chat_external_spaces", { enabled: true }),
  "GWC-006": () => withSetting("chat.chat_file_sharing", { externalFileSharing: "ALLOW_ALL_FILES" }),
  "GWC-007": () => withSetting("chat.chat_apps_access", { enableWebhooks: true }),
  "GWO-001": () => withSetting("workspace_marketplace.apps_access_options", { accessLevel: "ALLOW_ALL" }),
  "GWO-002": () =>
    workspaceInventory({ apps: [{ name: "Mail Helper", clientId: "9.apps.googleusercontent.com", riskyScopes: ["https://mail.google.com/"], users: 3 }] }),
  "GWR-001": () =>
    workspaceInventory({
      settings: settings().map((s) =>
        s.type === "rule.system_defined_alerts" && s.value.displayName === "Leaked password" ? { ...s, value: { ...s.value, state: "INACTIVE" } } : s,
      ),
    }),
};
