// Drive and Docs: sharing outside the organization and the warning before it,
// publishing to the web, what the access checker suggests, shared drives' members
// and managers, moving files to other organizations, and Drive for desktop.

import { defineChecks, judgeSetting } from "./define.ts";

const word = (v: unknown) =>
  String(v ?? "")
    .toLowerCase()
    .replace(/_/g, " ");

export default defineChecks(
  {
    "GWF-001": {
      category: "Identity & access",
      severity: "medium",
      docs: "https://support.google.com/a/answer/60781",
      requires: ["policies"],
      title: "Files can be shared with anyone outside the organization",
      why: "People can share Drive files with any outside account, and without a warning nobody pauses before they do. Shared files outlive the work they were shared for, and leaks start with one click.",
      fix: "In Apps → Google Workspace → Drive and Docs → Sharing settings, limit sharing outside the organization to allowlisted domains (or turn it off), and keep Warn when files owned by users are shared outside checked.",
    },
    "GWF-002": {
      category: "Attack surface",
      severity: "medium",
      docs: "https://support.google.com/a/answer/60781",
      requires: ["policies"],
      title: "Files can be published on the web",
      why: "People can publish documents to the web or make them visible to anyone with the link, where search engines and link scanners find them.",
      fix: "In Drive and Docs → Sharing settings, uncheck Allow users to publish files on the web or make them visible to the world as public or unlisted files.",
    },
    "GWF-003": {
      category: "Identity & access",
      severity: "low",
      docs: "https://support.google.com/a/answer/60781",
      requires: ["policies"],
      title: "Drive suggests sharing files more widely than their recipients",
      why: "When someone shares a file in a chat or an event, the access checker offers to open it to everyone in the conversation, the organization or the public. One wrong pick publishes it.",
      fix: "In Drive and Docs → Sharing settings → Access checker, choose Recipients only.",
    },
    "GWF-004": {
      category: "Identity & access",
      severity: "medium",
      docs: "https://support.google.com/a/answer/7662202",
      requires: ["policies"],
      title: "Shared drives let people in beyond their members",
      why: "Files in a shared drive can be shared with people who aren't members, or managers can loosen the drive's settings themselves, so what the drive's member list says isn't who can read its files.",
      fix: "In Drive and Docs → Sharing settings → Shared drive creation, uncheck Allow people who aren't shared drive members to be added to files and Allow members with manager access to override the settings below.",
    },
    "GWF-005": {
      category: "Identity & access",
      severity: "low",
      docs: "https://support.google.com/a/answer/7662202",
      requires: ["policies"],
      title: "Viewers on shared drives can download, print and copy",
      why: "Anyone who can only view a shared drive's files can still take a full copy of them out of Drive.",
      fix: "In Drive and Docs → Sharing settings → Shared drive creation, allow downloading, copying and printing for editors (or managers) only.",
    },
    "GWF-006": {
      category: "Identity & access",
      severity: "low",
      docs: "https://support.google.com/a/answer/60781",
      requires: ["policies"],
      title: "People can move files to shared drives of other organizations",
      why: "A file moved into another organization's shared drive belongs to that organization: you lose control of it and can't take it back.",
      fix: "In Drive and Docs → Sharing settings → Distributing content outside, choose Only users in the organization, or None.",
    },
    "GWF-007": {
      category: "Identity & access",
      severity: "low",
      docs: "https://support.google.com/a/answer/7491633",
      requires: ["policies"],
      title: "Drive for desktop works on any computer",
      why: "Drive for desktop syncs people's files to the computer it runs on, which may be a personal one the organization knows nothing about and can't wipe.",
      fix: "In Drive and Docs → Features and Applications → Drive for desktop, allow it only on authorized devices (with endpoint management), or turn it off.",
    },
  },
  ({ inv, d }, report) => {
    const share = "drive_and_docs.external_sharing";
    judgeSetting(report, "GWF-001", inv, share, "Sharing outside the organization", d.drive, (v) => {
      if (v.externalSharingMode === undefined) return null;
      const open = v.externalSharingMode === "ALLOWED";
      return {
        pass: !open,
        severity: open && v.warnForExternalSharing === true ? "low" : undefined,
        detail: `Sharing outside: ${word(v.externalSharingMode)}${v.warnForExternalSharing === true ? ", with a warning" : ", without a warning"}`,
      };
    });
    judgeSetting(report, "GWF-002", inv, share, "Publishing on the web", d.drive, (v) =>
      v.allowPublishingFiles === undefined ? null : { pass: v.allowPublishingFiles !== true, detail: "Users can publish files on the web" },
    );
    judgeSetting(report, "GWF-003", inv, share, "Access checker", d.drive, (v) =>
      v.accessCheckerSuggestions === undefined
        ? null
        : { pass: v.accessCheckerSuggestions === "RECIPIENTS_ONLY", detail: `Suggests: ${word(v.accessCheckerSuggestions)}` },
    );
    judgeSetting(report, "GWF-006", inv, share, "Distributing content outside", d.drive, (v) =>
      v.allowedPartiesForDistributingContent === undefined
        ? null
        : { pass: v.allowedPartiesForDistributingContent !== "ALL_ELIGIBLE_USERS", detail: "Anyone can move files to other organizations' shared drives" },
    );
    const drives = "drive_and_docs.shared_drive_creation";
    judgeSetting(report, "GWF-004", inv, drives, "Shared drive access", d.drive, (v) => {
      const issues = [
        v.allowNonMemberAccess === true ? "non-members can be added to files" : null,
        v.allowManagersToOverrideSettings === true ? "managers can override the settings" : null,
      ].filter((x): x is string => !!x);
      return v.allowNonMemberAccess === undefined && v.allowManagersToOverrideSettings === undefined
        ? null
        : { pass: !issues.length, detail: issues.join(", ") };
    });
    judgeSetting(report, "GWF-005", inv, drives, "Shared drive download, print and copy", d.drive, (v) =>
      v.allowedPartiesForDownloadPrintCopy === undefined
        ? null
        : { pass: v.allowedPartiesForDownloadPrintCopy !== "ALL", detail: "Viewers and commenters can download, print and copy" },
    );
    judgeSetting(report, "GWF-007", inv, "drive_and_docs.drive_for_desktop", "Drive for desktop", d.drive, (v) =>
      v.allowDriveForDesktop === undefined
        ? null
        : { pass: v.allowDriveForDesktop !== true || v.restrictToAuthorizedDevices === true, detail: "Drive for desktop is allowed on any device" },
    );
  },
);
