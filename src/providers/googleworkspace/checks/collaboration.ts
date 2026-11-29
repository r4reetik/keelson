// Calendar and Chat: how much of people's calendars outsiders see, a warning before
// inviting them, and chatting, spaces, files and webhooks with people outside.

import { defineChecks, judgeSetting } from "./define.ts";

const FREE_BUSY = "EXTERNAL_FREE_BUSY_ONLY";

export default defineChecks(
  {
    "GWC-001": {
      category: "Identity & access",
      severity: "low",
      docs: "https://support.google.com/a/answer/60765",
      requires: ["policies"],
      title: "People can share their calendar's details outside the organization",
      why: "Event titles, attendees, places and meeting links tell outsiders who meets whom about what: material for targeted phishing, and sometimes the meeting itself.",
      fix: "In Apps → Google Workspace → Calendar → Sharing settings, set External sharing options for primary calendars to Only free/busy information.",
    },
    "GWC-002": {
      category: "Identity & access",
      severity: "low",
      docs: "https://support.google.com/a/answer/60765",
      requires: ["policies"],
      title: "Other calendars can be shared outside the organization with their details",
      why: "Team and resource calendars people create can be shared with outsiders in full, or with editing rights.",
      fix: "In Calendar → Sharing settings, set External sharing options for secondary calendars to Only free/busy information.",
    },
    "GWC-003": {
      category: "Identity & access",
      severity: "low",
      docs: "https://support.google.com/a/answer/60765",
      requires: ["policies"],
      title: "No warning when inviting people from outside",
      why: "Without a warning, an invitation with an internal agenda or attachment goes to an outside address on a single autocomplete mistake.",
      fix: "In Calendar → Sharing settings, turn on Warn users when inviting guests outside of the domain.",
    },
    "GWC-004": {
      category: "Identity & access",
      severity: "low",
      docs: "https://support.google.com/a/answer/9540647",
      requires: ["policies"],
      title: "People can chat with anyone outside the organization",
      why: "Chat with any Google account is a way in for phishing that skips Gmail's filters, and a way out for files and messages.",
      fix: "In Apps → Google Workspace → Google Chat → External Chat Settings, allow external chat only with trusted domains, or turn it off.",
    },
    "GWC-005": {
      category: "Identity & access",
      severity: "low",
      docs: "https://support.google.com/a/answer/9540647",
      requires: ["policies"],
      title: "Chat spaces can include people outside the organization",
      why: "Spaces open to outsiders mix internal conversation with people who may not belong in it, and stay that way as members change.",
      fix: "In Google Chat → External spaces, turn off spaces with external people, or limit them to trusted domains.",
    },
    "GWC-006": {
      category: "Identity & access",
      severity: "low",
      docs: "https://support.google.com/a/answer/9540647",
      requires: ["policies"],
      title: "Files can be shared in Chat with people outside",
      why: "Files sent in Chat to outsiders skip Drive's sharing controls and data loss rules.",
      fix: "In Google Chat → Chat file sharing, set External file sharing to No files, or images only.",
    },
    "GWC-007": {
      category: "Attack surface",
      severity: "low",
      docs: "https://support.google.com/a/answer/7651360",
      requires: ["policies"],
      title: "Chat accepts incoming webhooks",
      why: "Anyone holding a space's webhook address can post into it as an app, with no sign-in: a ready-made channel for convincing phishing inside the organization.",
      fix: "In Google Chat → Chat apps, uncheck Allow users to add incoming webhooks, or allow them only for the teams that need them.",
    },
  },
  ({ inv, d }, report) => {
    judgeSetting(report, "GWC-001", inv, "calendar.primary_calendar_max_allowed_external_sharing", "Primary calendar sharing", d.calendar, (v) =>
      v.maxAllowedExternalSharing === undefined
        ? null
        : { pass: v.maxAllowedExternalSharing === FREE_BUSY, detail: `Up to ${String(v.maxAllowedExternalSharing).toLowerCase().replace(/_/g, " ")}` },
    );
    judgeSetting(report, "GWC-002", inv, "calendar.secondary_calendar_max_allowed_external_sharing", "Secondary calendar sharing", d.calendar, (v) =>
      v.maxAllowedExternalSharing === undefined
        ? null
        : { pass: v.maxAllowedExternalSharing === FREE_BUSY, detail: `Up to ${String(v.maxAllowedExternalSharing).toLowerCase().replace(/_/g, " ")}` },
    );
    judgeSetting(report, "GWC-003", inv, "calendar.external_invitations", "External invitation warning", d.calendar, (v) =>
      v.warnOnInvite === undefined ? null : { pass: v.warnOnInvite === true, detail: "No warning on external invitations" },
    );
    judgeSetting(report, "GWC-004", inv, "chat.external_chat_restriction", "External chat", d.chat, (v) =>
      v.allowExternalChat === undefined
        ? null
        : { pass: v.allowExternalChat === false || v.externalChatRestriction === "TRUSTED_DOMAINS", detail: "Chat with any outside account" },
    );
    judgeSetting(report, "GWC-005", inv, "chat.chat_external_spaces", "External spaces", d.chat, (v) =>
      v.enabled === undefined ? null : { pass: v.enabled !== true, detail: "Spaces with external people are allowed" },
    );
    judgeSetting(report, "GWC-006", inv, "chat.chat_file_sharing", "Chat file sharing", d.chat, (v) =>
      v.externalFileSharing === undefined
        ? null
        : {
            pass: v.externalFileSharing === "NO_FILES" || v.externalFileSharing === "IMAGES_ONLY",
            detail: `External file sharing: ${String(v.externalFileSharing).toLowerCase().replace(/_/g, " ")}`,
          },
    );
    judgeSetting(report, "GWC-007", inv, "chat.chat_apps_access", "Incoming webhooks", d.chat, (v) =>
      v.enableWebhooks === undefined ? null : { pass: v.enableWebhooks !== true, detail: "Users can add incoming webhooks" },
    );
  },
);
