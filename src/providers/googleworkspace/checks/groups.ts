// Groups: who outside the organization can reach or join them, who can create
// them, who can read their conversations, and groups that already have members from
// outside. Google Groups settings for the organization come from the Policy API;
// each group's members are counted, never kept.

import { defineChecks, judgeSetting, list } from "./define.ts";
import { ROOT } from "../types.ts";

export default defineChecks(
  {
    "GWG-001": {
      category: "Identity & access",
      severity: "medium",
      docs: "https://support.google.com/a/answer/167097",
      requires: ["policies"],
      title: "Groups can be reached from outside the organization",
      why: "Group owners may open their groups to people outside the organization: to read conversations, post or join. A group used as a mailing list or for access to files then reaches whoever is let in.",
      fix: "In Apps → Google Workspace → Groups for Business → Sharing settings, set Sharing options to Private (only people in the organization).",
    },
    "GWG-002": {
      category: "Identity & access",
      severity: "medium",
      docs: "https://support.google.com/a/answer/167097",
      requires: ["policies"],
      title: "Group owners can add members from outside the organization",
      why: "An outside member of a group gets everything shared with the group: Drive folders, calendars, and roles in Google Cloud. Nobody reviewing those permissions sees the outsider.",
      fix: "In Groups for Business → Sharing settings, uncheck Group owners can allow external members, and add outsiders to the few groups that need them by hand.",
    },
    "GWG-003": {
      category: "Identity & access",
      severity: "low",
      docs: "https://support.google.com/a/answer/167097",
      requires: ["policies"],
      title: "Anyone can create groups",
      why: "Groups made by anyone become mailing lists, Drive shares and IAM principals nobody reviews, sometimes with names that look official.",
      fix: "In Groups for Business → Sharing settings, set Creating groups to Only organization admins can create groups, or to users in the organization if they need to.",
    },
    "GWG-004": {
      category: "Identity & access",
      severity: "low",
      docs: "https://support.google.com/a/answer/167097",
      requires: ["policies"],
      title: "New groups' conversations are visible beyond their members",
      why: "By default, anyone in the organization (or further) can read a new group's conversations. Groups for HR, finance or incidents start out readable by everyone until their owners notice.",
      fix: "In Groups for Business → Sharing settings, set Default for permission to view conversations to All group members.",
    },
    "GWG-005": {
      category: "Identity & access",
      severity: "low",
      docs: "https://support.google.com/a/answer/9400082",
      requires: ["groups"],
      title: "Group has members outside the organization",
      why: "Members outside the organization's domains get whatever is shared with the group: files, calendars, mail and cloud roles, and stay members when the business relationship ends.",
      fix: "Review the outside members in Directory → Groups → the group → Members, and remove the ones that no longer need it.",
    },
    "GWG-006": {
      category: "Email",
      severity: "low",
      docs: "https://support.google.com/a/answer/167097",
      requires: ["policies"],
      title: "Group owners can let anyone on the internet email their groups",
      why: "A group that accepts mail from anyone is an address spammers and phishers can reach everyone in the group through, with the group's name as the sender's audience.",
      fix: "In Groups for Business → Sharing settings, uncheck Group owners can allow incoming email from outside the organization.",
    },
  },
  ({ inv, d }, report) => {
    const type = "groups_for_business.groups_sharing";
    judgeSetting(report, "GWG-001", inv, type, "Groups sharing", d.groupSettings, (v) =>
      v.collaborationCapability === undefined
        ? null
        : { pass: v.collaborationCapability === "DOMAIN_USERS_ONLY", detail: `Sharing: ${String(v.collaborationCapability).toLowerCase().replace(/_/g, " ")}` },
    );
    judgeSetting(report, "GWG-002", inv, type, "External members", d.groupSettings, (v) =>
      v.ownersCanAllowExternalMembers === undefined ? null : { pass: v.ownersCanAllowExternalMembers !== true, detail: "Owners can allow external members" },
    );
    judgeSetting(report, "GWG-003", inv, type, "Group creation", d.groupSettings, (v) =>
      v.createGroupsAccessLevel === undefined
        ? null
        : {
            pass: v.createGroupsAccessLevel === "ADMIN_ONLY" || v.createGroupsAccessLevel === "USERS_IN_DOMAIN",
            severity: v.createGroupsAccessLevel === "ANYONE_CAN_CREATE" ? "medium" : undefined,
            detail: `Who can create groups: ${String(v.createGroupsAccessLevel).toLowerCase().replace(/_/g, " ")}`,
          },
    );
    judgeSetting(report, "GWG-004", inv, type, "Who can view conversations", d.groupSettings, (v) =>
      v.viewTopicsDefaultAccessLevel === undefined
        ? null
        : {
            pass: v.viewTopicsDefaultAccessLevel === "GROUP_MEMBERS",
            detail: `Default: ${String(v.viewTopicsDefaultAccessLevel).toLowerCase().replace(/_/g, " ")}`,
          },
    );
    judgeSetting(report, "GWG-006", inv, type, "Incoming email from outside", d.groupSettings, (v) =>
      v.ownersCanAllowIncomingMailFromPublic === undefined
        ? null
        : { pass: v.ownersCanAllowIncomingMailFromPublic !== true, detail: "Owners can allow incoming email from anyone" },
    );
    for (const g of inv.groups ?? []) {
      if (g.partial && !g.outsiders) continue;
      report("GWG-005", {
        zone: ROOT,
        resource: g.email,
        pass: !g.outsiders,
        confidence: g.outsiders ? "likely" : undefined,
        detail: g.outsiders ? `${g.outsiders} of ${g.members} members from ${list(g.outsideDomains)}` : "",
        link: d.groups,
      });
    }
  },
);
