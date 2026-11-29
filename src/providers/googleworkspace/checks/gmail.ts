// Gmail: where mail can leave on its own (automatic forwarding, outside SMTP
// servers), the protections that act on spoofing, risky attachments and links, and
// the older ways to read mail (POP, IMAP, delegation). A protection that's on but
// does nothing ("no action") counts as off.

import { defineChecks, judgeSetting } from "./define.ts";

const acts = (v: unknown) => v != null && v !== "NO_ACTION";
const off = (pairs: [string, boolean | undefined, unknown][]) => pairs.filter(([, on, consequence]) => on !== true || !acts(consequence)).map(([name]) => name);

export default defineChecks(
  {
    "GWM-001": {
      category: "Email",
      severity: "medium",
      docs: "https://support.google.com/a/answer/2491924",
      requires: ["policies"],
      title: "Mail can be forwarded outside the organization automatically",
      why: "People can set Gmail to forward every message to an outside address. It is the first thing attackers set up in a mailbox they get into, and an easy way for mail to keep leaving after someone leaves.",
      fix: "In Apps → Gmail → End user access, uncheck Allow users to automatically forward incoming email to another address. Allow it for the few who need it through an organizational unit, with a routing rule that limits where.",
    },
    "GWM-002": {
      category: "Email",
      severity: "medium",
      docs: "https://support.google.com/a/answer/176054",
      requires: ["policies"],
      title: "People can send mail through outside SMTP servers",
      why: "Mail sent through another server as one of your addresses skips Gmail's outbound rules, DLP and logs, and can break your SPF and DMARC alignment.",
      fix: "In Apps → Gmail → End user access, uncheck Allow per-user outbound gateways.",
    },
    "GWM-003": {
      category: "Email",
      severity: "medium",
      docs: "https://support.google.com/a/answer/9157861",
      requires: ["policies"],
      title: "Gmail doesn't act on spoofed mail",
      why: "Gmail can warn about or quarantine mail that pretends to come from your domain, a look-alike domain, your employees' names or your groups. With these protections off, or set to take no action, impersonation reaches inboxes as it is: the start of most invoice fraud.",
      fix: "In Apps → Gmail → Safety → Spoofing and authentication, turn on every protection and choose Move email to spam or Quarantine for each, or Use recommended settings.",
    },
    "GWM-004": {
      category: "Email",
      severity: "low",
      docs: "https://support.google.com/a/answer/9157861",
      requires: ["policies"],
      title: "Gmail doesn't act on risky attachments",
      why: "Encrypted attachments from untrusted senders, attachments with scripts and unusual attachment types are how malware is delivered. With these protections off, or set to take no action, they reach inboxes.",
      fix: "In Apps → Gmail → Safety → Attachments, turn on all three protections and choose Move email to spam or Quarantine.",
    },
    "GWM-005": {
      category: "Email",
      severity: "low",
      docs: "https://support.google.com/a/answer/9157861",
      requires: ["policies"],
      title: "Gmail's link and image protections are off",
      why: "Gmail can look behind short links, scan images that link elsewhere, and warn before people open links from untrusted senders. Phishing links hide behind exactly these.",
      fix: "In Apps → Gmail → Safety → Links and external images, turn on all three.",
    },
    "GWM-006": {
      category: "Email",
      severity: "low",
      docs: "https://support.google.com/a/answer/105694",
      requires: ["policies"],
      title: "POP or IMAP access is on",
      why: "POP and IMAP let any mail client download whole mailboxes. Clients that sign in with an app password skip 2-Step Verification, and a copy downloaded to a laptop is out of the organization's control.",
      fix: "In Apps → Gmail → End user access, turn off POP and IMAP access, or allow IMAP only for the clients you approve.",
    },
    "GWM-007": {
      category: "Email",
      severity: "low",
      docs: "https://support.google.com/a/answer/7223765",
      requires: ["policies"],
      title: "People can let others read their mail",
      why: "Mail delegation gives another account full access to a mailbox without sharing a password, and is a quiet way to keep reading someone's mail.",
      fix: "In Apps → Gmail → User settings, uncheck Mail delegation, or allow it only for the organizational units that need it.",
    },
    "GWM-008": {
      category: "Email",
      severity: "low",
      docs: "https://support.google.com/a/answer/7380368",
      requires: ["policies"],
      title: "Gmail's enhanced pre-delivery scanning is off",
      why: "Enhanced scanning holds suspicious mail back briefly so Gmail can check it more thoroughly before it reaches the inbox, catching phishing that a quick look misses.",
      fix: "In Apps → Gmail → Spam, Phishing and Malware, turn on Enhanced pre-delivery message scanning.",
    },
  },
  ({ inv, d }, report) => {
    judgeSetting(report, "GWM-001", inv, "gmail.auto_forwarding", "Automatic forwarding", d.gmailAccess, (v) =>
      v.enableAutoForwarding === undefined ? null : { pass: v.enableAutoForwarding !== true, detail: "Users can forward mail automatically" },
    );
    judgeSetting(report, "GWM-002", inv, "gmail.per_user_outbound_gateway", "Per-user outbound gateways", d.gmailAccess, (v) =>
      v.allowUsersToUseExternalSmtpServers === undefined
        ? null
        : { pass: v.allowUsersToUseExternalSmtpServers !== true, detail: "Users can send through outside SMTP servers" },
    );
    judgeSetting(report, "GWM-003", inv, "gmail.spoofing_and_authentication", "Spoofing and authentication", d.gmailSafety, (v) => {
      const missing = off([
        ["similar domain names", v.detectDomainNameSpoofing as boolean, v.domainNameSpoofingConsequence],
        ["employee names", v.detectEmployeeNameSpoofing as boolean, v.employeeNameSpoofingConsequence],
        ["your domain from unauthenticated senders", v.detectDomainSpoofingFromUnauthenticatedSenders as boolean, v.domainSpoofingConsequence],
        ["unauthenticated mail", v.detectUnauthenticatedEmails as boolean, v.unauthenticatedEmailConsequence],
        ["groups", v.detectGroupsSpoofing as boolean, v.groupsSpoofingConsequence],
      ]);
      return { pass: !missing.length, detail: `No action on spoofing of ${missing.join(", ")}` };
    });
    judgeSetting(report, "GWM-004", inv, "gmail.email_attachment_safety", "Attachment safety", d.gmailSafety, (v) => {
      const missing = off([
        ["encrypted attachments", v.enableEncryptedAttachmentProtection as boolean, v.encryptedAttachmentProtectionConsequence],
        ["attachments with scripts", v.enableAttachmentWithScriptsProtection as boolean, v.scriptAttachmentProtectionConsequence],
        ["anomalous attachment types", v.enableAnomalousAttachmentProtection as boolean, v.anomalousAttachmentProtectionConsequence],
      ]);
      return { pass: !missing.length, detail: `No action on ${missing.join(", ")}` };
    });
    judgeSetting(report, "GWM-005", inv, "gmail.links_and_external_images", "Links and external images", d.gmailSafety, (v) => {
      const missing = [
        v.enableShortenerScanning !== true ? "short link scanning" : null,
        v.enableExternalImageScanning !== true ? "external image scanning" : null,
        v.enableAggressiveWarningsOnUntrustedLinks !== true ? "warnings on untrusted links" : null,
      ].filter((x): x is string => !!x);
      return { pass: !missing.length, detail: `Off: ${missing.join(", ")}` };
    });
    for (const [type, field, name] of [
      ["gmail.pop_access", "enablePopAccess", "POP"],
      ["gmail.imap_access", "enableImapAccess", "IMAP"],
    ] as const)
      judgeSetting(report, "GWM-006", inv, type, `${name} access`, d.gmailAccess, (v) =>
        v[field] === undefined ? null : { pass: v[field] !== true, detail: `${name} access is on` },
      );
    judgeSetting(report, "GWM-007", inv, "gmail.mail_delegation", "Mail delegation", d.gmailAccess, (v) =>
      v.enableMailDelegation === undefined ? null : { pass: v.enableMailDelegation !== true, detail: "Users can delegate access to their mailbox" },
    );
    judgeSetting(report, "GWM-008", inv, "gmail.enhanced_pre_delivery_message_scanning", "Enhanced pre-delivery scanning", d.gmailSafety, (v) =>
      v.enableImprovedSuspiciousContentDetection === undefined
        ? null
        : { pass: v.enableImprovedSuspiciousContentDetection === true, detail: "Enhanced pre-delivery scanning is off" },
    );
  },
);
