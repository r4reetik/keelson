// Cloud KMS keys and Secret Manager secrets: who may use them, and whether they
// rotate. A key's or secret's IAM policy is reduced to what it gives allUsers and
// allAuthenticatedUsers; a secret's value is never asked for.

import { defineChecks, list } from "./define.ts";
import { GLOBAL } from "../types.ts";

const YEAR = 365 * 86_400;

export default defineChecks(
  {
    "GCK-001": {
      category: "Secrets",
      severity: "critical",
      docs: "https://cloud.google.com/kms/docs/iam",
      requires: ["kms"],
      title: "Cloud KMS key anyone can use",
      why: "The key's IAM policy gives a role to allUsers or allAuthenticatedUsers. Anyone can decrypt what it protects, sign as you, or, with an admin role, destroy it and the data with it.",
      fix: "Remove allUsers and allAuthenticatedUsers from the key's permissions in Security → Key Management, and grant encrypt and decrypt roles to the service accounts that use it.",
    },
    "GCK-002": {
      category: "Secrets",
      severity: "low",
      docs: "https://cloud.google.com/kms/docs/key-rotation",
      requires: ["kms"],
      title: "Cloud KMS key doesn't rotate",
      why: "A symmetric key without automatic rotation encrypts everything with the same key version for as long as it exists, so a leaked version unlocks all of it.",
      fix: "Set an automatic rotation period of a year or less on the key (Security → Key Management → the key → Edit rotation period).",
    },
    "GCK-003": {
      category: "Secrets",
      severity: "critical",
      docs: "https://cloud.google.com/secret-manager/docs/access-control",
      requires: ["secrets"],
      attackPath: true,
      title: "Secret Manager secret anyone can read",
      why: "The secret's IAM policy gives a role to allUsers or allAuthenticatedUsers. Anyone signed in to a Google account, or anyone at all, can read its value.",
      fix: "1. Remove allUsers and allAuthenticatedUsers from the secret's permissions. 2. Rotate the secret: treat it as leaked.",
    },
    "GCK-004": {
      category: "Secrets",
      severity: "low",
      docs: "https://cloud.google.com/secret-manager/docs/secret-rotation",
      requires: ["secrets"],
      title: "Secret has no rotation schedule",
      why: "Without a schedule nothing reminds anyone to change the secret, so a value copied out once stays good for years.",
      fix: "Set a rotation period and a Pub/Sub topic on the secret, and have a function or job that creates the new version and updates whatever uses it.",
    },
  },
  ({ inv, d }, report) => {
    for (const k of inv.kmsKeys ?? []) {
      const where = { zone: k.location === "global" ? GLOBAL : k.location, resource: `${k.ring}/${k.name}`, link: d.kmsKey(k.location, k.ring, k.name) };
      report("GCK-001", { ...where, pass: !k.publicRoles.length, detail: k.publicRoles.length ? list(k.publicRoles.map((r) => `${r.member} ${r.role}`)) : "" });
      // Only symmetric keys rotate automatically; a destroyed or disabled one protects nothing new.
      if (k.purpose === "ENCRYPT_DECRYPT" && k.primaryState === "ENABLED") {
        const ok = k.rotationSeconds != null && k.rotationSeconds <= YEAR;
        report("GCK-002", {
          ...where,
          pass: ok,
          detail: ok ? "" : k.rotationSeconds ? `Rotates every ${Math.round(k.rotationSeconds / 86_400)} days` : "No automatic rotation",
        });
      }
    }
    for (const s of inv.secrets ?? []) {
      const where = { zone: GLOBAL, resource: s.name, link: d.secret(s.name) };
      report("GCK-003", { ...where, pass: !s.publicRoles.length, detail: s.publicRoles.length ? list(s.publicRoles.map((r) => `${r.member} ${r.role}`)) : "" });
      report("GCK-004", { ...where, pass: s.rotation, detail: s.rotation ? "" : "No rotation period" });
    }
  },
);
