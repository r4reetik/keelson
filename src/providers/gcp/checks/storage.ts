// Cloud Storage: buckets anyone can read or write, ACLs that bypass IAM, and
// public access prevention. A bucket's IAM policy is reduced to the roles it gives
// allUsers and allAuthenticatedUsers as it's read; objects are never read.

import { defineChecks, list } from "./define.ts";
import { GLOBAL } from "../types.ts";

/** Roles that let a member add, replace or delete objects, or change the bucket. */
const WRITES = /objectAdmin|objectCreator|objectUser|storage\.admin|legacyBucketOwner|legacyBucketWriter|legacyObjectOwner|roles\/(owner|editor)/;

export default defineChecks(
  {
    "GCS-001": {
      category: "Attack surface",
      severity: "high",
      docs: "https://cloud.google.com/storage/docs/public-access-prevention",
      requires: ["buckets", "bucketIam"],
      attackPath: true,
      title: "Cloud Storage bucket anyone can read or write",
      why: "The bucket's IAM policy or ACL gives a role to allUsers or allAuthenticatedUsers (anyone signed in to any Google account). Anyone can list or download its objects; where the role writes, anyone can also replace them, which turns a site's scripts or a pipeline's artifacts into theirs.",
      fix: "1. In Cloud Storage → the bucket → Permissions, remove the roles granted to allUsers and allAuthenticatedUsers, and switch Public access prevention to Enforced. 2. If the bucket serves a public website, serve it through a load balancer with Cloud CDN and keep the bucket private, or at least keep the grant to Storage Object Viewer.",
    },
    "GCS-002": {
      category: "Identity & access",
      severity: "low",
      docs: "https://cloud.google.com/storage/docs/uniform-bucket-level-access",
      requires: ["buckets"],
      title: "Bucket uses ACLs instead of uniform access",
      why: "With fine-grained access, every object can carry its own ACL that IAM doesn't show. A single object made public, or shared with someone, is invisible from the bucket's permissions.",
      fix: "In Cloud Storage → the bucket → Permissions, switch Access control to Uniform. Enforce storage.uniformBucketLevelAccess on the organization for new buckets.",
    },
    "GCS-003": {
      category: "Attack surface",
      severity: "low",
      docs: "https://cloud.google.com/storage/docs/public-access-prevention#org-policy",
      requires: ["orgPolicies", "buckets"],
      title: "Public access prevention isn't enforced for the project",
      why: "Nothing stops someone from granting allUsers a role on one of the project's buckets: one mistaken click publishes its data. The organization policy makes every bucket refuse such grants.",
      fix: "In IAM & Admin → Organization Policies, enforce storage.publicAccessPrevention on the organization, with exceptions only for projects that host public files on purpose.",
    },
  },
  ({ inv, d }, report) => {
    if (!inv.buckets) return;
    for (const b of inv.buckets) {
      const where = { zone: GLOBAL, resource: b.name, link: d.bucket(b.name) };
      if (!b.iamUnreadable) {
        const grants = [...b.publicRoles.map((r) => `${r.member} ${r.role}`), ...b.publicAcl];
        const writes = grants.some((g) => WRITES.test(g) || / (owner|writer)$/.test(g));
        report("GCS-001", {
          ...where,
          pass: !grants.length,
          severity: writes ? "critical" : b.website && grants.length ? "medium" : undefined,
          confidence: !writes && b.website && grants.length ? "likely" : undefined,
          detail: grants.length ? `${list(grants)}${b.website ? ". The bucket is set up as a website" : ""}` : "",
        });
      }
      report("GCS-002", { ...where, pass: b.uniformAccess, detail: b.uniformAccess ? "" : "Fine-grained access control (ACLs)" });
    }
    if (inv.orgPolicies && inv.buckets.length) {
      const enforced = inv.orgPolicies["storage.publicAccessPrevention"]?.enforced;
      const unprotected = inv.buckets.filter((b) => b.publicAccessPrevention !== "enforced").map((b) => b.name);
      report("GCS-003", {
        zone: GLOBAL,
        resource: "storage.publicAccessPrevention",
        pass: !!enforced || !unprotected.length,
        detail: enforced || !unprotected.length ? "" : `${unprotected.length} bucket${unprotected.length === 1 ? "" : "s"} without it: ${list(unprotected)}`,
        link: d.orgPolicies,
      });
    }
  },
);
