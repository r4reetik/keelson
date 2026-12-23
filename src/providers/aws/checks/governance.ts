// What auditors ask an account for beyond its access settings: records of what its
// AI models were asked, guardrails on the agents that answer people, audit logs kept
// for a year, a security contact AWS can reach, and databases that survive the loss
// of one Availability Zone. Each is judged only where the thing is in use.

import { defineChecks } from "./define.ts";
import { GLOBAL, type AwsDatabase } from "../types.ts";

/** The least time a trail's logs are kept: a year, what PCI DSS 10.5.1 asks for. */
const KEEP_DAYS = 365;

export default defineChecks(
  {
    "AAI-001": {
      category: "Monitoring",
      severity: "low",
      docs: "https://docs.aws.amazon.com/bedrock/latest/userguide/model-invocation-logging.html",
      requires: ["bedrock"],
      title: "Amazon Bedrock doesn't log model invocations",
      why: "There is no record of what the region's models were asked and what they answered. After a leaked prompt, an abused agent or a harmful answer, you can't tell what happened or who was affected.",
      fix: "In Amazon Bedrock → Settings, turn on Model invocation logging and choose an S3 bucket or a CloudWatch Logs group. The logs hold prompts and answers, so limit who can read them and how long they are kept.",
    },
    "AAI-002": {
      category: "Platform",
      severity: "medium",
      docs: "https://docs.aws.amazon.com/bedrock/latest/userguide/agents-guardrail.html",
      requires: ["bedrock", "bedrockGuardrails"],
      title: "Bedrock agent runs without a guardrail",
      why: "Nothing filters what people send the agent or what it answers. A crafted prompt can turn it against its instructions, and it can return personal data or harmful content.",
      fix: "In Amazon Bedrock → Agents → the agent → Edit in Agent builder → Guardrail details, choose a guardrail, then prepare the agent and point its alias at the new version. To cover every model at once, add an account-level enforcement under Guardrails. If your organization enforces a guardrail with an Amazon Bedrock policy, accept this finding: Keelson doesn't read those policies.",
    },
    "AMO-009": {
      category: "Monitoring",
      severity: "low",
      docs: "https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lifecycle-mgmt.html",
      requires: ["cloudtrail", "s3Buckets", "logRetention"],
      title: "CloudTrail logs are deleted before a year",
      why: "Break-ins are often found months after they start. Once the logs are gone, you can't tell when someone got in or what they did, and standards such as PCI DSS ask for a year of audit logs.",
      fix: "In S3 → the trail's bucket → Management → Lifecycle rules, raise the rule's expiration to at least 365 days, or limit the rule to a prefix that doesn't hold the trail's logs. Move older logs to a Glacier storage class to keep the cost down.",
    },
    "AMO-010": {
      category: "Monitoring",
      severity: "low",
      docs: "https://docs.aws.amazon.com/accounts/latest/reference/manage-acct-update-contact-alternate.html",
      requires: ["securityContact"],
      title: "AWS account has no security contact",
      why: "AWS writes to the security contact when it sees a leaked key, abuse or a compromised resource. Without one the message goes only to the root user's email address, which often nobody reads.",
      fix: "In the AWS console, open the account menu → Account → Alternate contacts → Edit, and add a security contact: a mailbox and phone number the security team shares.",
    },
    "ADB-015": {
      category: "Platform",
      severity: "low",
      docs: "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Concepts.MultiAZ.html",
      requires: ["databases"],
      title: "Databases run in a single Availability Zone",
      why: "When that zone or the database's host fails, the database is down until AWS recovers it or you restore a backup, and everything that depends on it is down too.",
      fix: "In RDS → the database → Modify → Availability & durability, create a standby instance. For Aurora, add a reader in another Availability Zone. If a database can be down for a while, such as one for development, accept the finding with a note.",
    },
  },
  ({ inv, d }, report) => {
    for (const r of inv.regions) {
      const b = r.bedrock;
      if (b?.uses.length && b.logging != null)
        report("AAI-001", {
          zone: r.name,
          resource: r.name,
          pass: b.logging,
          detail: b.logging ? "" : `Model invocation logging is off, with ${b.uses.join(", ")} in the region`,
          link: d.console(r.name, "bedrock", "/settings"),
        });
      const enforced = r.guardrails?.enforced;
      for (const a of b?.agents ?? []) {
        const pass = a.guardrail === true || enforced === "all";
        // Unknown: the agent's settings or the account's enforcement couldn't be read, or it covers only some models.
        if (!pass && (a.guardrail == null || enforced !== "none")) continue;
        report("AAI-002", {
          zone: r.name,
          resource: `${a.name} (${a.id})`,
          pass,
          confidence: "likely",
          detail: pass ? "" : "The agent names no guardrail, and the account enforces none in this region",
          link: d.console(r.name, "bedrock", `/agents/${encodeURIComponent(a.id)}`),
        });
      }

      const judged = zonesOf(r.databases ?? []);
      const single = judged.filter((x) => x.single === true).map((x) => x.name);
      if (single.length || (judged.length && judged.every((x) => x.single === false)))
        report("ADB-015", {
          zone: r.name,
          resource: r.name,
          pass: !single.length,
          detail: single.length
            ? `In one Availability Zone: ${single.slice(0, 10).join(", ")}${single.length > 10 ? ` and ${single.length - 10} more` : ""}`
            : "",
          link: d.console(r.name, "rds", "databases:"),
        });
    }

    const seen = new Set<string>();
    for (const t of inv.regions.flatMap((r) => r.trails ?? [])) {
      if (!t.own || t.expiry === undefined || seen.has(t.arn)) continue;
      seen.add(t.arn);
      const pass = !t.expiry || t.expiry.days >= KEEP_DAYS;
      report("AMO-009", {
        zone: t.multiRegion ? GLOBAL : t.homeRegion,
        resource: t.name,
        pass,
        detail: pass
          ? ""
          : t.expiry!.date
            ? `A lifecycle rule of the bucket ${t.bucket} deletes its logs from ${t.expiry!.date} on, whatever their age`
            : `A lifecycle rule of the bucket ${t.bucket} deletes its logs after ${t.expiry!.days} day${t.expiry!.days === 1 ? "" : "s"}`,
        link: `https://s3.console.aws.amazon.com/s3/buckets/${encodeURIComponent(t.bucket ?? "")}?tab=management`,
      });
    }

    if (inv.securityContact != null)
      report("AMO-010", {
        zone: GLOBAL,
        resource: "Security contact",
        pass: inv.securityContact,
        detail: inv.securityContact ? "" : "No alternate contact for security is set",
        link: "https://console.aws.amazon.com/billing/home#/account",
      });
  },
);

/**
 * Whether each database survives the loss of its zone. A cluster's instances (Aurora's, or a Multi-AZ DB cluster's) are
 * one database, judged by the zones they are in. A read replica is a copy of a database judged on its own, and RDS
 * Custom has no Multi-AZ setting, so neither is judged. null: AWS didn't say.
 */
function zonesOf(databases: AwsDatabase[]): { name: string; single: boolean | null }[] {
  const clusters = new Map<string, AwsDatabase[]>();
  const out: { name: string; single: boolean | null }[] = [];
  for (const db of databases) {
    if (db.engine.startsWith("custom-")) continue;
    if (db.cluster) clusters.set(db.cluster, [...(clusters.get(db.cluster) ?? []), db]);
    else if (!db.replica) out.push({ name: db.id, single: db.multiAz == null ? null : !db.multiAz });
  }
  for (const [id, members] of clusters) {
    const zones = new Set(members.flatMap((m) => m.zone ?? []));
    if (members.length === 1) out.push({ name: `${id} (a cluster with one instance)`, single: true });
    else if (zones.size > 1) out.push({ name: id, single: false });
    else out.push({ name: `${id} (a cluster with every instance in ${[...zones][0]})`, single: members.every((m) => m.zone) ? true : null });
  }
  return out;
}
