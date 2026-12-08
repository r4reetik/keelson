// What AWS's own detectors report (detectors.ts reads them): GuardDuty's threats, and
// IAM Access Analyzer's external and unused access. Each is a check of Keelson's with
// `reportedBy`, so its findings are listed, filtered and triaged like any other, but
// never scored: a detector reports problems, never what is fine.
//
// Where a detector reports what one of Keelson's checks already found on the same
// resource (a public bucket, a key policy that lets anyone in), it is shown on that
// finding instead of twice (`covers`). And where Keelson says anyone may reach a
// resource and an analyzer that read the whole region says nothing about it, the
// finding says so (`notReported`): the finding stays, since the two judge conditions
// differently, but the person triaging it should know.

import { defineChecks } from "./define.ts";
import { GLOBAL, type AwsInventory, type AwsAccessFinding, type AwsThreat } from "../types.ts";
import type { Result, Severity } from "../../../core/types.ts";

/** Keelson's checks that say anyone may use a resource, by the resource type Access Analyzer names it with. */
const PUBLIC_CHECKS: Record<string, string[]> = {
  "AWS::S3::Bucket": ["AS3-002"],
  "AWS::KMS::Key": ["ASC-004"],
  "AWS::SecretsManager::Secret": ["ASC-001"],
  "AWS::Lambda::Function": ["AEC-013"],
  "AWS::SQS::Queue": ["AMQ-003"],
  "AWS::SNS::Topic": ["AMQ-001"],
  "AWS::ECR::Repository": ["ACN-006"],
  "AWS::EC2::Snapshot": ["AEC-003"],
  "AWS::RDS::DBSnapshot": ["ADB-004"],
  "AWS::RDS::DBClusterSnapshot": ["ADB-004"],
};
/** Keelson's checks that say an account outside the entity may use a resource. */
const ACCOUNT_CHECKS: Record<string, string[]> = {
  "AWS::S3::Bucket": ["AS3-004"],
  "AWS::IAM::Role": ["AID-011"],
};
/** Every check whose "anyone" an analyzer's silence is worth noting on. */
export const ANYONE_CHECKS = new Set(Object.values(PUBLIC_CHECKS).flat());

/** GuardDuty's findings about S3 policies, which say what AS3-002 and AS3-003 say. */
const S3_POLICY = /^Policy:S3\/Bucket(AnonymousAccessGranted|PublicAccessGranted|BlockPublicAccessDisabled)$/;

/** GuardDuty's severity, 1 to 10, in Keelson's words: its own High is 7 to 8.9 and Critical 9 to 10. */
export const threatSeverity = (n: number): Severity => (n >= 9 ? "critical" : n >= 7 ? "high" : "medium");

const KINDS: Record<string, string> = {
  "AWS::S3::Bucket": "S3 bucket",
  "AWS::IAM::Role": "IAM role",
  "AWS::KMS::Key": "KMS key",
  "AWS::SecretsManager::Secret": "secret",
  "AWS::Lambda::Function": "Lambda function",
  "AWS::Lambda::LayerVersion": "Lambda layer",
  "AWS::SQS::Queue": "SQS queue",
  "AWS::SNS::Topic": "SNS topic",
  "AWS::ECR::Repository": "ECR repository",
  "AWS::EC2::Snapshot": "EBS snapshot",
  "AWS::RDS::DBSnapshot": "database snapshot",
  "AWS::RDS::DBClusterSnapshot": "database cluster snapshot",
  "AWS::EFS::FileSystem": "EFS file system",
  "AWS::DynamoDB::Table": "DynamoDB table",
  "AWS::DynamoDB::Stream": "DynamoDB stream",
};
const kindOf = (type: string) => KINDS[type] ?? type.replace(/^AWS::/, "").replace(/::/g, " ");
const day = (iso: string | null) => (iso ? iso.slice(0, 10) : "unknown");

export default defineChecks(
  {
    "AMO-008": {
      category: "Monitoring",
      severity: "high",
      reportedBy: "guardduty",
      docs: "https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings.html",
      requires: ["guardduty", "threats"],
      title: "GuardDuty reports a threat",
      why: "GuardDuty watches CloudTrail, DNS, VPC flow logs and, where it is on, runtime activity, and reports what looks like an attack: credentials used from an unusual place, an instance talking to a known command-and-control host, a bucket made public. Each of its findings is activity that may already be under way, not a setting.",
      fix: "Open the finding in GuardDuty and follow its remediation for the finding type. When it is expected (a scanner you run, a test), archive it there or mark it here as accepted; when it isn't, treat it as an incident: rotate the credentials it names and isolate the resource.",
    },
    "AID-017": {
      category: "Identity & access",
      severity: "medium",
      reportedBy: "access_analyzer",
      docs: "https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-findings.html",
      requires: ["accessAnalyzer"],
      title: "IAM Access Analyzer reports access from outside",
      why: "IAM Access Analyzer proves from a resource's policies who outside its zone of trust (the account, or the organization) can use it. Each finding is a path in that someone outside may take, whatever the resource is for.",
      fix: "Open the finding in IAM Access Analyzer. If the access is intended, archive it there (an archive rule keeps it from coming back) or mark it here as accepted; if not, remove the statement or the grant that allows it.",
    },
    "AID-018": {
      category: "Identity & access",
      severity: "low",
      reportedBy: "access_analyzer",
      docs: "https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-findings-view.html",
      requires: ["accessAnalyzer"],
      title: "IAM Access Analyzer reports an unused IAM role",
      why: "A role nobody uses still holds its permissions, and whoever can assume it keeps them. Unused roles are where old trust relationships and broad policies are forgotten.",
      fix: "Check who still needs the role. If nobody does, delete it; otherwise remove the permissions it doesn't use.",
    },
  },
  ({ inv, d, related }, report) => {
    const ours = related.unknown.includes("awsAccounts") ? null : new Set([inv.accountId, ...(related.awsAccounts ?? [])]);
    const seen = new Set<string>();
    for (const r of inv.regions) {
      for (const t of r.threats ?? []) reportThreat(r.name, t);
      for (const f of r.accessAnalysis?.findings ?? []) {
        const zone = f.resourceType.startsWith("AWS::IAM::") ? GLOBAL : r.name;
        // IAM is global, so every region's analyzer reports the same role: once is enough.
        const key = `${f.kind} ${f.resourceType} ${zone} ${f.resource}`;
        if (seen.has(key)) continue;
        seen.add(key);
        if (f.kind === "external") reportExternal(zone, r.name, f);
        else reportUnused(f);
      }
    }

    function reportThreat(region: string, t: AwsThreat) {
      const resource = t.keyHint ? `${t.resource} (key …${t.keyHint}, ${t.type})` : `${t.resource} (${t.type})`;
      report("AMO-008", {
        zone: region,
        resource,
        pass: false,
        severity: threatSeverity(t.severity),
        title: t.title,
        detail: `${t.type}, severity ${t.severity} of 10, on ${t.kind}. Seen ${t.count === 1 ? "once" : `${t.count} times`}, first ${day(t.firstSeen)}, last ${day(t.lastSeen)}.`,
        evidence: {
          type: t.type,
          severity: t.severity,
          resourceKind: t.kind,
          count: t.count,
          firstSeen: t.firstSeen,
          lastSeen: t.lastSeen,
        },
        link: d.console(region, "guardduty", "/findings?macros=current"),
        ...(t.kind === "S3Bucket" && S3_POLICY.test(t.type) ? { covers: { checks: ["AS3-002", "AS3-003"], ids: [t.resource], what: t.type } } : {}),
      });
    }

    function reportExternal(zone: string, region: string, f: AwsAccessFinding) {
      // Accounts of the entity are its own: Keelson's checks judge what is outside the entity.
      const outside = (f.accounts ?? []).filter((a) => !ours?.has(a));
      if (!f.public && !outside.length && !f.others?.length && f.accounts?.length && ours) return;
      const who = f.public
        ? "Anyone"
        : [outside.length ? `account${outside.length === 1 ? "" : "s"} ${outside.join(", ")}` : null, ...(f.others ?? [])].filter(Boolean).join(" and ") ||
          "A principal outside the zone of trust";
      const severity: Severity = f.public ? (f.conditioned ? "medium" : "high") : outside.length ? "medium" : "low";
      const checks = (f.public ? PUBLIC_CHECKS : ACCOUNT_CHECKS)[f.resourceType] ?? [];
      report("AID-017", {
        zone,
        resource: f.resource,
        pass: false,
        severity,
        title: `${kindOf(f.resourceType)[0].toUpperCase()}${kindOf(f.resourceType).slice(1)} ${f.public ? "is public" : "is shared outside the account"}, as IAM Access Analyzer reports`,
        detail: `${who} can ${f.actions?.length ? f.actions.join(", ") : "use it"}${f.conditioned ? ", under a condition" : ""}. Reported by the analyzer ${f.analyzer}.`,
        evidence: {
          analyzer: f.analyzer,
          resourceType: f.resourceType,
          public: !!f.public,
          ...(outside.length ? { accounts: outside } : {}),
          conditioned: !!f.conditioned,
        },
        link: d.console(region, "access-analyzer", "/findings"),
        ...(checks.length ? { covers: { checks, ids: [f.resource], what: f.public ? "public access" : "access from another account" } } : {}),
      });
    }

    function reportUnused(f: AwsAccessFinding) {
      const link = d.console("us-east-1", "access-analyzer", "/unused-access");
      // Keelson judges unused keys and passwords itself (AID-005, AID-006), with its own 90 days: the analyzer only confirms.
      if (f.kind === "unusedKey" || f.kind === "unusedPassword") {
        const checks = f.kind === "unusedKey" ? ["AID-005"] : ["AID-006"];
        const what = f.kind === "unusedKey" ? "unused access key" : "unused console password";
        report("AID-018", { zone: GLOBAL, resource: f.resource, pass: false, link, covers: { checks, ids: [f.resource], what, only: true } });
        return;
      }
      report("AID-018", {
        zone: GLOBAL,
        resource: f.resource,
        pass: false,
        title: "IAM role is unused, as IAM Access Analyzer reports",
        detail: `Reported by the analyzer ${f.analyzer}.`,
        evidence: { analyzer: f.analyzer },
        link: d.roleDetails(f.resource),
      });
    }
  },
);

/**
 * On each of Keelson's "anyone" findings that no analyzer confirmed, the external access analyzers that read the
 * finding's region in full and said nothing. Called on the evaluation's findings, after detectors' confirmations.
 */
export function noteAnalyzersSilent(inv: AwsInventory, findings: Result[]): void {
  const byRegion = new Map(inv.regions.map((r) => [r.name, (r.accessAnalysis?.analyzers ?? []).filter((a) => a.kind === "external" && a.complete)]));
  for (const f of findings) {
    if (f.source !== "custom" || f.pass || !ANYONE_CHECKS.has(f.checkId) || f.alsoReported?.some((a) => a.by === "access_analyzer")) continue;
    const analyzers = byRegion.get(f.zone ?? "") ?? [];
    if (!analyzers.length) continue;
    f.evidence = {
      ...(f.evidence ?? {}),
      notReported: analyzers.map((a) => ({ by: "access_analyzer" as const, where: `the analyzer ${a.name} in ${f.zone}` })),
    };
  }
}
