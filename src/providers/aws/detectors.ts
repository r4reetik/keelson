// What AWS's own detectors report, read beside Keelson's checks: GuardDuty's active
// findings, and IAM Access Analyzer's from the analyzers the account already has.
// Keelson never turns either on, creates an analyzer, runs an access check or
// archives a finding: it lists what they found (ListFindings, then GetFindings for
// GuardDuty; ListFindings and ListFindingsV2 for Access Analyzer), all reads in
// SecurityAudit, sent as POST because these APIs take no other method.
//
// Each finding is reduced as it is read: its type, severity, title, what it is about
// and how often it was seen. A GuardDuty finding carries the addresses, user agents
// and API calls of the activity and the access key's full ID; none of that is kept,
// and an access key is named by its last four characters, as everywhere in Keelson.

import type { AwsClient, Json } from "./client.ts";
import { arr, MAX_PAGES, str } from "./services.ts";
import type { AwsAccessAnalysis, AwsAccessFinding, AwsAnalyzer, AwsThreat } from "./types.ts";

/** GuardDuty's findings kept in a region, the most severe first. */
export const MAX_THREATS = 200;
/** GuardDuty's severities run from 1 to 10; below 4 is low (a port probe, a brute force attempt that failed), left out. */
export const THREAT_FLOOR = 4;
/** Access Analyzer's findings kept per analyzer. Beyond it the analyzer isn't read in full, and its silence says nothing. */
export const MAX_ACCESS_FINDINGS = 1000;

/** Access key IDs in GuardDuty's text, cut to their last four characters. */
const KEY_ID = /\b(?:AKIA|ASIA|AIDA|AROA)[A-Z0-9]{12,}\b/g;
const hideKeys = (s: string) => s.replace(KEY_ID, (k) => `…${k.slice(-4)}`);

/**
 * Active findings of the region's detectors (one per region and account), medium severity and above. A detector that was
 * suspended keeps what it found before, and that is still unresolved: it is read too.
 */
export async function readThreats(client: AwsClient, region: string, detectors: string[]): Promise<AwsThreat[]> {
  const out: AwsThreat[] = [];
  for (const detectorId of detectors) {
    const ids: string[] = [];
    let next: string | null = null;
    for (let page = 0; page < MAX_PAGES && ids.length < MAX_THREATS; page++) {
      const body: Json = await client.restPost(
        "guardduty",
        region,
        "ListFindings",
        {
          findingCriteria: { criterion: { "service.archived": { eq: ["false"] }, severity: { greaterThanOrEqual: THREAT_FLOOR } } },
          sortCriteria: { attributeName: "severity", orderBy: "DESC" },
          maxResults: 50,
          ...(next ? { nextToken: next } : {}),
        },
        { detectorId },
      );
      ids.push(...arr(body?.findingIds).map(String));
      next = str(body?.nextToken);
      if (!next) break;
    }
    const wanted = ids.slice(0, MAX_THREATS - out.length);
    for (let i = 0; i < wanted.length; i += 50) {
      const body = await client.restPost("guardduty", region, "GetFindings", { findingIds: wanted.slice(i, i + 50) }, { detectorId });
      for (const f of arr(body?.findings)) {
        const t = toThreat(f);
        if (t && !f?.service?.archived) out.push(t);
      }
    }
    if (out.length >= MAX_THREATS) break;
  }
  return out.sort((a, b) => b.severity - a.severity);
}

function toThreat(f: Json): AwsThreat | null {
  const type = str(f?.type);
  const severity = Number(f?.severity);
  if (!type || !Number.isFinite(severity)) return null;
  const r = f.resource ?? {};
  const kind = str(r.resourceType) ?? "Resource";
  const key = r.accessKeyDetails;
  const resource =
    str(r.instanceDetails?.instanceId) ??
    str(key?.userName) ??
    str(arr(r.s3BucketDetails)[0]?.name) ??
    str(r.eksClusterDetails?.name) ??
    str(r.ecsClusterDetails?.name) ??
    str(r.rdsDbInstanceDetails?.dbInstanceIdentifier) ??
    str(r.rdsLimitlessDbDetails?.dbClusterIdentifier) ??
    str(r.lambdaDetails?.functionName) ??
    str(arr(r.ebsVolumeDetails?.scannedVolumeDetails)[0]?.volumeArn)?.split("/").pop() ??
    kind;
  const keyId = str(key?.accessKeyId);
  return {
    type,
    severity: Math.round(severity * 10) / 10,
    title: hideKeys(str(f.title) ?? type).slice(0, 200),
    kind,
    resource: hideKeys(resource),
    ...(keyId ? { keyHint: keyId.slice(-4) } : {}),
    count: Number(f.service?.count) || 1,
    firstSeen: str(f.service?.eventFirstSeen) ?? str(f.createdAt),
    lastSeen: str(f.service?.eventLastSeen) ?? str(f.updatedAt),
  };
}

/**
 * The region's analyzers and their active findings about the account's own resources. An organization's analyzer also
 * reports other accounts' resources: those are theirs to report, and left out.
 */
export async function readAccessAnalysis(client: AwsClient, region: string): Promise<AwsAccessAnalysis> {
  const listed: Json[] = [];
  let next: string | null = null;
  for (let page = 0; page < MAX_PAGES; page++) {
    const body: Json = await client.json("access-analyzer", region, "/analyzer", { maxResults: "100", ...(next ? { nextToken: next } : {}) });
    listed.push(...arr(body?.analyzers));
    next = str(body?.nextToken);
    if (!next) break;
  }
  const analyzers: AwsAnalyzer[] = [];
  const findings: AwsAccessFinding[] = [];
  for (const a of listed) {
    const type = String(a?.type ?? "");
    const kind = /^(ACCOUNT|ORGANIZATION)$/.test(type) ? "external" : /^(ACCOUNT|ORGANIZATION)_UNUSED_ACCESS$/.test(type) ? "unused" : null;
    const arn = str(a?.arn);
    if (!kind || !arn || a?.status !== "ACTIVE") continue;
    const name = str(a?.name) ?? arn.split("/").pop() ?? arn;
    const [items, complete] = await readAnalyzerFindings(client, region, arn, kind);
    analyzers.push({ name, kind, organization: type.startsWith("ORGANIZATION"), complete });
    for (const f of items) {
      if (f?.resourceOwnerAccount && String(f.resourceOwnerAccount) !== client.accountId) continue;
      const reduced = kind === "external" ? toExternal(name, f) : toUnused(name, f);
      if (reduced) findings.push(reduced);
    }
  }
  return { analyzers, findings };
}

const UNUSED: Record<string, AwsAccessFinding["kind"]> = {
  UnusedIAMRole: "unusedRole",
  UnusedIAMUserAccessKey: "unusedKey",
  UnusedIAMUserPassword: "unusedPassword",
};

/** Every active finding of one analyzer, up to MAX_ACCESS_FINDINGS, and whether that was all of them. */
async function readAnalyzerFindings(client: AwsClient, region: string, analyzerArn: string, kind: "external" | "unused"): Promise<[Json[], boolean]> {
  const out: Json[] = [];
  let next: string | null = null;
  for (let page = 0; page < MAX_PAGES; page++) {
    const body: Json =
      kind === "external"
        ? await client.restPost("access-analyzer", region, "ListFindings", {
            analyzerArn,
            filter: { status: { eq: ["ACTIVE"] } },
            maxResults: 100,
            ...(next ? { nextToken: next } : {}),
          })
        : await client.restPost("access-analyzer", region, "ListFindingsV2", {
            analyzerArn,
            // Unused permissions within a role that is used are a matter of tuning, not exposure: not asked for.
            filter: { status: { eq: ["ACTIVE"] }, findingType: { eq: Object.keys(UNUSED) } },
            maxResults: 100,
            ...(next ? { nextToken: next } : {}),
          });
    out.push(...arr(body?.findings));
    next = str(body?.nextToken);
    if (!next || out.length >= MAX_ACCESS_FINDINGS) break;
  }
  return [out.slice(0, MAX_ACCESS_FINDINGS), !next];
}

/** A resource's name or ID from its ARN, in the words Keelson's own findings name it. */
export function resourceName(type: string, arn: string): string {
  const res = arn.split(":").slice(5).join(":");
  switch (type) {
    case "AWS::S3::Bucket":
    case "AWS::S3Express::DirectoryBucket":
      return res.split("/")[0];
    case "AWS::IAM::Role":
      return res.split("/").pop() ?? res;
    case "AWS::IAM::User":
      return res.split("/").pop() ?? res;
    case "AWS::KMS::Key":
      return res.replace(/^key\//, "");
    case "AWS::Lambda::Function":
      return res.replace(/^function:/, "").split(":")[0];
    case "AWS::SecretsManager::Secret":
      // Secrets Manager adds six random characters to a secret's ARN.
      return res.replace(/^secret:/, "").replace(/-[A-Za-z0-9]{6}$/, "");
    case "AWS::ECR::Repository":
      return res.replace(/^repository\//, "");
    case "AWS::EC2::Snapshot":
      return res.replace(/^snapshot\//, "");
    case "AWS::RDS::DBSnapshot":
      return res.replace(/^snapshot:/, "");
    case "AWS::RDS::DBClusterSnapshot":
      return res.replace(/^cluster-snapshot:/, "");
    case "AWS::EFS::FileSystem":
      return res.replace(/^file-system\//, "");
    case "AWS::DynamoDB::Table":
    case "AWS::DynamoDB::Stream":
      return res.replace(/^table\//, "").split("/")[0];
    default:
      return res.split(/[/:]/).pop() || res || arn;
  }
}

const ACCOUNT = /^(?:arn:aws[\w-]*:iam::)?(\d{12})(?::|$)/;

function toExternal(analyzer: string, f: Json): AwsAccessFinding | null {
  const type = str(f?.resourceType);
  const arn = str(f?.resource);
  if (!type || !arn) return null;
  const accounts = new Set<string>();
  const others = new Set<string>();
  let anyone = f.isPublic === true;
  for (const [key, value] of Object.entries((f.principal ?? {}) as Record<string, unknown>)) {
    for (const v of Array.isArray(value) ? value : [value]) {
      const s = String(v);
      if (s === "*") anyone = true;
      else if (key === "AWS" && ACCOUNT.test(s)) accounts.add(ACCOUNT.exec(s)![1]);
      else
        others.add(
          key === "Federated"
            ? "an identity provider"
            : key === "Service"
              ? "a service"
              : key === "CanonicalUser"
                ? "an S3 canonical user"
                : "another principal",
        );
    }
  }
  return {
    analyzer,
    kind: "external",
    resourceType: type,
    resource: resourceName(type, arn),
    public: anyone,
    ...(accounts.size ? { accounts: [...accounts].slice(0, 10) } : {}),
    ...(others.size ? { others: [...others] } : {}),
    conditioned: Object.keys(f.condition ?? {}).length > 0,
    actions: arr(f.action).map(String).slice(0, 5),
  };
}

function toUnused(analyzer: string, f: Json): AwsAccessFinding | null {
  const kind = UNUSED[String(f?.findingType ?? "")];
  const type = str(f?.resourceType);
  const arn = str(f?.resource);
  if (!kind || !type || !arn) return null;
  return { analyzer, kind, resourceType: type, resource: resourceName(type, arn) };
}
