// What Security Command Center reports (detectors.ts reads it). Its threats are a check
// of Keelson's with `reportedBy`, listed, filtered and triaged like any other finding and
// never scored. Its misconfigurations come from Security Health Analytics, which reads
// the settings Keelson's own checks read: each one confirms the matching finding of
// Keelson's on the same resource, and is dropped when there is none, since Keelson
// judges that setting itself (and may judge it passing for a reason it can see).

import { defineChecks } from "./define.ts";
import { GLOBAL, type GcpSccFinding } from "../types.ts";
import type { Severity } from "../../../core/types.ts";

/**
 * Security Health Analytics' categories and the checks of Keelson's that find the same problem. "*" stands for a check
 * judged once for the whole project, whatever the finding calls the resource.
 */
const CONFIRMS: Record<string, { checks: string[]; project?: true }> = {
  PUBLIC_BUCKET_ACL: { checks: ["GCS-001"] },
  BUCKET_POLICY_ONLY_DISABLED: { checks: ["GCS-002"] },
  OPEN_SSH_PORT: { checks: ["GCN-001", "GCN-004"] },
  OPEN_RDP_PORT: { checks: ["GCN-002", "GCN-004"] },
  OPEN_FIREWALL: { checks: ["GCN-001", "GCN-002", "GCN-003", "GCN-004"] },
  OPEN_CASSANDRA_PORT: { checks: ["GCN-003", "GCN-004"] },
  OPEN_ELASTICSEARCH_PORT: { checks: ["GCN-003", "GCN-004"] },
  OPEN_MEMCACHED_PORT: { checks: ["GCN-003", "GCN-004"] },
  OPEN_MONGODB_PORT: { checks: ["GCN-003", "GCN-004"] },
  OPEN_MYSQL_PORT: { checks: ["GCN-003", "GCN-004"] },
  OPEN_POSTGRESQL_PORT: { checks: ["GCN-003", "GCN-004"] },
  OPEN_REDIS_PORT: { checks: ["GCN-003", "GCN-004"] },
  OPEN_SQL_SERVER_PORT: { checks: ["GCN-003", "GCN-004"] },
  OPEN_TELNET_PORT: { checks: ["GCN-003", "GCN-004"] },
  DEFAULT_NETWORK: { checks: ["GCN-005"], project: true },
  LEGACY_NETWORK: { checks: ["GCN-006"] },
  FLOW_LOGS_DISABLED: { checks: ["GCN-007"] },
  PUBLIC_SQL_INSTANCE: { checks: ["GCD-001"] },
  SSL_NOT_ENFORCED: { checks: ["GCD-002"] },
  AUTO_BACKUP_DISABLED: { checks: ["GCD-003"] },
  PUBLIC_DATASET: { checks: ["GCD-007"] },
  OS_LOGIN_DISABLED: { checks: ["GCC-006"], project: true },
  COMPUTE_PROJECT_WIDE_SSH_KEYS_ALLOWED: { checks: ["GCC-005"] },
  COMPUTE_SERIAL_PORTS_ENABLED: { checks: ["GCC-008"] },
  COMPUTE_SECURE_BOOT_DISABLED: { checks: ["GCC-009"] },
  DEFAULT_SERVICE_ACCOUNT_USED: { checks: ["GCC-003"] },
  FULL_API_ACCESS: { checks: ["GCC-002"] },
  PUBLIC_COMPUTE_IMAGE: { checks: ["GCC-010"] },
  ADMIN_SERVICE_ACCOUNT: { checks: ["GCI-002"] },
  USER_MANAGED_SERVICE_ACCOUNT_KEY: { checks: ["GCI-004"] },
  SERVICE_ACCOUNT_KEY_NOT_ROTATED: { checks: ["GCI-005"] },
  ESSENTIAL_CONTACTS_NOT_CONFIGURED: { checks: ["GCI-014"], project: true },
  API_KEY_APIS_UNRESTRICTED: { checks: ["GCI-015"] },
  API_KEY_APPS_UNRESTRICTED: { checks: ["GCI-015"] },
  API_KEY_NOT_ROTATED: { checks: ["GCI-017"] },
  KMS_PUBLIC_KEY: { checks: ["GCK-001"] },
  KMS_KEY_NOT_ROTATED: { checks: ["GCK-002"] },
  MASTER_AUTHORIZED_NETWORKS_DISABLED: { checks: ["GCG-001"] },
  LEGACY_AUTHORIZATION_ENABLED: { checks: ["GCG-002"] },
  AUTO_UPGRADE_DISABLED: { checks: ["GCG-007"] },
  WEB_UI_ENABLED: { checks: ["GCG-008"] },
  SHIELDED_NODES_DISABLED: { checks: ["GCG-009"] },
  NETWORK_POLICY_DISABLED: { checks: ["GCG-010"] },
  PRIVATE_CLUSTER_DISABLED: { checks: ["GCG-011"] },
  WEAK_SSL_POLICY: { checks: ["GCE-001"] },
};

const SEVERITY: Record<GcpSccFinding["severity"], Severity> = { CRITICAL: "critical", HIGH: "high", MEDIUM: "medium" };

/** "Persistence: IAM Anomalous Grant" stays as it is; "PUBLIC_BUCKET_ACL" reads "Public bucket ACL". */
const titleOf = (category: string) =>
  /[a-z]/.test(category)
    ? category
    : category
        .toLowerCase()
        .replace(/_/g, " ")
        .replace(/\b(acl|ssh|rdp|ssl|api|kms|iam)\b/g, (w) => w.toUpperCase())
        .replace(/^./, (c) => c.toUpperCase());

export default defineChecks(
  {
    "GCT-001": {
      category: "Monitoring",
      severity: "high",
      reportedBy: "security_command_center",
      docs: "https://cloud.google.com/security-command-center/docs/concepts-security-command-center-overview",
      requires: ["securityCommandCenter"],
      title: "Security Command Center reports a threat",
      why: "Security Command Center's threat detectors watch the project's logs and workloads and report what looks like an attack under way: an anomalous grant, a service account key used from an unusual place, cryptocurrency mining, a known malicious domain. Each is activity, not a setting.",
      fix: "Open the finding in Security Command Center and follow its next steps. When it is expected, mute it there or mark it here as accepted; when it isn't, treat it as an incident: disable the credentials it names and isolate the resource.",
    },
  },
  ({ inv, d }, report) => {
    for (const f of inv.securityCommandCenter ?? []) {
      const where = { zone: GLOBAL, resource: `${f.resource} (${f.category})`, pass: false, link: d.securityCommandCenter };
      if (f.class === "THREAT") {
        report("GCT-001", {
          ...where,
          severity: SEVERITY[f.severity],
          title: titleOf(f.category),
          detail: `${f.category}, ${f.severity.toLowerCase()} severity, on ${f.resourceType ?? "the resource"} ${f.resource}. Last seen ${f.eventTime?.slice(0, 10) ?? "at an unknown time"}.`,
          evidence: { category: f.category, findingClass: f.class, severity: f.severity, resourceType: f.resourceType, eventTime: f.eventTime },
        });
        continue;
      }
      const confirms = CONFIRMS[f.category];
      if (confirms)
        report("GCT-001", {
          ...where,
          covers: { checks: confirms.checks, ids: confirms.project ? ["*"] : [f.resource], what: f.category, only: true },
        });
    }
  },
);
