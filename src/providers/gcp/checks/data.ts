// Where data lives: Cloud SQL (who may connect, TLS, backups and the flags that
// widen what a login can do), Memorystore for Redis, BigQuery datasets shared with
// everyone or outside the entity, and Pub/Sub topics anyone can use. Judged the way
// each service works: a Cloud SQL instance's authorized networks, not a firewall,
// decide who reaches its public address.

import { withAdmits } from "../../../core/admits.ts";
import { defineChecks, list } from "./define.ts";
import { GLOBAL } from "../types.ts";

const OPEN = new Set(["0.0.0.0/0", "::/0"]);
/** SQL Server flags that let a login reach beyond its database, run code or trust contained users. */
const SQLSERVER_FLAGS: Record<string, string> = {
  "cross db ownership chaining": "on",
  "external scripts enabled": "on",
  "contained database authentication": "on",
  "remote access": "on",
};

export default defineChecks(
  {
    "GCD-001": {
      category: "Attack surface",
      severity: "critical",
      docs: "https://cloud.google.com/sql/docs/mysql/authorize-networks",
      requires: ["sql"],
      title: "Cloud SQL instance accepts connections from anywhere",
      why: "The instance has a public address and an authorized network of 0.0.0.0/0, so anyone on the internet can reach the database's login. Databases are scanned for constantly; a weak or reused password, or a default user, is all it takes.",
      fix: "1. Remove 0.0.0.0/0 from Connections → Networking → Authorized networks. 2. Connect applications through the Cloud SQL Auth Proxy or a private address instead. 3. Enforce sql.restrictAuthorizedNetworks on the organization.",
    },
    "GCD-002": {
      category: "TLS & HTTPS",
      severity: "medium",
      docs: "https://cloud.google.com/sql/docs/mysql/configure-ssl-instance",
      requires: ["sql"],
      title: "Cloud SQL instance accepts unencrypted connections",
      why: "Clients may connect without TLS, so passwords and query results can cross the network in the clear. On a public address that is the internet; inside the VPC it is anyone who can watch its traffic.",
      fix: "Under Connections → Security, set SSL mode to Allow only SSL connections, or require trusted client certificates. The Cloud SQL Auth Proxy and connectors encrypt on their own.",
    },
    "GCD-003": {
      category: "Platform",
      severity: "low",
      docs: "https://cloud.google.com/sql/docs/mysql/backup-recovery/backups",
      requires: ["sql"],
      title: "Cloud SQL instance has no automated backups",
      why: "Without backups, a deleted table, a bad migration or ransomware that wipes the database can't be undone.",
      fix: "Turn on automated backups and point-in-time recovery under the instance's Backups tab.",
    },
    "GCD-004": {
      category: "Platform",
      severity: "low",
      docs: "https://cloud.google.com/sql/docs/mysql/flags",
      requires: ["sql"],
      title: "Cloud SQL flag lets logins reach beyond their database",
      why: "MySQL's local_infile lets a client make the server read local files into a table; SQL Server's cross database ownership chaining, external scripts, contained database authentication and remote access let a login run code, act in other databases or skip server-level logins. Each turns one compromised login into more.",
      fix: "Set the listed flags to off under the instance's Edit → Flags, unless an application needs them, and restart when Cloud SQL asks.",
    },
    "GCD-005": {
      category: "Identity & access",
      severity: "medium",
      docs: "https://cloud.google.com/memorystore/docs/redis/about-redis-auth",
      requires: ["redis"],
      title: "Memorystore for Redis has no AUTH",
      why: "Any machine in the authorized network can connect and read or change every key, with no password. One compromised instance or pod in the VPC gets the whole cache, and often the sessions in it.",
      fix: "Turn on AUTH on the instance, put the AUTH string in Secret Manager, and have clients send it.",
    },
    "GCD-006": {
      category: "TLS & HTTPS",
      severity: "low",
      docs: "https://cloud.google.com/memorystore/docs/redis/about-in-transit-encryption",
      requires: ["redis"],
      title: "Memorystore for Redis doesn't encrypt connections",
      why: "Without in-transit encryption, data and the AUTH string cross the network in the clear.",
      fix: "In-transit encryption is set when an instance is created: create one with it on, move the data, and switch clients to TLS.",
    },
    "GCD-007": {
      category: "Attack surface",
      severity: "high",
      docs: "https://cloud.google.com/bigquery/docs/control-access-to-resources-iam",
      requires: ["bigquery"],
      title: "BigQuery dataset anyone can read",
      why: "The dataset's access list gives a role to allUsers or allAuthenticatedUsers (anyone signed in to any Google account). Anyone can query its tables, on your data and, depending on the role, your bill.",
      fix: "In BigQuery → the dataset → Sharing → Permissions, remove allUsers and allAuthenticatedUsers. Share with your own groups, or publish a copy as an Analytics Hub listing if it is meant to be public.",
    },
    "GCD-008": {
      category: "Identity & access",
      severity: "medium",
      docs: "https://cloud.google.com/bigquery/docs/control-access-to-resources-iam",
      requires: ["bigquery"],
      title: "BigQuery dataset is shared outside the entity",
      why: "The dataset's access list names users, groups or whole domains outside the organization's and the entity's own domains. They can read its tables directly, outside any review of the project's IAM policy.",
      fix: "Remove the outside entries under the dataset's Sharing → Permissions, or add the partner's domain to this entity in Keelson if the sharing is intended.",
    },
    "GCD-009": {
      category: "Attack surface",
      severity: "high",
      docs: "https://cloud.google.com/pubsub/docs/access-control",
      requires: ["pubsub"],
      title: "Pub/Sub topic anyone can use",
      why: "The topic's IAM policy gives a role to allUsers or allAuthenticatedUsers. Anyone can publish messages that your subscribers will act on, or attach a subscription and read everything published.",
      fix: "Remove allUsers and allAuthenticatedUsers from the topic's permissions, and grant publisher and subscriber roles to the service accounts that use it.",
    },
    "GCD-010": {
      category: "Platform",
      severity: "low",
      docs: "https://cloud.google.com/sql/docs/mysql/high-availability",
      requires: ["sql"],
      title: "Cloud SQL databases run in a single zone",
      why: "A Cloud SQL instance without high availability runs in one zone. When that zone has an outage, the database and everything that depends on it are down until the zone is back or somebody restores a backup elsewhere.",
      fix: "For the databases that have to stay up, edit the instance and set its availability to Multiple zones (highly available). It restarts the instance and roughly doubles its cost, so accept the risk for development and test databases.",
    },
  },
  ({ inv, d, internal }, report) => {
    for (const s of inv.sql ?? []) {
      const where = { zone: s.region, resource: s.name, link: d.sql(s.name) };
      const open = s.publicIp ? s.authorized.filter((n) => OPEN.has(n.value)) : [];
      report("GCD-001", {
        ...where,
        pass: !open.length,
        detail: open.length ? `Public address ${s.publicIp}, authorized network ${list(open.map((n) => (n.name ? `${n.value} (${n.name})` : n.value)))}` : "",
        evidence: open.length
          ? withAdmits(
              null,
              s.authorized.map((n) => n.value),
            )
          : null,
      });
      const plain = s.sslMode === "ALLOW_UNENCRYPTED_AND_ENCRYPTED";
      report("GCD-002", {
        ...where,
        pass: !plain,
        severity: plain && !s.publicIp ? "low" : undefined,
        detail: plain ? `SSL mode allows unencrypted connections${s.publicIp ? ", on a public address" : ""}` : "",
      });
      if (!s.replica) report("GCD-003", { ...where, pass: s.backups, detail: s.backups ? "" : "Automated backups are off" });
      const flags = [
        ...(s.engine === "mysql" && s.flags.local_infile === "on" ? ["local_infile"] : []),
        ...(s.engine === "sqlserver"
          ? Object.entries(SQLSERVER_FLAGS)
              .filter(([k, v]) => s.flags[k] === v)
              .map(([k]) => k)
          : []),
      ];
      if (s.engine === "mysql" || s.engine === "sqlserver")
        report("GCD-004", { ...where, pass: !flags.length, detail: flags.length ? `${list(flags)} on` : "" });
    }

    // One finding per region: primaries only, since a replica follows its primary. One whose setting is unknown never makes a pass.
    const primaries = (inv.sql ?? []).filter((s) => !s.replica);
    for (const region of new Set(primaries.map((s) => s.region))) {
      const here = primaries.filter((s) => s.region === region);
      const single = here.filter((s) => s.regional === false).map((s) => s.name);
      if (!single.length && here.some((s) => s.regional == null)) continue;
      report("GCD-010", {
        zone: region,
        resource: region,
        pass: !single.length,
        detail: single.length ? `In one zone: ${list(single)}` : "",
        link: d.sqlInstances,
      });
    }

    for (const r of inv.redis ?? []) {
      const where = { zone: r.region, resource: r.name, link: d.redis(r.region, r.name) };
      report("GCD-005", { ...where, pass: r.authEnabled, detail: r.authEnabled ? "" : `No AUTH; reachable from network ${r.network}` });
      report("GCD-006", { ...where, pass: r.transitEncryption, detail: r.transitEncryption ? "" : "In-transit encryption is off" });
    }

    for (const ds of inv.datasets ?? []) {
      const where = { zone: GLOBAL, resource: ds.id, link: d.dataset(ds.id) };
      report("GCD-007", { ...where, pass: !ds.publicAccess.length, detail: ds.publicAccess.length ? list(ds.publicAccess) : "" });
      if (internal.size) {
        const outside = ds.outsiders.filter((m) => {
          const domain = m.startsWith("domain:") ? m.slice(7) : m.split("@")[1];
          return !!domain && !internal.has(domain.toLowerCase()) && !m.endsWith(".gserviceaccount.com");
        });
        report("GCD-008", {
          ...where,
          pass: !outside.length,
          confidence: outside.length ? "likely" : undefined,
          detail: outside.length ? `Shared with ${list(outside)}` : "",
        });
      }
    }

    for (const t of inv.topics ?? [])
      report("GCD-009", {
        zone: GLOBAL,
        resource: t.name,
        pass: !t.publicRoles.length,
        detail: t.publicRoles.length ? list(t.publicRoles.map((r) => `${r.member} ${r.role}`)) : "",
        link: d.topic(t.name),
      });
  },
);
