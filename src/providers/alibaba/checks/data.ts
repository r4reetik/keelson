// ApsaraDB RDS, Tair (Redis) and ApsaraDB for MongoDB. On Alibaba Cloud an IP
// whitelist, not a security group, decides who can connect, so a whitelist that
// admits every address is judged with the instance's endpoints: open to the
// internet when it also has a public connection string, open to the whole network
// when it doesn't. Tair and MongoDB can also let clients in the VPC connect without
// a password ("password-free access"), which turns any foothold in the VPC into the
// data. Then TLS, judged by where its traffic travels, and encryption at rest.

import { defineChecks, list } from "./define.ts";
import { withAdmits } from "../../../core/admits.ts";

export default defineChecks(
  {
    "LDB-001": {
      category: "Attack surface",
      severity: "critical",
      docs: "https://www.alibabacloud.com/help/en/rds/apsaradb-rds-for-mysql/configure-an-ip-address-whitelist-for-an-apsaradb-rds-for-mysql-instance",
      requires: ["databases"],
      title: "Database whitelist admits every address",
      why: "ApsaraDB instances (RDS, Tair and MongoDB) accept connections only from the addresses in their whitelist. This one admits 0.0.0.0/0, so with a public endpoint anyone on the internet can try its passwords and its protocol's bugs; without one, every host that can reach the network can.",
      fix: "1. In the instance's console → Whitelist Settings, replace 0.0.0.0/0 with the addresses or security groups of the applications that connect. 2. Release the public endpoint if nothing outside Alibaba Cloud needs it.",
    },
    "LDB-002": {
      category: "TLS & HTTPS",
      severity: "medium",
      docs: "https://www.alibabacloud.com/help/en/rds/apsaradb-rds-for-mysql/configure-ssl-encryption-for-an-apsaradb-rds-for-mysql-instance",
      requires: ["databases"],
      title: "Database accepts connections without TLS",
      why: "Without TLS, credentials and query results cross the network in plain text. Over a public endpoint that is the internet; inside a VPC it is readable by anything on the path between the application and the database.",
      fix: "In the instance's console → Data Security (RDS) or TLS Settings (Tair, MongoDB), turn on TLS for the endpoint the applications use, then have the clients connect with TLS.",
    },
    "LDB-003": {
      category: "Platform",
      severity: "low",
      docs: "https://www.alibabacloud.com/help/en/rds/apsaradb-rds-for-mysql/configure-tde-for-an-apsaradb-rds-for-mysql-instance",
      requires: ["databases"],
      title: "Database storage isn't encrypted",
      why: "Transparent data encryption is off, so the database's files and backups are stored unencrypted, and a copied backup carries the data in the clear. Access to the instance itself matters more: this is the last line, not the first.",
      fix: "In the RDS console → the instance → Data Security → TDE, turn on TDE with a KMS key. It can't be turned off again, so check the engine version's notes first.",
    },
    "LDB-004": {
      category: "Identity & access",
      severity: "high",
      docs: "https://www.alibabacloud.com/help/en/redis/user-guide/enable-password-free-access",
      requires: ["redis", "mongodb"],
      title: "Tair or MongoDB lets clients in the VPC connect without a password",
      why: "Password-free access is on: any client in the VPC whose address the whitelist admits can read and change every key or document without credentials. One compromised instance, container or function in the VPC is then the whole data store, with nothing in its logs to tell an attacker from the application.",
      fix: "In the instance's console → Instance Information (Tair) or Database Connections (MongoDB), turn password-free access off and give each application its own account with only the permissions it needs. Narrow the whitelist to the applications' addresses.",
    },
    "LDB-005": {
      category: "Platform",
      severity: "low",
      docs: "https://www.alibabacloud.com/help/en/rds/apsaradb-rds-for-mysql/use-the-log-backup-feature",
      requires: ["databases", "databaseBackups"],
      title: "RDS database can't be restored to a point in time",
      why: "Log backup is off, so the database can only go back to its last data backup. Everything written between that backup and a deleted table, a bad migration or ransomware is lost.",
      fix: "In the RDS console → the instance → Backup and Restoration → Backup Strategy, turn on log backup, and keep the logs at least as long as it takes to notice a mistake (7 days or more).",
    },
    "LDB-006": {
      category: "Platform",
      severity: "low",
      docs: "https://www.alibabacloud.com/help/en/rds/product-overview/overview-of-apsaradb-rds-editions",
      requires: ["databases", "databaseZones"],
      title: "RDS databases run on a single node or in a single zone",
      why: "A Basic Edition instance has no standby, so a failed host takes the database down until a new one is built. An instance whose standby is in the same zone goes down with that zone. Everything that depends on the database stops with it.",
      fix: "1. For the databases that have to stay up, change Basic Edition to High-availability or Cluster Edition. 2. Move the standby to another zone (Migrate Instance Across Zones). 3. Accept the risk for development and test databases.",
    },
  },
  ({ inv, d }, report) => {
    for (const r of inv.regions) {
      // One finding per region: primary instances only. One whose zones are unknown never makes a pass.
      const placed = (r.databases ?? []).filter((db) => db.placement !== undefined);
      const weak = placed.filter((db) => db.placement === "one node" || db.placement === "one zone");
      if (weak.length || (placed.length && placed.every((db) => db.placement)))
        report("LDB-006", {
          zone: r.name,
          resource: r.name,
          pass: !weak.length,
          detail: weak.length ? list(weak.map((db) => `${db.name || db.id} (${db.placement})`)) : "",
          link: d.databases(r.name),
        });
      for (const db of r.databases ?? []) {
        const resource = db.name && db.name !== db.id ? `${db.name} (${db.id})` : db.id;
        const link = d.database(r.name, db.id, db.service);
        // "RDS MySQL", "Redis 7.0", "MongoDB 6.0": Tair and MongoDB name their engine after the product already.
        const what = db.service === "rds" ? `RDS ${db.engine}` : db.engine;
        const open = db.openWhitelist.length > 0;
        report("LDB-001", {
          zone: r.name,
          resource,
          pass: !open,
          severity: open && !db.publicEndpoint ? "medium" : undefined,
          detail: open
            ? `${what} whitelist allows ${db.openWhitelist.join(", ")}${db.publicEndpoint ? ", and it has a public endpoint" : ", with no public endpoint: every host on the network can connect"}`
            : "",
          evidence: withAdmits(
            open && db.publicEndpoint
              ? {
                  chain: [
                    { label: "Public endpoint", value: `${what} instance ${resource} has a connection string on the internet` },
                    { label: "Whitelist", value: db.openWhitelist.join(", ") },
                    ...(db.passwordFree ? [{ label: "Password-free access", value: "On for clients in the VPC" }] : []),
                  ],
                }
              : null,
            open ? (db.whitelist ?? []) : [],
          ),
          link,
        });
        if (db.ssl != null)
          report("LDB-002", {
            zone: r.name,
            resource,
            pass: db.ssl,
            // Plain text over the internet is worse than plain text inside the VPC.
            severity: db.ssl || db.publicEndpoint ? undefined : "low",
            detail: db.ssl ? "" : `TLS is off (${what})${db.publicEndpoint ? ", and it has a public endpoint" : ", reached only inside the VPC"}`,
            link,
          });
        if (db.tde != null) report("LDB-003", { zone: r.name, resource, pass: db.tde, detail: db.tde ? "" : `TDE is off (${what})`, link });
        if (db.logBackup != null)
          report("LDB-005", { zone: r.name, resource, pass: db.logBackup, detail: db.logBackup ? "" : `Log backup is off (${what})`, link });
        if (db.passwordFree != null)
          report("LDB-004", {
            zone: r.name,
            resource,
            pass: !db.passwordFree,
            severity: db.passwordFree && open ? "critical" : undefined,
            detail: db.passwordFree
              ? `${what} accepts clients in the VPC without a password${open ? `, and its whitelist allows ${db.openWhitelist.join(", ")}` : ""}`
              : "",
            evidence: db.passwordFree
              ? withAdmits(
                  {
                    chain: [
                      { label: "Password-free access", value: `${what} instance ${resource}: clients in the VPC need no password` },
                      { label: "Whitelist", value: open ? `${db.openWhitelist.join(", ")}: every address` : "Limited to the listed addresses" },
                    ],
                  },
                  db.whitelist ?? [],
                )
              : null,
            link,
          });
      }
    }
  },
);
