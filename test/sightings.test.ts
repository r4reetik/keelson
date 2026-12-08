// What Sonar saw from outside, joined onto cloud findings about rules that let someone
// in (src/server/sightings.ts): tied to the addresses the rule reaches and the ports
// it is about, said only as far as it is true (Shodan not reporting a port isn't the
// port being closed), never a change of severity, never across entities, and shown in
// the finding, the Findings filter and the CSV. Addresses are documentation ranges.

import { test, describe, before, after } from "node:test";
import assert from "node:assert/strict";
import { aboutPorts, accountIndex, sightingsOf, type SightingInput, type SonarIndex } from "../src/server/sightings.ts";
import { addressesNamed } from "../src/server/locate.ts";
import { matchesSeen, portsText, sightingText, sightingsLine } from "../src/shared/sightings.ts";
import { filterFindings } from "../src/shared/filters.ts";
import type { Finding, ScanSnapshot } from "../src/shared/api.ts";
import { installMockCloudflare, MOCK_ACCOUNT } from "../dev/mock/cloudflare.ts";
import { installMockAws, MOCK_AWS_ACCOUNT, MOCK_AWS_DB_IP, MOCK_AWS_IP } from "../dev/mock/aws.ts";
import { installMockInternet, MOCK_SHODAN_KEY } from "../dev/mock/internet.ts";
import { seedAws, seedInternet } from "../dev/mock/accounts.ts";
import { pacing } from "../src/providers/internet/client.ts";
import { makeApp } from "./helpers/app.ts";

const WEB = "203.0.113.10";
const DB = "203.0.113.20";
const NEW = "203.0.113.30";

const snap: Partial<ScanSnapshot> = {
  links: {
    awsExposure: [
      { ip: WEB, account: "example", region: "eu-west-1", resource: "instance web-1 (i-1)", open: [{ protocol: "tcp", from: 22, to: 22, groups: ["admin"] }] },
      { ip: NEW, account: "example", region: "eu-west-1", resource: "instance web-2 (i-2)", open: [{ protocol: "tcp", from: 22, to: 22, groups: ["admin"] }] },
      {
        ip: DB,
        account: "example",
        region: "eu-west-1",
        resource: "RDS network interface",
        open: [{ protocol: "-1", from: null, to: null, groups: ["legacy"] }],
      },
      // The same group name in another region is another group.
      {
        ip: "203.0.113.40",
        account: "example",
        region: "us-east-1",
        resource: "instance far (i-3)",
        open: [{ protocol: "tcp", from: 22, to: 22, groups: ["admin"] }],
      },
    ],
  },
  resources: {
    rows: [
      {
        kind: "RDS instance",
        group: "Databases",
        id: "orders",
        name: "orders",
        region: "eu-west-1",
        exposure: `Public address ${DB}`,
        facts: [],
        link: null,
        findings: { critical: 0, high: 0, medium: 0, low: 0 },
        byId: true,
      },
    ],
    regions: [],
  } as unknown as ScanSnapshot["resources"],
};

const sonar: SonarIndex = {
  askedAt: "2026-12-08T03:00:00.000Z",
  addresses: new Map([
    [
      WEB,
      {
        seen: true,
        ports: [22, 443],
        products: ["OpenSSH 8.9p1"],
        vulns: 0,
        lastSeen: "2026-12-06T10:00:00.000Z",
        via: "api" as const,
        services: [
          { port: 22, transport: "tcp", product: "OpenSSH 8.9p1" },
          { port: 443, transport: "tcp", product: null },
        ],
      },
    ],
    [DB, { seen: true, ports: [443], products: [], vulns: 0, lastSeen: null, via: "internetdb" as const }],
    ["203.0.113.40", { seen: false, ports: [], products: [], vulns: 0, lastSeen: null }],
  ]),
};

const finding = (o: Partial<SightingInput>): SightingInput => ({
  provider: "aws",
  checkId: "ANW-001",
  title: "Security group opens SSH or RDP to the internet",
  resource: "admin (sg-1)",
  detail: "SSH: tcp 22 from 0.0.0.0/0, reachable on 2 public addresses: web-1 (i-1), web-2 (i-2)",
  zone: "eu-west-1",
  evidence: { admits: ["0.0.0.0/0"] },
  ...o,
});

test("a security group's finding says what Shodan saw on the addresses it reaches, in its region, on its ports", () => {
  const v = sightingsOf(finding({}), accountIndex(snap), sonar)!;
  assert.deepEqual(v.about, [22], "the title names SSH and RDP; the group opens only 22");
  assert.equal(v.seen, true);
  assert.deepEqual(
    v.items.map((i) => [i.ip, i.status]),
    [
      [WEB, "seen"],
      [NEW, "unasked"],
    ],
    "seen first; another region's group of the same name isn't this one",
  );
  assert.deepEqual(v.items[0].ports, [{ port: 22, transport: "tcp", product: "OpenSSH 8.9p1" }]);
  assert.equal(sightingText(v.items[0], v), `Shodan saw tcp 22 (OpenSSH 8.9p1) answering on ${WEB}, last on 2026-12-06.`);
  assert.equal(sightingText(v.items[1], v), `Sonar's latest scan, on 2026-12-08, didn't ask Shodan about ${NEW}.`);
});

test("a port Shodan didn't report is said as that, never as closed", () => {
  const v = sightingsOf(finding({ resource: "admin (sg-1)", detail: "SSH: tcp 22 from 0.0.0.0/0" }), accountIndex(snap), {
    ...sonar,
    addresses: new Map([[WEB, { ...sonar.addresses.get(WEB)!, ports: [443], services: [{ port: 443, transport: "tcp", product: null }] }]]),
  })!;
  const quiet = v.items.find((i) => i.ip === WEB)!;
  assert.equal(quiet.status, "quiet");
  assert.equal(v.seen, false);
  const text = sightingText(quiet, v);
  assert.equal(text, `Shodan didn't report tcp 22 on ${WEB} when Sonar asked on 2026-12-08; it reported tcp 443.`);
  assert.doesNotMatch(text, /closed|not open|safe/i);
  assert.equal(
    portsText([
      { port: 443, transport: null, product: null },
      { port: 5432, transport: null, product: null },
    ]),
    "ports 443 and 5432",
    "InternetDB doesn't say the transport",
  );
  assert.equal(matchesSeen(v, "no"), true);
  assert.equal(matchesSeen(v, "yes"), false);
});

test("a rule that allows all traffic is about every port, and a database row is found by its ID", () => {
  const v = sightingsOf(
    finding({
      checkId: "ANW-003",
      title: "Security group allows all traffic from the internet",
      resource: "legacy (sg-9)",
      detail: "all traffic from 0.0.0.0/0",
    }),
    accountIndex(snap),
    sonar,
  )!;
  assert.equal(v.about, null);
  assert.deepEqual(v.items[0].ports, [{ port: 443, transport: null, product: null }]);
  assert.equal(sightingText(v.items[0], v), `Shodan's InternetDB saw port 443 answering on ${DB} (Sonar asked on 2026-12-08).`);

  const db = sightingsOf(
    finding({
      checkId: "ADB-001",
      title: "Database is publicly accessible",
      resource: "orders",
      detail: "Public address, and database allows port 5432 from the internet",
    }),
    accountIndex(snap),
    sonar,
  )!;
  assert.deepEqual(db.about, [5432]);
  assert.deepEqual(
    db.items.map((i) => [i.ip, i.status]),
    [[DB, "quiet"]],
  );
});

test("only findings about a rule that lets someone in, and only addresses Sonar or the account knows", () => {
  assert.equal(sightingsOf(finding({ evidence: null }), accountIndex(snap), sonar), undefined, "no admits: not about who a rule lets in");
  assert.equal(sightingsOf(finding({ provider: "internet" }), accountIndex(snap), sonar), undefined, "Sonar's own findings already are Shodan's");
  const named = sightingsOf(
    finding({ resource: "other (sg-5)", detail: `Reachable at 198.51.100.200 and ${WEB}; partner 192.0.2.0/24` }),
    accountIndex(snap),
    sonar,
  )!;
  assert.deepEqual(
    named.items.map((i) => i.ip),
    [WEB],
    "an address nobody in the entity knows isn't asked about",
  );
  assert.deepEqual(addressesNamed({ resource: "x", detail: "from 192.0.2.0/24 to 198.51.100.7", evidence: { admits: ["203.0.113.0/24"] } }), ["198.51.100.7"]);
});

test("the ports a finding is about come from its title and stated ports, not from names in its detail", () => {
  const all = [{ protocol: "-1", from: null, to: null, groups: ["g"] }];
  assert.equal(aboutPorts({ checkId: "ANW-003", title: "Security group allows all traffic", detail: "reachable on ssh-bastion (i-1)" }, all), null);
  assert.deepEqual(aboutPorts({ checkId: "GCN-003", title: "Database port open", detail: "PostgreSQL: tcp 5432" }, null), [5432]);
  assert.deepEqual(
    aboutPorts({ checkId: "X", title: "Open to the internet", detail: "" }, [{ protocol: "tcp", from: 8080, to: 8081, groups: ["g"] }]),
    [8080, 8081],
  );
  assert.equal(aboutPorts({ checkId: "X", title: "Open to the internet", detail: "" }, [{ protocol: "tcp", from: 1, to: 65535, groups: ["g"] }]), null);
  // A Cloudflare origin's finding is about the web ports it states, or "web traffic", not every port Shodan saw.
  assert.deepEqual(
    aboutPorts({ checkId: "ATS-001", title: "Origin IP of a proxied host is exposed", detail: "lets anyone connect on ports 80 or 443" }, null),
    [80, 443],
  );
  assert.deepEqual(
    aboutPorts({ checkId: "XP-006", title: "Origin accepts traffic from the whole internet", detail: "web allows web traffic from anywhere" }, null),
    [80, 443],
  );
  assert.deepEqual(aboutPorts({ checkId: "X", title: "Open", detail: "ports 80, 443 and 8443; SSH: tcp:22" }, null), [22, 80, 443, 8443]);
  assert.deepEqual(aboutPorts({ checkId: "X", title: "Open", detail: "port 22, 10.0.0.1 behind it" }, null), [22], "an address's first part isn't a port");
});

test("a row's address is the one it has, not the first address of a range it lets in", () => {
  const idx = accountIndex({
    resources: {
      rows: [
        {
          kind: "Cloud SQL instance",
          group: "Databases",
          id: "orders-db",
          name: "orders-db",
          region: "us-central1",
          exposure: `Public address ${DB}, authorized 0.0.0.0/0, 192.0.2.0/25`,
          facts: [],
          link: null,
          findings: { critical: 0, high: 0, medium: 0, low: 0 },
        },
      ],
      regions: [],
    } as unknown as ScanSnapshot["resources"],
  });
  assert.deepEqual(idx.rows[0].ips, [DB]);
  assert.deepEqual([...idx.held], [DB]);
});

describe("through the app, against the mock AWS account and Sonar", () => {
  let restore: () => void;
  const paced = { ...pacing };
  before(() => {
    for (const k of Object.keys(pacing) as (keyof typeof pacing)[]) pacing[k] = 0;
    const cf = installMockCloudflare();
    const aws = installMockAws();
    const net = installMockInternet();
    restore = () => {
      net();
      aws();
      cf();
    };
  });
  after(() => {
    restore();
    Object.assign(pacing, paced);
  });

  test("findings, the filter, a finding's page and the CSV say what Shodan saw; severity stays", async () => {
    const t = makeApp({ configured: true });
    try {
      seedAws(t.repo, t.vault);
      const ext = seedInternet(t.repo, t.vault, { key: MOCK_SHODAN_KEY });
      await t.scanner.start("test", [MOCK_ACCOUNT, MOCK_AWS_ACCOUNT]).done;
      const before = (await t.json(`/api/findings?scope=a:${MOCK_AWS_ACCOUNT}`)).findings as Finding[];
      assert.ok(!before.some((f) => f.sightings), "nothing to say before Sonar has scanned");
      await t.scanner.start("test", [ext.id]).done;

      const findings = (await t.json(`/api/findings?scope=a:${MOCK_AWS_ACCOUNT}`)).findings as Finding[];
      const db = findings.find((f) => f.checkId === "ANW-002" && f.resource.startsWith("database ("))!;
      assert.equal(db.sightings?.seen, true);
      assert.deepEqual(db.sightings!.items[0], {
        ip: MOCK_AWS_DB_IP,
        status: "seen",
        ports: [{ port: 5432, transport: "tcp", product: "PostgreSQL 15.4" }],
        via: "api",
        lastSeen: db.sightings!.items[0].lastSeen,
      });
      assert.ok(db.sightings!.items[0].lastSeen, "the full API says when Shodan last saw it");
      const rds = findings.find((f) => f.checkId === "ADB-001")!;
      assert.equal(rds.sightings?.seen, true, "the public database, by its resource row's address");

      const ssh = findings.find((f) => f.checkId === "ANW-001" && f.resource.startsWith("admin-access ("))!;
      assert.equal(ssh.sightings?.seen, false);
      assert.deepEqual(ssh.sightings!.about, [22]);
      const web = ssh.sightings!.items.find((i) => i.ip === MOCK_AWS_IP)!;
      assert.equal(web.status, "quiet", "Shodan reported 443 and 5432 on web-1, not 22");
      assert.match(sightingText(web, ssh.sightings!), /didn't report tcp 22 on 198\.51\.100\.50 when Sonar asked on .*; it reported tcp 443 and 5432\./);

      // A sighting never changes a severity: the list says what the scan stored.
      const stored = t.repo.findings.forScan(Number(t.repo.scans.latest(MOCK_AWS_ACCOUNT)!.id), t.repo.settings.get().slaDays);
      for (const f of [db, rds, ssh]) assert.equal(f.severity, stored.find((x) => x.fingerprint === f.fingerprint)!.severity);
      assert.ok(!JSON.stringify(stored).includes("PostgreSQL 15.4"), "nothing of it is stored with a finding");

      assert.deepEqual(
        filterFindings(findings, { seen: "yes" })
          .map((f) => f.fingerprint)
          .sort(),
        findings
          .filter((f) => f.sightings?.seen)
          .map((f) => f.fingerprint)
          .sort(),
      );
      assert.ok(filterFindings(findings, { seen: "no" }).some((f) => f.fingerprint === ssh.fingerprint));

      const one = await t.json(`/api/finding/${db.fingerprint}`);
      assert.equal(one.finding.sightings.seen, true, "a finding's own page has it too");

      const csv = await (await t.call(`/api/export/findings.csv?scope=a:${MOCK_AWS_ACCOUNT}&seen=yes`)).text();
      const [head, ...rows] = csv.replace(/^﻿/, "").split("\r\n");
      assert.ok(head.split(",").includes("seenFromInternet"));
      assert.ok(rows.length >= 2 && rows.every((r) => r.includes("answering on")), "the filter reaches the export, and the column says what was seen");
      assert.ok(rows.some((r) => r.includes(`tcp 5432 (PostgreSQL 15.4) answering on ${MOCK_AWS_DB_IP}`)));
    } finally {
      t.cleanup();
    }
  });

  test("another entity's Sonar says nothing about this entity's findings", async () => {
    const t = makeApp({ configured: true });
    try {
      const other = t.repo.entities.create("Other Group");
      seedAws(t.repo, t.vault);
      const ext = seedInternet(t.repo, t.vault, { entity: other.id, key: MOCK_SHODAN_KEY });
      await t.scanner.start("test", [MOCK_ACCOUNT, MOCK_AWS_ACCOUNT, ext.id]).done;
      const findings = (await t.json(`/api/findings?scope=a:${MOCK_AWS_ACCOUNT}`)).findings as Finding[];
      assert.ok(findings.length > 0);
      assert.ok(!findings.some((f) => f.sightings));
      assert.equal(sightingsLine(undefined), "");
    } finally {
      t.cleanup();
    }
  });
});
