// The rules every Google Cloud check follows, as the other providers' checks do:
// each fails on its case, the well-configured fixture passes everything, and an
// unreadable source skips its checks instead of passing them. Then the judgement
// calls that make the findings worth reading: firewall rules judged by what they
// reach, workload identity turned into the subjects GitHub and GitLab sign, and
// settings inherited from the organization.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { evaluateGcp } from "../src/providers/gcp/engine.ts";
import { GCP_CHECKS } from "../src/providers/gcp/catalog.ts";
import { GCP_MODULES } from "../src/providers/gcp/checks/index.ts";
import { GCP_SOURCES } from "../src/providers/gcp/sources.ts";
import { conditionValues } from "../src/providers/gcp/checks/federation.ts";
import { isServiceAgent, projectOfServiceAccount } from "../src/providers/gcp/checks/define.ts";
import { secretsIn } from "../src/providers/gcp/inventory.ts";
import { gcpLinks, ownOrigins } from "../src/providers/gcp/views.ts";
import { gcpEndpointOf, gcsDangling } from "../src/core/links.ts";
import { CATEGORIES } from "../src/core/categories.ts";
import { CHECKS } from "../src/providers/catalog.ts";
import { providerOfUrl } from "../src/shared/providers.ts";
import { gcpPermissions } from "../src/shared/gcp.ts";
import { DEFAULT_SA, GCP_CASE_OPTS, GCP_CASES, GITHUB_ENTITY, gcpInventory, instance, rule } from "./gcp-cases.ts";
import { opts } from "./fixtures/inventory.ts";

const run = (inv = gcpInventory(), o = {}) => evaluateGcp(inv, opts(o));
const by = (r: ReturnType<typeof run>, id: string) => r.results.filter((x) => x.checkId === id);

test("every Google Cloud check fails on its case", () => {
  const silent = GCP_CHECKS.filter((c) => !run(GCP_CASES[c.id](), GCP_CASE_OPTS[c.id]).findings.some((f) => f.checkId === c.id)).map((c) => c.id);
  assert.deepEqual(silent, [], "these cases don't make their check fail");
});

test("the well-configured Google Cloud project passes every check it evaluates", () => {
  const related = { ...GITHUB_ENTITY, vercelDomains: [], awsEndpoints: [], alibabaEndpoints: [], githubPages: [], gitlabPages: [], dnsAddresses: [] };
  const failing = run(gcpInventory(), { orgDomains: ["example.com"], related }).findings.map((f) => `${f.checkId} ${f.resource}: ${f.detail}`);
  assert.deepEqual(failing, []);
});

test("a Google Cloud check whose source was unreadable reports nothing, even on its failing case", () => {
  const leaked: string[] = [];
  for (const c of GCP_CHECKS)
    for (const source of c.requires ?? []) {
      const inv = { ...GCP_CASES[c.id](), unreadable: [source] };
      if (run(inv, GCP_CASE_OPTS[c.id]).results.some((r) => r.checkId === c.id)) leaked.push(`${c.id} (${source})`);
    }
  assert.deepEqual(leaked, []);
});

test("Google Cloud check metadata: GC… IDs no other platform uses, shared categories, Google's docs, known sources, every module registered", () => {
  const others = new Set(CHECKS.filter((c) => c.provider !== "gcp").map((c) => c.id.slice(0, 2)));
  for (const c of GCP_CHECKS) {
    assert.match(c.id, /^(GC[A-Z]|XP)-\d{3}$/, c.id);
    if (!c.id.startsWith("XP-")) assert.ok(!others.has(c.id.slice(0, 2)), `${c.id}: another platform's checks start the same way`);
    assert.ok((CATEGORIES as readonly string[]).includes(c.category), c.id);
    assert.ok(c.title && c.why && c.fix, c.id);
    if (!c.id.startsWith("XP-")) assert.ok(/^https:\/\/(cloud\.google\.com|ai\.google\.dev)\//.test(c.docs!), `${c.id} links Google's docs`);
    else assert.ok(c.spans?.length, `${c.id} names the platform it compares with`);
    for (const s of c.requires ?? []) assert.ok(s in GCP_SOURCES, `${c.id} requires a known source: ${s}`);
  }
  const dir = new URL("../src/providers/gcp/checks/", import.meta.url);
  const files = readdirSync(dir).filter((f) => /^export default defineChecks\(/m.test(readFileSync(new URL(f, dir), "utf8")));
  assert.equal(files.length, GCP_MODULES.length, `modules on disk: ${files.join(", ")}`);
  assert.equal(providerOfUrl("https://console.cloud.google.com/iam-admin/iam"), "gcp");
});

test("a firewall rule is judged by the instances it reaches, and a deny rule of higher precedence lowers it", () => {
  const ssh = rule({ name: "allow-ssh", rules: [{ protocol: "tcp", ports: ["22"] }] });
  const exposed = by(run(gcpInventory({ firewalls: [ssh] })), "GCN-001")[0];
  assert.equal(exposed.severity, "critical");
  assert.match(exposed.detail, /web-1 \(203\.0\.113\.10\)/);
  const inside = by(run(gcpInventory({ firewalls: [ssh], instances: [instance({ publicIps: [] })] })), "GCN-001")[0];
  assert.equal(inside.severity, "high", "one step lower when only private instances use it");
  const nothing = by(run(gcpInventory({ firewalls: [{ ...ssh, targetTags: ["bastion"] }] })), "GCN-001")[0];
  assert.equal(nothing.severity, "low", "low when no running instance has its tag");
  const deny = rule({ name: "deny-ssh", action: "deny", priority: 900, rules: [{ protocol: "tcp", ports: ["22"] }], targetTags: [] });
  const denied = by(run(gcpInventory({ firewalls: [ssh, deny] })), "GCN-001")[0];
  assert.equal(
    denied.severity,
    "high",
    "a deny of the project's own with higher precedence: one step lower, since anyone who edits the VPC's rules can undo it",
  );
  assert.match(denied.detail, /firewall rule deny-ssh denies it/);
  // A rule that targets a service account applies only to instances that run as it.
  const bySa = { ...ssh, targetTags: [], targetServiceAccounts: ["other@shop-prod.iam.gserviceaccount.com"] };
  assert.equal(by(run(gcpInventory({ firewalls: [bySa] })), "GCN-001")[0].severity, "low");
});

test("grants inherited from the organization count, and a binding with a condition isn't taken as unconditional", () => {
  const inherited = run(gcpInventory({ inheritedIam: [{ role: "roles/viewer", members: ["allUsers"], condition: null, from: "organization example.com" }] }));
  assert.match(by(inherited, "GCI-001")[0].resource, /inherited from organization example\.com/);
  const conditional = run(gcpInventory({ projectIam: [{ role: "roles/editor", members: ["allUsers"], condition: "only on Tuesdays" }] }));
  assert.equal(by(conditional, "GCI-001")[0].pass, true);
  // Without the organization's policy, inherited grants are unknown: nothing about them is concluded.
  assert.deepEqual(by(run(gcpInventory({ inheritedIam: null })), "GCI-001"), []);
});

test("workload identity: a pool-wide grant follows the provider's condition, and a grant by repository is limited to it", () => {
  const related = GITHUB_ENTITY;
  const ids = (inv: ReturnType<typeof gcpInventory>) =>
    run(inv, { related })
      .findings.map((f) => f.checkId)
      .sort();
  assert.deepEqual(ids(GCP_CASES["GCI-020"]()), ["GCI-019", "GCI-020"]);
  // The whole pool with a condition naming the organization: limited to it, so any branch of its repositories.
  assert.ok(ids(GCP_CASES["XP-046"]()).includes("XP-046"));
  // A repository of another organization: outside the entity.
  const outside = run(GCP_CASES["XP-045"](), { related }).findings.find((f) => f.checkId === "XP-045")!;
  assert.match(outside.detail, /other-org/);
  assert.equal(outside.confidence, "likely");
  assert.deepEqual(conditionValues("assertion.repository_owner == 'Example-Org' && attribute.ref in ['refs/heads/main']"), {
    repository_owner: { equals: ["Example-Org"], prefixes: [] },
    ref: { equals: ["refs/heads/main"], prefixes: [] },
  });
});

test("service agents and Google's own accounts are never outsiders; another project's account is", () => {
  assert.ok(isServiceAgent("service-123456789012@gcp-sa-cloudbuild.iam.gserviceaccount.com"));
  assert.ok(isServiceAgent("123456789012@cloudservices.gserviceaccount.com"));
  assert.equal(isServiceAgent(DEFAULT_SA), false);
  assert.equal(projectOfServiceAccount(DEFAULT_SA), "123456789012");
  assert.equal(projectOfServiceAccount("sync@vendor-prod.iam.gserviceaccount.com"), "vendor-prod");
  const sibling = run(GCP_CASES["GCI-011"](), { related: { gcpProjects: [{ id: "vendor-prod", number: "999" }] } });
  assert.equal(by(sibling, "GCI-011")[0].pass, true, "a project in the entity isn't an outsider");
  assert.deepEqual(by(run(GCP_CASES["GCI-011"](), { related: { unknown: ["gcpProjects"] } }), "GCI-011"), [], "unknown siblings: not judged");
});

test("Keelson's own key is named as such, and is never judged idle", () => {
  const inv = gcpInventory({
    serviceAccounts: [
      {
        email: "keelson@shop-prod.iam.gserviceaccount.com",
        name: "keelson",
        disabled: false,
        isDefault: false,
        iam: [],
        keys: [{ id: "k-keelson", created: Date.parse("2026-05-20T00:00:00Z"), expires: null, disabled: false, lastUsed: null }],
      },
    ],
  });
  const r = run(inv);
  assert.match(by(r, "GCI-004")[0].detail, /This is the key Keelson scans with/);
  assert.deepEqual(by(r, "GCI-006"), []);
});

test("a Cloud Storage bucket named after a domain can't be claimed by others; one with a plain name can", () => {
  assert.deepEqual(gcpEndpointOf("static.example.com", "c.storage.googleapis.com."), { kind: "gcs", name: "static.example.com" });
  assert.deepEqual(gcpEndpointOf("x.example.com", "old-assets.storage.googleapis.com"), { kind: "gcs", name: "old-assets" });
  assert.equal(gcpEndpointOf("x.example.com", "example.com"), null);
  assert.equal(gcsDangling("static.example.com").severity, "low");
  assert.equal(gcsDangling("old-assets").severity, "medium");
});

test("credentials in metadata are found by their pattern in scripts and by name elsewhere, and ssh-keys is never read", () => {
  const found = secretsIn({
    "startup-script": "#!/bin/sh\nexport AWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP\n",
    DB_PASSWORD: "hunter2hunter2",
    "ssh-keys": "alice:ssh-ed25519 AAAA",
    role: "web",
  });
  assert.deepEqual(
    found.map((f) => [f.key, f.likely]),
    [
      ["startup-script", false],
      ["DB_PASSWORD", true],
    ],
  );
});

test("the project shares its origins with Cloudflare's checks, judged by the firewall rules that reach each instance", () => {
  const origins = ownOrigins(gcpInventory())!;
  assert.deepEqual(origins, [
    { kind: "ip", name: "203.0.113.10", region: "us-central1", resource: "instance web-1", web: "open", groups: [{ id: "allow-https", name: "allow-https" }] },
  ]);
  const locked = ownOrigins(gcpInventory({ firewalls: [rule({ sources: ["173.245.48.0/20", "103.21.244.0/22"] })] }))!;
  assert.equal(locked[0].web, "cloudflare");
  const links = gcpLinks(gcpInventory());
  assert.deepEqual(links.gcpProjects, [{ id: "shop-prod", number: "123456789012" }]);
  assert.ok(links.gcpAddresses?.includes("203.0.113.20"), "a load balancer's address is the project's");
  assert.deepEqual(
    links.gcpEndpoints?.map((e) => e.name),
    ["shop-assets", "static.example.com"],
  );
  // Without the instances, addresses can't all be known: the list is left out rather than short.
  assert.equal(gcpLinks(gcpInventory({ instances: null })).gcpAddresses, undefined);
});

test("Keelson's role never includes a permission that reads data or a secret", () => {
  const perms = gcpPermissions();
  for (const bad of [
    "storage.objects.get",
    "secretmanager.versions.access",
    "bigquery.tables.getData",
    "iam.serviceAccounts.getAccessToken",
    "cloudfunctions.functions.sourceCodeGet",
    "apikeys.keys.getKeyString",
  ])
    assert.ok(!perms.includes(bad), bad);
  for (const p of perms) assert.match(p, /^[a-z]+\.[a-zA-Z]+\.[a-zA-Z]+$/, p);
  assert.ok(
    // getRegionEffectiveFirewalls reads the firewall policies in force on a network.
    perms.every((p) => /\.(list|get|getIamPolicy|getRegionEffectiveFirewalls|query|downloadArtifacts)$/.test(p)),
    "every permission reads",
  );
});

test("Security Command Center: threats are listed on their own, its misconfigurations only confirm Keelson's findings", () => {
  const threat = run(GCP_CASES["GCT-001"]()).findings.find((f) => f.checkId === "GCT-001")!;
  assert.equal(threat.source, "security_command_center");
  assert.equal(threat.severity, "high");
  assert.equal(threat.title, "Persistence: IAM Anomalous Grant");
  assert.equal(threat.resource, "shop-prod (Persistence: IAM Anomalous Grant)");

  const misconfig = (category: string, resource: string) => ({
    class: "MISCONFIGURATION" as const,
    category,
    severity: "HIGH" as const,
    resource,
    resourceType: null,
    eventTime: null,
  });
  const bucket = GCP_CASES["GCS-001"]();
  const name = bucket.buckets![0].name;
  bucket.securityCommandCenter = [misconfig("PUBLIC_BUCKET_ACL", name), misconfig("OS_LOGIN_DISABLED", "shop-prod")];
  const out = run(bucket);
  assert.deepEqual(out.findings.find((f) => f.checkId === "GCS-001" && f.resource.startsWith(name))?.alsoReported, [
    { by: "security_command_center", what: "PUBLIC_BUCKET_ACL" },
  ]);
  assert.deepEqual(
    out.findings.filter((f) => f.source !== "custom"),
    [],
    "a misconfiguration Keelson judges passing isn't listed: Keelson reads that setting itself",
  );
  const osLogin = GCP_CASES["GCC-006"]();
  osLogin.securityCommandCenter = [misconfig("OS_LOGIN_DISABLED", "123456789")];
  assert.deepEqual(run(osLogin).findings.find((f) => f.checkId === "GCC-006")?.alsoReported, [{ by: "security_command_center", what: "OS_LOGIN_DISABLED" }]);
  assert.deepEqual(run(GCP_CASES["GCT-001"]()).categories, run(gcpInventory()).categories, "never scored");
});

test("Cloud SQL's zones: one finding a region, replicas left out, and an unknown setting never passes", () => {
  const db = gcpInventory().sql![0];
  const at = (...sql: (typeof db)[]) => by(run(gcpInventory({ sql })), "GCD-010").map((r) => [r.zone, r.pass, r.detail]);
  const R = db.region;
  assert.deepEqual(at(db, { ...db, name: "a", regional: false }, { ...db, name: "b", regional: false }), [[R, false, "In one zone: a, b"]]);
  assert.deepEqual(at(db, { ...db, name: "replica", replica: true, regional: null }), [[R, true, ""]]);
  assert.deepEqual(at(db, { ...db, name: "odd", regional: null }), [], "not a pass while one is unknown");
});
