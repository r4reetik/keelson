// A Google Cloud scan against the mock organization: it only reads (GET, and the
// read methods Google only offers as POST), it signs in at Google's own token
// endpoint whatever the key file says, it keeps no secret, an API a project hasn't
// enabled reads as empty, and a permission the role lacks is a coverage gap that
// skips its checks.

import { test, afterEach } from "node:test";
import assert from "node:assert/strict";
import { installMockGcp, MOCK_GCP_ACCOUNT, MOCK_GCP_SECRETS, MOCK_GCP_TOKEN, type MockGcpOptions, mockGcpBulkDigest } from "../dev/mock/gcp.ts";
import { gcp } from "../src/providers/gcp/index.ts";
import { GcpClient, READ_POSTS } from "../src/providers/gcp/client.ts";
import { parseServiceAccountKey, TOKEN_URL } from "../src/core/google-auth.ts";
import { ACCOUNT_ID_PATTERN, providerForId } from "../src/shared/providers.ts";
import { Store } from "../src/store/db.ts";
import { Repo } from "../src/store/repo.ts";
import type { ScanInput } from "../src/providers/types.ts";

let restore = () => {};
afterEach(() => restore());
const requests: { method: string; url: string }[] = [];
const mock = (o: MockGcpOptions = {}) => {
  requests.length = 0;
  restore = installMockGcp({ ...o, onRequest: (url, init) => requests.push({ method: init?.method || "GET", url: url.toString() }) });
};

async function scan(engine: Partial<ScanInput["engine"]> = {}) {
  const repo = new Repo(new Store(":memory:"));
  const entity = repo.entities.create("Mock Shop");
  repo.accounts.add({ id: MOCK_GCP_ACCOUNT, provider: "gcp", name: null, entityId: entity.id, tokenId: "t", tokenKind: "user" });
  const account = repo.accounts.get(MOCK_GCP_ACCOUNT)!;
  return gcp.scan({
    token: MOCK_GCP_TOKEN,
    account,
    engine: { orgDomains: [], disabledChecks: new Set(), severityOverrides: {}, ...engine },
    probeTakeovers: false,
    previous: null,
    cache: repo.cache.for(account.id),
    toolDir: null,
    onProgress: () => {},
  });
}
const failed = (out: Awaited<ReturnType<typeof scan>>) => new Set(out.evaluation.findings.filter((f) => !f.pass).map((f) => `${f.checkId} ${f.resource}`));

test("a project's ID is gcp_ and its number, which can't pass for another platform's", () => {
  assert.equal(providerForId(MOCK_GCP_ACCOUNT), "gcp");
  assert.ok(!ACCOUNT_ID_PATTERN.aws.test(MOCK_GCP_ACCOUNT));
  assert.equal(providerForId("421337000001"), "aws", "a bare 12-digit number is AWS's");
});

test("the key file is parsed, and a key that isn't a service account's is refused", () => {
  const key = parseServiceAccountKey(MOCK_GCP_TOKEN)!;
  assert.equal(key.clientEmail, "keelson@mock-shop-prod.iam.gserviceaccount.com");
  assert.equal(key.projectId, "mock-shop-prod");
  assert.equal(parseServiceAccountKey('{"type":"authorized_user","client_id":"x"}'), null);
  assert.equal(parseServiceAccountKey("not json"), null);
  // Pasted into a one-line field, the JSON loses its line breaks and stays valid.
  assert.ok(parseServiceAccountKey(MOCK_GCP_TOKEN.replace(/\n/g, "")));
});

test("a scan only reads, and signs in at Google's own token endpoint", async () => {
  mock();
  const out = await scan();
  const writes = requests.filter((r) => r.method !== "GET" && r.url !== TOKEN_URL && !READ_POSTS.some((p) => p.test(r.url)));
  assert.deepEqual(writes, []);
  assert.ok(
    requests.some((r) => r.method === "POST" && r.url === TOKEN_URL),
    "the token comes from Google's endpoint",
  );
  assert.ok(!requests.some((r) => r.url.includes("keelson-must-not-use-this")), "never the key file's token_uri");
  assert.ok(
    requests.some((r) => r.method === "POST" && r.url.endsWith(":getIamPolicy")),
    "IAM policies are read",
  );
  assert.ok(out.calls > 50);
  // The client refuses any other POST before it is sent.
  await assert.rejects(
    new GcpClient(MOCK_GCP_TOKEN, MOCK_GCP_ACCOUNT).post("https://compute.googleapis.com/compute/v1/projects/p/zones/z/instances/i/stop"),
    /only reads/,
  );
});

test("a scan stores no secret: not the key, start-up scripts, environment variables or API keys' strings", async () => {
  mock();
  const out = await scan();
  const stored = JSON.stringify({ snapshot: out.snapshot, evaluation: out.evaluation, coverage: out.coverage });
  const pem = String(JSON.parse(MOCK_GCP_TOKEN).private_key);
  for (const s of [...MOCK_GCP_SECRETS, "PRIVATE KEY", pem.split("\n")[1]]) assert.ok(!stored.includes(s), `stored: ${s}`);
  assert.ok(stored.includes("startup-script"), "the metadata key that held the credential is named");
});

test("the mock organization's problems are found, across IAM, network, storage, data and workloads", async () => {
  mock();
  const out = await scan({ orgDomains: ["mock-shop.example"] });
  const f = failed(out);
  for (const expected of [
    "GCI-002 ci-deployer@mock-shop-prod.iam.gserviceaccount.com",
    "GCI-003 421337000001-compute@developer.gserviceaccount.com",
    "GCI-010 user:freelancer@gmail.com",
    "GCI-011 serviceAccount:sync@vendor-analytics-prod.iam.gserviceaccount.com",
    "GCI-019 github/github",
    "GCI-020 service account deploy@mock-shop-prod.iam.gserviceaccount.com",
    "GCS-001 mock-shop-public-assets",
    "GCS-001 mock-shop-exports",
    "GCN-001 default-allow-ssh",
    "GCN-003 edge-policy rule 1000",
    "GCN-003 allow-mongo",
    "GCC-001 web-1",
    "GCC-004 web-1",
    "GCD-001 orders-db",
    "GCD-007 public_stats",
    "GCD-010 us-central1",
    "GCV-001 support-assistant (1001)",
    "GCG-001 prod",
    "GCW-001 function stripe-webhook",
    "GCW-004 function stripe-webhook",
    "GCC-010 web-golden-2026",
    "GCZ-003 old-assets.mock-shop.example",
    "GCZ-006 partners.mock-shop.example",
  ])
    assert.ok(f.has(expected), `missing finding: ${expected}`);
  // GKE's own nodes are judged through GKE, not as instances.
  assert.ok(![...f].some((x) => x.includes("gke-prod-default-pool")));
  // A binding with a condition isn't treated as unconditional.
  assert.ok(![...f].some((x) => x.includes("sam@mock-shop.example") && x.startsWith("GCI-0")), "conditional storage.admin isn't a finding");
  // The organization's hierarchical firewall policy denies MongoDB from anywhere: the VPC's allow-mongo reaches nobody.
  const mongo = out.evaluation.findings.find((x) => x.checkId === "GCN-003" && x.resource === "allow-mongo")!;
  assert.equal(mongo.severity, "low");
  assert.match(mongo.detail, /rule 200 \(no-mongo\) of hierarchical firewall policy org-baseline denies it/);
  // The default network's firewall policy opens Redis to web-1, which no VPC rule shows.
  const redis = out.evaluation.findings.find((x) => x.resource === "edge-policy rule 1000")!;
  assert.equal(redis.severity, "high");
  assert.match(redis.detail, /Reaches web-1/);
  // The key Keelson scans with is named as such.
  const own = out.evaluation.findings.find((x) => x.checkId === "GCI-004" && x.resource.includes("keelson@"))!;
  assert.match(own.detail, /This is the key Keelson scans with/);
  // Container images in Artifact Registry are scanned and judged.
  assert.ok(
    [...f].some((x) => x.startsWith("GCM-")),
    "the checkout image's vulnerabilities are findings",
  );
});

test("every Artifact Registry repository and every image in it is listed, untagged ones included", async () => {
  mock({ registry: { repositories: 305, images: 2_050 }, trivy: { missing: true } });
  const out = await scan();
  assert.equal(out.coverage.find((c) => c.key === "registries")?.ok, true);
  const images = out.snapshot.images!.images;
  const first = images.filter((i) => i.repository.endsWith("/bulk-0/app"));
  assert.equal(first.length, 2_050, "past the 2,000 a repository was cut at, three pages of a thousand");
  assert.equal(first.filter((i) => !i.tags.length).length, 1_025, "untagged images too");
  assert.ok(first.some((i) => i.digest === mockGcpBulkDigest(0, 2_049)));
  assert.ok(
    images.some((i) => i.repository.endsWith("/bulk-304/app")),
    "past the 300 repositories that were read",
  );
  assert.equal(images.length, 1 + 2_050 + 304);
  assert.ok(requests.some((r) => /bulk-0\/dockerImages\?.*pageToken=2000/.test(r.url)));
});

test("an Artifact Registry image list that can't be read is a gap, not an empty registry", async () => {
  mock({ deny: [/\/repositories\/images\/dockerImages$/], trivy: { missing: true } });
  const out = await scan();
  assert.equal(out.coverage.find((c) => c.key === "registries")?.ok, false);
});

test("an API the project hasn't enabled reads as empty, not as a gap", async () => {
  mock({ disabled: ["redis", "sqladmin"] });
  const out = await scan();
  const cov = new Map(out.coverage.map((c) => [c.key, c]));
  assert.equal(cov.get("redis")?.ok, true);
  assert.equal(cov.get("sql")?.ok, true);
  assert.ok(!failed(out).has("GCD-001 orders-db"));
});

test("Vertex AI endpoints are judged where a model runs, keep only their name, and a location that refuses is a gap", async () => {
  mock();
  const out = await scan();
  assert.deepEqual(
    out.evaluation.results.filter((r) => r.checkId === "GCV-001").map((r) => [r.resource, r.pass]),
    [
      ["support-assistant (1001)", false],
      ["fraud-score (1002)", true],
    ],
    "an endpoint without a model isn't judged",
  );
  assert.ok(!/Mock endpoint description|mock-label|mock-model/.test(JSON.stringify([out.snapshot, out.evaluation])));

  mock({ deny: [/\/locations\/europe-west4\/endpoints$/] });
  const denied = await scan();
  const gap = denied.coverage.find((c) => c.key === "vertexAi")!;
  assert.equal(gap.ok, false);
  assert.deepEqual(gap.skippedChecks, ["GCV-001"]);

  mock({ disabled: ["aiplatform"] });
  const off = await scan();
  assert.ok(off.coverage.find((c) => c.key === "vertexAi")?.ok, "an API that isn't enabled has nothing to read");
});

test("a permission the role lacks is a coverage gap, and its checks are skipped", async () => {
  mock({ deny: [/\/storage\/v1\/b$/] });
  const out = await scan();
  const gap = out.coverage.find((c) => c.key === "buckets")!;
  assert.equal(gap.ok, false);
  assert.ok(gap.skippedChecks?.includes("GCS-001"));
  assert.ok(!out.evaluation.results.some((r) => r.checkId === "GCS-001"));
  assert.match(gap.permission!, /storage\.buckets\.list/);
});

test("the projects a service account can see are offered as accounts", async () => {
  mock();
  const projects = await gcp.listAccounts(MOCK_GCP_TOKEN);
  assert.deepEqual(
    projects.map((p) => p.id),
    ["gcp_421337000001", "gcp_421337000002"],
  );
  assert.match(projects[0].name, /Mock Shop production \(mock-shop-prod\)/);
  const info = await gcp.verify(MOCK_GCP_TOKEN, []);
  assert.equal(info.valid, true);
  const bad = await gcp.verify('{"type":"service_account"}', []);
  assert.equal(bad.valid, false);
});

test("with the role granted on the project only, its own IAM is still checked and only what needs inherited grants is skipped", async () => {
  mock({ deny: [/^\/v3\/organizations\/[^/]+:getIamPolicy$/] });
  const out = await scan();
  const cov = new Map(out.coverage.map((c) => [c.key, c]));
  assert.equal(cov.get("iam")?.ok, true);
  assert.equal(cov.get("orgIam")?.ok, false);
  assert.match(cov.get("orgIam")!.message!, /grant Keelson's role at the organization/);
  const ran = new Set(out.evaluation.results.map((r) => r.checkId));
  assert.ok(ran.has("GCI-002") && ran.has("GCI-003"), "project-level checks still run");
  assert.ok(!ran.has("GCI-001") && !ran.has("GCI-007"), "checks that need inherited grants to pass are skipped");
});

test("Security Command Center's threats are listed, its misconfigurations confirm Keelson's, and nothing of their activity is kept", async () => {
  mock();
  const out = await scan();
  const threats = out.evaluation.findings.filter((f) => f.checkId === "GCT-001");
  assert.deepEqual(threats.map((f) => [f.source, f.severity, f.resource]).sort(), [
    ["security_command_center", "critical", "web-1 (Execution: Cryptocurrency Mining Hash Match)"],
    ["security_command_center", "high", "421337000001 (Persistence: IAM Anomalous Grant)"],
  ]);
  const bucket = out.evaluation.findings.find((f) => f.checkId === "GCS-001" && f.resource.startsWith("mock-shop-public-assets"))!;
  assert.deepEqual(bucket.alsoReported, [{ by: "security_command_center", what: "PUBLIC_BUCKET_ACL" }]);
  assert.ok(requests.some((r) => r.method === "GET" && r.url.startsWith("https://securitycenter.googleapis.com/v2/projects/421337000001/sources/-/findings")));
  const stored = JSON.stringify([out.snapshot, out.evaluation.findings]);
  assert.ok(!stored.includes("198.51.100.77") && !stored.includes("intruder@"), "a finding's source properties aren't kept");
  assert.equal(out.snapshot.securityCenter?.total, 4, "the low and the muted finding aren't kept");

  mock({ sccOff: true });
  const off = await scan();
  assert.ok(off.coverage.find((c) => c.key === "securityCommandCenter")?.ok, "not activated is nothing to read, not a gap");
  assert.equal(off.evaluation.findings.filter((f) => f.checkId === "GCT-001").length, 0);
  const offProbes = await gcp.probe(MOCK_GCP_TOKEN, MOCK_GCP_ACCOUNT);
  assert.deepEqual(
    offProbes.filter((p) => !p.ok).map((p) => p.source),
    [],
    "Add accounts says the same as the scan",
  );
  mock({ deny: [/securitycenter|\/sources\//] });
  const denied = await scan();
  assert.equal(denied.coverage.find((c) => c.key === "securityCommandCenter")?.ok, false, "a missing permission is a gap");
});
