// AWS scans end to end against the mocked AWS APIs (dev/mock/aws.ts): requests
// are signed GETs, or signed POSTs for read actions named in READ_ACTIONS and
// nothing else, secrets never reach storage, a region that
// refuses is skipped without failing the rest, and checks that span providers
// compare against the entity's Cloudflare and Vercel accounts.

import { test, describe, after, before } from "node:test";
import assert from "node:assert/strict";
import { Scanner } from "../src/scanner.ts";
import { installMockCloudflare, MOCK_ACCOUNT } from "../dev/mock/cloudflare.ts";
import { installMockVercel } from "../dev/mock/vercel.ts";
import {
  installMockAws,
  MOCK_AWS_ACCOUNT,
  MOCK_AWS_AGENT_PROMPT,
  MOCK_AWS_CONTACT,
  MOCK_AWS_BUILD_PASSWORD,
  MOCK_AWS_STACK_KEY,
  MOCK_AWS_TEMPLATE_PASSWORD,
  MOCK_AWS_BEANSTALK_TOKEN,
  MOCK_AWS_BEANSTALK_DB_PASSWORD,
  MOCK_AWS_BATCH_TOKEN,
  MOCK_AWS_BATCH_PASSWORD,
  MOCK_AWS_STATES_BEARER,
  MOCK_AWS_GLUE_PASSWORD,
  MOCK_AWS_AMPLIFY_KEY,
  MOCK_AWS_AMPLIFY_BRANCH_TOKEN,
  MOCK_AWS_AMPLIFY_BASIC_AUTH,
  MOCK_AWS_APPRUNNER_PASSWORD,
  MOCK_AWS_APPRUNNER_COMMAND_TOKEN,
  MOCK_AWS_KEY_ID,
  MOCK_AWS_SECRET_VALUE,
  MOCK_AWS_SNS_SECRET,
  MOCK_AWS_STATEMENT_LAYER,
  MOCK_AWS_TASK_TOKEN,
  MOCK_AWS_TOKEN,
  MOCK_AWS_USER_DATA_KEY,
  MOCK_AWS_IP,
  MOCK_AWS_BATCH_IP,
  MOCK_AWS_REPORTS_IP,
  MOCK_HOST_CVE,
  MOCK_AWS_EXFIL_KEY,
  mockAws,
} from "../dev/mock/aws.ts";
import { MOCK_KEV } from "../dev/mock/trivy.ts";
import type { HostVulnLink } from "../src/shared/hosts.ts";
import { seedAccount, seedAws, seedVercel, testRepo } from "../dev/mock/accounts.ts";
import { AWS_CHECKS } from "../src/providers/aws/catalog.ts";
import { isReadAction, NAMED_READS, parseCredentials, READ_ACTION, READ_ACTIONS, REST_POSTS, restPostAction } from "../src/providers/aws/client.ts";
import { signGet, signPost } from "../src/providers/aws/sigv4.ts";
import { parseXml, items, text, bool, find } from "../src/core/xml.ts";
import { PROVIDER } from "../src/providers/index.ts";
import { ACCOUNT_ID_PATTERN, PROVIDERS, PROVIDER_INFO, providerForId, providerList, providerOfUrl, zoneWord } from "../src/shared/providers.ts";
import { makeApp } from "./helpers/app.ts";
import { filterFindings } from "../src/shared/filters.ts";
import type { Finding, ResourceRow, ResourcesResponse, ScanSnapshot } from "../src/shared/api.ts";
import type { SearchResponse } from "../src/shared/search.ts";
import { MOCK_KNOWN } from "../dev/mock/addresses.ts";
import { CHECKS } from "../src/providers/catalog.ts";

function setup(o: { cloudflare?: boolean; vercel?: boolean } = {}) {
  const { repo, vault } = testRepo();
  if (o.cloudflare) seedAccount(repo, vault);
  if (o.vercel) seedVercel(repo, vault, { entity: "Mock Group" });
  seedAws(repo, vault);
  return { repo, vault, scanner: new Scanner(repo, vault, () => {}) };
}
const snapshotOf = (repo: ReturnType<typeof setup>["repo"], id = MOCK_AWS_ACCOUNT) => JSON.parse(repo.scans.latest(id)!.snapshot as string);
const findingsOf = (repo: ReturnType<typeof setup>["repo"], id = MOCK_AWS_ACCOUNT) =>
  repo.findings.forScan(repo.scans.latest(id)!.id, repo.settings.get().slaDays);

describe("AWS scan against the mocked API", () => {
  const methods = new Set<string>();
  /** POSTs that aren't a read action Keelson names: must stay empty. */
  const writes: string[] = [];
  const unsigned: string[] = [];
  /** Every read action sent as a POST, as "<service> <action>". */
  const posts: string[] = [];
  /** The layers ECR was asked a download link for. */
  const layers: string[] = [];
  let restore: () => void;
  const install = (o: Parameters<typeof installMockAws>[0] = {}) => {
    const cf = installMockCloudflare();
    const v = installMockVercel();
    const a = installMockAws({
      ...o,
      onRequest: (u, init) => {
        const method = init?.method || "GET";
        methods.add(method);
        const target = new Headers(init?.headers).get("x-amz-target") ?? "";
        if (method === "POST") {
          // A read of a POST-only API: its service's allowlisted read action, named in X-Amz-Target, or for a REST-JSON
          // API that answers only POST (Inspector), by its path.
          const service = u.hostname.replace(/^api\./, "").split(".")[0];
          const action = target ? (target.split(".").pop() ?? "") : (restPostAction(service, u.pathname) ?? `POST ${u.pathname}`);
          if (!isReadAction(service, action)) writes.push(`${service} ${target}`);
          posts.push(`${service} ${action}`);
          // The only layer ECR is asked a download link for is the one that holds a build attestation's provenance.
          if (action === "GetDownloadUrlForLayer") layers.push(String(JSON.parse(String(init?.body ?? "{}")).layerDigest));
        } else if (init?.body != null || method !== "GET") writes.push(`${method} ${u.href}`);
        const auth = new Headers(init?.headers).get("authorization") ?? "";
        // That layer is fetched from ECR's storage by the link ECR signed for it: the signature is in the address, and
        // the access key must sign nothing there.
        if (/-starport-layer-bucket\.s3\./.test(u.hostname)) {
          if (auth || !u.searchParams.get("X-Amz-Signature")) unsigned.push(`a credential, or no signed link, sent to ${u.hostname}`);
          return;
        }
        // AWS's address ranges are a public file: it must be read without the access key.
        if (u.hostname === "ip-ranges.amazonaws.com") {
          if (auth) unsigned.push(`credential sent to ${u.hostname}`);
          return;
        }
        if (!/^AWS4-HMAC-SHA256 Credential=.+SignedHeaders=[a-z0-9;-]*host;[a-z0-9;-]*x-amz-date[a-z0-9;-]*, Signature=[0-9a-f]{64}$/.test(auth))
          unsigned.push(u.href);
      },
    });
    restore = () => {
      a();
      v();
      cf();
    };
  };
  before(() => install());
  after(() => restore());

  test("reads only, finds what the mock data holds, and stores no secret", async () => {
    const { repo, scanner } = setup();
    await scanner.start("test").done;
    assert.deepEqual(writes, [], "the AWS scanner sends GETs, and POSTs only for the read actions it names");
    assert.deepEqual([...methods].sort(), ["GET", "POST"]);
    assert.deepEqual(unsigned, [], "every API request is signed, and the public address-range file is read without the key");
    assert.deepEqual(
      [...new Set(layers)],
      [MOCK_AWS_STATEMENT_LAYER],
      "the one layer ever asked of ECR is a build attestation's provenance statement, never a layer of an image",
    );

    const findings = findingsOf(repo);
    const ids = new Set(findings.map((f) => f.checkId));
    // Everything but the checks that need another platform's account in the entity.
    const expected = AWS_CHECKS.filter((c) => !c.spans && c.id !== "ADN-002").map((c) => c.id);
    assert.deepEqual(
      expected.filter((id) => !ids.has(id)),
      [],
      "the mock holds a failing case for each of these",
    );
    assert.ok(!ids.has("XP-005") && !ids.has("XP-006"), "skipped without an account on the other provider");
    assert.ok(!ids.has("ADN-002"), "nothing has left the account on its first scan");

    const stored = JSON.stringify({ findings, snap: snapshotOf(repo), scans: repo.scans.latest(MOCK_AWS_ACCOUNT) });
    assert.ok(!stored.includes(MOCK_AWS_SECRET_VALUE), "a Lambda environment variable's value must never be stored");
    assert.ok(!stored.includes(MOCK_AWS_TOKEN.split(":")[1]), "the secret access key must never be stored");
    assert.ok(!stored.includes("AKIAMOCKALEX00000A1B2"), "only the last characters of an access key ID are kept");
    assert.ok(!stored.includes(MOCK_AWS_USER_DATA_KEY) && !stored.includes("systemctl"), "a start-up script is scanned, never stored");
    assert.ok(!/Statement|sts%3AAssumeRole/.test(stored), "policy documents aren't stored");
    for (const secret of [MOCK_AWS_TASK_TOKEN, MOCK_AWS_BUILD_PASSWORD, MOCK_AWS_SNS_SECRET])
      assert.ok(!stored.includes(secret), `a credential found in configuration is reported by kind, never stored: ${secret}`);
    assert.ok(!stored.includes("mock-secret-value"), "a listener rule's header condition keeps the header's name, never its value");
    assert.equal(repo.accounts.get(MOCK_AWS_ACCOUNT)!.name, "mock-aws", "the account takes its alias as its name");

    // The row kept for each resource holds what it is, how it is reached and a few facts, and nothing a policy,
    // a variable or a script said.
    const rows = (snapshotOf(repo) as ScanSnapshot).resources!.rows;
    assert.ok(rows.length > 0);
    assert.deepEqual(
      [...new Set(rows.flatMap((r) => Object.keys(r)))].sort(),
      ["byId", "exposure", "facts", "findings", "group", "guardedBy", "id", "identity", "kind", "link", "name", "ranges", "region"],
      "a row has no place for anything else",
    );
    // What a role can do is kept as conclusions: never a policy, an action or an ARN.
    const identities = rows.flatMap((r) => (r.identity ? [r.identity] : []));
    assert.ok(identities.some((i) => i.name === "web-task" && i.data.some((d) => d.kind === "secrets" && d.all)));
    assert.deepEqual([...new Set(identities.flatMap((i) => Object.keys(i)))].sort(), ["admin", "data", "escalates", "kind", "limit", "name"]);
    assert.ok(!/arn:aws|secretsmanager:|"Statement"/.test(JSON.stringify(identities)));
    const kept = JSON.stringify(rows);
    assert.ok(!/Statement|Principal|Effect|arn:aws/.test(kept), "a row says what a policy amounts to, never the policy or the ARNs it names");
    for (const secret of [MOCK_AWS_SECRET_VALUE, MOCK_AWS_USER_DATA_KEY, MOCK_AWS_TASK_TOKEN, MOCK_AWS_BUILD_PASSWORD, MOCK_AWS_SNS_SECRET, MOCK_AWS_KEY_ID])
      assert.ok(!kept.includes(secret), `a row never holds a credential: ${secret}`);
    assert.ok(!/SECRET|TOKEN|PASSWORD|API_KEY/.test(kept), "nor a variable's name");
  });

  test("credentials stored in stacks, parameters and services' configuration are found by place and kind, never kept", async () => {
    const { repo, scanner } = setup();
    await scanner.start("test").done;
    assert.deepEqual(writes, []);
    assert.ok(!posts.some((p) => /^ssm GetParameter/.test(p)), "a parameter's value is never asked for");
    const failing = (id: string) =>
      Object.fromEntries(
        findingsOf(repo)
          .filter((f) => f.checkId === id)
          .map((f) => [f.resource, { detail: f.detail, severity: f.severity, confidence: f.confidence }]),
      );
    assert.deepEqual(failing("ASC-010"), {
      "billing-api": {
        detail: "parameter StripeKey holds a Stripe secret key; template: MasterUserPassword holds a secret-looking value",
        severity: "high",
        confidence: null,
      },
    });
    assert.deepEqual(failing("ASC-011"), {
      "/billing/prod/db-password": { detail: "A String parameter, so its value is stored in clear text", severity: "medium", confidence: "likely" },
    });
    assert.deepEqual(failing("ASC-012"), {
      "billing-web": { detail: "GITHUB_TOKEN holds a GitHub token; DBPassword holds a secret-looking value", severity: "high", confidence: null },
    });
    assert.deepEqual(failing("ASC-013"), {
      "nightly-report": {
        detail: "SLACK_TOKEN (revision 2) holds a Slack token; REPORT_PASSWORD (revision 1) holds a secret-looking value",
        severity: "high",
        confidence: null,
      },
    });
    assert.deepEqual(failing("ASC-014"), { "order-flow": { detail: "definition holds a bearer token", severity: "high", confidence: null } });
    assert.deepEqual(failing("ASC-015"), {
      "etl-orders": {
        detail: "argument --db-password holds a secret-looking value; argument --source-url holds a password in a URL",
        severity: "high",
        confidence: null,
      },
    });
    assert.deepEqual(failing("ASC-016"), {
      storefront: {
        detail: "app variable STRIPE_SECRET_KEY holds a Stripe secret key; main branch variable API_TOKEN holds a secret-looking value",
        severity: "high",
        confidence: null,
      },
    });
    assert.deepEqual(failing("ASC-017"), {
      "billing-api": {
        detail: "DATABASE_URL holds a password in a URL; start command holds a token passed on the command line",
        severity: "high",
        confidence: null,
      },
    });
    // The places that keep their secrets elsewhere pass, and a terminated environment isn't judged.
    const resources = new Set(
      findingsOf(repo)
        .filter((f) => /^ASC-01[0-7]$/.test(f.checkId))
        .map((f) => f.resource),
    );
    for (const safe of [
      "network",
      "billing-worker",
      "billing-old",
      "cleanup",
      "cleanup-flow",
      "etl-clean",
      "docs",
      "status-page",
      "/billing/prod/api-token",
      "/billing/prod/log-level",
    ])
      assert.ok(!resources.has(safe), `${safe} keeps no credential in its configuration`);

    const stored = JSON.stringify({ findings: findingsOf(repo), snap: snapshotOf(repo), scans: repo.scans.latest(MOCK_AWS_ACCOUNT) });
    const basicAuth = Buffer.from(`preview:${MOCK_AWS_AMPLIFY_BASIC_AUTH}`).toString("base64");
    for (const secret of [
      MOCK_AWS_STACK_KEY,
      MOCK_AWS_TEMPLATE_PASSWORD,
      MOCK_AWS_BEANSTALK_TOKEN,
      MOCK_AWS_BEANSTALK_DB_PASSWORD,
      MOCK_AWS_BATCH_TOKEN,
      MOCK_AWS_BATCH_PASSWORD,
      MOCK_AWS_STATES_BEARER,
      MOCK_AWS_GLUE_PASSWORD,
      MOCK_AWS_AMPLIFY_KEY,
      MOCK_AWS_AMPLIFY_BRANCH_TOKEN,
      MOCK_AWS_AMPLIFY_BASIC_AUTH,
      basicAuth,
      MOCK_AWS_APPRUNNER_PASSWORD,
      MOCK_AWS_APPRUNNER_COMMAND_TOKEN,
    ])
      assert.ok(!stored.includes(secret), `a credential found in configuration is reported by kind, never stored: ${secret}`);
    assert.ok(!/basicAuth|MasterUserPassword: |StartCommand|StartAt|server\.js/.test(stored), "templates, definitions, commands and basic auth aren't kept");
  });

  test("every resource is kept as a row, with how the internet reaches it and who its security groups let in", async () => {
    const { repo, scanner } = setup();
    await scanner.start("test").done;
    const view = (snapshotOf(repo) as ScanSnapshot).resources!;
    const one = (kind: string, name: string): ResourceRow => {
      const found = view.rows.filter((r) => r.kind === kind && r.name === name);
      assert.equal(found.length, 1, `one ${kind} named ${name}`);
      return found[0];
    };
    assert.deepEqual(
      [...new Set(view.rows.map((r) => r.kind))].sort(),
      [
        "API Gateway custom domain",
        "Application load balancer",
        "Classic load balancer",
        "CloudFront distribution",
        "DynamoDB table",
        "EC2 instance",
        "ECS service",
        "EKS cluster",
        "ElastiCache cluster",
        "HTTP API",
        "IAM role",
        "IAM user",
        "Lambda function",
        "OpenSearch domain",
        "RDS instance",
        "REST API",
        "Redshift cluster",
        "S3 bucket",
        "Security group",
        "VPC",
      ],
      "each in AWS's own words",
    );
    assert.deepEqual(
      view.regions.map((r) => r.name),
      ["eu-west-1", "us-east-1"],
    );

    // Instances: one with a public address, one without. Each keeps the ranges of its groups, on any port.
    const web = one("EC2 instance", "web-1");
    assert.deepEqual([web.id, web.region, web.group, web.exposure], ["i-0web00000000000001", "eu-west-1", "Compute", "Public address 198.51.100.50"]);
    assert.ok(web.ranges!.includes("0.0.0.0/0") && web.ranges!.includes(MOCK_KNOWN.netskope) && web.ranges!.includes(MOCK_KNOWN.office));
    assert.ok(web.facts.includes("Runs as web-admin-role") && web.facts.includes("Metadata without a token"));
    assert.match(web.link!, /console\.aws\.amazon\.com\/ec2\/.*i-0web00000000000001/);
    assert.ok(web.findings.critical + web.findings.high > 0, "its open findings are counted on it");
    const worker = one("EC2 instance", "worker-1");
    assert.equal(worker.exposure, null, "nothing outside reaches an instance without a public address");
    assert.ok(worker.facts.includes("Node of EKS cluster prod"));

    // Load balancers, in AWS's words for each kind.
    assert.match(one("Application load balancer", "web-alb").exposure!, /^Internet-facing at web-alb-\d+\.eu-west-1\.elb\.amazonaws\.com$/);
    assert.deepEqual(one("Application load balancer", "web-alb").facts, ["Listens on HTTP 80, HTTPS 443"]);
    assert.equal(one("Classic load balancer", "legacy-elb").exposure, null, "an internal one answers nobody outside");

    // Databases: a public one is named by its interface's address, and lets in who its groups admit on its own port.
    const orders = one("RDS instance", "orders-db");
    assert.equal(orders.exposure, "Public address 198.51.100.70");
    assert.deepEqual(orders.ranges, ["0.0.0.0/0", MOCK_KNOWN.bank, MOCK_KNOWN.otherOffice]);
    assert.ok(!orders.ranges!.includes(MOCK_KNOWN.netskope), "a range another group admits on SSH isn't a way into the database");
    const warehouse = one("Redshift cluster", "analytics");
    assert.deepEqual([warehouse.exposure, warehouse.ranges], ["Public endpoint", ["0.0.0.0/0"]]);
    assert.equal(one("ElastiCache cluster", "sessions").exposure, null);
    assert.equal(one("DynamoDB table", "orders").exposure, null);
    assert.equal(one("OpenSearch domain", "logs").exposure, "Public endpoint open to anyone");

    // Storage and what answers visitors.
    assert.equal(one("S3 bucket", "mock-public-assets").exposure, "Public through its bucket policy");
    assert.equal(one("S3 bucket", "mock-backups").exposure, null);
    assert.deepEqual(one("S3 bucket", "mock-logs").facts, ["Its policy names 1 other account"]);
    const distribution = view.rows.find((r) => r.kind === "CloudFront distribution")!;
    assert.deepEqual([distribution.region, distribution.exposure, distribution.facts[0]], ["Global", "Serves HTTP and HTTPS", "cdn.mock.example"]);
    assert.ok(distribution.findings.high + distribution.findings.medium + distribution.findings.low > 0, "found by the ID its findings carry");

    // Compute that isn't a server.
    assert.equal(one("Lambda function", "thumbnailer").exposure, "Anyone can call its function URL");
    assert.equal(one("Lambda function", "billing-export").exposure, null);
    const service = one("ECS service", "web");
    assert.deepEqual(
      [service.id, service.exposure, service.facts],
      ["main/web", null, ["Cluster main", "2 running", "Behind load balancer web-alb", "Tasks run as web-task"]],
    );
    assert.equal(one("EKS cluster", "prod").exposure, "Public endpoint open to anyone");
    const narrowed = one("EKS cluster", "legacy");
    assert.deepEqual([narrowed.region, narrowed.exposure, narrowed.ranges], ["us-east-1", "Public endpoint, 1 allowed range", ["203.0.113.0/24"]]);

    // Who can do what, and the rules that decide who gets in.
    assert.deepEqual(
      [one("IAM user", "alex").region, one("IAM user", "alex").group, one("IAM user", "alex").facts],
      ["Global", "Identity", ["Console, no MFA", "1 access key", "Administrator"]],
    );
    assert.deepEqual(one("IAM role", "partner-access").facts, ["Trusts anyone", "Administrator"]);
    assert.deepEqual(one("IAM role", "vendor-monitoring").facts, ["Trusts another account"], "in a word, never the account's ID");
    assert.deepEqual(one("IAM role", "github-deploy").facts, ["Trusts GitHub Actions"]);
    assert.ok(!view.rows.some((r) => r.kind === "IAM role" && r.name.startsWith("AWSServiceRoleFor")), "AWS's own roles for its services aren't listed");
    const admin = one("Security group", "admin-access");
    assert.deepEqual(
      [admin.group, admin.exposure, admin.facts, admin.ranges],
      [
        "Networking",
        "Open to anyone on tcp 22, on 1 public address",
        ["Attached to 1 network interface"],
        ["0.0.0.0/0", MOCK_KNOWN.netskope, MOCK_KNOWN.office],
      ],
    );
    assert.ok(admin.findings.critical + admin.findings.high + admin.findings.medium > 0, "found by the ID in its findings' resource");
    // A name is a tag anything can share: the group and the ECS service called "web" aren't the image repository
    // called "web", whose findings stay its own.
    assert.ok(findingsOf(repo).some((f) => f.zone === "eu-west-1" && f.resource === "web"));
    for (const shared of [one("Security group", "web"), one("ECS service", "web")])
      assert.deepEqual(Object.values(shared.findings).filter(Boolean), [], `${shared.kind} ${shared.name}`);
    // Nor is a name a word of a longer one: the table "orders" isn't the KMS key described as "orders data".
    const inWork = findingsOf(repo).filter((f) => f.zone === "eu-west-1");
    assert.ok(inWork.some((f) => f.resource.startsWith("orders data (")));
    const table = Object.values(one("DynamoDB table", "orders").findings).reduce((a, b) => a + b, 0);
    assert.equal(table, inWork.filter((f) => f.resource === "orders").length, "the table's own findings and no others");
    assert.ok(table > 0);
    assert.ok(
      view.rows.every((r) => r.byId === true),
      "every row says its findings carry its ID, so the map counts them the same way",
    );
    const unused = one("Security group", "legacy-open");
    assert.deepEqual([unused.exposure, unused.facts], [null, ["Not attached", "Open to anyone on all traffic"]], "open, but on nothing: not exposed");
    assert.deepEqual(view.rows.find((r) => r.kind === "VPC" && r.region === "eu-west-1")!.facts, ["No flow logs"]);
  });

  test("a region that holds nothing else isn't made to look in use by its default VPC and security group", async () => {
    restore();
    install({ quietRegions: ["ap-south-1"], refuseRegions: ["me-south-1"] });
    try {
      const { repo, scanner } = setup();
      await scanner.start("test").done;
      const view = (snapshotOf(repo) as ScanSnapshot).resources!;
      assert.ok(!view.rows.some((r) => r.region === "ap-south-1"), "nothing of the quiet region is a row");
      assert.deepEqual(
        view.regions.map((r) => r.name),
        ["eu-west-1", "us-east-1"],
      );
      assert.deepEqual([view.emptyRegions, view.skippedRegions], [1, ["me-south-1"]]);
      assert.ok(
        view.rows.some((r) => r.kind === "VPC" && r.region === "us-east-1" && r.facts.includes("Default VPC")),
        "where something else is, the default network is listed with it",
      );
      // Rows don't wait for the lists a scan shares with other platforms, which a skipped region withholds.
      assert.equal((snapshotOf(repo) as ScanSnapshot).links!.awsLoadBalancers, undefined);
      assert.ok(view.rows.some((r) => r.kind === "Application load balancer"));
    } finally {
      restore();
      install();
    }
  });

  test("the Resources page, the report and the search list AWS's rows, with whose addresses each lets in", async () => {
    const t = makeApp({ configured: true });
    try {
      seedAws(t.repo, t.vault, { entity: "Mock Group" });
      await t.scanner.start("manual").done;
      const snap = JSON.parse(t.repo.scans.latest(MOCK_AWS_ACCOUNT)!.snapshot as string) as ScanSnapshot;
      assert.ok(snap.regions!.length > 0, "the Regions page still has its rows");
      const listed = ((await t.json(`/api/resources?scope=a:${MOCK_AWS_ACCOUNT}`)) as ResourcesResponse).resources!;
      assert.equal(listed.rows.length, snap.resources!.rows.length);
      assert.equal(listed.place, undefined, "its rows are in regions");
      const web = listed.rows.find((r) => r.kind === "EC2 instance" && r.name === "web-1")!;
      assert.deepEqual([web.accountId, web.account, "ranges" in web], [MOCK_AWS_ACCOUNT, "mock-aws", false]);
      assert.ok(web.admits!.labels.includes("Internet"), "ranges are read as whose they are when the page asks");
      // A view of every account lists AWS's rows beside the other clouds'.
      const all = ((await t.json("/api/resources?scope=all")) as ResourcesResponse).resources!;
      assert.ok(all.rows.some((r) => r.accountId === MOCK_AWS_ACCOUNT));

      const found = (await t.json("/api/search?q=worker-1&scope=all")) as SearchResponse;
      const hit = found.groups.find((g) => g.kind === "resource")!.hits.find((h) => h.title === "worker-1")!;
      assert.equal(hit.href, "/resources?q=i-0worker0000000001", "a result opens the page that lists it");
      const report = (await t.json("/api/report?scope=all")) as { resources: ResourceRow[] | null; regions: unknown[] | null };
      assert.ok(report.resources!.some((r) => r.id === "i-0worker0000000001"));
      assert.ok(report.regions!.length > 0);
    } finally {
      t.cleanup();
    }
  });

  test("load balancers are published with their routing down to the targets, and public addresses with what anyone can reach", async () => {
    const { repo, scanner } = setup();
    await scanner.start("test").done;
    const links = (snapshotOf(repo) as ScanSnapshot).links!;
    const alb = links.awsLoadBalancers!.find((lb) => lb.name === "web-alb")!;
    assert.equal(alb.internetFacing, true);
    assert.equal(alb.web, "open");
    const https = alb.listeners.find((l) => l.port === 443)!;
    assert.deepEqual(
      https.routes!.map((r) => [r.rule, r.hosts, r.paths, r.conditions, r.authenticates]),
      [
        ["10", ["api.mock-aws.example"], ["/admin/*"], [], true],
        ["20", ["beta.mock-aws.example"], [], [], false],
        ["30", ["*.mock-aws.example"], [], ["header X-Mock-Verify"], false],
        ["default", [], [], [], false],
      ],
      "rules in the order the load balancer tries them, the default last",
    );
    const web1 = https.routes![0].targets!.find((t) => t.name === "web-1")!;
    assert.deepEqual([web1.kind, web1.group, web1.port, web1.publicIp != null, web1.openOnPort], ["instance", "admin", 443, true, true]);
    const worker = https.routes![3].targets!.find((t) => t.name === "worker-1")!;
    assert.equal(worker.publicIp, null, "a target without a public address can only be reached through the load balancer");
    const legacy = links.awsLoadBalancers!.find((lb) => lb.type === "classic")!;
    assert.equal(legacy.internetFacing, false);
    assert.deepEqual(
      legacy.listeners[0].routes![0].targets!.map((t) => [t.id, t.port]),
      [["i-0worker0000000001", 8443]],
      "a classic load balancer forwards to its instances on the instance port",
    );
    const vm = links.awsExposure!.find((e) => e.resource.includes("web-1"))!;
    assert.deepEqual(
      vm.open!.map((o) => `${o.protocol} ${o.from}`).sort(),
      ["tcp 22", "tcp 443"],
      "the ports anyone can reach on an instance's public address",
    );
  });

  test("GuardDuty's and Access Analyzer's findings are listed or confirm Keelson's, and keep no raw finding or full key ID", async () => {
    const { repo, scanner } = setup();
    await scanner.start("test").done;
    const findings = findingsOf(repo);
    const of = (id: string) => findings.filter((f) => f.checkId === id);
    assert.deepEqual(
      of("AMO-008")
        .map((f) => [f.source, f.severity, f.resource])
        .sort(),
      [
        ["guardduty", "high", "app-server (key …0077, UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS)"],
        ["guardduty", "high", "i-0web00000000000001 (Backdoor:EC2/C&CActivity.B!DNS)"],
      ],
      "below the floor and archived findings aren't listed, and the bucket's is shown on Keelson's own",
    );
    assert.match(of("AMO-008").find((f) => f.resource.startsWith("app-server"))!.title, /app-server \(…0077\)/);
    const bucket = of("AS3-002").find((f) => f.resource === "mock-public-assets")!;
    assert.deepEqual(bucket.evidence?.alsoReported, [
      { by: "guardduty", what: "Policy:S3/BucketAnonymousAccessGranted" },
      { by: "access_analyzer", what: "public access" },
    ]);
    assert.deepEqual(
      of("AID-017").map((f) => [f.source, f.zone, f.resource, f.severity]),
      [["access_analyzer", "eu-west-1", "fs-0mockshared000001", "medium"]],
      "another account's resource in the organization's analyzer is that account's",
    );
    assert.deepEqual(
      of("AID-018").map((f) => f.resource),
      ["vendor-monitoring"],
    );
    assert.deepEqual(of("AID-006").find((f) => f.resource === "sam")?.evidence?.alsoReported, [{ by: "access_analyzer", what: "unused console password" }]);
    // Keelson's other public resources in the region, which the analyzer read in full and didn't report.
    const silent = findings.filter((f) => f.evidence?.notReported);
    assert.ok(silent.length > 0 && silent.every((f) => f.zone === "eu-west-1" && f.source === "custom"));
    assert.deepEqual(silent[0].evidence!.notReported, [{ by: "access_analyzer", where: "the analyzer mock-account in eu-west-1" }]);

    const stored = JSON.stringify([snapshotOf(repo), findings]);
    assert.ok(!stored.includes(MOCK_AWS_EXFIL_KEY), "an access key is named by its last four characters");
    assert.ok(!stored.includes("203.0.113.50"), "nothing of a finding's activity is kept");
    assert.ok(!stored.includes("someone-elses-bucket"));
    assert.deepEqual(snapshotOf(repo).securityCenter, { imported: 4, corroborated: 2, total: 7 });
  });

  test("findings carry their region, the judgement behind them and a console link", async () => {
    const { repo, scanner } = setup();
    await scanner.start("test").done;
    const findings = findingsOf(repo);
    const one = (id: string, resource?: RegExp) => findings.find((f) => f.checkId === id && (!resource || resource.test(f.resource)))!;

    assert.equal(one("AID-001").zone, "Global");
    assert.deepEqual(one("AID-001").spans, [], "a check on one platform spans nothing");
    assert.equal(one("AS3-002").resource, "mock-public-assets");
    assert.equal(one("AS3-002").zone, "eu-west-1");
    assert.deepEqual(
      findings.filter((f) => f.checkId === "AS3-003").map((f) => f.resource),
      ["mock-logs"],
      "not the public bucket, and not the one with its own block",
    );
    assert.equal(one("ANW-001").severity, "high", "the admin group is on an instance with a public address");
    assert.match(one("ANW-001").link!, /^https:\/\/eu-west-1\.console\.aws\.amazon\.com\/ec2\//);
    assert.match(one("ANW-001").detail, /reachable on 1 public address: web-1/);
    assert.equal(one("ANW-003").severity, "low", "the all-traffic group isn't attached to anything");
    assert.equal(one("ANW-002").severity, "high", "the database group is on the database's public interface");
    assert.equal(one("AEC-007").severity, "critical", "public, running as an administrator, with IMDSv1 allowed");
    assert.equal(one("AEC-007").resource, "web-1 (i-0web00000000000001)");
    assert.match(one("AEC-008").detail, /an AWS access key/);
    assert.equal(one("AEC-006").severity, "high", "the public function's role is an administrator");
    assert.equal(one("AID-011").resource, "vendor-monitoring");
    assert.equal(one("AMO-003").resource, "web-alb");
    assert.deepEqual(
      findings.filter((f) => f.checkId === "ADN-003").map((f) => f.resource),
      ["partner.mock-aws.example"],
      "the address nobody here holds, not the ones the account has",
    );
    assert.equal(one("ADN-001", /^gone-lb/).severity, "low", "a deleted load balancer's name can't be claimed");
    assert.equal(one("ADN-001", /^static/).severity, "high", "a missing bucket's name can");
    assert.match(one("AEC-001").detail, /runs as the role web-admin-role, which has administrator access/);
    assert.equal(one("ADB-001").severity, "critical", "public database behind a group that opens its port");
    assert.equal(one("AEC-001").resource, "web-1 (i-0web00000000000001)");
    assert.equal(one("AEC-006").confidence, "likely");
    assert.match(one("AID-008").detail, /through the group Admins/);
    assert.equal(one("AID-009").resource, "partner-access");
    assert.deepEqual(
      findings
        .filter((f) => f.checkId === "ADN-001")
        .map((f) => f.resource)
        .sort(),
      ["gone-lb.mock-aws.example", "old-shop.mock-aws.example", "static.mock-aws.example"],
    );
    // Per-region checks stay out of the empty region.
    assert.ok(!findings.some((f) => f.zone === "us-east-1" && ["AMO-001", "AEC-002"].includes(f.checkId)));

    const snap = snapshotOf(repo);
    const rows = Object.fromEntries(snap.regions.map((r: { name: string }) => [r.name, r]));
    assert.deepEqual(Object.keys(rows), ["Global", "eu-west-1", "us-east-1"]);
    assert.equal(rows["eu-west-1"].guardDuty, false);
    assert.ok(rows["eu-west-1"].resources.some((x: { label: string; count: number }) => x.label === "Instances" && x.count === 4));
    assert.ok(rows.Global.findings.critical > 0);
    assert.deepEqual(snap.ownedDomains, ["mock-aws.example"]);
    assert.ok(snap.coverage.every((c: { ok: boolean }) => c.ok));
  });

  test("Bedrock, log retention, the security contact and single-zone databases are judged from what the scan reads", async () => {
    const { repo, scanner } = setup();
    posts.length = 0;
    await scanner.start("test").done;
    const findings = findingsOf(repo);
    const of = (id: string) => findings.filter((f) => f.checkId === id).map((f) => `${f.zone} ${f.resource}: ${f.detail}`);
    assert.deepEqual(of("AAI-001"), ["eu-west-1 eu-west-1: Model invocation logging is off, with 2 agents, 1 guardrail in the region"]);
    assert.deepEqual(of("AAI-002"), ["eu-west-1 support-bot (MOCKAGENT1): The agent names no guardrail, and the account enforces none in this region"]);
    assert.deepEqual(of("AMO-009"), ["eu-west-1 ops: A lifecycle rule of the bucket mock-logs deletes its logs after 90 days"]);
    assert.deepEqual(of("AMO-010"), ["Global Security contact: No alternate contact for security is set"]);
    assert.deepEqual(of("ADB-015"), ["eu-west-1 eu-west-1: In one Availability Zone: orders-db"]);
    for (const p of ["bedrock-agent ListAgents", "bedrock-agent ListKnowledgeBases", "account GetAlternateContact"]) assert.ok(posts.includes(p), p);
    const { checks } = snapshotOf(repo);
    for (const id of ["AAI-001", "AAI-002", "AMO-009"]) assert.deepEqual(checks[id], { evaluated: 2, failed: 1 }, `${id} passes where it is set up well`);
    assert.ok(!JSON.stringify(repo.scans.latest(MOCK_AWS_ACCOUNT)).includes(MOCK_AWS_AGENT_PROMPT), "an agent's instructions are dropped as they are read");
  });

  test("a security contact passes and nothing of it is kept; a refused read skips only its own checks", async () => {
    restore();
    install({
      securityContact: true,
      deny: [/^bedrock\..*enforcedGuardrailsConfiguration/, /mock-(logs|backups)\?lifecycle/],
    });
    try {
      const { repo, scanner } = setup();
      await scanner.start("test").done;
      const snap = snapshotOf(repo);
      assert.deepEqual(snap.checks["AMO-010"], { evaluated: 1, failed: 0 });
      const stored = JSON.stringify(repo.scans.latest(MOCK_AWS_ACCOUNT));
      for (const v of Object.values(MOCK_AWS_CONTACT)) assert.ok(!stored.includes(v), v);
      const gaps = snap.coverage.filter((c: { ok: boolean }) => !c.ok).map((c: { key: string }) => c.key);
      assert.deepEqual(gaps.sort(), ["bedrockGuardrails", "logRetention"]);
      for (const id of ["AAI-002", "AMO-009"]) assert.equal(snap.checks[id], undefined, `${id} is skipped`);
      assert.ok(snap.checks["AAI-001"] && snap.checks["AMO-005"], "the checks beside them still run");
    } finally {
      restore();
      install();
    }
  });

  test("a subnet's network ACL and route table narrow what a security group lets in, everywhere reachability is judged", async () => {
    const { repo, scanner } = setup();
    await scanner.start("test").done;
    const findings = findingsOf(repo);
    const of = (id: string, group: string) => findings.find((f) => f.checkId === id && f.resource.startsWith(`${group} (`))!;

    // reports-1's group lets anyone reach SSH and MySQL; its subnet's ACL lets only the office reach SSH and denies MySQL.
    const ssh = of("ANW-001", "reports");
    assert.equal(ssh.severity, "medium", "one step lower: the ACL keeps the internet out");
    assert.match(
      ssh.detail,
      /the internet doesn't reach the one with a public address on these ports: network ACL acl-0reports00000001 lets only some addresses in on tcp 22/,
    );
    assert.deepEqual(ssh.evidence?.admits, [MOCK_KNOWN.office], "who really reaches SSH: the office, through the ACL");
    assert.ok(ssh.evidence?.chain?.some((c) => c.label === "Kept out by its subnet" && c.value.includes(MOCK_AWS_REPORTS_IP)));
    const mysql = of("ANW-002", "reports");
    assert.equal(mysql.severity, "medium");
    assert.match(mysql.detail, /network ACL acl-0reports00000001 denies tcp 3306/);
    assert.equal(mysql.evidence?.admits, undefined, "nobody reaches MySQL through the ACL");

    // batch-1's group lets anyone reach RDP, but its subnet's routes send replies to a NAT gateway.
    const rdp = of("ANW-001", "batch");
    assert.equal(rdp.severity, "medium");
    assert.match(rdp.detail, /route table rtb-0private000000001 has no route to an internet gateway/);
    assert.ok(!rdp.evidence?.admits?.includes("0.0.0.0/0"), "the internet isn't among who reaches it");

    // The default ACL and the main route table let everything through: web-1's SSH is as before.
    assert.equal(of("ANW-001", "admin-access").severity, "high");
    assert.match(of("ANW-001", "admin-access").detail, /reachable on 1 public address: web-1/);

    const snap = snapshotOf(repo);
    assert.ok(snap.coverage.find((c: { key: string }) => c.key === "networkAcls").ok);
    const exposure = (ip: string) => (snap.links as NonNullable<ScanSnapshot["links"]>).awsExposure!.find((e) => e.ip === ip)!;
    assert.deepEqual(exposure(MOCK_AWS_REPORTS_IP).open, [], "nothing on reports-1 is open to anyone once its ACL is applied");
    assert.deepEqual(exposure(MOCK_AWS_REPORTS_IP).ranges, [MOCK_KNOWN.office]);
    assert.deepEqual(exposure(MOCK_AWS_BATCH_IP).open, []);
    const row = (id: string) => (snap.resources as { rows: ResourceRow[] }).rows.find((r) => r.id === id)!;
    assert.deepEqual(row("i-0reports000000001").ranges, [MOCK_KNOWN.office], "the instance's row lets in what its subnet lets through");
    assert.match(
      row("i-0batch0000000001").exposure!,
      /^Public address 198\.51\.100\.82, but its subnet's route table rtb-0private000000001 has no route to an internet gateway$/,
    );
    assert.equal(row("i-0web00000000000001").exposure, `Public address ${MOCK_AWS_IP}`);
  });

  test("without the network ACLs and route tables, reachability is judged from security groups alone, and the missing read is a gap", async () => {
    restore();
    install({ deny: [/Action=DescribeNetworkAcls/] });
    const { repo, scanner } = setup();
    await scanner.start("test").done;
    const snap = snapshotOf(repo);
    const gap = snap.coverage.find((c: { key: string }) => c.key === "networkAcls");
    assert.equal(gap.ok, false);
    assert.match(gap.permission, /ec2:DescribeNetworkAcls/);
    const findings = findingsOf(repo);
    const of = (id: string, group: string) => findings.find((f) => f.checkId === id && f.resource.startsWith(`${group} (`))!;
    assert.equal(of("ANW-001", "reports").severity, "high", "never passed or lowered on what wasn't read");
    assert.deepEqual(of("ANW-001", "reports").evidence?.admits, ["0.0.0.0/0"]);
    assert.equal(of("ANW-001", "batch").severity, "high");
    restore();
    install();
  });

  test("a region that refuses the access key is skipped, and the rest of the account is still checked", async () => {
    restore();
    install({ refuseRegions: ["ap-south-1"] });
    const { repo, scanner } = setup();
    await scanner.start("test").done;
    const snap = snapshotOf(repo);
    const skipped = snap.regions.find((r: { name: string }) => r.name === "ap-south-1");
    assert.equal(skipped.skipped, true);
    assert.ok(
      snap.coverage.every((c: { ok: boolean }) => c.ok),
      "one closed region isn't a coverage gap",
    );
    assert.ok(findingsOf(repo).some((f) => f.checkId === "ANW-001"));
    assert.equal(snap.links.awsEndpoints, undefined, "an incomplete endpoint list isn't shared with other providers");
    assert.equal(snap.links.awsOrigins, undefined, "nor is an incomplete list of origins");
    restore();
    install();
  });

  test("a source the access key can't read is a coverage gap and its checks are skipped, not passed", async () => {
    restore();
    install({ deny: [/Action=DescribeDBInstances/, /Action=GetAccountSummary/] });
    const { repo, scanner } = setup();
    await scanner.start("test").done;
    const snap = snapshotOf(repo);
    const gap = snap.coverage.find((c: { key: string }) => c.key === "databases");
    assert.equal(gap.ok, false);
    assert.equal(gap.permission, "rds:DescribeDBInstances");
    assert.ok(gap.skippedChecks.includes("ADB-001") && gap.skippedChecks.includes("AMO-001"));
    for (const id of ["ADB-001", "ADB-002", "AMO-001", "AID-001", "AID-002"]) assert.equal(snap.checks[id], undefined, `no pass is recorded for ${id}`);
    assert.ok(
      findingsOf(repo).some((f) => f.checkId === "AS3-002"),
      "the other checks still run",
    );
    restore();
    install();
  });

  test("what is inside instances comes from Inspector, or from Systems Manager's inventory matched with Grype, and only conclusions are kept", async () => {
    const WEB = "i-0web00000000000001";
    const WORKER = "i-0worker0000000001";
    const { repo, scanner } = setup();
    posts.length = 0;
    await scanner.start("test").done;
    const of = (id: string, instance: string) => findingsOf(repo).find((f) => f.checkId === id && f.resource.includes(instance));
    // web-1: Inspector scans it, and anyone reaches it on its public address.
    const web = of("AEC-016", WEB)!;
    assert.deepEqual([web.severity, web.confidence], ["critical", null], "Inspector's own findings aren't a guess");
    assert.match(web.detail, new RegExp(`openssl 3\\.0\\.2-0ubuntu1\\.10 → 0:3\\.0\\.2-0ubuntu1\\.12 \\(${MOCK_KEV}\\)`));
    assert.match(of("AEC-017", WEB)!.detail, new RegExp(MOCK_HOST_CVE.both));
    // worker-1: a tag keeps Inspector off it, so its inventory is matched with Grype, given Amazon Linux 2023 to read its advisories.
    const worker = of("AEC-016", WORKER)!;
    assert.equal(worker.confidence, "likely");
    assert.match(worker.detail, /openssh-server 8\.7p1-38\.amzn2023\.0\.4/);
    assert.ok(of("AEC-017", WORKER), "curl's high vulnerability with a fix");

    // Published for Sonar: what has a public address, with its network software's versions and every ID found.
    const snap = snapshotOf(repo) as ScanSnapshot;
    const links = snap.links!.awsHostVulns as HostVulnLink[];
    assert.deepEqual(
      links.map((l) => [l.ip, l.resource, l.via, l.truncated]),
      [[MOCK_AWS_IP, WEB, "scanner", false]],
    );
    assert.deepEqual(links[0].software?.map((p) => p.name).sort(), ["libssl3", "nginx-core", "openssh-server", "openssl", "postgresql-14"]);
    assert.ok(links[0].ids.includes(MOCK_HOST_CVE.both) && links[0].ids.includes("USN-9301-1"), "every ID, aliases included");
    assert.ok(!JSON.stringify(snap).includes("mock-lib"), "an instance's other packages aren't kept");
    assert.ok(snap.coverage.every((c: { ok: boolean }) => c.ok));

    // A second scan reads one page of each unchanged inventory: the rest is kept from the first.
    const pages = () => posts.filter((p) => p === "ssm ListInventoryEntries").length;
    const first = pages();
    assert.ok(first > 2, "web-1's inventory is more than a page");
    posts.length = 0;
    await scanner.start("test").done;
    assert.equal(pages(), 2, "one page each for web-1 and worker-1");
    assert.ok(of("AEC-016", WORKER), "and worker-1 is still judged from it");
  });

  test("without Grype or Inspector, what the other reads is still judged, and the one missing is a coverage gap", async () => {
    restore();
    install({ anchore: { missing: ["grype"] } });
    let { repo, scanner } = setup();
    await scanner.start("test").done;
    let snap = snapshotOf(repo);
    assert.equal(snap.coverage.find((c: { key: string }) => c.key === "grype")?.ok, false);
    assert.ok(
      findingsOf(repo).some((f) => f.checkId === "AEC-016" && f.resource.includes("i-0web00000000000001")),
      "Inspector's instance is judged",
    );
    assert.ok(!findingsOf(repo).some((f) => f.resource.includes("i-0worker0000000001") && /^AEC-01[67]$/.test(f.checkId)), "the other isn't");
    assert.ok(snap.checks["AEC-016"], "a missing Grype doesn't skip the checks");

    restore();
    install({ deny: [/^inspector2\./] });
    ({ repo, scanner } = setup());
    await scanner.start("test").done;
    snap = snapshotOf(repo);
    const gap = snap.coverage.find((c: { key: string }) => c.key === "inspector");
    assert.equal(gap?.ok, false);
    assert.match(gap.permission, /inspector2:ListFindings/);
    // Without Inspector both instances' inventories are matched with Grype (whose mock knows nothing in web-1's packages).
    assert.ok(findingsOf(repo).some((f) => f.checkId === "AEC-017" && f.resource.includes("i-0worker0000000001") && f.confidence === "likely"));
    assert.ok(!findingsOf(repo).some((f) => f.resource.includes("i-0web00000000000001") && /^AEC-01[67]$/.test(f.checkId)));
    const link = (snap.links.awsHostVulns as HostVulnLink[]).find((l) => l.ip === MOCK_AWS_IP)!;
    assert.deepEqual([link.via, link.source, link.ids], ["inventory", "Systems Manager inventory, matched with Grype", []]);
    restore();
    install();
  });

  test("API Gateway: open routes, protection an API's own endpoint skips, a private API anyone can reach, old TLS, and Cloudflare skipped", async () => {
    const { repo, scanner } = setup({ cloudflare: true });
    await scanner.start("setup").done;
    await scanner.start("manual").done;
    const findings = findingsOf(repo);
    const of = (id: string) =>
      findings
        .filter((f) => f.checkId === id)
        .map((f) => `${f.resource}: ${f.severity}`)
        .sort();
    // One finding per API, rated by what its open routes can do; the office-only API isn't one.
    assert.deepEqual(of("AAG-001"), ["orders-api (a1b2c3d4e5): medium", "storefront (s7f8r0nt01): low"]);
    const orders = findings.find((f) => f.checkId === "AAG-001" && f.resource.startsWith("orders-api"))!;
    assert.match(orders.detail, /POST \/orders, ANY \/\{proxy\+\}$/, "the routes, without the CORS preflight or the mock");
    assert.equal(orders.confidence, "likely");
    assert.deepEqual(of("AAG-002"), ["storefront (s7f8r0nt01): medium"]);
    assert.match(findings.find((f) => f.checkId === "AAG-002")!.detail, /E2MOCKDIST00002.*s7f8r0nt01\.execute-api\.eu-west-1\.amazonaws\.com/);
    assert.deepEqual(of("AAG-003"), ["internal-admin (pr1v4teap1): high"]);
    assert.deepEqual(of("AAG-004"), ["gateway.mock-aws.example: medium"]);
    assert.deepEqual(of("AAG-005"), ["orders-api (a1b2c3d4e5): low"], "the storefront is behind a web ACL, and its only route reads");
    assert.deepEqual(of("XP-055"), ["partners (h7t7p9api1): medium"]);
    assert.match(findings.find((f) => f.checkId === "XP-055")!.detail, /partners\.mock\.example .*d-p4rtn3rs00\.execute-api/);

    // Who a resource policy lets in is kept as ranges: the reports API answers only the office.
    const snap = snapshotOf(repo) as ScanSnapshot;
    const results = Object.keys(snap.checks ?? {});
    assert.ok(results.includes("AAG-001"));
    const reports = snap.resources!.rows.find((r) => r.kind === "REST API" && r.name === "reports")!;
    assert.deepEqual([reports.id, reports.ranges], ["r3p0rtsap1", [MOCK_KNOWN.office]]);
    assert.match(reports.exposure!, /^Internet-facing at r3p0rtsap1\.execute-api\.eu-west-1\.amazonaws\.com$/);
    const partners = snap.resources!.rows.find((r) => r.kind === "HTTP API")!;
    assert.equal(partners.exposure, null, "its default endpoint is off: only its custom domain answers");
    assert.ok(partners.facts.includes("At partners.mock-aws.example") && partners.facts.includes("To load balancer web-alb"));
    const internal = snap.resources!.rows.find((r) => r.name === "internal-admin")!;
    assert.ok(internal.findings.high > 0, "a row counts the findings that name its ID");
    const domain = snap.resources!.rows.find((r) => r.kind === "API Gateway custom domain" && r.id === "partners.mock-aws.example")!;
    assert.equal(domain.exposure, "Internet-facing at d-p4rtn3rs00.execute-api.eu-west-1.amazonaws.com");

    // What the map follows: the names each API answers at, and where its routes lead, never an ARN or a policy.
    const apis = snap.links!.awsApis!;
    const store = apis.find((a) => a.id === "s7f8r0nt01")!;
    assert.deepEqual(store.domains, [{ name: "gateway.mock-aws.example", path: "" }]);
    assert.equal(store.endpoint, "s7f8r0nt01.execute-api.eu-west-1.amazonaws.com");
    assert.deepEqual(store.targets, [{ kind: "http", id: "web-alb-1234567890.eu-west-1.elb.amazonaws.com", routes: [{ route: "GET /products", open: true }] }]);
    assert.deepEqual(
      apis.find((a) => a.id === "a1b2c3d4e5")!.targets.map((t) => [t.kind, t.id, t.routes.map((r) => r.route)]),
      [["lambda", "thumbnailer", ["POST /orders", "ANY /{proxy+}"]]],
    );
    const kept = JSON.stringify(apis) + JSON.stringify(snap.resources!.rows.filter((r) => /API|custom domain/.test(r.kind)));
    assert.ok(!/arn:aws|Statement|execute-api:Invoke/.test(kept), "no ARN and no policy is kept");
  });

  test("checks that span providers compare AWS with the entity's Cloudflare and Vercel accounts", async () => {
    const { repo, scanner } = setup({ cloudflare: true, vercel: true });
    // The first pass gives each account the others' snapshots; the second uses them.
    await scanner.start("setup").done;
    await scanner.start("manual").done;
    const cf = findingsOf(repo, MOCK_ACCOUNT);
    assert.deepEqual(
      cf.filter((f) => f.checkId === "XP-004").map((f) => f.resource),
      ["downloads.mock.example"],
      "the CloudFront record is served by the AWS account; the bucket isn't there",
    );
    assert.equal(cf.find((f) => f.checkId === "XP-004")!.confidence, "likely");
    // A finding from a check that compares platforms says which, so the UI can mark it.
    assert.deepEqual(cf.find((f) => f.checkId === "XP-004")!.spans, ["aws"]);
    const aws = findingsOf(repo);
    assert.deepEqual(
      aws.filter((f) => f.checkId === "XP-005").map((f) => f.resource),
      ["docs.mock-aws.example"],
    );
    assert.ok(JSON.parse(repo.scans.latest(MOCK_ACCOUNT)!.snapshot as string).checks["XP-004"].evaluated >= 2);
    // Both origins that Cloudflare proxies to let the whole internet reach them.
    assert.deepEqual(
      aws
        .filter((f) => f.checkId === "XP-006")
        .map((f) => f.resource)
        .sort(),
      ["web-1 (i-0web00000000000001)", "web-alb"],
    );
    assert.deepEqual(aws.find((f) => f.checkId === "XP-006")!.spans, ["cloudflare"]);
    // The correlation filter keeps only those, on either side.
    const correlated = filterFindings(aws as unknown as Finding[], { status: "all", spans: "1" });
    assert.ok(correlated.length >= 3 && correlated.every((f) => f.checkId.startsWith("XP-")));
    // An AWS address nobody in the entity holds is noted; nothing has been released yet.
    assert.deepEqual(
      cf.filter((f) => f.checkId === "XP-008").map((f) => f.resource),
      ["vendor.mock.example"],
    );
    assert.equal(cf.filter((f) => f.checkId === "XP-007").length, 0);
  });

  test("Cloudflare rates an exposed origin by what the entity's AWS account says about its security groups", async () => {
    const { repo, scanner } = setup({ cloudflare: true });
    const ats = () =>
      Object.fromEntries(
        findingsOf(repo, MOCK_ACCOUNT)
          .filter((f) => f.checkId === "ATS-001" && ["origin-api.mock.example", "shop.mock.example"].includes(f.resource))
          .map((f) => [f.resource, f]),
      );
    try {
      await scanner.start("setup").done;
      await scanner.start("manual").done;
      // The AWS scan shares who can reach its origins, by kind only: no ranges.
      const origins = snapshotOf(repo).links.awsOrigins;
      assert.deepEqual(
        origins.map((o: { kind: string; web: string; resource: string }) => `${o.kind} ${o.web} ${o.resource}`).sort(),
        [
          "elb open load balancer legacy-elb",
          "elb open load balancer web-alb",
          "ip open instance web-1 (i-0web00000000000001)",
          "ip open load balancer eni-0alb0000000000001",
        ],
        "the database's group admits no web traffic, so it isn't an origin Keelson can judge",
      );
      // Both origins let anyone in: critical, naming the security group and the AWS finding that reports it.
      let found = ats();
      assert.deepEqual(
        Object.values(found).map((f) => f.severity),
        ["critical", "critical"],
      );
      for (const f of Object.values(found)) {
        const chain = f.evidence!.chain!;
        assert.ok(
          chain.some((s) => s.label === "Security group" && /^web \(sg-/.test(s.value)),
          f.resource,
        );
        assert.ok(chain.some((s) => s.label === "Also reported" && s.value.includes("XP-006")));
      }
      assert.ok(
        findingsOf(repo)
          .find((f) => f.checkId === "XP-006")!
          .evidence!.chain!.some((s) => s.label === "Also reported" && s.value.includes("ATS-001")),
      );

      // The web group is narrowed to Cloudflare's ranges: the exposed addresses are only a note, and XP-006 passes.
      mockAws.cloudflareOnly = true;
      await scanner.start("manual").done;
      await scanner.start("manual").done;
      found = ats();
      assert.deepEqual(
        Object.values(found).map((f) => f.severity),
        ["low", "low"],
      );
      assert.match(found["shop.mock.example"].detail, /only Cloudflare's address ranges/);
      assert.equal(findingsOf(repo).filter((f) => f.checkId === "XP-006").length, 0);

      // When the prefix list can't be read, the origin can't be judged: a coverage gap, and ATS-001 rates it as before.
      restore();
      install({ deny: [/Action=GetManagedPrefixListEntries/] });
      await scanner.start("manual").done;
      await scanner.start("manual").done;
      const gap = snapshotOf(repo).coverage.find((c: { key: string }) => c.key === "prefixLists");
      assert.equal(gap.ok, false);
      assert.equal(gap.permission, "ec2:GetManagedPrefixListEntries");
      found = ats();
      assert.deepEqual(
        Object.values(found).map((f) => f.severity),
        ["critical", "critical"],
      );
      assert.ok(Object.values(found).every((f) => !f.evidence!.chain!.some((s) => s.label === "AWS origin")));
    } finally {
      mockAws.cloudflareOnly = false;
      restore();
      install();
    }
  });

  test("an address that leaves the account between scans makes the records that still point at it dangling", async () => {
    const { repo, scanner } = setup({ cloudflare: true });
    try {
      await scanner.start("setup").done;
      await scanner.start("manual").done;
      assert.equal(findingsOf(repo).filter((f) => f.checkId === "ADN-002").length, 0);
      // The account deletes an old server and its Elastic IP.
      mockAws.released = true;
      await scanner.start("manual").done;
      const aws = findingsOf(repo).filter((f) => f.checkId === "ADN-002");
      assert.deepEqual(
        aws.map((f) => f.resource),
        ["old-vm.mock-aws.example"],
      );
      assert.equal(aws[0].severity, "high");
      assert.match(aws[0].detail, /left this entity's AWS accounts on \d{4}-\d{2}-\d{2}/);
      assert.equal(snapshotOf(repo).addressHistory.released.length, 1);
      // Cloudflare was scanned before AWS noticed; its next scan sees it.
      await scanner.start("manual", [MOCK_ACCOUNT]).done;
      const cf = findingsOf(repo, MOCK_ACCOUNT);
      assert.deepEqual(
        cf.filter((f) => f.checkId === "XP-007").map((f) => f.resource),
        ["old-vm.mock.example"],
      );
      assert.ok(!cf.some((f) => f.checkId === "XP-008" && f.resource === "old-vm.mock.example"), "one finding for it, not two");
      // It stays reported on later scans, until the record is removed or the address is held again.
      await scanner.start("manual").done;
      assert.equal(findingsOf(repo).filter((f) => f.checkId === "ADN-002").length, 1);
    } finally {
      mockAws.released = false;
    }
  });

  test("Cloudflare's AWS check is skipped when the entity has no AWS account", async () => {
    const { repo, vault } = testRepo();
    seedAccount(repo, vault);
    await new Scanner(repo, vault, () => {}).start("test").done;
    assert.equal(JSON.parse(repo.scans.latest(MOCK_ACCOUNT)!.snapshot as string).checks["XP-004"], undefined);
  });

  test("an access key is verified, its account listed and probed, and added through the API", async () => {
    const { json, call, repo, scanner, cleanup } = makeApp();
    try {
      const v = await json("/api/accounts/verify", "POST", { provider: "aws", token: MOCK_AWS_TOKEN, accountIds: [MOCK_AWS_ACCOUNT] });
      assert.equal(v.token.valid, true);
      assert.deepEqual(v.accounts, [{ id: MOCK_AWS_ACCOUNT, name: "mock-aws", added: false, entityId: null }]);
      assert.ok(v.probes[MOCK_AWS_ACCOUNT].length > 10);
      // The mock refuses parameters the real APIs refuse (MQ's page size), so a malformed probe fails here, not as "No access".
      const failing = v.probes[MOCK_AWS_ACCOUNT]
        .filter((p: { ok: boolean }) => !p.ok)
        .map((p: { source: string; message: string }) => `${p.source}: ${p.message}`);
      assert.deepEqual(failing, []);

      for (const bad of ["not-a-key", `${MOCK_AWS_KEY_ID}`, "ASIAMOCKMOCKMOCK0001:mockSecretMockSecretMockSecretMockSecret0"]) {
        const r = await json("/api/accounts/verify", "POST", { provider: "aws", token: bad });
        assert.equal(r.token.valid, false, bad);
        assert.match(r.token.message, /access key ID/);
      }
      const unknown = await json("/api/accounts/verify", "POST", { provider: "aws", token: "AKIAOTHEROTHEROTHER1:mockSecretMockSecretMockSecretMockSecret0" });
      assert.equal(unknown.token.valid, false);
      assert.match(unknown.token.message, /didn't accept this access key/);

      const wrongId = await call("/api/accounts", { method: "POST", body: JSON.stringify({ provider: "aws", token: MOCK_AWS_TOKEN, accountIds: ["12345"] }) });
      assert.equal(wrongId.status, 400);
      assert.match(((await wrongId.json()) as { error: string }).error, /12 digits/);

      const added = await json("/api/accounts", "POST", { provider: "aws", token: MOCK_AWS_TOKEN, accountIds: [MOCK_AWS_ACCOUNT], entityName: "Mock Group" });
      assert.deepEqual(added.added, [MOCK_AWS_ACCOUNT]);
      await scanner.start("test").done;
      assert.equal(repo.accounts.get(MOCK_AWS_ACCOUNT)!.provider, "aws");

      const regions = await json(`/api/regions?scope=a:${MOCK_AWS_ACCOUNT}`);
      assert.ok(regions.regions.some((r: { name: string }) => r.name === "eu-west-1"));
      const list = await json(`/api/findings?scope=a:${MOCK_AWS_ACCOUNT}`);
      assert.ok(list.findings.length > 20 && list.findings.every((f: { provider: string }) => f.provider === "aws"));
      // No response carries the key.
      for (const path of ["/api/accounts", "/api/session", `/api/findings?scope=a:${MOCK_AWS_ACCOUNT}`, `/api/regions?scope=a:${MOCK_AWS_ACCOUNT}`]) {
        const body = await (await call(path)).text();
        assert.ok(!body.includes(MOCK_AWS_TOKEN.split(":")[1]) && !body.includes(MOCK_AWS_KEY_ID), path);
      }
    } finally {
      cleanup();
    }
  });
});

test("requests are signed as AWS's published example is", () => {
  // The "get-vanilla" case of AWS's Signature Version 4 test suite.
  const headers = signGet(
    { accessKeyId: "AKIDEXAMPLE", secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY" },
    { host: "example.amazonaws.com", path: "/", query: {}, region: "us-east-1", service: "service", now: new Date("2015-08-30T12:36:00Z") },
  );
  assert.equal(headers["x-amz-date"], "20150830T123600Z");
  assert.equal(
    headers.Authorization,
    "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
  );
  // Query parameters are sorted and strictly encoded; extra headers are signed.
  const q = signGet(
    { accessKeyId: "AKIDEXAMPLE", secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY" },
    {
      host: "example.amazonaws.com",
      path: "/",
      query: { Param2: "value2", Param1: "value1" },
      region: "us-east-1",
      service: "service",
      now: new Date("2015-08-30T12:36:00Z"),
    },
  );
  assert.match(q.Authorization, /Signature=b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500$/);
  // The "post-vanilla" and "post-x-www-form-urlencoded" cases: the body's hash is signed.
  const creds = { accessKeyId: "AKIDEXAMPLE", secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY" };
  const base = { host: "example.amazonaws.com", path: "/", query: {}, region: "us-east-1", service: "service", now: new Date("2015-08-30T12:36:00Z") };
  assert.match(
    signPost(creds, base, "").Authorization,
    /SignedHeaders=host;x-amz-date, Signature=5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b$/,
  );
  assert.match(
    signPost(creds, { ...base, headers: { "content-type": "application/x-www-form-urlencoded" } }, "Param1=value1").Authorization,
    /SignedHeaders=content-type;host;x-amz-date, Signature=ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a$/,
  );
});

test("the AWS client sends a POST only for a read action it names", async () => {
  // Every read action starts with a read verb, except the few named in NAMED_READS (CloudTrail's LookupEvents), each also in READ_ACTIONS.
  for (const [service, actions] of Object.entries(READ_ACTIONS))
    for (const a of actions) if (!NAMED_READS[service]?.includes(a)) assert.match(a, READ_ACTION, `${service}:${a} reads`);
  for (const [service, actions] of Object.entries(NAMED_READS))
    for (const a of actions) assert.ok(READ_ACTIONS[service]?.includes(a), `${service}:${a} is listed`);
  assert.deepEqual(NAMED_READS, { cloudtrail: ["LookupEvents"] }, "a read action without a read verb is added only after checking it reads");
  for (const a of ["StopLogging", "DeleteTrail", "CreateTrail", "PutEventSelectors", "UpdateTrail", "StartLogging", "LookupEventsAndDelete"])
    assert.equal(isReadAction("cloudtrail", a), false, `cloudtrail:${a} is refused`);
  const { AwsClient } = await import("../src/providers/aws/client.ts");
  const client = new AwsClient(parseCredentials(MOCK_AWS_TOKEN)!);
  for (const [service, action] of [
    ["kms", "ScheduleKeyDeletion"],
    ["ecs", "RunTask"],
    ["cloudtrail", "StopLogging"],
    ["unknown", "ListThings"],
  ])
    await assert.rejects(client.rpc(service, "us-east-1", action), /isn't a read action/, `${service}:${action} is refused before anything is sent`);
  for (const [service, paths] of Object.entries(REST_POSTS))
    for (const action of Object.keys(paths)) assert.ok(READ_ACTIONS[service]?.includes(action), `${service}:${action} is a named read action`);
  for (const [service, action] of [
    ["inspector2", "CreateSbomExport"],
    ["inspector2", "Enable"],
    ["inspector2", "UpdateConfiguration"],
    ["ssm", "ListInventoryEntries"],
  ])
    await assert.rejects(client.restPost(service, "us-east-1", action), /isn't a read action/, `${service}:${action} is refused before anything is sent`);
});

test("credentials: a long-lived key pair, and nothing else", () => {
  assert.deepEqual(parseCredentials(MOCK_AWS_TOKEN), { accessKeyId: MOCK_AWS_KEY_ID, secretAccessKey: MOCK_AWS_TOKEN.split(":")[1] });
  for (const bad of ["", "AKIAMOCKMOCKMOCK0001", "ASIAMOCKMOCKMOCK0001:mockSecretMockSecretMockSecretMockSecret0", "AKIAMOCKMOCKMOCK0001:short"])
    assert.equal(parseCredentials(bad), null, bad);
});

test("the XML reader handles what AWS sends", () => {
  const doc = parseXml(
    `<?xml version="1.0" encoding="UTF-8"?>\n<R xmlns="http://x/"><List><member><Name>a &amp; b</Name><On>TRUE</On></member><member><Name>c</Name><Empty/></member></List><Grant><Grantee xmlns:xsi="x" xsi:type="Group"><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee></Grant></R>`,
  );
  assert.equal(doc.name, "R");
  assert.deepEqual(
    items(doc, "List").map((m) => text(m, "Name")),
    ["a & b", "c"],
  );
  assert.equal(bool(items(doc, "List")[0], "On"), true);
  assert.equal(text(items(doc, "List")[1], "Empty"), null);
  assert.equal(text(find(doc, "URI")), "http://acs.amazonaws.com/groups/global/AllUsers");
  assert.throws(() => parseXml("not xml"));
});

test("every provider says what the app needs to know about it", () => {
  for (const p of PROVIDERS) {
    const info = PROVIDER_INFO[p];
    assert.equal(PROVIDER[p].info, info);
    assert.ok(info.label && info.account && info.accounts && info.resource && info.blurb && info.covers && info.credential && info.apiHost, p);
    assert.ok(info.fields.length >= 1 && info.fields.some((f) => f.secret), `${p} has a secret field`);
    // A platform people host themselves has no address of its own to tell its links by, or to test a network against.
    assert.ok((info.sites.length || info.selfHosted) && info.noAccounts && info.needsToRead && info.idHint, p);
    assert.ok(info.selfHosted ? info.checkHost === null && PROVIDER[p].instanceOf : info.checkHost, `${p} says where a network is tested against it`);
    assert.ok(PROVIDER[p].checks.length > 0 && PROVIDER[p].checks.every((c) => c.provider === p), p);
    assert.ok(ACCOUNT_ID_PATTERN[p] instanceof RegExp);
  }
  assert.equal(providerForId(MOCK_AWS_ACCOUNT), "aws");
  assert.equal(providerForId(MOCK_ACCOUNT), "cloudflare");
  assert.equal(providerForId("team_MockWeb0000000000000001"), "vercel");
  assert.equal(providerForId("gh_1000001"), "github", "a GitHub ID isn't mistaken for an AWS or Vercel one");
  assert.equal(providerForId("ext_3"), "internet", "Sonar's account is named after its entity");
  assert.equal(providerList(), "Cloudflare, Vercel, AWS, Alibaba Cloud, Google Cloud, Google Workspace, GitHub, GitLab and Gitea");
  assert.equal(providerList(["cloudflare", "vercel"], "or"), "Cloudflare or Vercel");
  assert.equal(providerList(["aws"]), "AWS");
  assert.equal(zoneWord(["cloudflare"]), "Zone");
  assert.equal(zoneWord([]), "Zone");
  assert.equal(zoneWord(["aws"]), "Region");
  assert.equal(zoneWord(["github"]), "Repository");
  assert.equal(zoneWord(["cloudflare", "vercel", "aws"]), "Location", "one word when platforms mix");
  assert.equal(zoneWord(["aws", "aws"]), "Region");
  assert.equal(providerOfUrl("https://docs.aws.amazon.com/IAM/latest/UserGuide/x.html"), "aws");
  assert.equal(providerOfUrl("https://eu-west-1.console.aws.amazon.com/ec2/home"), "aws");
  assert.equal(providerOfUrl("https://vercel.com/docs"), "vercel");
  assert.equal(providerOfUrl("https://docs.github.com/en/pages"), "github");
  assert.equal(providerOfUrl("https://developers.cloudflare.com/x"), "cloudflare");
  assert.equal(providerOfUrl("https://example.com"), null);
});

test("a check that compares platforms names the other platform, and no other check does", () => {
  for (const c of CHECKS) {
    if (c.id.startsWith("XP-")) {
      assert.ok(c.spans?.length, `${c.id} says which platforms it compares with`);
      assert.ok(!c.spans.includes(c.provider), `${c.id} spans other platforms, not its own`);
    } else assert.equal(c.spans, undefined, c.id);
  }
});
