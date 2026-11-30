// EKS clusters from the inside: the token Keelson makes (a presigned
// sts:GetCallerIdentity, checked against AWS's published example and by the mock
// cluster, which signs it again), what a scan asks a cluster for (GET only, the
// lists Keelson's ClusterRole allows and aws-auth, never a Secret), what it keeps
// (no environment variable values, no annotations), how a cluster that refuses or
// can't be reached is reported, and the judgement calls of the AEK checks.

import { test, afterEach } from "node:test";
import assert from "node:assert/strict";
import { installMockAws, MOCK_AWS_TOKEN } from "../dev/mock/aws.ts";
import { kubeAnswer, MOCK_EKS, MOCK_EKS_ENV_TOKEN, mockKube } from "../dev/mock/kubernetes.ts";
import { AwsClient, parseCredentials } from "../src/providers/aws/client.ts";
import { collectAws } from "../src/providers/aws/inventory.ts";
import { evaluateAws } from "../src/providers/aws/engine.ts";
import { workloadLinks } from "../src/providers/aws/views.ts";
import { awsAuthMappings, powersOf, workloadOf } from "../src/providers/aws/kubernetes.ts";
import { eksToken, presignGet } from "../src/providers/aws/sigv4.ts";
import { eksAccessCommands, KUBE_AWS_AUTH, KUBE_LISTS, kubeRoleYaml } from "../src/shared/aws.ts";
import { AWS_SOURCES } from "../src/providers/aws/sources.ts";
import { coverageFix } from "../src/shared/tools.ts";
import { awsInventory, binding, cluster, inside, region, role, workload } from "./aws-cases.ts";
import { opts } from "./fixtures/inventory.ts";

const scan = async () => {
  const restore = installMockAws();
  try {
    const client = new AwsClient(parseCredentials(MOCK_AWS_TOKEN)!);
    const inv = await collectAws(client);
    return { inv, client, coverage: [...client.coverage.values()] };
  } finally {
    restore();
  }
};
afterEach(() => {
  mockKube.requests.length = 0;
  mockKube.letIn = () => true;
  mockKube.forbid.clear();
  mockKube.privateCluster = false;
});

const run = (inv = awsInventory()) => evaluateAws(inv, opts());
const by = (inv: ReturnType<typeof awsInventory>, id: string) => run(inv).results.filter((r) => r.checkId === id);

test("presigning matches AWS's published example, and EKS's token names the cluster in a signed header", () => {
  // S3's presigned URL example (AWS Signature Version 4, query string authentication).
  const url = presignGet(
    { accessKeyId: "AKIAIOSFODNN7EXAMPLE", secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" },
    {
      host: "examplebucket.s3.amazonaws.com",
      path: "/test.txt",
      query: {},
      region: "us-east-1",
      service: "s3",
      expires: 86400,
      payload: "UNSIGNED-PAYLOAD",
      now: new Date("2013-05-24T00:00:00Z"),
    },
  );
  assert.match(url, /X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404$/);

  const token = eksToken({ accessKeyId: "AKIAEXAMPLE", secretAccessKey: "secret", sessionToken: "session" }, "prod", "eu-west-1");
  assert.match(token, /^k8s-aws-v1\.[A-Za-z0-9_-]+$/, "base64url without padding");
  const sts = new URL(Buffer.from(token.slice("k8s-aws-v1.".length), "base64url").toString("utf8"));
  assert.equal(sts.host, "sts.eu-west-1.amazonaws.com", "the cluster's own region");
  assert.equal(sts.searchParams.get("Action"), "GetCallerIdentity");
  assert.equal(sts.searchParams.get("X-Amz-SignedHeaders"), "host;x-k8s-aws-id");
  assert.equal(sts.searchParams.get("X-Amz-Security-Token"), "session");
});

test("the mock cluster takes a token only for itself, and only GET", () => {
  const creds = parseCredentials(MOCK_AWS_TOKEN)!;
  const ask = (token: string, method = "GET") =>
    kubeAnswer(new URL(`https://${MOCK_EKS.prod.host}/api/v1/services`), { method, headers: { authorization: `Bearer ${token}` } }, (k) =>
      k === creds.accessKeyId ? { secret: creds.secretAccessKey, token: null, arn: "arn:aws:iam::111122223333:user/keelson" } : null,
    )!;
  assert.equal(ask(eksToken(creds, "prod", "eu-west-1")).status, 200);
  assert.equal(ask(eksToken(creds, "another", "eu-west-1")).status, 401, "a token made for another cluster");
  assert.equal(ask(eksToken(creds, "prod", "us-east-1")).status, 401, "a token made for another region");
  assert.equal(ask(eksToken(creds, "prod", "eu-west-1", new Date(Date.now() - 20 * 60_000))).status, 401, "an expired token");
  assert.equal(ask(eksToken(creds, "prod", "eu-west-1"), "DELETE").status, 405);
});

test("a scan asks each cluster for the lists Keelson's role allows and aws-auth, with GET, and never a Secret", async () => {
  const { inv } = await scan();
  const allowed = new Set<string>([...KUBE_LISTS.map((l) => l.path), KUBE_AWS_AUTH]);
  assert.ok(mockKube.requests.length >= KUBE_LISTS.length);
  for (const r of mockKube.requests) {
    assert.equal(r.method, "GET", `${r.method} ${r.path}`);
    assert.ok(allowed.has(r.path), `asked for ${r.path}`);
    assert.doesNotMatch(r.path, /secrets/);
  }
  // Keelson's ClusterRole allows what is listed, never Secrets, and ConfigMaps only by aws-auth's name.
  const yaml = kubeRoleYaml();
  for (const l of KUBE_LISTS)
    assert.match(yaml, new RegExp(`apiGroups: \\["${l.group.replace(/\./g, "\\.")}"\\]\\n    resources: \\[[^\\]]*\\b${l.resource}\\b`), l.resource);
  assert.doesNotMatch(yaml, /secrets/);
  assert.match(yaml, /resources: \[configmaps\]\n {4}resourceNames: \[aws-auth\]\n {4}verbs: \[get\]/);
  assert.ok(!/\b(create|update|patch|delete|watch)\b/.test(yaml.replace(/^#.*$/m, "")), "get and list only");

  // What is kept: no environment variable value, no annotation, and the workloads that could be found.
  const kept = JSON.stringify(inv);
  assert.ok(!kept.includes(MOCK_EKS_ENV_TOKEN), "a credential in an environment variable");
  assert.ok(!kept.includes("last-applied-configuration"));
  const prod = inv.regions.find((r) => r.name === MOCK_EKS.prod.region)!.kubernetes![0];
  assert.deepEqual(
    prod.inside!.workloads.map((w) => `${w.kind} ${w.namespace}/${w.name}`),
    [
      "Deployment argocd/argocd-server",
      "StatefulSet data/orders-db",
      "Pod default/debug-shell",
      "Deployment kube-system/coredns",
      "DaemonSet monitoring/node-agent",
      "CronJob shop/report-export",
      "Deployment shop/storefront",
    ],
    "jobs and pods something else owns are read through their owner",
  );
  assert.equal(prod.inside!.workloads.find((w) => w.name === "report-export")!.secret?.kind, "a GitHub token");
});

test("EKS workloads join the account's workloads, with how the internet reaches them", async () => {
  const { inv } = await scan();
  const eks = (workloadLinks(inv) ?? []).filter((w) => w.kind.startsWith("EKS "));
  const of = (name: string) => eks.find((w) => w.name === name)!;
  assert.equal(of("shop/storefront").internet, true, "an Ingress on the internet-facing load balancer");
  assert.deepEqual(of("shop/storefront").via, ["load balancer web-alb (Ingress shop/storefront)"]);
  assert.equal(of("shop/storefront").group, "prod");
  assert.equal(of("data/orders-db").internet, true, "a LoadBalancer Service whose annotation says internet-facing");
  assert.equal(of("argocd/argocd-server").internet, false, "only a ClusterIP Service");
  assert.equal(of("default/debug-shell").internet, null, "on the node's network: as reachable as the node");
});

test("a cluster that can't be reached is a gap of its own, and the readable cluster still gets its findings", async () => {
  mockKube.privateCluster = true;
  const { inv, coverage } = await scan();
  const of = (key: string) => coverage.find((c) => c.key === key);
  assert.equal(of("kubernetes")?.ok, true);
  assert.equal(of("kubernetesRbac")?.ok, true);
  assert.equal(of("kubernetesClusters")?.ok, false);
  assert.match(of("kubernetesClusters")!.message!, /internal \(us-east-1\) couldn't be reached/);
  assert.equal(of("eksAccess")?.ok, true, "a ConfigMap-only cluster's access entries aren't asked for");
  assert.ok(run(inv).findings.some((f) => f.checkId === "AEK-004"));
  assert.equal(coverageFix(of("kubernetesClusters")!).kind, "cluster", "the fix is in the cluster, not the access key");
});

test("a cluster that doesn't let Keelson in skips every check that reads inside, and names who to let in", async () => {
  mockKube.letIn = () => false;
  const { inv, coverage } = await scan();
  const gap = coverage.find((c) => c.key === "kubernetes")!;
  assert.equal(gap.ok, false);
  assert.match(gap.message!, /prod \(eu-west-1\) doesn't let arn:aws:iam::111122223333:user\/keelson in/);
  const results = run(inv).results;
  for (const id of ["AEK-001", "AEK-002", "AEK-003", "AEK-004", "AEK-005", "AEK-010"])
    assert.ok(!results.some((r) => r.checkId === id), `${id} is skipped, not passed`);
  // AWS's side is still judged: the nodes, the authentication mode.
  assert.ok(results.some((r) => r.checkId === "AEK-006"));
  assert.ok(results.some((r) => r.checkId === "AEK-008"));
  assert.ok(
    results.some((r) => r.checkId === "AEK-007"),
    "access entries come from AWS",
  );
});

test("without RBAC (AmazonEKSViewPolicy), the role checks are skipped and the rest still run", async () => {
  mockKube.forbid.add("rolebindings");
  const { inv, coverage } = await scan();
  assert.equal(coverage.find((c) => c.key === "kubernetesRbac")?.ok, false);
  assert.match(coverage.find((c) => c.key === "kubernetesClusters")!.message!, /prod \(eu-west-1\) doesn't let it list rolebindings/);
  const results = run(inv).results;
  assert.ok(!results.some((r) => r.checkId === "AEK-001" || r.checkId === "AEK-003"));
  assert.ok(results.some((r) => r.checkId === "AEK-004" && !r.pass));
});

test("a workload is rated by how the internet reaches it, and EKS's own add-ons aren't judged for their access", () => {
  const sev = (w: Parameters<typeof workload>[0], extra: Parameters<typeof inside>[0] = {}) =>
    by(awsInventory({ regions: [region({ kubernetes: [cluster({ inside: inside({ workloads: [workload(w)], ...extra }) })] })] }), "AEK-004")
      .filter((r) => !r.pass)
      .map((r) => r.severity);
  assert.deepEqual(sev({ hostAccess: ["privileged container web"] }), ["high"], "behind the internet-facing load balancer");
  assert.deepEqual(sev({ hostAccess: ["privileged container web"] }, { ingresses: [] }), ["medium"], "reached only inside the network");
  assert.deepEqual(sev({ hostAccess: ["hostPath /etc (read-only)"], hostAccessReadOnly: true }), ["medium"], "a read-only mount is one step lower");
  assert.deepEqual(sev({ namespace: "kube-system", hostAccess: ["privileged container aws-node"] }), []);

  // A token that isn't mounted can't be used.
  const wide = binding({
    kind: "ClusterRoleBinding",
    namespace: null,
    name: "w",
    role: "ClusterRole/x",
    powers: { admin: false, takeover: ["create pods"], secrets: false, any: true },
  });
  const takeover = (w: Parameters<typeof workload>[0]) =>
    by(awsInventory({ regions: [region({ kubernetes: [cluster({ inside: inside({ workloads: [workload(w)], bindings: [wide] }) })] })] }), "AEK-003")[0];
  assert.equal(takeover({}).severity, "critical", "internet-facing and can create pods anywhere");
  assert.equal(takeover({ automountToken: false }).pass, true);
});

test("pods that act as an administrator role, and nodes whose role pods can take", () => {
  const admin = role({ name: "admin", admin: true, profiles: ["nodes"] });
  const withNodes = (hopLimit: number) =>
    awsInventory({
      roles: [role(), admin],
      regions: [region({ instances: [{ ...region().instances![0], profile: "nodes", hopLimit }] })],
    });
  const nodes = by(withNodes(2), "AEK-006")[0];
  assert.equal(nodes.severity, "high", "the nodes' role has administrator access");
  assert.match(nodes.detail, /the role admin, which has administrator access/);
  assert.equal(by(withNodes(1), "AEK-006")[0].pass, true);

  // IRSA from the cluster's own service account, Pod Identity from AWS: both are judged, and a role in another account isn't.
  const irsa = awsInventory({
    roles: [role(), admin],
    regions: [
      region({
        kubernetes: [cluster({ inside: inside({ serviceAccounts: [{ namespace: "shop", name: "web", roleArn: "arn:aws:iam::111122223333:role/admin" }] }) })],
      }),
    ],
  });
  assert.equal(by(irsa, "AEK-009")[0].severity, "critical", "the internet reaches a workload that runs as it");
  const elsewhere = awsInventory({
    regions: [
      region({ kubernetes: [cluster({ podIdentities: [{ namespace: "shop", serviceAccount: "x", roleArn: "arn:aws:iam::999988887777:role/admin" }] })] }),
    ],
  });
  assert.ok(!by(elsewhere, "AEK-009").some((r) => r.resource.includes("shop/x")));
});

test("what roles amount to, and aws-auth as eksctl and people write it", () => {
  assert.deepEqual(powersOf([{ apiGroups: [""], resources: ["pods"], verbs: ["create"] }]).takeover, ["create pods"]);
  assert.equal(
    powersOf([{ apiGroups: [""], resources: ["secrets"], verbs: ["get"], resourceNames: ["tls"] }]).secrets,
    false,
    "a named secret isn't every secret",
  );
  assert.equal(powersOf([{ nonResourceURLs: ["/healthz", "/version"], verbs: ["get"] }]).any, false, "discovery only");
  assert.equal(powersOf([{ apiGroups: ["*"], resources: ["*"], verbs: ["*"] }]).admin, true);

  assert.deepEqual(awsAuthMappings('- rolearn: "arn:aws:iam::1:role/a"\n  groups: [system:masters, ops]\n', "rolearn"), [
    { arn: "arn:aws:iam::1:role/a", groups: ["system:masters", "ops"] },
  ]);
  assert.deepEqual(awsAuthMappings('[{"userarn":"arn:aws:iam::1:user/b","groups":["dev"]}]', "userarn"), [{ arn: "arn:aws:iam::1:user/b", groups: ["dev"] }]);
  assert.deepEqual(awsAuthMappings("- groups:\n  - system:nodes\n  rolearn: arn:aws:iam::1:role/n # nodes\n", "rolearn"), [
    { arn: "arn:aws:iam::1:role/n", groups: ["system:nodes"] },
  ]);
});

test("a workload keeps the kind of credential and where it is, never its value", () => {
  const w = workloadOf("Deployment", {
    metadata: { namespace: "a", name: "b", annotations: { "kubectl.kubernetes.io/last-applied-configuration": "{}" } },
    spec: {
      template: {
        metadata: { labels: { app: "b" } },
        spec: { containers: [{ name: "c", image: "i", env: [{ name: "GITHUB_TOKEN", value: MOCK_EKS_ENV_TOKEN }] }] },
      },
    },
  })!;
  assert.deepEqual(w.secret, { where: "c: GITHUB_TOKEN", kind: "a GitHub token", likely: false });
  assert.ok(!JSON.stringify(w).includes(MOCK_EKS_ENV_TOKEN));
});

test("the steps to let Keelson in name its identity, and the sources say what grants them", () => {
  const c = eksAccessCommands({ principalArn: "arn:aws:iam::111122223333:role/ops/KeelsonAudit", cluster: "prod", region: "eu-west-1" });
  assert.match(c.accessEntry, /--principal-arn arn:aws:iam::111122223333:role\/ops\/KeelsonAudit/, "access entries take a role's path");
  assert.match(c.configMap, /--arn arn:aws:iam::111122223333:role\/KeelsonAudit /, "aws-auth can't");
  assert.match(eksAccessCommands().accessEntry, /<cluster>/);
  for (const k of ["kubernetes", "kubernetesRbac", "kubernetesClusters"] as const)
    assert.equal(coverageFix({ key: k, permission: AWS_SOURCES[k].permission }).kind, "cluster");
});
