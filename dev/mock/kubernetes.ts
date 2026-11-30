// The mock AWS account's EKS clusters, from the inside: the Kubernetes API of the
// cluster "prod" in eu-west-1, an empty cluster "legacy" in us-east-1, and (with
// mockKube.privateCluster) a cluster in us-east-1 with a private endpoint only,
// which Keelson can't reach. The mock checks the token for real: it decodes
// the presigned sts:GetCallerIdentity, signs it again with the mock's own secret
// for its key, for this cluster's name, and refuses anything that doesn't match or
// has expired. It answers GET and nothing else, and records every request, so tests
// can tell that Keelson never asked for a Secret or a ConfigMap but aws-auth.
//
// Like the rest of the mock, the cluster is deliberately imperfect: every AEK check
// has something to find. Everything is fictional.

import { NetworkError, net, type Route } from "../../src/core/net.ts";
import { presignGet } from "../../src/providers/aws/sigv4.ts";
import { makeAuthority } from "./certificate.ts";

/** The mock's clusters: where each API answers, in which region, and the authority that signs its certificate. */
export const MOCK_EKS = {
  prod: { name: "prod", region: "eu-west-1", host: "mockeks0001prod.gr7.eu-west-1.eks.amazonaws.com" },
  /** An older cluster still on aws-auth authentication, with nothing running yet. */
  legacy: { name: "legacy", region: "us-east-1", host: "mockeks0003legacy.sk1.us-east-1.eks.amazonaws.com" },
  internal: { name: "internal", region: "us-east-1", host: "mockeks0002internal.yl4.us-east-1.eks.amazonaws.com" },
} as const;
const authority = makeAuthority("Mock EKS prod cluster CA");
/** certificateAuthority.data as DescribeCluster returns it: the PEM, base64-encoded. */
export const MOCK_EKS_CA_DATA = Buffer.from(authority.ca).toString("base64");
/** A credential in a CronJob's environment variable, which Keelson must find and must never store. */
export const MOCK_EKS_ENV_TOKEN = "ghp_MOCKmockMOCKmockMOCKmockMOCKmock0002";
/** The public load balancer the mock's database Service has: not one of the account's listed load balancers. */
export const MOCK_EKS_DB_NLB = "k8s-data-ordersdb-0mock0001.elb.eu-west-1.amazonaws.com";

export const mockKube = {
  /** Whether the account also has "internal", the private cluster Keelson can't reach: on for the dev server, off in tests that expect no gap. */
  privateCluster: false,
  /** Whether prod's workloads are listed. The image tests leave them out, so their counts stay about the images they follow. */
  workloads: true,
  /** Every request the mock cluster answered (or refused), with its method and path. */
  requests: [] as { method: string; path: string }[],
  /** Who the cluster lets in, by the ARN STS would answer with. Everyone the mock knows, unless a test says otherwise. */
  letIn: (_arn: string): boolean => true,
  /** Lists that answer 403, as they would for a role without them (AmazonEKSViewPolicy can't read RBAC). */
  forbid: new Set<string>(),
};

/** Who signed a presigned request: its key's secret, session token and ARN. Given by the AWS mock, which knows its keys. */
export type KeyLookup = (keyId: string) => { secret: string; token: string | null; arn: string } | null;

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const status = (code: number, message: string) => json({ kind: "Status", apiVersion: "v1", status: "Failure", message, code }, code);

/** The ARN the token was signed for this cluster by, or null when it isn't a token the mock accepts. */
function callerOfToken(auth: string, cluster: string, region: string, lookup: KeyLookup): string | null {
  const raw = /^Bearer k8s-aws-v1\.([A-Za-z0-9_-]+)$/.exec(auth)?.[1];
  if (!raw) return null;
  let url: URL;
  try {
    url = new URL(Buffer.from(raw, "base64url").toString("utf8"));
  } catch {
    return null;
  }
  const q = url.searchParams;
  if (url.protocol !== "https:" || url.hostname !== `sts.${region}.amazonaws.com` || url.pathname !== "/") return null;
  if (q.get("Action") !== "GetCallerIdentity" || q.get("Version") !== "2011-06-15") return null;
  if (!(q.get("X-Amz-SignedHeaders") ?? "").split(";").includes("x-k8s-aws-id")) return null;
  const date = q.get("X-Amz-Date") ?? "";
  const at = Date.parse(date.replace(/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/, "$1-$2-$3T$4:$5:$6Z"));
  // EKS takes a token for fifteen minutes from when it was signed.
  if (!Number.isFinite(at) || Math.abs(Date.now() - at) > 15 * 60_000) return null;
  const keyId = (q.get("X-Amz-Credential") ?? "").split("/")[0];
  const who = lookup(keyId);
  if (!who || (q.get("X-Amz-Security-Token") ?? null) !== who.token) return null;
  // Signed again for this cluster's name: a token made for another cluster doesn't match.
  const again = presignGet(
    { accessKeyId: keyId, secretAccessKey: who.secret, ...(who.token ? { sessionToken: who.token } : {}) },
    {
      host: url.hostname,
      path: "/",
      query: { Action: "GetCallerIdentity", Version: "2011-06-15" },
      headers: { "x-k8s-aws-id": cluster },
      region,
      service: "sts",
      expires: Number(q.get("X-Amz-Expires")),
      now: new Date(at),
    },
  );
  return new URL(again).searchParams.get("X-Amz-Signature") === q.get("X-Amz-Signature") ? who.arn : null;
}

const meta = (namespace: string | null, name: string, extra: object = {}) => ({ ...(namespace ? { namespace } : {}), name, ...extra });
const template = (labels: Record<string, string>, spec: object) => ({ metadata: { labels }, spec });

// The cluster's contents. Annotations that must never be kept (last-applied-configuration holds the whole spec) are here too.
const LAST_APPLIED = { "kubectl.kubernetes.io/last-applied-configuration": `{"spec":{"env":[{"name":"GITHUB_TOKEN","value":"${MOCK_EKS_ENV_TOKEN}"}]}}` };
const PROD: Record<string, object[]> = {
  deployments: [
    // The shop's front end, behind an Ingress on the internet-facing load balancer. Its service account reads every Secret
    // and acts as an IAM role with administrator access.
    {
      metadata: meta("shop", "storefront", { annotations: LAST_APPLIED }),
      spec: {
        replicas: 3,
        template: template(
          { app: "storefront" },
          { serviceAccountName: "storefront", containers: [{ name: "web", image: "111122223333.dkr.ecr.eu-west-1.amazonaws.com/web:1.4.2" }] },
        ),
      },
      status: { readyReplicas: 3 },
    },
    // Argo CD, whose server's service account is bound to cluster-admin.
    {
      metadata: meta("argocd", "argocd-server"),
      spec: {
        template: template(
          { "app.kubernetes.io/name": "argocd-server" },
          { serviceAccountName: "argocd-server", containers: [{ name: "server", image: "quay.io/argoproj/argocd:v2.13.0" }] },
        ),
      },
      status: { readyReplicas: 1 },
    },
    // EKS's own: not judged for what it needs.
    {
      metadata: meta("kube-system", "coredns"),
      spec: { template: template({ "k8s-app": "kube-dns" }, { serviceAccountName: "coredns", containers: [{ name: "coredns", image: "coredns:v1.11" }] }) },
      status: { readyReplicas: 2 },
    },
  ],
  statefulsets: [
    {
      metadata: meta("data", "orders-db"),
      spec: { template: template({ app: "orders-db" }, { containers: [{ name: "postgres", image: "postgres:16.4", ports: [{ containerPort: 5432 }] }] }) },
      status: { readyReplicas: 1 },
    },
  ],
  daemonsets: [
    // A node agent that runs privileged, in the host's processes, with the container runtime's socket mounted.
    {
      metadata: meta("monitoring", "node-agent"),
      spec: {
        template: template(
          { app: "node-agent" },
          {
            serviceAccountName: "node-agent",
            hostPID: true,
            containers: [
              {
                name: "agent",
                image: "public.ecr.aws/mock/node-agent:1.0",
                securityContext: { privileged: true },
                volumeMounts: [{ name: "runtime", mountPath: "/run/containerd/containerd.sock" }],
              },
            ],
            volumes: [{ name: "runtime", hostPath: { path: "/run/containerd/containerd.sock" } }],
          },
        ),
      },
      status: { numberReady: 2 },
    },
  ],
  cronjobs: [
    // A nightly export with a token written into its spec.
    {
      metadata: meta("shop", "report-export"),
      spec: {
        jobTemplate: {
          spec: {
            template: template(
              { app: "report-export" },
              {
                containers: [
                  {
                    name: "export",
                    image: "111122223333.dkr.ecr.eu-west-1.amazonaws.com/tools:latest",
                    env: [
                      { name: "GITHUB_TOKEN", value: MOCK_EKS_ENV_TOKEN },
                      { name: "DB_PASSWORD", valueFrom: { secretKeyRef: { name: "orders", key: "password" } } },
                    ],
                  },
                ],
              },
            ),
          },
        },
      },
      status: { active: [] },
    },
  ],
  jobs: [
    // Made by the CronJob: read through it.
    { metadata: meta("shop", "report-export-29001", { ownerReferences: [{ kind: "CronJob", name: "report-export" }] }), spec: { template: template({}, {}) } },
  ],
  pods: [
    // Someone's debugging pod, on the node's network, owned by nothing.
    {
      metadata: meta("default", "debug-shell", { labels: { run: "debug-shell" } }),
      spec: { hostNetwork: true, containers: [{ name: "shell", image: "busybox:1.36" }] },
      status: { phase: "Running" },
    },
    {
      metadata: meta("shop", "storefront-7d9f-abcde", { ownerReferences: [{ kind: "ReplicaSet", name: "storefront-7d9f" }] }),
      spec: {},
      status: { phase: "Running" },
    },
  ],
  services: [
    { metadata: meta("shop", "storefront"), spec: { type: "ClusterIP", selector: { app: "storefront" }, ports: [{ port: 80, protocol: "TCP" }] } },
    {
      metadata: meta("data", "orders-db", { annotations: { "service.beta.kubernetes.io/aws-load-balancer-scheme": "internet-facing" } }),
      spec: { type: "LoadBalancer", selector: { app: "orders-db" }, ports: [{ port: 5432, protocol: "TCP" }] },
      status: { loadBalancer: { ingress: [{ hostname: MOCK_EKS_DB_NLB }] } },
    },
    { metadata: meta("argocd", "argocd-server"), spec: { type: "ClusterIP", selector: { "app.kubernetes.io/name": "argocd-server" }, ports: [{ port: 443 }] } },
  ],
  serviceaccounts: [
    { metadata: meta("shop", "storefront", { annotations: { "eks.amazonaws.com/role-arn": "arn:aws:iam::111122223333:role/web-admin-role" } }) },
    { metadata: meta("argocd", "argocd-server") },
    { metadata: meta("monitoring", "node-agent") },
    { metadata: meta("default", "default"), automountServiceAccountToken: true },
  ],
  ingresses: [
    {
      metadata: meta("shop", "storefront", { annotations: { "alb.ingress.kubernetes.io/scheme": "internet-facing" } }),
      spec: {
        rules: [{ host: "shop.mock-aws.example", http: { paths: [{ path: "/", backend: { service: { name: "storefront", port: { number: 80 } } } }] } }],
      },
      status: { loadBalancer: { ingress: [{ hostname: "web-alb-1234567890.eu-west-1.elb.amazonaws.com" }] } },
    },
  ],
  clusterroles: [
    {
      metadata: meta(null, "cluster-admin"),
      rules: [
        { apiGroups: ["*"], resources: ["*"], verbs: ["*"] },
        { nonResourceURLs: ["*"], verbs: ["*"] },
      ],
    },
    { metadata: meta(null, "view"), rules: [{ apiGroups: [""], resources: ["pods", "services", "configmaps"], verbs: ["get", "list", "watch"] }] },
    { metadata: meta(null, "system:discovery"), rules: [{ nonResourceURLs: ["/api", "/api/*", "/apis", "/apis/*", "/version"], verbs: ["get"] }] },
    { metadata: meta(null, "secret-reader"), rules: [{ apiGroups: [""], resources: ["secrets"], verbs: ["get", "list", "watch"] }] },
  ],
  roles: [{ metadata: meta("shop", "deployer"), rules: [{ apiGroups: ["apps"], resources: ["deployments"], verbs: ["get", "list", "patch"] }] }],
  clusterrolebindings: [
    // Kubernetes' own: system:masters is cluster-admin, and every signed-in user may use discovery.
    { metadata: meta(null, "cluster-admin"), roleRef: { kind: "ClusterRole", name: "cluster-admin" }, subjects: [{ kind: "Group", name: "system:masters" }] },
    {
      metadata: meta(null, "system:discovery"),
      roleRef: { kind: "ClusterRole", name: "system:discovery" },
      subjects: [{ kind: "Group", name: "system:authenticated" }],
    },
    {
      metadata: meta(null, "argocd-admin"),
      roleRef: { kind: "ClusterRole", name: "cluster-admin" },
      subjects: [{ kind: "ServiceAccount", name: "argocd-server", namespace: "argocd" }],
    },
    {
      metadata: meta(null, "storefront-secrets"),
      roleRef: { kind: "ClusterRole", name: "secret-reader" },
      subjects: [{ kind: "ServiceAccount", name: "storefront", namespace: "shop" }],
    },
    { metadata: meta(null, "everyone-view"), roleRef: { kind: "ClusterRole", name: "view" }, subjects: [{ kind: "Group", name: "system:authenticated" }] },
  ],
  rolebindings: [{ metadata: meta("shop", "ci-deployer"), roleRef: { kind: "Role", name: "deployer" }, subjects: [{ kind: "Group", name: "ci" }] }],
};

/** aws-auth as eksctl writes it: the nodes' role, and a contractor's role in an account outside the entity as system:masters. */
const AWS_AUTH = {
  metadata: meta("kube-system", "aws-auth"),
  data: {
    mapRoles: [
      "- groups:",
      "  - system:bootstrappers",
      "  - system:nodes",
      "  rolearn: arn:aws:iam::111122223333:role/eks-node-role",
      "  username: system:node:{{EC2PrivateDNSName}}",
      "- rolearn: arn:aws:iam::999988887777:role/contractor-ops",
      "  username: contractor",
      "  groups:",
      "    - system:masters",
      "",
    ].join("\n"),
    mapUsers: "[]",
  },
};

const WORKLOAD_LISTS = new Set(["deployments", "statefulsets", "daemonsets", "cronjobs", "jobs", "pods"]);
const LISTS: Record<string, string> = {
  "/apis/apps/v1/deployments": "deployments",
  "/apis/apps/v1/statefulsets": "statefulsets",
  "/apis/apps/v1/daemonsets": "daemonsets",
  "/apis/batch/v1/cronjobs": "cronjobs",
  "/apis/batch/v1/jobs": "jobs",
  "/api/v1/pods": "pods",
  "/api/v1/services": "services",
  "/api/v1/serviceaccounts": "serviceaccounts",
  "/apis/networking.k8s.io/v1/ingresses": "ingresses",
  "/apis/rbac.authorization.k8s.io/v1/clusterroles": "clusterroles",
  "/apis/rbac.authorization.k8s.io/v1/roles": "roles",
  "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings": "clusterrolebindings",
  "/apis/rbac.authorization.k8s.io/v1/rolebindings": "rolebindings",
};

/** The answer of a mock cluster's API, or null when the host isn't one of the mock's clusters. Throws for the unreachable one. */
export function kubeAnswer(url: URL, init: RequestInit | undefined, lookup: KeyLookup): Response | null {
  if (url.hostname === MOCK_EKS.internal.host) throw new NetworkError(`${url.hostname}:443 didn't answer.`, "ETIMEDOUT");
  const cluster = url.hostname === MOCK_EKS.prod.host ? MOCK_EKS.prod : url.hostname === MOCK_EKS.legacy.host ? MOCK_EKS.legacy : null;
  if (!cluster) return null;
  const method = (init?.method ?? "GET").toUpperCase();
  mockKube.requests.push({ method, path: url.pathname });
  if (method !== "GET") return status(405, `${method} isn't something a read-only client sends.`);
  const auth = String(new Headers(init?.headers).get("authorization") ?? "");
  const caller = callerOfToken(auth, cluster.name, cluster.region, lookup);
  if (!caller || !mockKube.letIn(caller)) return status(401, "Unauthorized");
  const prod = cluster === MOCK_EKS.prod;
  if (url.pathname === "/api/v1/namespaces/kube-system/configmaps/aws-auth") return prod ? json(AWS_AUTH) : status(404, 'configmaps "aws-auth" not found');
  const kind = LISTS[url.pathname];
  if (!kind) return status(404, `the server could not find the requested resource (${url.pathname})`);
  if (mockKube.forbid.has(kind)) return status(403, `${kind} is forbidden: User "keelson" cannot list resource "${kind}" at the cluster scope`);
  // Pages of at most `limit`, with a continue token, as the API pages them.
  const limit = Number(url.searchParams.get("limit") || 500);
  const from = Number(url.searchParams.get("continue") || 0);
  const all = !prod || (!mockKube.workloads && WORKLOAD_LISTS.has(kind)) ? [] : (PROD[kind] ?? []);
  const more = from + limit < all.length;
  return json({ kind: "List", apiVersion: "v1", metadata: { continue: more ? String(from + limit) : "" }, items: all.slice(from, from + limit) });
}

/**
 * Answers the mock clusters' requests sent through Keelson's own transport (requestTrusting), checking that the request
 * trusts the cluster's authority, as a real TLS handshake would. Returns a function that puts the sender back.
 */
export function installMockKubernetes(lookup: KeyLookup): () => void {
  const real = net.send;
  net.send = async (route: Route, input: string | URL, init: RequestInit) => {
    const url = new URL(String(input));
    if (!url.hostname.endsWith(".eks.amazonaws.com")) return real(route, input, init);
    if (url.hostname !== MOCK_EKS.internal.host && !route.ca?.includes(authority.ca.trim()))
      throw new NetworkError(
        `Couldn't reach ${url.hostname}: the certificate it was given isn't signed by an authority Keelson trusts.`,
        "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
      );
    const answer = kubeAnswer(url, init, lookup);
    return answer ?? real(route, input, init);
  };
  return () => {
    net.send = real;
  };
}
