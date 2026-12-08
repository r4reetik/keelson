// EKS clusters from the inside: each cluster's own Kubernetes API, read with the
// identity Keelson already signs in to the account as. No new credential: the
// token is a presigned sts:GetCallerIdentity made here (sigv4.ts, eksToken), and the
// cluster's authority, which comes with DescribeCluster, is trusted for its own
// requests only (requestTrusting in src/core/net.ts). An access entry and
// Keelson's ClusterRole let it in (src/shared/aws.ts, docs/eks.md).
//
// Only GET, only the lists in KUBE_LISTS and the aws-auth ConfigMap: never Secrets,
// never another ConfigMap. What is read is reduced at once: workloads keep their
// images, what lets them reach their node and the kind of credential found in an
// environment variable's literal value, never the value, an annotation or the
// rest of the spec; roles keep what they amount to, not their rules.
//
// Also here: the AWS side of a cluster's access (access entries, EKS Pod Identity),
// how the internet reaches each workload, and the coverage of all of it.

import { requestTrusting } from "../../core/net.ts";
import { secretInVariables } from "../../core/secret-patterns.ts";
import { KUBE_AWS_AUTH, KUBE_LISTS, type KubeListResource } from "../../shared/aws.ts";
import type { AwsClient, Json } from "./client.ts";
import { lbReachable } from "./paths.ts";
import type {
  AwsKubernetes,
  AwsRegion,
  EksAccessEntry,
  FoundSecret,
  KubeBinding,
  KubeIngress,
  KubeInside,
  KubePowers,
  KubeReadError,
  KubeService,
  KubeWorkload,
  KubeWorkloadKind,
} from "./types.ts";

const PAGE = 500;
const MAX_PAGES = 20;
const TIMEOUT_MS = 30_000;
/** Lists asked of one cluster at once. */
const CONCURRENCY = 4;
/** Access entries and Pod Identity associations cost a request each; a cluster's stop here. */
const MAX_ITEMS = 200;

const arr = (v: unknown): Json[] => (Array.isArray(v) ? v : []);
const str = (v: unknown): string | null => (typeof v === "string" && v ? v : null);
const strings = (v: unknown): string[] => arr(v).flatMap((x) => (typeof x === "string" ? [x] : []));
const labelsOf = (v: unknown): Record<string, string> =>
  v && typeof v === "object" ? Object.fromEntries(Object.entries(v).filter((e): e is [string, string] => typeof e[1] === "string")) : {};
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** A request to a cluster's API that failed: `kind` says whether Keelson was refused, couldn't connect, or anything else. */
export class KubeError extends Error {
  status: number;
  kind: KubeReadError["kind"] | "forbidden" | "missing";
  constructor(status: number, kind: KubeError["kind"], message: string) {
    super(message);
    this.status = status;
    this.kind = kind;
  }
}

/** One cluster's Kubernetes API, read with GET only. */
class Kube {
  readonly #client: AwsClient;
  readonly #region: string;
  readonly #name: string;
  readonly #base: string;
  readonly #ca: string;

  constructor(client: AwsClient, region: string, name: string, endpoint: string, ca: string) {
    this.#client = client;
    this.#region = region;
    this.#name = name;
    this.#base = endpoint.replace(/\/+$/, "");
    this.#ca = ca;
  }

  async get(path: string, query: Record<string, string> = {}): Promise<Json> {
    const qs = new URLSearchParams(query).toString();
    const url = `${this.#base}${path}${qs ? `?${qs}` : ""}`;
    for (let attempt = 0; ; attempt++) {
      // A token lasts fifteen minutes; one is made for each request, which costs a signature and nothing else.
      const token = await this.#client.kubernetesToken(this.#name, this.#region);
      let res: Response;
      try {
        res = await requestTrusting(this.#ca, url, {
          method: "GET",
          headers: { authorization: `Bearer ${token}`, accept: "application/json" },
          signal: AbortSignal.timeout(TIMEOUT_MS),
          // A redirect could carry the token to another host.
          redirect: "error",
        });
      } catch (e) {
        const timedOut = (e as Error)?.name === "TimeoutError";
        throw new KubeError(0, "unreachable", timedOut ? `its API didn't answer within ${TIMEOUT_MS / 1000} seconds` : (e as Error)?.message || String(e));
      }
      const body = await res.text();
      if (res.ok) return body ? JSON.parse(body) : null;
      if ((res.status === 429 || res.status >= 500) && attempt < 2) {
        await sleep(500 * 2 ** attempt);
        continue;
      }
      let message = res.statusText || `HTTP ${res.status}`;
      try {
        message = String(JSON.parse(body)?.message || message);
      } catch {
        if (body && body.length < 200) message = body.trim();
      }
      throw new KubeError(res.status, res.status === 401 ? "refused" : res.status === 403 ? "forbidden" : res.status === 404 ? "missing" : "error", message);
    }
  }

  /** Every item of a list across all namespaces, page by page, up to the page limit. */
  async list(path: string): Promise<{ items: Json[]; truncated: boolean }> {
    const items: Json[] = [];
    let next: string | null = null;
    for (let page = 0; page < MAX_PAGES; page++) {
      const body = await this.get(path, { limit: String(PAGE), ...(next ? { continue: next } : {}) });
      items.push(...arr(body?.items));
      next = str(body?.metadata?.continue);
      if (!next) return { items, truncated: false };
    }
    return { items, truncated: true };
  }
}

// ---- The AWS side: access entries and EKS Pod Identity

/** The cluster's access entries, each with its groups and the access policies associated with it. */
export async function readAccessEntries(client: AwsClient, region: string, cluster: string): Promise<EksAccessEntry[]> {
  const base = `/clusters/${encodeURIComponent(cluster)}/access-entries`;
  const arns: string[] = [];
  let next: string | null = null;
  for (let page = 0; page < MAX_PAGES && arns.length < MAX_ITEMS; page++) {
    const body: Json = await client.json("eks", region, base, { maxResults: "100", ...(next ? { nextToken: next } : {}) }, true);
    arns.push(...strings(body?.accessEntries));
    next = str(body?.nextToken);
    if (!next) break;
  }
  const out: EksAccessEntry[] = [];
  for (const arn of arns.slice(0, MAX_ITEMS)) {
    // The ARN is one segment of the path, its ":" and "/" escaped.
    const at = `${base}/${encodeURIComponent(arn)}`;
    const [entry, policies] = await Promise.all([client.json("eks", region, at, {}, true), client.json("eks", region, `${at}/access-policies`, {}, true)]);
    out.push({
      principalArn: arn,
      type: str(entry?.accessEntry?.type) ?? "STANDARD",
      groups: strings(entry?.accessEntry?.kubernetesGroups),
      policies: arr(policies?.associatedAccessPolicies).map((p) => ({ arn: String(p?.policyArn ?? ""), cluster: p?.accessScope?.type === "cluster" })),
    });
  }
  return out;
}

/** Which service account acts as which IAM role through EKS Pod Identity (the role it hands on to, for another account's). */
export async function readPodIdentities(client: AwsClient, region: string, cluster: string): Promise<NonNullable<AwsKubernetes["podIdentities"]>> {
  const base = `/clusters/${encodeURIComponent(cluster)}/pod-identity-associations`;
  const ids: string[] = [];
  let next: string | null = null;
  for (let page = 0; page < MAX_PAGES && ids.length < MAX_ITEMS; page++) {
    const body: Json = await client.json("eks", region, base, { maxResults: "100", ...(next ? { nextToken: next } : {}) });
    ids.push(...arr(body?.associations).flatMap((a) => str(a?.associationId) ?? []));
    next = str(body?.nextToken);
    if (!next) break;
  }
  const out: NonNullable<AwsKubernetes["podIdentities"]> = [];
  for (const id of ids.slice(0, MAX_ITEMS)) {
    const a = (await client.json("eks", region, `${base}/${encodeURIComponent(id)}`))?.association;
    const roleArn = str(a?.targetRoleArn) ?? str(a?.roleArn);
    if (a && roleArn) out.push({ namespace: String(a.namespace ?? ""), serviceAccount: String(a.serviceAccount ?? ""), roleArn });
  }
  return out;
}

// ---- Inside the cluster

const WORKLOADS: Partial<Record<KubeListResource, KubeWorkloadKind>> = {
  deployments: "Deployment",
  statefulsets: "StatefulSet",
  daemonsets: "DaemonSet",
  cronjobs: "CronJob",
  jobs: "Job",
  pods: "Pod",
};

/** Linux capabilities that reach past the container: the kernel, other processes, the host's files. */
const DANGEROUS_CAPABILITIES = new Set(["ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "SYS_RAWIO", "SYS_BOOT", "DAC_READ_SEARCH", "BPF", "PERFMON"]);
/** Host paths a container can take its node over with: its root, its configuration, the container runtime, the kubelet. */
const HOST_ROOTS = [
  "/etc",
  "/root",
  "/home",
  "/boot",
  "/dev",
  "/proc",
  "/sys",
  "/var/lib/kubelet",
  "/var/lib/docker",
  "/var/lib/containerd",
  "/etc/kubernetes",
];
const sensitivePath = (path: string): boolean => {
  const p = path.replace(/\/+$/, "") || "/";
  if (p === "/" || p === "/var" || p === "/run" || p === "/var/run") return true;
  if (/(docker|containerd|crio|cri-dockerd)\.sock$/.test(p) || /\/(containerd|docker|crio)$/.test(p)) return true;
  return HOST_ROOTS.some((root) => p === root || p.startsWith(`${root}/`));
};

/** A workload from one item of its list; null for a job or pod something else owns (its CronJob or controller is read). */
export function workloadOf(kind: KubeWorkloadKind, item: Json): (KubeWorkload & { automount: boolean | null }) | null {
  const meta = item?.metadata ?? {};
  if ((kind === "Job" || kind === "Pod") && arr(meta.ownerReferences).length) return null;
  if (kind === "Pod" && (item?.status?.phase === "Succeeded" || item?.status?.phase === "Failed")) return null;
  const template = kind === "Pod" ? item : kind === "CronJob" ? item?.spec?.jobTemplate?.spec?.template : item?.spec?.template;
  const spec = template?.spec ?? {};
  const containers = [...arr(spec.initContainers), ...arr(spec.containers)];
  const access: { reason: string; readOnly: boolean }[] = [];
  for (const c of containers) {
    const name = String(c?.name ?? "");
    if (c?.securityContext?.privileged === true) access.push({ reason: `privileged container ${name}`, readOnly: false });
    for (const cap of strings(c?.securityContext?.capabilities?.add)) {
      const plain = cap.toUpperCase().replace(/^CAP_/, "");
      if (DANGEROUS_CAPABILITIES.has(plain)) access.push({ reason: `capability ${plain} in ${name}`, readOnly: false });
    }
  }
  if (spec.hostNetwork === true) access.push({ reason: "the host's network", readOnly: false });
  if (spec.hostPID === true) access.push({ reason: "the host's processes", readOnly: false });
  if (spec.hostIPC === true) access.push({ reason: "the host's IPC", readOnly: false });
  for (const v of arr(spec.volumes)) {
    const path = str(v?.hostPath?.path);
    if (!path || !sensitivePath(path)) continue;
    const mounts = containers.flatMap((c) => arr(c?.volumeMounts).filter((m) => m?.name === v?.name));
    if (!mounts.length) continue;
    const readOnly = mounts.every((m) => m?.readOnly === true);
    access.push({ reason: `hostPath ${path}${readOnly ? " (read-only)" : ""}`, readOnly });
  }
  // A credential in a literal value; references to Secrets and ConfigMaps (valueFrom) aren't values.
  let secret: FoundSecret | null = null;
  for (const c of containers) {
    const vars = Object.fromEntries(arr(c?.env).flatMap((e) => (typeof e?.name === "string" && typeof e?.value === "string" ? [[e.name, e.value]] : [])));
    const found = secretInVariables(vars);
    if (found && (!secret || (secret.likely && !found.likely)))
      secret = { where: `${c?.name ?? "container"}: ${found.where}`, kind: found.kind, likely: found.likely };
  }
  const ports = containers.flatMap((c) => arr(c?.ports));
  const hostPorts = [
    ...new Set(ports.flatMap((p) => (spec.hostNetwork === true ? (p?.containerPort ?? []) : (p?.hostPort ?? []))).filter((n) => Number.isInteger(n))),
  ] as number[];
  const status = item?.status ?? {};
  const running =
    kind === "Deployment" || kind === "StatefulSet"
      ? Number(status.readyReplicas ?? 0)
      : kind === "DaemonSet"
        ? Number(status.numberReady ?? 0)
        : kind === "Job"
          ? Number(status.active ?? 0)
          : kind === "CronJob"
            ? arr(status.active).length
            : status.phase === "Running"
              ? 1
              : 0;
  return {
    kind,
    namespace: String(meta.namespace ?? "default"),
    name: String(meta.name ?? ""),
    running: Number.isFinite(running) ? running : null,
    serviceAccount: str(spec.serviceAccountName) ?? str(spec.serviceAccount) ?? "default",
    automount: typeof spec.automountServiceAccountToken === "boolean" ? spec.automountServiceAccountToken : null,
    automountToken: true,
    labels: labelsOf(template?.metadata?.labels),
    containers: containers.flatMap((c) => (str(c?.image) ? [{ name: String(c?.name ?? ""), image: String(c.image) }] : [])),
    hostAccess: access.map((a) => a.reason),
    hostAccessReadOnly: access.length > 0 && access.every((a) => a.readOnly),
    hostPorts,
    hostNetwork: spec.hostNetwork === true,
    secret,
  };
}

const schemeOf = (v: unknown): "internet-facing" | "internal" | null => (v === "internet-facing" ? "internet-facing" : v === "internal" ? "internal" : null);
const lbNames = (item: Json): string[] =>
  arr(item?.status?.loadBalancer?.ingress)
    .flatMap((i) => str(i?.hostname) ?? str(i?.ip) ?? [])
    .map((h) => h.toLowerCase());

export function serviceOf(item: Json): KubeService {
  const a = item?.metadata?.annotations ?? {};
  // The AWS Load Balancer Controller's scheme, else the in-tree controller's "internal" switch, which any value but false turns on.
  const internal = str(a["service.beta.kubernetes.io/aws-load-balancer-internal"]);
  const scheme = schemeOf(a["service.beta.kubernetes.io/aws-load-balancer-scheme"]) ?? (internal && internal !== "false" ? "internal" : null);
  const selector = labelsOf(item?.spec?.selector);
  return {
    namespace: String(item?.metadata?.namespace ?? "default"),
    name: String(item?.metadata?.name ?? ""),
    type: str(item?.spec?.type) ?? "ClusterIP",
    selector: Object.keys(selector).length ? selector : null,
    ports: arr(item?.spec?.ports).flatMap((p) => (Number.isInteger(p?.port) ? [{ port: p.port as number, protocol: str(p?.protocol) ?? "TCP" }] : [])),
    hostnames: lbNames(item),
    sourceRanges: strings(item?.spec?.loadBalancerSourceRanges),
    scheme,
  };
}

export function ingressOf(item: Json): KubeIngress {
  const spec = item?.spec ?? {};
  const backends = [
    str(spec.defaultBackend?.service?.name),
    ...arr(spec.rules).flatMap((r) => arr(r?.http?.paths).map((p) => str(p?.backend?.service?.name))),
  ].filter((s): s is string => !!s);
  return {
    namespace: String(item?.metadata?.namespace ?? "default"),
    name: String(item?.metadata?.name ?? ""),
    services: [...new Set(backends)],
    hostnames: lbNames(item),
    scheme: schemeOf(item?.metadata?.annotations?.["alb.ingress.kubernetes.io/scheme"]),
  };
}

/** Non-resource paths everyone may read: discovery, health and version. A role allowing only these allows nothing. */
const DISCOVERY = /^\/(api|apis|healthz|livez|readyz|version|openapi)(\/.*)?$|^\/\.well-known\//;

/** Ways a role takes over whatever a binding of it reaches: [verbs, API group, resources, what it is in words]. */
const TAKEOVER: [string[], string, string[], string][] = [
  [["create"], "", ["pods"], "create pods"],
  [["create"], "", ["pods/exec", "pods/attach"], "exec into pods"],
  [["impersonate"], "", ["users", "groups", "serviceaccounts"], "impersonate"],
  [["escalate"], "rbac.authorization.k8s.io", ["roles", "clusterroles"], "escalate roles"],
  [["bind"], "rbac.authorization.k8s.io", ["roles", "clusterroles"], "bind roles"],
  [["create", "update", "patch"], "apps", ["deployments", "daemonsets", "statefulsets", "replicasets"], "change workloads"],
  [["create", "update", "patch"], "batch", ["jobs", "cronjobs"], "change workloads"],
  [["create"], "", ["serviceaccounts/token"], "mint service account tokens"],
  [["get", "create"], "", ["nodes/proxy"], "reach the nodes' kubelets"],
  [
    ["create", "update", "patch"],
    "admissionregistration.k8s.io",
    ["mutatingwebhookconfigurations", "validatingwebhookconfigurations"],
    "change admission webhooks",
  ],
];

/** What a role's rules amount to. A rule limited to named resources (resourceNames) grants none of the broad powers. */
export function powersOf(rules: Json[]): KubePowers {
  const allows = (verbs: string[], group: string, resources: string[]) =>
    rules.some((r) => {
      if (strings(r?.resourceNames).length) return false;
      const g = strings(r?.apiGroups);
      const res = strings(r?.resources);
      const v = strings(r?.verbs);
      return (
        (g.includes("*") || g.includes(group)) &&
        (res.includes("*") || resources.some((x) => res.includes(x))) &&
        (v.includes("*") || verbs.some((x) => v.includes(x)))
      );
    });
  const admin = rules.some((r) => strings(r?.apiGroups).includes("*") && strings(r?.resources).includes("*") && strings(r?.verbs).includes("*"));
  const takeover = [...new Set(TAKEOVER.filter(([verbs, group, resources]) => allows(verbs, group, resources)).map(([, , , what]) => what))];
  const any =
    rules.some((r) => strings(r?.resources).length > 0 && strings(r?.verbs).length > 0) ||
    rules.some((r) => strings(r?.nonResourceURLs).some((u) => u === "*" || !DISCOVERY.test(u)));
  return { admin, takeover, secrets: allows(["get", "list", "watch"], "", ["secrets"]), any };
}

/** Bindings of both kinds, each with what the role it binds amounts to. */
export function bindingsOf(clusterRoles: Json[], roles: Json[], clusterBindings: Json[], bindings: Json[]): KubeBinding[] {
  const powers = new Map<string, KubePowers>();
  for (const r of clusterRoles) powers.set(`ClusterRole/${r?.metadata?.name}`, powersOf(arr(r?.rules)));
  for (const r of roles) powers.set(`Role/${r?.metadata?.namespace}/${r?.metadata?.name}`, powersOf(arr(r?.rules)));
  const none: KubePowers = { admin: false, takeover: [], secrets: false, any: false };
  const of = (b: Json, kind: KubeBinding["kind"]): KubeBinding => {
    const namespace = kind === "RoleBinding" ? String(b?.metadata?.namespace ?? "default") : null;
    const ref = b?.roleRef ?? {};
    const key = ref.kind === "Role" ? `Role/${namespace}/${ref.name}` : `ClusterRole/${ref.name}`;
    return {
      kind,
      namespace,
      name: String(b?.metadata?.name ?? ""),
      role: `${ref.kind === "Role" ? "Role" : "ClusterRole"}/${ref.name ?? ""}`,
      subjects: arr(b?.subjects).map((s) => ({
        kind: String(s?.kind ?? ""),
        name: String(s?.name ?? ""),
        namespace: s?.kind === "ServiceAccount" ? String(s?.namespace ?? namespace ?? "default") : null,
      })),
      // cluster-admin needs no rules read to know what it is; a binding to a role that doesn't exist grants nothing.
      powers: ref.kind === "ClusterRole" && ref.name === "cluster-admin" ? { admin: true, takeover: [], secrets: true, any: true } : (powers.get(key) ?? none),
    };
  };
  return [...clusterBindings.map((b) => of(b, "ClusterRoleBinding")), ...bindings.map((b) => of(b, "RoleBinding"))];
}

/**
 * The mappings of aws-auth's mapRoles or mapUsers: YAML (or JSON) lists of an ARN, a username and groups. Only the ARN
 * and the groups are kept. A reading of the shape EKS and eksctl write, not a YAML parser.
 */
export function awsAuthMappings(text: unknown, arnKey: "rolearn" | "userarn"): { arn: string; groups: string[] }[] {
  if (typeof text !== "string" || !text.trim()) return [];
  const unquote = (s: string) => s.trim().replace(/^["']|["']$/g, "");
  if (text.trim().startsWith("[")) {
    try {
      return arr(JSON.parse(text)).flatMap((m) => (str(m?.[arnKey]) ? [{ arn: m[arnKey], groups: strings(m?.groups) }] : []));
    } catch {
      return [];
    }
  }
  const out: { arn: string; groups: string[] }[] = [];
  let current: { arn: string; groups: string[] } | null = null;
  let listIndent = -1;
  let inGroups = false;
  const keyValue = (s: string) => /^([A-Za-z]+):(?:\s+(.*))?$/.exec(s.trim());
  const take = (key: string, value: string | undefined) => {
    if (!current) return;
    inGroups = key === "groups";
    if (key === arnKey && value) current.arn = unquote(value);
    if (key === "groups" && value?.trim().startsWith("[")) current.groups.push(...value.trim().slice(1, -1).split(",").map(unquote).filter(Boolean));
  };
  for (const raw of text.split("\n")) {
    const line = raw.replace(/\s+#.*$/, "");
    if (!line.trim()) continue;
    const indent = line.length - line.trimStart().length;
    const dash = /^(\s*)-\s+(.*)$/.exec(line);
    if (dash && (listIndent < 0 || indent <= listIndent)) {
      listIndent = indent;
      if (current?.arn) out.push(current);
      current = { arn: "", groups: [] };
      const kv = keyValue(dash[2]);
      if (kv) take(kv[1], kv[2]);
      continue;
    }
    if (dash && inGroups && current) {
      current.groups.push(unquote(dash[2]));
      continue;
    }
    const kv = keyValue(line);
    if (kv) take(kv[1], kv[2]);
  }
  if (current?.arn) out.push(current);
  return out;
}

/** How Keelson reaches a cluster's API: its endpoint and the authority that signs its certificate, never stored. */
export interface ClusterAccess {
  name: string;
  endpoint: string | null;
  /** certificateAuthority.data: the authority's PEM, base64-encoded. */
  ca: string | null;
  status: string | null;
}

/** Everything Keelson lists in one cluster, or why it couldn't. Never throws. */
export async function readInside(client: AwsClient, region: string, c: ClusterAccess): Promise<{ inside: KubeInside | null; error: KubeReadError | null }> {
  if (c.status && c.status !== "ACTIVE") return { inside: null, error: { kind: "error", message: `The cluster is ${c.status.toLowerCase()}, not active.` } };
  let host = "";
  try {
    const url = new URL(c.endpoint ?? "");
    host = url.protocol === "https:" ? url.hostname : "";
  } catch {
    /* no endpoint */
  }
  // The token goes to EKS's own hosts and nowhere else.
  if (!host.endsWith(".eks.amazonaws.com") || !c.ca)
    return { inside: null, error: { kind: "error", message: "EKS didn't say where the cluster's API is, or which authority signs its certificate." } };
  const kube = new Kube(client, region, c.name, `https://${host}`, Buffer.from(c.ca, "base64").toString("utf8"));
  const lists = new Map<KubeListResource, Json[]>();
  const forbidden: string[] = [];
  const truncated: string[] = [];
  const read = async (l: (typeof KUBE_LISTS)[number]) => {
    try {
      const { items, truncated: cut } = await kube.list(l.path);
      lists.set(l.resource, items);
      if (cut) truncated.push(l.resource);
    } catch (e) {
      if (e instanceof KubeError && (e.kind === "forbidden" || e.kind === "missing")) forbidden.push(l.resource);
      else throw e;
    }
  };
  try {
    // The first list says whether Keelson is let in at all, before the rest are asked.
    await read(KUBE_LISTS[0]);
    const rest = KUBE_LISTS.slice(1);
    let next = 0;
    await Promise.all(
      Array.from({ length: CONCURRENCY }, async () => {
        while (next < rest.length) await read(rest[next++]);
      }),
    );
  } catch (e) {
    const err = e instanceof KubeError ? e : new KubeError(0, "error", String((e as Error)?.message ?? e));
    const kind: KubeReadError["kind"] = err.kind === "refused" || err.kind === "unreachable" ? err.kind : "error";
    return { inside: null, error: { kind, message: err.message.slice(0, 300) } };
  }
  // The one ConfigMap Keelson reads. Absent on clusters that only use access entries.
  let awsAuth: KubeInside["awsAuth"] = null;
  try {
    const cm = await kube.get(KUBE_AWS_AUTH);
    awsAuth = [...awsAuthMappings(cm?.data?.mapRoles, "rolearn"), ...awsAuthMappings(cm?.data?.mapUsers, "userarn")];
  } catch {
    /* not there, or not allowed: unknown */
  }

  const accounts = (lists.get("serviceaccounts") ?? []).map((s) => ({
    namespace: String(s?.metadata?.namespace ?? "default"),
    name: String(s?.metadata?.name ?? ""),
    roleArn: str(s?.metadata?.annotations?.["eks.amazonaws.com/role-arn"]),
    automount: typeof s?.automountServiceAccountToken === "boolean" ? (s.automountServiceAccountToken as boolean) : null,
  }));
  const workloads: KubeWorkload[] = [];
  for (const [resource, kind] of Object.entries(WORKLOADS) as [KubeListResource, KubeWorkloadKind][])
    for (const item of lists.get(resource) ?? []) {
      const w = workloadOf(kind, item);
      if (!w) continue;
      const { automount, ...rest } = w;
      const account = accounts.find((a) => a.namespace === w.namespace && a.name === w.serviceAccount);
      workloads.push({ ...rest, automountToken: automount ?? account?.automount ?? true });
    }
  const rbac = ["clusterroles", "roles", "clusterrolebindings", "rolebindings"] as const;
  const bindings = rbac.every((r) => lists.has(r))
    ? bindingsOf(lists.get("clusterroles")!, lists.get("roles")!, lists.get("clusterrolebindings")!, lists.get("rolebindings")!)
    : null;
  return {
    inside: {
      workloads: workloads.sort((a, b) => `${a.namespace}/${a.name}`.localeCompare(`${b.namespace}/${b.name}`)),
      services: (lists.get("services") ?? []).map(serviceOf),
      ingresses: (lists.get("ingresses") ?? []).map(ingressOf),
      serviceAccounts: accounts.map(({ automount: _, ...a }) => a),
      bindings,
      awsAuth,
      forbidden: forbidden.sort(),
      truncated: truncated.sort(),
    },
    error: null,
  };
}

// ---- How the internet reaches each workload

export interface KubeExposure {
  /** True when an internet-facing load balancer sends to it; null when Keelson can't tell. */
  internet: boolean | null;
  via: string[];
  /** DNS names of the load balancers in front of it. */
  loadBalancers: string[];
}

export const workloadKey = (w: Pick<KubeWorkload, "kind" | "namespace" | "name">): string => `${w.kind}/${w.namespace}/${w.name}`;

/** Whether a Service sends to a workload's pods: same namespace, and every label it selects on. */
export const selects = (s: KubeService, w: KubeWorkload): boolean =>
  s.namespace === w.namespace && !!s.selector && Object.entries(s.selector).every(([k, v]) => w.labels[k] === v);

/**
 * How the internet reaches each workload of a cluster: through a LoadBalancer Service that selects its pods, or an
 * Ingress that routes to one, whose load balancer is one of the region's and internet-facing (or, when it isn't one
 * Keelson read, whose annotations say so). A NodePort, a port on the node, or a load balancer that can't be told is
 * "can't tell"; only in-cluster Services is "no".
 */
export function kubeExposure(r: AwsRegion, inside: KubeInside): Map<string, KubeExposure> {
  const out = new Map<string, KubeExposure>();
  const byName = new Map((r.loadBalancers ?? []).map((lb) => [lb.dnsName.toLowerCase(), lb]));
  for (const w of inside.workloads) {
    const via: string[] = [];
    const fronts = new Set<string>();
    // A port on the node, or the node's whole network, is as reachable as the node, which Keelson doesn't follow here.
    let unknown = w.hostPorts.length > 0 || w.hostNetwork;
    const judge = (hostnames: string[], scheme: KubeService["scheme"], what: string) => {
      const matched = hostnames.flatMap((h) => byName.get(h) ?? []);
      for (const lb of matched) {
        fronts.add(lb.dnsName);
        // An internet-facing load balancer whose subnets let nobody reach its listeners isn't a way in.
        if (lbReachable(r, lb)) via.push(`load balancer ${lb.name} (${what})`);
      }
      if (matched.length) return;
      if (scheme === "internet-facing") via.push(`an internet-facing load balancer (${what})`);
      else if (scheme !== "internal") unknown = true;
    };
    const services = inside.services.filter((s) => selects(s, w));
    for (const s of services) {
      if (s.type === "LoadBalancer") judge(s.hostnames, s.scheme, `Service ${s.namespace}/${s.name}`);
      else if (s.type === "NodePort") unknown = true;
    }
    const names = new Set(services.map((s) => s.name));
    for (const ing of inside.ingresses)
      if (ing.namespace === w.namespace && ing.services.some((s) => names.has(s))) judge(ing.hostnames, ing.scheme, `Ingress ${ing.namespace}/${ing.name}`);
    out.set(workloadKey(w), { internet: via.length ? true : unknown ? null : false, via, loadBalancers: [...fronts] });
  }
  return out;
}

// ---- Coverage

/** Records the coverage of cluster access across every region's clusters, once all of them were read. */
export function noteKubernetes(client: AwsClient, regions: AwsRegion[], identityArn: string | null): void {
  const clusters = regions.flatMap((r) => (r.kubernetes ?? []).map((k) => ({ region: r.name, k })));
  const tried = clusters.filter((c) => c.k.inside !== undefined);
  const read = tried.filter((c) => c.k.inside);
  const unread = tried.filter((c) => !c.k.inside);
  const who = identityArn ?? "the identity Keelson signs in as";
  const why = (c: (typeof tried)[number]) => {
    const e = c.k.insideError;
    const at = `${c.k.name} (${c.region})`;
    if (e?.kind === "refused") return `${at} doesn't let ${who} in`;
    if (e?.kind === "unreachable") return `${at} couldn't be reached: ${e.message.charAt(0).toLowerCase()}${e.message.slice(1)}`;
    return `${at}: ${e?.message ?? "unreadable"}`;
  };
  if (!tried.length) return;
  if (!read.length)
    client.note(
      "kubernetes",
      false,
      new Error(`${why(unread[0])}${unread.length > 1 ? `, nor ${unread.length - 1} other cluster${unread.length > 2 ? "s" : ""}` : ""}`),
    );
  else client.note("kubernetes", true);
  if (read.length) {
    const rbac = read.filter((c) => c.k.inside!.bindings);
    if (rbac.length) client.note("kubernetesRbac", true);
    else client.note("kubernetesRbac", false, new Error(`${who} can't list roles and role bindings in ${read.map((c) => c.k.name).join(", ")}`));
  }
  const partial = [
    ...unread.map(why),
    ...read.filter((c) => c.k.inside!.forbidden.length).map((c) => `${c.k.name} (${c.region}) doesn't let it list ${c.k.inside!.forbidden.join(", ")}`),
  ];
  if (partial.length) client.note("kubernetesClusters", false, new Error(partial.join("; ")));
  else client.note("kubernetesClusters", true);
}
