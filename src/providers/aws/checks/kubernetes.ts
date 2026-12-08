// EKS clusters from the inside, and who they let in. Most of these read the
// cluster's own Kubernetes API (src/providers/aws/kubernetes.ts): role bindings,
// workloads that can reach their node, credentials in environment variables and
// load balancers in front of databases. The rest need only AWS's side: nodes that
// let pods take their IAM role, other accounts that can administer the cluster,
// the aws-auth ConfigMap, and pods acting as an administrator role.
//
// A workload is rated by how the internet reaches it (kubeExposure): the check's
// severity when an internet-facing load balancer sends to it, one step lower when
// nothing does. kube-system holds EKS's own add-ons, which need their access, so
// its workloads aren't judged for it.

import { defineChecks } from "./define.ts";
import { withAdmits } from "../../../core/admits.ts";
import { DATABASE_PORTS } from "../../../core/ports.ts";
import type { Severity } from "../../../core/types.ts";
import { kubeExposure, workloadKey, type KubeExposure } from "../kubernetes.ts";
import type { KubeBinding, KubeWorkload } from "../types.ts";
import { listenerReach } from "../paths.ts";

const SYSTEM_NAMESPACE = "kube-system";
/** Ports that shouldn't face the internet through a load balancer open to anyone: databases, SSH and RDP. */
const ADMIN_PORTS: Record<number, string> = { ...DATABASE_PORTS, 22: "SSH", 3389: "RDP" };
const ADMIN_POLICY = /:cluster-access-policy\/AmazonEKS(Cluster)?AdminPolicy$/;

const lower = (s: Severity): Severity => (s === "critical" ? "high" : s === "high" ? "medium" : "low");
/** Built-in bindings and subjects: Kubernetes' own (system:…) and EKS's (eks:…). */
const builtIn = (name: string) => name.startsWith("system:") || name.startsWith("eks:");
const subjectText = (s: KubeBinding["subjects"][number]) =>
  s.kind === "ServiceAccount" ? `service account ${s.namespace}/${s.name}` : `${s.kind === "Group" ? "group" : "user"} ${s.name}`;
const list = (items: string[], shown = 3) => `${items.slice(0, shown).join(", ")}${items.length > shown ? ` and ${items.length - shown} more` : ""}`;
const workloadName = (w: Pick<KubeWorkload, "kind" | "namespace" | "name">) => `${w.kind} ${w.namespace}/${w.name}`;
const reachText = (e: KubeExposure | undefined) => (e?.internet ? `. The internet reaches it through ${e.via[0]}` : "");
/** An account ID in an IAM or STS ARN. */
const accountOf = (arn: string) => /^arn:aws:(?:iam|sts)::(\d{12}):/.exec(arn)?.[1] ?? null;

export default defineChecks(
  {
    "AEK-001": {
      category: "Identity & access",
      severity: "critical",
      docs: "https://docs.aws.amazon.com/eks/latest/best-practices/identity-and-access-management.html",
      requires: ["kubernetes", "kubernetesRbac"],
      title: "EKS cluster lets anonymous or every signed-in user do more than discovery",
      why: "A role binding grants permissions to system:anonymous, system:unauthenticated or system:authenticated. Anyone who reaches the API endpoint, or every identity the cluster knows, gets them without being named.",
      fix: "Delete the binding (kubectl delete clusterrolebinding <name>, or rolebinding -n <namespace>) and bind the role to the users, groups or service accounts that need it instead.",
    },
    "AEK-002": {
      category: "Identity & access",
      severity: "high",
      docs: "https://docs.aws.amazon.com/eks/latest/best-practices/identity-and-access-management.html",
      requires: ["kubernetes", "kubernetesRbac"],
      title: "EKS cluster gives cluster-admin to a user, group or service account",
      why: "Whoever holds it can do anything in the cluster: read every secret, run any pod on any node, and change who else is an administrator. Each holder, and each service account's pods, is a way to all of it.",
      fix: "Replace the ClusterRoleBinding with roles limited to what each subject needs, bound in their own namespaces. Keep cluster administration to an access entry with AmazonEKSClusterAdminPolicy for a role people assume when they need it.",
    },
    "AEK-003": {
      category: "Identity & access",
      severity: "critical",
      docs: "https://docs.aws.amazon.com/eks/latest/best-practices/identity-and-access-management.html",
      requires: ["kubernetes", "kubernetesRbac"],
      title: "An EKS workload's service account can take over the cluster or read every secret",
      why: "Its pods carry a token for a service account that can create pods, exec into them, impersonate, bind roles or read Secrets across the cluster. Whoever compromises the application gets the cluster, not only the application.",
      fix: "Give the workload a service account of its own, bound to a Role in its namespace with only what it needs. If it must read Secrets, name them (resourceNames). If it doesn't call the Kubernetes API, set automountServiceAccountToken: false.",
    },
    "AEK-004": {
      category: "Platform",
      severity: "high",
      docs: "https://docs.aws.amazon.com/eks/latest/best-practices/pod-security.html",
      requires: ["kubernetes"],
      title: "An EKS workload can take over the node it runs on",
      why: "A privileged container, one in the host's network, processes or IPC, one with capabilities such as SYS_ADMIN, or one that mounts the node's own files or container runtime can act as the node: read every other pod's tokens and files, and use the node's IAM role.",
      fix: "Remove privileged, hostNetwork, hostPID and hostIPC from the pod spec, drop the added capabilities, and replace hostPath volumes with emptyDir, a ConfigMap or a persistent volume. Enforce the baseline Pod Security Standard on the namespace (pod-security.kubernetes.io/enforce: baseline).",
    },
    "AEK-005": {
      category: "Secrets",
      severity: "high",
      docs: "https://docs.aws.amazon.com/eks/latest/best-practices/data-encryption-and-secrets-management.html",
      requires: ["kubernetes"],
      title: "Credential in an EKS workload's environment variables",
      why: "The value is written in the workload's spec, so anyone who can read Deployments or Pods, every backup of the cluster and the repository it was applied from hold the credential in clear text.",
      fix: "1. Rotate the credential. 2. Put it in a Kubernetes Secret, or in Secrets Manager through the Secrets Store CSI driver. 3. Pass it with valueFrom.secretKeyRef instead of value.",
    },
    "AEK-006": {
      category: "Identity & access",
      severity: "medium",
      docs: "https://docs.aws.amazon.com/eks/latest/best-practices/identity-and-access-management.html#restrict-access-to-the-instance-profile-assigned-to-the-worker-node",
      requires: ["eks", "instances"],
      title: "Pods on an EKS cluster's nodes can use the nodes' IAM role",
      why: "The nodes let containers reach the instance metadata service (IMDSv1, or a hop limit above 1), so any pod can take the node's role: pull every image in the account's registries, change network interfaces, and whatever else the role allows.",
      fix: "Require IMDSv2 with a hop limit of 1 in the node group's launch template (HttpTokens required, HttpPutResponseHopLimit 1), then roll the nodes. Give pods their own roles through EKS Pod Identity or IRSA.",
    },
    "AEK-007": {
      category: "Identity & access",
      severity: "critical",
      docs: "https://docs.aws.amazon.com/eks/latest/userguide/access-entries.html",
      requires: ["eksAccess"],
      title: "An AWS account outside the entity can administer an EKS cluster",
      why: "An access entry with a cluster admin policy, or an aws-auth mapping to system:masters or a group bound to cluster-admin, names an IAM identity in an account none of the entity's accounts are. Whoever controls that account controls the cluster.",
      fix: "In EKS → the cluster → Access, delete the access entry (or remove the mapping from aws-auth in kube-system), or give it a policy scoped to the namespaces it needs. Connect that account to the entity if it is yours.",
    },
    "AEK-008": {
      category: "Change risk",
      severity: "low",
      docs: "https://docs.aws.amazon.com/eks/latest/userguide/grant-k8s-access.html#set-cam",
      requires: ["eks"],
      title: "EKS cluster takes its administrators from the aws-auth ConfigMap only",
      why: "Who can sign in is a ConfigMap anyone with write access to kube-system can edit, outside IAM and CloudTrail. A typo in it can lock everyone out, and the identity that created the cluster stays an administrator without appearing anywhere.",
      fix: "In EKS → the cluster → Access → Manage access, set the authentication mode to EKS API and ConfigMap, move each aws-auth mapping to an access entry, then switch to EKS API.",
    },
    "AEK-009": {
      category: "Identity & access",
      severity: "critical",
      docs: "https://docs.aws.amazon.com/eks/latest/userguide/pod-identities.html",
      requires: ["eksAccess", "iamDetails"],
      title: "An EKS workload can act as an IAM role with administrator access",
      why: "A service account is given, through EKS Pod Identity or IRSA, an IAM role with administrator access or a way to grant itself more. Whoever compromises a pod that runs as it controls the AWS account.",
      fix: "Give the service account a role with only the actions and resources the application uses, and keep administrator roles out of the cluster.",
    },
    "AEK-010": {
      category: "Attack surface",
      severity: "high",
      docs: "https://docs.aws.amazon.com/eks/latest/userguide/network-load-balancing.html",
      requires: ["kubernetes"],
      title: "EKS Service puts a database or admin port on an internet-facing load balancer",
      why: "A LoadBalancer Service with no source ranges opens a database, SSH or RDP port to every address on the internet, through a load balancer Kubernetes made for it.",
      fix: "Make the load balancer internal (service.beta.kubernetes.io/aws-load-balancer-scheme: internal), or set spec.loadBalancerSourceRanges to the addresses that need it. Reach databases from inside the VPC instead.",
    },
  },
  ({ inv, d, related }, report) => {
    const ours = related.unknown.includes("awsAccounts") ? null : new Set([inv.accountId, ...(related.awsAccounts ?? [])]);
    const roleNamed = (arn: string) => {
      const m = /^arn:aws:iam::(\d{12}):role\/(?:.*\/)?([^/]+)$/.exec(arn);
      return m && m[1] === inv.accountId ? (inv.roles?.find((r) => r.name === m[2]) ?? null) : null;
    };
    const escalates = (name: string) => inv.escalations?.find((e) => e.kind === "role" && e.name === name) ?? null;

    for (const r of inv.regions) {
      for (const k of r.kubernetes ?? []) {
        const link = d.console(r.name, "eks", `/clusters/${encodeURIComponent(k.name)}`);
        const at = (resource: string) => ({ zone: r.name, resource: `${k.name}: ${resource}`, link });
        const cluster = { zone: r.name, resource: k.name, link };
        const inside = k.inside;
        const exposure = inside ? kubeExposure(r, inside) : new Map<string, KubeExposure>();
        const judged = (inside?.workloads ?? []).filter((w) => w.namespace !== SYSTEM_NAMESPACE);

        // ---- Role bindings
        if (inside?.bindings) {
          const open = inside.bindings.filter(
            (b) => !builtIn(b.name) && b.powers.any && b.subjects.some((s) => /^system:(anonymous|unauthenticated|authenticated)$/.test(s.name)),
          );
          for (const b of open) {
            const anonymous = b.subjects.some((s) => s.name === "system:anonymous" || s.name === "system:unauthenticated");
            report("AEK-001", {
              ...at(`${b.kind} ${b.namespace ? `${b.namespace}/` : ""}${b.name}`),
              pass: false,
              severity: anonymous ? "critical" : "high",
              detail: `It binds ${b.role} to ${anonymous ? "anyone who reaches the API, without signing in" : "every identity the cluster knows (system:authenticated)"}${b.namespace ? `, in ${b.namespace}` : " across the cluster"}`,
            });
          }
          if (!open.length) report("AEK-001", { ...cluster, pass: true });

          const admins = inside.bindings.flatMap((b) => {
            if (b.kind !== "ClusterRoleBinding" || !b.powers.admin || b.name === "cluster-admin" || builtIn(b.name)) return [];
            const who = b.subjects.filter((s) => !builtIn(s.name) && !(s.kind === "ServiceAccount" && s.namespace === SYSTEM_NAMESPACE));
            return who.length ? [{ b, who }] : [];
          });
          for (const { b, who } of admins)
            report("AEK-002", {
              ...at(`ClusterRoleBinding ${b.name}`),
              pass: false,
              detail: `${b.role} goes to ${list(who.map(subjectText))}`,
            });
          if (!admins.length) report("AEK-002", { ...cluster, pass: true });

          for (const w of judged) {
            const mine = inside.bindings.filter((b) =>
              b.subjects.some(
                (s) =>
                  (s.kind === "ServiceAccount" && s.name === w.serviceAccount && s.namespace === w.namespace) ||
                  (s.kind === "Group" && (s.name === "system:serviceaccounts" || s.name === `system:serviceaccounts:${w.namespace}`)),
              ),
            );
            // A ClusterRoleBinding reaches every namespace; pods made in kube-system can run as its controllers.
            const wide = mine.filter((b) => b.kind === "ClusterRoleBinding" || b.namespace === SYSTEM_NAMESPACE);
            const admin = wide.some((b) => b.powers.admin);
            const takeover = [...new Set(wide.flatMap((b) => b.powers.takeover))];
            const secrets = mine.some((b) => b.kind === "ClusterRoleBinding" && b.powers.secrets);
            const e = exposure.get(workloadKey(w));
            const fails = w.automountToken && (admin || takeover.length > 0 || secrets);
            const base: Severity = admin || takeover.length ? "critical" : "high";
            const can = admin
              ? "do anything in the cluster (cluster-admin)"
              : takeover.length
                ? `${list(takeover)} across the cluster${secrets ? ", and read every Secret" : ""}`
                : "read every Secret in the cluster";
            report("AEK-003", {
              ...at(workloadName(w)),
              pass: !fails,
              severity: fails ? (e?.internet ? base : lower(base)) : undefined,
              detail: fails ? `Its service account ${w.serviceAccount} can ${can}${reachText(e)}` : "",
            });
          }
        }

        // ---- Workloads
        for (const w of judged) {
          const e = exposure.get(workloadKey(w));
          const sev: Severity = e?.internet ? "high" : "medium";
          report("AEK-004", {
            ...at(workloadName(w)),
            pass: !w.hostAccess.length,
            severity: w.hostAccess.length ? (w.hostAccessReadOnly ? lower(sev) : sev) : undefined,
            detail: w.hostAccess.length ? `It reaches its node through ${list(w.hostAccess, 4)}${reachText(e)}` : "",
          });
        }
        for (const w of inside?.workloads ?? [])
          report("AEK-005", {
            ...at(workloadName(w)),
            pass: !w.secret,
            severity: w.secret?.likely ? "medium" : undefined,
            confidence: w.secret?.likely ? "likely" : undefined,
            detail: w.secret ? `${w.secret.where} holds ${w.secret.kind}` : "",
          });

        // ---- Load balancers in front of databases
        const byName = new Map((r.loadBalancers ?? []).map((lb) => [lb.dnsName.toLowerCase(), lb]));
        for (const s of (inside?.services ?? []).filter((s) => s.type === "LoadBalancer")) {
          const lb = s.hostnames.map((h) => byName.get(h)).find(Boolean);
          const internet = lb ? lb.internetFacing : s.scheme === "internet-facing";
          const anyone = !s.sourceRanges.length || s.sourceRanges.some((c) => c === "0.0.0.0/0" || c === "::/0");
          // A port its load balancer's subnets let nobody on the internet reach isn't open to any address.
          const ports = s.ports.filter((p) => ADMIN_PORTS[p.port] && (!lb || listenerReach(r, lb, p.port, "tcp").reaches !== false));
          const fails = internet && anyone && ports.length > 0;
          report("AEK-010", {
            ...at(`Service ${s.namespace}/${s.name}`),
            pass: !fails,
            confidence: fails && !lb ? "likely" : undefined,
            detail: fails
              ? `${ports.map((p) => `${ADMIN_PORTS[p.port]} (${p.port})`).join(", ")} on ${lb ? `the internet-facing load balancer ${lb.name}` : "an internet-facing load balancer"}, open to any address`
              : "",
            evidence: fails ? withAdmits(null, s.sourceRanges.length ? s.sourceRanges : ["0.0.0.0/0"]) : null,
          });
        }

        // ---- Nodes' IAM role
        const nodes = (r.instances ?? []).filter((i) => i.running && i.cluster === k.name);
        if (nodes.length) {
          const reach = nodes.filter((i) => i.imdsV2 === false || (i.hopLimit ?? 1) > 1);
          const roles = [...new Set(reach.flatMap((i) => (i.profile ? (inv.roles?.find((x) => x.profiles.includes(i.profile!)) ?? []) : [])))];
          const strong = roles.filter((x) => x.admin || escalates(x.name));
          const how = reach.some((i) => i.imdsV2 === false) ? "IMDSv1 is allowed" : "the hop limit is above 1";
          report("AEK-006", {
            ...cluster,
            pass: !reach.length,
            severity: reach.length && strong.length ? "high" : undefined,
            detail: reach.length
              ? `${reach.length} of ${nodes.length} nodes let pods reach the metadata service (${how})${roles.length ? `, and with it the role ${list(roles.map((x) => x.name))}` : ""}${strong.length ? `, which ${strong[0].admin ? "has administrator access" : "can grant itself more"}` : ""}`
              : "",
          });
        }

        // ---- Who administers the cluster
        if (k.accessEntries && ours) {
          const adminGroups = new Set(
            (inside?.bindings ?? [])
              .filter((b) => b.kind === "ClusterRoleBinding" && b.powers.admin)
              .flatMap((b) => b.subjects.filter((s) => s.kind === "Group").map((s) => s.name)),
          );
          const admins = [
            ...k.accessEntries.flatMap((e) => {
              const policy = e.policies.find((p) => p.cluster && ADMIN_POLICY.test(p.arn));
              const group = e.groups.find((g) => adminGroups.has(g));
              return policy || group
                ? [{ arn: e.principalArn, how: policy ? `an access entry with ${policy.arn.split("/").pop()}` : `an access entry in group ${group}` }]
                : [];
            }),
            ...(inside?.awsAuth ?? []).flatMap((m) => {
              const group = m.groups.find((g) => g === "system:masters" || adminGroups.has(g));
              return group ? [{ arn: m.arn, how: `aws-auth, in group ${group}` }] : [];
            }),
          ];
          const outside = admins.filter((a) => {
            const account = accountOf(a.arn);
            return account && !ours.has(account);
          });
          report("AEK-007", {
            ...cluster,
            pass: !outside.length,
            detail: outside.length
              ? `${list(
                  outside.map((a) => `${a.arn} (through ${a.how})`),
                  2,
                )} can administer it, from ${outside.length === 1 ? "an account" : "accounts"} outside the entity`
              : "",
          });
        }

        if (k.authenticationMode)
          report("AEK-008", {
            ...cluster,
            pass: k.authenticationMode !== "CONFIG_MAP",
            detail: k.authenticationMode === "CONFIG_MAP" ? "The authentication mode is ConfigMap: access entries can't be used" : "",
          });

        // ---- Pods acting as IAM roles
        const actors = new Map<string, { namespace: string; name: string; roleArn: string; how: string }>();
        for (const p of k.podIdentities ?? [])
          actors.set(`${p.namespace}/${p.serviceAccount}`, { namespace: p.namespace, name: p.serviceAccount, roleArn: p.roleArn, how: "EKS Pod Identity" });
        for (const s of inside?.serviceAccounts ?? [])
          if (s.roleArn && !actors.has(`${s.namespace}/${s.name}`)) actors.set(`${s.namespace}/${s.name}`, { ...s, roleArn: s.roleArn, how: "IRSA" });
        if (k.podIdentities)
          for (const a of actors.values()) {
            const role = roleNamed(a.roleArn);
            if (!role) continue;
            const strong = role.admin || !!escalates(role.name);
            const users = (inside?.workloads ?? []).filter((w) => w.namespace === a.namespace && w.serviceAccount === a.name);
            const exposed = users.find((w) => exposure.get(workloadKey(w))?.internet);
            report("AEK-009", {
              ...at(`service account ${a.namespace}/${a.name}`),
              pass: !strong,
              severity: strong && !exposed ? "high" : undefined,
              detail: strong
                ? `It acts as the role ${role.name} through ${a.how}, which ${role.admin ? "has administrator access" : "can grant itself more"}${users.length ? `. ${list(users.map(workloadName), 2)} run${users.length === 1 ? "s" : ""} as it` : ""}${exposed ? `, and the internet reaches ${users.length === 1 ? "it" : workloadName(exposed)}` : ""}`
                : "",
            });
          }
      }
    }
  },
);
