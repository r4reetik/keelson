// GKE clusters: who can reach the control plane, legacy ways in (ABAC, basic auth,
// client certificates), what pods can take from the node (the metadata server and
// the node's service account), versions GKE no longer offers, and node hardening.
// Workloads inside clusters live in the Kubernetes API, which Keelson doesn't read.

import { withAdmits } from "../../../core/admits.ts";
import { defineChecks, list } from "./define.ts";

const OPEN = new Set(["0.0.0.0/0", "::/0"]);

export default defineChecks(
  {
    "GCG-001": {
      category: "Attack surface",
      severity: "high",
      docs: "https://cloud.google.com/kubernetes-engine/docs/how-to/authorized-networks",
      requires: ["gke"],
      attackPath: true,
      title: "GKE control plane is reachable from the whole internet",
      why: "The cluster's API server has a public endpoint with no authorized networks, or with 0.0.0.0/0 among them. Anyone can reach its login, and a leaked kubeconfig or a Kubernetes vulnerability works from anywhere.",
      fix: "Turn on authorized networks with your office, VPN and CI ranges (Clusters → the cluster → Networking → Control plane authorized networks), or use the DNS-based endpoint with IAM, or a private endpoint.",
    },
    "GCG-002": {
      category: "Identity & access",
      severity: "high",
      docs: "https://cloud.google.com/kubernetes-engine/docs/how-to/hardening-your-cluster#leave_abac_disabled",
      requires: ["gke"],
      title: "GKE cluster uses legacy ABAC",
      why: "Legacy attribute-based access control grants broad, static permissions that Kubernetes RBAC can't narrow: service accounts in the cluster typically get full access to the API.",
      fix: "Disable legacy authorization on the cluster (Security → Legacy authorization) after moving every grant to RBAC roles and bindings.",
    },
    "GCG-003": {
      category: "Identity & access",
      severity: "high",
      docs: "https://cloud.google.com/kubernetes-engine/docs/how-to/api-server-authentication#legacy-auth",
      requires: ["gke"],
      title: "GKE cluster has a static password or client certificate",
      why: "Basic authentication and the legacy client certificate are credentials to the API server that never expire and can't be revoked without rotating the cluster's credentials. Whoever has a copy is a cluster administrator.",
      fix: "Rotate the cluster's credentials with gcloud container clusters update --no-issue-client-certificate, and use Google accounts or Workload Identity with IAM and RBAC instead.",
    },
    "GCG-004": {
      category: "Identity & access",
      severity: "medium",
      docs: "https://cloud.google.com/kubernetes-engine/docs/how-to/workload-identity",
      requires: ["gke"],
      title: "Pods can use the node's credentials",
      why: "The node pool exposes Compute Engine's metadata server to pods instead of GKE's. Any pod can take the node's service account token and its access to Google Cloud, and read the kubelet's bootstrap credentials.",
      fix: "Turn on Workload Identity Federation for GKE on the cluster, then set each node pool's metadata to GKE_METADATA (Node pools → Edit → Security → Enable GKE Metadata Server).",
    },
    "GCG-005": {
      category: "Identity & access",
      severity: "medium",
      docs: "https://cloud.google.com/kubernetes-engine/docs/how-to/hardening-your-cluster#use_least_privilege_sa",
      requires: ["gke"],
      title: "GKE nodes run as the Compute Engine default service account",
      why: "The default service account usually holds Editor on the project. Every node, and every pod that can reach the node's credentials, can change almost anything in the project.",
      fix: "Create a service account with only roles/container.defaultNodeServiceAccount, and use it for new node pools; then move workloads off the old pools and delete them.",
    },
    "GCG-006": {
      category: "Platform",
      severity: "medium",
      docs: "https://cloud.google.com/kubernetes-engine/versioning",
      requires: ["gke"],
      title: "GKE cluster runs a version GKE no longer offers",
      why: "Its Kubernetes minor version isn't among the versions GKE offers in its location any more: it gets no security patches, and GKE will upgrade it on its own schedule rather than yours.",
      fix: "Upgrade the control plane, then the node pools, to a supported version; enrolling the cluster in a release channel keeps it there.",
    },
    "GCG-007": {
      category: "Platform",
      severity: "low",
      docs: "https://cloud.google.com/kubernetes-engine/docs/how-to/node-auto-upgrades",
      requires: ["gke"],
      title: "GKE node pool doesn't upgrade automatically",
      why: "Nodes keep running the kubelet and node image they were created with, missing security fixes, until someone upgrades them by hand.",
      fix: "Turn on Auto-upgrade under the node pool's Management settings, with a maintenance window that suits you.",
    },
    "GCG-008": {
      category: "Attack surface",
      severity: "medium",
      docs: "https://cloud.google.com/kubernetes-engine/docs/how-to/hardening-your-cluster#disable_kubernetes_dashboard",
      requires: ["gke"],
      title: "Kubernetes Dashboard add-on is on",
      why: "The dashboard runs with a powerful service account inside the cluster and has been the way into more than one cluster. Google deprecated it in favour of the console.",
      fix: "Disable the Kubernetes Dashboard add-on (gcloud container clusters update --update-addons=KubernetesDashboard=DISABLED).",
    },
    "GCG-009": {
      category: "Platform",
      severity: "low",
      docs: "https://cloud.google.com/kubernetes-engine/docs/how-to/shielded-gke-nodes",
      requires: ["gke"],
      title: "Shielded GKE nodes are off",
      why: "Shielded nodes prove their identity to the control plane, so an attacker who gets a node's bootstrap credentials can't join a node of their own and receive the cluster's secrets.",
      fix: "Turn on Shielded GKE nodes on the cluster (Security → Shielded GKE nodes). Nodes are recreated.",
    },
    "GCG-010": {
      category: "Attack surface",
      severity: "low",
      docs: "https://cloud.google.com/kubernetes-engine/docs/how-to/network-policy",
      requires: ["gke"],
      title: "GKE cluster doesn't enforce network policies",
      why: "Without network policy enforcement every pod can reach every other pod, so one compromised workload can talk to databases and internal services in any namespace.",
      fix: "Turn on Dataplane V2 or network policy enforcement on the cluster, then add policies that allow only the traffic each workload needs.",
    },
    "GCG-011": {
      category: "Attack surface",
      severity: "low",
      docs: "https://cloud.google.com/kubernetes-engine/docs/concepts/private-cluster-concept",
      requires: ["gke"],
      title: "GKE nodes have public addresses",
      why: "Each node has an address on the internet, so its open ports (the kubelet, NodePort services) are reachable wherever the firewall lets them through.",
      fix: "Use private nodes (Networking → Enable private nodes) with Cloud NAT for outbound traffic. Existing node pools need to be recreated.",
    },
  },
  ({ inv, d }, report) => {
    for (const k of inv.clusters ?? []) {
      const where = { zone: k.region, resource: k.name, link: d.cluster(k.location, k.name) };
      const exposed = k.publicEndpoint && (!k.authorizedNetworks || k.authorizedNetworks.some((n) => OPEN.has(n)));
      report("GCG-001", {
        ...where,
        pass: !exposed,
        detail: exposed ? (k.authorizedNetworks ? "Authorized networks include 0.0.0.0/0" : "Public endpoint without authorized networks") : "",
        // Without authorized networks the endpoint takes every address.
        evidence: exposed ? withAdmits(null, k.authorizedNetworks ?? ["0.0.0.0/0", "::/0"]) : null,
      });
      report("GCG-002", { ...where, pass: !k.legacyAbac, detail: k.legacyAbac ? "Legacy authorization is on" : "" });
      report("GCG-003", {
        ...where,
        pass: !k.basicAuth && !k.clientCertificate,
        detail: [k.basicAuth ? "basic authentication" : null, k.clientCertificate ? "a client certificate" : null].filter(Boolean).join(" and "),
      });
      report("GCG-004", {
        ...where,
        pass: !k.metadataExposed.length,
        detail: k.metadataExposed.length
          ? `Node pool${k.metadataExposed.length === 1 ? "" : "s"} ${list(k.metadataExposed)} without the GKE metadata server${k.workloadIdentity ? "" : "; Workload Identity is off"}`
          : "",
      });
      report("GCG-005", {
        ...where,
        pass: !k.defaultServiceAccount.length,
        detail: k.defaultServiceAccount.length ? `Node pool${k.defaultServiceAccount.length === 1 ? "" : "s"} ${list(k.defaultServiceAccount)}` : "",
      });
      if (k.versionStatus)
        report("GCG-006", {
          ...where,
          pass: k.versionStatus === "supported",
          detail: k.versionStatus === "supported" ? "" : `Version ${k.version} isn't offered in ${k.location} any more`,
        });
      report("GCG-007", {
        ...where,
        pass: !k.noAutoUpgrade.length,
        detail: k.noAutoUpgrade.length ? `Node pool${k.noAutoUpgrade.length === 1 ? "" : "s"} ${list(k.noAutoUpgrade)}` : "",
      });
      report("GCG-008", { ...where, pass: !k.dashboard, detail: k.dashboard ? "The KubernetesDashboard add-on is enabled" : "" });
      report("GCG-009", { ...where, pass: k.shieldedNodes, detail: k.shieldedNodes ? "" : "Shielded nodes are off" });
      report("GCG-010", { ...where, pass: k.networkPolicy, detail: k.networkPolicy ? "" : "Network policy enforcement is off" });
      report("GCG-011", { ...where, pass: k.privateNodes, detail: k.privateNodes ? "" : "Nodes have public addresses" });
    }
  },
);
