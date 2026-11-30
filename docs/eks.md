# Scanning inside EKS clusters

An AWS account's scan reads each EKS cluster twice:

- **From AWS**, with the same read-only access as the rest of the account: the API endpoint, logging, version,
  authentication mode, access entries and EKS Pod Identity. This needs nothing more than SecurityAudit.
- **From inside**, through the cluster's own Kubernetes API: its workloads, Services, Ingresses, service accounts and
  role bindings. This needs two steps in each cluster, below.

There is no new credential. Keelson signs in to the cluster as the IAM user or role it already uses for the account,
the same way `aws eks get-token` does. It presigns an `sts:GetCallerIdentity` request with the cluster's name in a
signed header, and the cluster sends it to STS to learn who is asking. Keelson never calls STS for this itself, and
GetCallerIdentity needs no IAM permission. The token lasts fifteen minutes and only works on that cluster.

## Let Keelson in

Add accounts → AWS shows these steps with Keelson's identity filled in. So does the cluster's row under
**Scans → Data coverage**, once a scan has found a cluster that doesn't let Keelson in. In each cluster:

1. **Add an access entry** for the identity Keelson signs in as, in the Kubernetes group `keelson-readers`:

   ```bash
   aws eks create-access-entry --cluster-name <cluster> --region <region> \
     --principal-arn <the ARN of the user or role Keelson scans the account as> \
     --kubernetes-groups keelson-readers
   ```

   When Keelson assumes a role in each account, name that role, for example
   `arn:aws:iam::111122223333:role/KeelsonAudit`, not the role's session. Access entries take a role's path.

2. **Apply Keelson's ClusterRole**, which lets that group get and list what Keelson reads, and nothing else:

   ```bash
   aws eks update-kubeconfig --name <cluster> --region <region>
   kubectl apply -f keelson-reader.yaml
   ```

   Copy the YAML from Add accounts → AWS. It is built from the same list the scanner reads
   (`KUBE_LISTS` in `src/shared/aws.ts`), and a test checks that the two stay the same. It holds:
   - a ClusterRole `keelson-reader`: get and list on deployments, statefulsets, daemonsets, cronjobs, jobs, pods,
     services, serviceaccounts, ingresses, roles, rolebindings, clusterroles and clusterrolebindings;
   - a ClusterRoleBinding to the group;
   - a Role and RoleBinding in kube-system that let it get the `aws-auth` ConfigMap, by name, and no other ConfigMap.

Then run a scan.

**A cluster that authenticates only through the aws-auth ConfigMap** (authentication mode `CONFIG_MAP`) can't use
access entries. Map the identity in aws-auth instead, without the role's path, which aws-auth doesn't accept:

```bash
eksctl create iamidentitymapping --cluster <cluster> --region <region> \
  --arn <the user's or role's ARN, without its path> --username keelson --group keelson-readers
```

Keelson reports that mode as a finding (AEK-008), since access entries are easier to audit.

**AmazonEKSViewPolicy** also works, as one access policy association with no kubectl. It can't read roles or role
bindings, so the role checks (AEK-001 to AEK-003) are skipped and Data coverage says why.

## Private endpoints

A cluster whose API endpoint is private is reached only from its VPC. Keelson can reach it when it runs inside that
VPC (or one peered with it), or when AWS's requests go through a network that reaches it: a proxy chosen for AWS on
the **Networks** page ([networks.md](networks.md)). The cluster's own certificate authority, which comes with
DescribeCluster, is trusted for that cluster's requests only, on top of the network's.

A cluster Keelson can't reach or isn't let into doesn't stop the others. It is listed under Data coverage with the
reason, and the clusters that could be read still get their findings.

## What is read, and what never is

Keelson only sends GET requests to a cluster, and only for the lists above and the aws-auth ConfigMap. It never reads
Secrets, and never another ConfigMap. Everything it reads is cut down as soon as it arrives:

- **Workloads:** the kind, namespace and name, how many copies run, the service account, the pod labels (to match
  Services), each container's image, whether it can reach its node (privileged, the host's network, processes or IPC,
  dangerous capabilities, hostPath mounts of the node's own files or container runtime), and the kind of credential found
  in an environment variable's literal value. The value is never kept, and neither are annotations, which hold the
  whole spec in `last-applied-configuration`.
- **Role bindings:** who each one binds and what its role amounts to (cluster-admin, ways to take over the cluster,
  reading Secrets), never the rules themselves.
- **Service accounts:** the IAM role their `eks.amazonaws.com/role-arn` annotation names (IRSA).
- **Services and Ingresses:** type, selector, ports, the load balancer's DNS name, source ranges and the
  load balancer scheme annotation.
- **aws-auth:** each mapping's ARN and groups.

## What it finds

The checks are AEK-001 to AEK-010 in [checks.md](checks.md#aws). A workload is rated by how the internet reaches it.
It gets the check's severity when an internet-facing load balancer sends to it: through a LoadBalancer Service, or an
Ingress that routes to one. It gets one step lower when nothing outside does. Workloads in kube-system are EKS's own
add-ons and need their access, so they aren't judged for it.

EKS workloads also join the account's workloads on the **Images** page, so the images they run are scanned with how
the internet reaches them, not only as "pulled lately".

Left out on purpose, because they fire on nearly every cluster or judge preference rather than risk:
- Pod Security Admission labels on every namespace;
- resource limits;
- `latest` tags;
- runAsNonRoot on every container;
- namespaces without NetworkPolicies.
