// What a role in an AWS account must say to let Keelson in, shared by the server
// (which caps every session it assumes to the same reads) and the Add accounts
// flow (which shows the trust policy and a CloudFormation template ready to deploy,
// as a stack in one account or a StackSet across an organization).
//
// Keelson assumes the role with the entity's external ID (sts:ExternalId), which
// it makes itself and never takes from the person adding accounts, so a role set up
// for one entity can't be reached from another entity on the same Keelson. Each
// session is also limited to SecurityAudit, the three ECR pull actions and the
// Amplify reads SecurityAudit leaves out, whatever else the role was given.

/** The role name suggested everywhere. */
export const AWS_ROLE_NAME = "KeelsonAudit";

/** AWS's managed policy that reads configuration, and nothing stored in buckets or databases. */
export const AWS_READ_POLICY_ARN = "arn:aws:iam::aws:policy/SecurityAudit";

/** The reads beyond SecurityAudit that let Trivy pull an ECR image to scan it (see AGENTS.md, Container images). */
export const AWS_IMAGE_ACTIONS = ["ecr:GetAuthorizationToken", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"] as const;

/**
 * Configuration reads SecurityAudit doesn't grant, for checks that would otherwise be coverage gaps: Amplify's apps and branches,
 * whose environment variables are scanned for credentials (AGENTS.md, AWS as built). Both only read.
 */
export const AWS_EXTRA_READ_ACTIONS = ["amplify:ListApps", "amplify:ListBranches"] as const;

/** The inline session policy sent with every AssumeRole, beside SecurityAudit: together they are all a session can do. */
export const awsSessionPolicy = (): string =>
  JSON.stringify({
    Version: "2012-10-17",
    Statement: [
      { Effect: "Allow", Action: [...AWS_IMAGE_ACTIONS], Resource: "*" },
      { Effect: "Allow", Action: [...AWS_EXTRA_READ_ACTIONS], Resource: "*" },
    ],
  });

/** Keelson makes external IDs in this shape; AWS allows 2 to 1224 of [\w+=,.@:/-]. */
export const EXTERNAL_ID_PATTERN = /^keelson-[0-9a-f]{32}$/;

/** Who Keelson signs in to AWS as, and how a trust policy names it. */
export interface AwsTrustee {
  /** The identity AWS sees: an IAM user, a role, or a role's session. */
  identity: string;
  /** The account that identity is in. */
  account: string;
  /** The user or role to name as the principal, or null when only the role's name is known (its path isn't). */
  arn: string | null;
  /** The role's name, matched under `account` when `arn` is null. */
  roleName: string | null;
}

/** The statement of a role's trust policy that lets Keelson assume it with the entity's external ID. */
export function awsTrustStatement(t: AwsTrustee, externalId: string) {
  const condition: Record<string, Record<string, string | string[]>> = { StringEquals: { "sts:ExternalId": externalId } };
  // A role's session doesn't say the role's path, so the account is named and the role matched by name under any path.
  if (!t.arn && t.roleName)
    condition.ArnLike = { "aws:PrincipalArn": [`arn:aws:iam::${t.account}:role/${t.roleName}`, `arn:aws:iam::${t.account}:role/*/${t.roleName}`] };
  return {
    Effect: "Allow",
    Principal: { AWS: t.arn ?? `arn:aws:iam::${t.account}:root` },
    Action: "sts:AssumeRole",
    Condition: condition,
  };
}

/** The whole trust policy, as JSON to paste into the IAM console. */
export const awsTrustPolicy = (t: AwsTrustee, externalId: string): string =>
  JSON.stringify({ Version: "2012-10-17", Statement: [awsTrustStatement(t, externalId)] }, null, 2);

/**
 * A CloudFormation template that creates the role: trusted by Keelson with the external ID, given SecurityAudit, the
 * three ECR pull actions and the Amplify reads, sessions of at most an hour. The same template works as a stack in one account and as a
 * StackSet across an organization.
 */
export function awsRoleTemplate(t: AwsTrustee, externalId: string, roleName = AWS_ROLE_NAME): string {
  const s = awsTrustStatement(t, externalId);
  const like = (s.Condition.ArnLike?.["aws:PrincipalArn"] as string[] | undefined) ?? [];
  return [
    `AWSTemplateFormatVersion: "2010-09-09"`,
    `Description: Read-only role Keelson assumes to scan this account (SecurityAudit, ECR image pulls and Amplify reads).`,
    `Resources:`,
    `  KeelsonAuditRole:`,
    `    Type: AWS::IAM::Role`,
    `    Properties:`,
    `      RoleName: ${roleName}`,
    `      MaxSessionDuration: 3600`,
    `      AssumeRolePolicyDocument:`,
    `        Version: "2012-10-17"`,
    `        Statement:`,
    `          - Effect: Allow`,
    `            Principal:`,
    `              AWS: "${s.Principal.AWS}"`,
    `            Action: sts:AssumeRole`,
    `            Condition:`,
    `              StringEquals:`,
    `                "sts:ExternalId": "${externalId}"`,
    ...(like.length ? [`              ArnLike:`, `                "aws:PrincipalArn":`, ...like.map((a) => `                  - "${a}"`)] : []),
    `      ManagedPolicyArns:`,
    `        - ${AWS_READ_POLICY_ARN}`,
    `      Policies:`,
    `        - PolicyName: keelson-pull-images`,
    `          PolicyDocument:`,
    `            Version: "2012-10-17"`,
    `            Statement:`,
    `              - Effect: Allow`,
    `                Action:`,
    ...AWS_IMAGE_ACTIONS.map((a) => `                  - ${a}`),
    `                Resource: "*"`,
    `        - PolicyName: keelson-read-more`,
    `          PolicyDocument:`,
    `            Version: "2012-10-17"`,
    `            Statement:`,
    `              - Effect: Allow`,
    `                Action:`,
    ...AWS_EXTRA_READ_ACTIONS.map((a) => `                  - ${a}`),
    `                Resource: "*"`,
    ``,
  ].join("\n");
}

/** The ARN of the role Keelson assumes in an account. A name may carry a path ("audit/KeelsonAudit"). */
export const awsRoleArn = (account: string, roleName: string): string => `arn:aws:iam::${account}:role/${roleName.replace(/^\/+|\/+$/g, "")}`;

/** A role name, with an optional path, as IAM allows it. */
export const AWS_ROLE_NAME_PATTERN = /^([\w+=,.@-]+\/)*[\w+=,.@-]{1,64}$/;

/** 12-digit account IDs in a list typed by hand: one per line, or separated by commas or spaces. */
export function awsAccountList(text: string): { ids: string[]; bad: string[] } {
  const words = text.split(/[\s,;]+/).filter(Boolean);
  return { ids: [...new Set(words.filter((w) => /^\d{12}$/.test(w)))], bad: words.filter((w) => !/^\d{12}$/.test(w)) };
}

// ---- EKS clusters, from the inside
//
// Keelson reads each EKS cluster's own Kubernetes API with the identity it already
// signs in to the account as: an access entry puts that identity in a Kubernetes
// group, and Keelson's ClusterRole lets the group list exactly what is read here,
// and nothing else. Never Secrets, never ConfigMaps but aws-auth, by name. The
// scanner (src/providers/aws/kubernetes.ts) lists these paths and no others, and a
// test checks that the role allows each of them.

/** The Kubernetes group an access entry puts Keelson in. */
export const KUBE_GROUP = "keelson-readers";
/** Keelson's read-only ClusterRole, bound to that group. */
export const KUBE_ROLE = "keelson-reader";

/** What Keelson lists in each cluster: the API group, the resource, and the path it's listed at across every namespace. */
export const KUBE_LISTS = [
  { group: "apps", resource: "deployments", path: "/apis/apps/v1/deployments" },
  { group: "apps", resource: "statefulsets", path: "/apis/apps/v1/statefulsets" },
  { group: "apps", resource: "daemonsets", path: "/apis/apps/v1/daemonsets" },
  { group: "batch", resource: "cronjobs", path: "/apis/batch/v1/cronjobs" },
  { group: "batch", resource: "jobs", path: "/apis/batch/v1/jobs" },
  { group: "", resource: "pods", path: "/api/v1/pods" },
  { group: "", resource: "services", path: "/api/v1/services" },
  { group: "", resource: "serviceaccounts", path: "/api/v1/serviceaccounts" },
  { group: "networking.k8s.io", resource: "ingresses", path: "/apis/networking.k8s.io/v1/ingresses" },
  { group: "rbac.authorization.k8s.io", resource: "clusterroles", path: "/apis/rbac.authorization.k8s.io/v1/clusterroles" },
  { group: "rbac.authorization.k8s.io", resource: "roles", path: "/apis/rbac.authorization.k8s.io/v1/roles" },
  { group: "rbac.authorization.k8s.io", resource: "clusterrolebindings", path: "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings" },
  { group: "rbac.authorization.k8s.io", resource: "rolebindings", path: "/apis/rbac.authorization.k8s.io/v1/rolebindings" },
] as const;

export type KubeListResource = (typeof KUBE_LISTS)[number]["resource"];

/** The one ConfigMap Keelson reads: which IAM identities clusters on CONFIG_MAP authentication map to which groups. */
export const KUBE_AWS_AUTH = "/api/v1/namespaces/kube-system/configmaps/aws-auth";

/** Keelson's ClusterRole and its binding, and a Role in kube-system for aws-auth alone, as YAML for kubectl apply. */
export function kubeRoleYaml(): string {
  const groups = new Map<string, string[]>();
  for (const l of KUBE_LISTS) groups.set(l.group, [...(groups.get(l.group) ?? []), l.resource]);
  const rules = [...groups]
    .map(([group, resources]) => `  - apiGroups: ["${group}"]\n    resources: [${resources.join(", ")}]\n    verbs: [get, list]`)
    .join("\n");
  const subject = `subjects:\n  - kind: Group\n    name: ${KUBE_GROUP}\n    apiGroup: rbac.authorization.k8s.io`;
  return [
    `# Keelson reads these and nothing else: never Secrets, and no ConfigMap but aws-auth.\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: ${KUBE_ROLE}\nrules:\n${rules}`,
    `apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: ${KUBE_ROLE}\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: ${KUBE_ROLE}\n${subject}`,
    `apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata:\n  name: ${KUBE_ROLE}-aws-auth\n  namespace: kube-system\nrules:\n  - apiGroups: [""]\n    resources: [configmaps]\n    resourceNames: [aws-auth]\n    verbs: [get]`,
    `apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: ${KUBE_ROLE}-aws-auth\n  namespace: kube-system\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: Role\n  name: ${KUBE_ROLE}-aws-auth\n${subject}`,
  ].join("\n---\n");
}

/**
 * The commands that let Keelson into a cluster: an access entry for the identity it signs in as, in Keelson's group,
 * then Keelson's role. Placeholders stand for what isn't known yet. A cluster on CONFIG_MAP authentication takes an
 * aws-auth mapping instead, whose ARN can't carry a role's path.
 */
export function eksAccessCommands(o: { principalArn?: string | null; cluster?: string | null; region?: string | null } = {}): {
  accessEntry: string;
  apply: string;
  configMap: string;
} {
  const cluster = o.cluster || "<cluster>";
  const region = o.region || "<region>";
  const arn = o.principalArn || "<the ARN of the user or role Keelson scans the account as>";
  const noPath = o.principalArn ? o.principalArn.replace(/^(arn:aws:iam::\d{12}:role\/).*\/([^/]+)$/, "$1$2") : arn;
  return {
    accessEntry: `aws eks create-access-entry --cluster-name ${cluster} --region ${region} \\\n  --principal-arn ${arn} \\\n  --kubernetes-groups ${KUBE_GROUP}`,
    apply: `aws eks update-kubeconfig --name ${cluster} --region ${region}\nkubectl apply -f keelson-reader.yaml`,
    configMap: `eksctl create iamidentitymapping --cluster ${cluster} --region ${region} \\\n  --arn ${noPath} \\\n  --username keelson --group ${KUBE_GROUP}`,
  };
}
