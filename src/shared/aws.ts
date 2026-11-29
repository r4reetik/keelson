// What a role in an AWS account must say to let Keelson in, shared by the server
// (which caps every session it assumes to the same reads) and the Add accounts
// flow (which shows the trust policy and a CloudFormation template ready to deploy,
// as a stack in one account or a StackSet across an organization).
//
// Keelson assumes the role with the entity's external ID (sts:ExternalId), which
// it makes itself and never takes from the person adding accounts, so a role set up
// for one entity can't be reached from another entity on the same Keelson. Each
// session is also limited to SecurityAudit and the three ECR pull actions, whatever
// else the role was given.

/** The role name suggested everywhere. */
export const AWS_ROLE_NAME = "KeelsonAudit";

/** AWS's managed policy that reads configuration, and nothing stored in buckets or databases. */
export const AWS_READ_POLICY_ARN = "arn:aws:iam::aws:policy/SecurityAudit";

/** The reads beyond SecurityAudit that let Trivy pull an ECR image to scan it (see AGENTS.md, Container images). */
export const AWS_IMAGE_ACTIONS = ["ecr:GetAuthorizationToken", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"] as const;

/** The inline session policy sent with every AssumeRole, beside SecurityAudit: together they are all a session can do. */
export const awsSessionPolicy = (): string =>
  JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: [...AWS_IMAGE_ACTIONS], Resource: "*" }] });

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
 * A CloudFormation template that creates the role: trusted by Keelson with the external ID, given SecurityAudit and the
 * three ECR pull actions, sessions of at most an hour. The same template works as a stack in one account and as a
 * StackSet across an organization.
 */
export function awsRoleTemplate(t: AwsTrustee, externalId: string, roleName = AWS_ROLE_NAME): string {
  const s = awsTrustStatement(t, externalId);
  const like = (s.Condition.ArnLike?.["aws:PrincipalArn"] as string[] | undefined) ?? [];
  return [
    `AWSTemplateFormatVersion: "2010-09-09"`,
    `Description: Read-only role Keelson assumes to scan this account (SecurityAudit and ECR image pulls).`,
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
