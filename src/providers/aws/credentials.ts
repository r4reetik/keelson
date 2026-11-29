// How Keelson signs in to AWS, and the role it assumes in each account it scans.
//
// Four ways to sign in (PROVIDER_INFO.aws.methods):
// - an access key, stored as "<key ID>:<secret>" as it always was;
// - this machine's role, asked of the platform Keelson runs on: an EKS service
//   account's token (IRSA), ECS's or EKS Pod Identity's credentials endpoint, or
//   EC2's instance metadata (IMDSv2), in the order AWS's own SDKs try them;
// - a certificate, traded for a role's session with IAM Roles Anywhere;
// - an OIDC token another platform gives the machine (a Kubernetes token file,
//   Google Cloud's or Azure's metadata service), traded with STS.
// Every way but the key gives an hour-long session, renewed as it runs out.
//
// Any of them may then assume a role in each account to scan (`roleName`), with the
// entity's external ID, which the server adds (bindCredential) and never takes from
// the person adding accounts. Each such session is limited to SecurityAudit and the
// three ECR pull actions (src/shared/aws.ts), whatever else the role allows.
//
// The STS calls here (AssumeRole, AssumeRoleWithWebIdentity), Roles Anywhere's
// CreateSession and IMDSv2's token PUT create temporary credentials and change
// nothing in any account: they are the exceptions to "the scanner only reads" that
// AGENTS.md names, like GitHub's installation token.

import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { isAbsolute } from "node:path";
import { AwsClient, AwsError, errorOf, parseCredentials } from "./client.ts";
import { Credentials, type AwsSession } from "./session.ts";
import { createSession, readCertificate, type RolesAnywhere } from "./rolesanywhere.ts";
import { HOME_REGION } from "./sources.ts";
import { find, parseXml, text, type XmlNode } from "../../core/xml.ts";
import { pemBlocks } from "../../core/pem.ts";
import { machineRequest, request } from "../../core/net.ts";
import { namedParts } from "../../shared/providers.ts";
import {
  AWS_READ_POLICY_ARN,
  AWS_ROLE_NAME_PATTERN,
  awsAccountList,
  awsRoleArn,
  awsSessionPolicy,
  EXTERNAL_ID_PATTERN,
  type AwsTrustee,
} from "../../shared/aws.ts";

export const BAD_KEY =
  "Enter the access key ID (it starts with AKIA) and its secret access key. Temporary keys (ASIA…) expire within hours and can't be used for daily scans: sign in with a role instead.";

export type SignIn =
  | { method: "key"; accessKeyId: string; secretAccessKey: string }
  | { method: "machine" }
  | ({ method: "rolesAnywhere" } & RolesAnywhere)
  | { method: "oidc"; source: "file" | "google" | "azure"; tokenFile: string | null; audience: string; roleArn: string };

export interface Assume {
  /** The role's name in every account, with its path if it has one. */
  roleName: string;
  /** Accounts typed by hand. */
  accounts: string[];
  /** The management account, or a delegated administrator, whose organization's accounts are offered. */
  organization: string | null;
  /** The entity's external ID, added by the server. Null only before the credential is bound. */
  externalId: string | null;
}

export interface AwsCredentialConfig {
  signIn: SignIn;
  assume: Assume | null;
}

const ROLE_ARN = /^arn:aws:iam::\d{12}:role\/[\w+=,.@/-]{1,512}$/;
const ANYWHERE_ARN = (kind: string) => new RegExp(`^arn:aws:rolesanywhere:[a-z]{2}(-[a-z]+)+-\\d:\\d{12}:${kind}/[0-9a-f-]{36}$`);
const SESSION_NAME = "keelson";
/** What Keelson tries once per role to learn whether it insists on the entity's external ID. */
export const WRONG_EXTERNAL_ID = "keelson-wrong-external-id-check";

/** The credential as the vault stores it, or what is wrong with it, in words for the person who typed it. */
export function parseAwsCredential(token: string): AwsCredentialConfig | string {
  const named = namedParts(token);
  if (!named) {
    const key = parseCredentials(token);
    return key ? { signIn: { method: "key", ...key }, assume: null } : BAD_KEY;
  }
  const p = named.parts;
  let signIn: SignIn;
  switch (named.method) {
    case "key": {
      const key = parseCredentials(`${p.accessKeyId ?? ""}:${p.secretAccessKey ?? ""}`);
      if (!key) return BAD_KEY;
      signIn = { method: "key", ...key };
      break;
    }
    case "machine":
      signIn = { method: "machine" };
      break;
    case "rolesAnywhere": {
      const read = readCertificate(p.certificate ?? "", p.privateKey ?? "");
      if (typeof read === "string") return read;
      if (!ANYWHERE_ARN("trust-anchor").test(p.trustAnchorArn ?? "")) return "Enter the trust anchor's ARN, as IAM Roles Anywhere shows it.";
      if (!ANYWHERE_ARN("profile").test(p.profileArn ?? "")) return "Enter the profile's ARN, as IAM Roles Anywhere shows it.";
      if (!ROLE_ARN.test(p.roleArn ?? "")) return "Enter the ARN of the role the profile lets the certificate assume.";
      signIn = {
        method: "rolesAnywhere",
        certificate: pemBlocks(p.certificate)[0],
        privateKey: pemBlocks(p.privateKey)[0],
        chain: pemBlocks(p.chain ?? ""),
        trustAnchorArn: p.trustAnchorArn,
        profileArn: p.profileArn,
        roleArn: p.roleArn,
      };
      break;
    }
    case "oidc": {
      const source = p.source ?? "file";
      if (source !== "file" && source !== "google" && source !== "azure") return "Choose where the OIDC token comes from.";
      if (source === "file" && !(p.tokenFile && isAbsolute(p.tokenFile))) return "Enter the token file's full path on the machine Keelson runs on.";
      if (!ROLE_ARN.test(p.roleArn ?? "")) return "Enter the ARN of the role the OIDC provider lets this token assume.";
      signIn = { method: "oidc", source, tokenFile: source === "file" ? p.tokenFile : null, audience: p.audience || "sts.amazonaws.com", roleArn: p.roleArn };
      break;
    }
    default:
      return "That isn't a way Keelson signs in to AWS.";
  }
  if (!p.roleName) {
    if (p.accounts || p.organization) return "Name the role to assume in those accounts.";
    return { signIn, assume: null };
  }
  if (!AWS_ROLE_NAME_PATTERN.test(p.roleName)) return `${p.roleName} isn't a role name IAM allows.`;
  const { ids, bad } = awsAccountList(p.accounts ?? "");
  if (bad.length) return `${bad[0]} isn't an AWS account ID, which is 12 digits.`;
  if (p.organization && !/^\d{12}$/.test(p.organization)) return "The organization account is a 12-digit account ID.";
  if (p.externalId != null && !EXTERNAL_ID_PATTERN.test(p.externalId)) return "The external ID isn't one Keelson made.";
  return { signIn, assume: { roleName: p.roleName, accounts: ids, organization: p.organization || null, externalId: p.externalId ?? null } };
}

/**
 * The credential with the entity's external ID in it, when it assumes roles. The server calls this with the ID of the
 * entity the accounts go to, so whatever the browser sent is replaced: nobody can choose another entity's.
 */
export function bindAwsCredential(token: string, externalId: string): string {
  const named = namedParts(token);
  if (!named?.parts.roleName) return token;
  return JSON.stringify({ method: named.method, ...named.parts, externalId });
}

// ---- where the machine's own identity comes from

/**
 * AWS's own variables, set by the platform (ECS's agent, EKS's webhook, the user), read as AWS's SDKs read them. They
 * aren't Keelson settings, so they aren't KEELSON_* variables. Tests and the mock dev server replace `vars`.
 */
export const machineEnv = {
  vars: (): Record<string, string | undefined> => process.env,
  /** How long a metadata service may take: on a machine outside AWS the address doesn't answer at all. */
  timeoutMs: 2_000,
};
/** The region STS is asked in: where Keelson runs, when the platform says so (a VPC endpoint), else us-east-1. */
const stsRegion = () => machineEnv.vars().AWS_REGION || machineEnv.vars().AWS_DEFAULT_REGION || HOME_REGION;
/** A regional STS endpoint: its sessions work in every region, opt-in ones included, unlike the global endpoint's by default. */
const stsHost = (region = stsRegion()) => `sts.${region}.amazonaws.com`;

/** Which identity the machine has, in the order AWS's SDKs look, without asking anything yet. */
export function machineSource(): { label: string; credentials: () => Credentials } {
  const env = machineEnv.vars();
  if (env.AWS_WEB_IDENTITY_TOKEN_FILE && env.AWS_ROLE_ARN) {
    const file = env.AWS_WEB_IDENTITY_TOKEN_FILE;
    const roleArn = env.AWS_ROLE_ARN;
    return {
      label: "EKS service account role (IRSA)",
      credentials: () => new Credentials("EKS service account role", () => webIdentity(roleArn, () => tokenFromFile(file))),
    };
  }
  if (env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI || env.AWS_CONTAINER_CREDENTIALS_FULL_URI) {
    const full = !env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI;
    const host = full ? safeHost(env.AWS_CONTAINER_CREDENTIALS_FULL_URI ?? "") : "169.254.170.2";
    const label = !full ? "ECS task role" : host === "169.254.170.23" || host === "[fd00:ec2::23]" ? "EKS Pod Identity" : "Container credentials";
    return { label, credentials: () => new Credentials(label, () => containerCredentials()) };
  }
  if (String(env.AWS_EC2_METADATA_DISABLED).toLowerCase() === "true")
    return { label: "none", credentials: () => new Credentials("none", async () => Promise.reject(new Error(NO_MACHINE))) };
  return { label: "EC2 instance profile", credentials: () => new Credentials("EC2 instance profile", () => instanceCredentials()) };
}

const NO_MACHINE =
  "Keelson isn't running with an AWS role: no EKS service account token, no ECS or EKS Pod Identity credentials, and no EC2 instance profile answered.";

const safeHost = (url: string) => {
  try {
    return new URL(url).hostname;
  } catch {
    return "";
  }
};

/** ECS's or EKS Pod Identity's agent: a GET on its address, with the token it wants when it wants one. */
async function containerCredentials(): Promise<AwsSession> {
  const env = machineEnv.vars();
  const url = env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI
    ? `http://169.254.170.2${env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI}`
    : (env.AWS_CONTAINER_CREDENTIALS_FULL_URI ?? "");
  const file = env.AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE;
  const auth = file ? (await readFile(file, "utf8")).trim() : env.AWS_CONTAINER_AUTHORIZATION_TOKEN;
  const res = await machineRequest(url, { headers: auth ? { Authorization: auth } : {}, signal: AbortSignal.timeout(machineEnv.timeoutMs * 2) });
  if (!res.ok) throw new Error(`The container credentials endpoint answered ${res.status}. Check the task or pod has a role.`);
  return sessionOf((await res.json()) as Record<string, string>);
}

/** EC2's instance metadata, version 2: a token first (a PUT on the machine's own metadata service), then the role's credentials. */
async function instanceCredentials(): Promise<AwsSession> {
  const base = (machineEnv.vars().AWS_EC2_METADATA_SERVICE_ENDPOINT || "http://169.254.169.254").replace(/\/+$/, "");
  const signal = () => AbortSignal.timeout(machineEnv.timeoutMs);
  let token: string;
  try {
    const t = await machineRequest(`${base}/latest/api/token`, {
      method: "PUT",
      headers: { "X-aws-ec2-metadata-token-ttl-seconds": "21600" },
      signal: signal(),
    });
    if (!t.ok) throw new Error(String(t.status));
    token = await t.text();
  } catch {
    // Outside EC2 nothing answers; in a container on EC2, the hop limit may stop the answer on the way back.
    throw new Error(
      `${NO_MACHINE} On EC2, a container needs the instance's metadata hop limit set to 2 (aws ec2 modify-instance-metadata-options --http-put-response-hop-limit 2).`,
    );
  }
  const headers = { "X-aws-ec2-metadata-token": token };
  const names = await machineRequest(`${base}/latest/meta-data/iam/security-credentials/`, { headers, signal: signal() });
  if (names.status === 404) throw new Error("This EC2 instance has no instance profile. Attach a role to it.");
  const role = (await names.text()).split("\n")[0]?.trim();
  if (!names.ok || !role) throw new Error(`EC2's instance metadata answered ${names.status} for the instance profile.`);
  const res = await machineRequest(`${base}/latest/meta-data/iam/security-credentials/${encodeURIComponent(role)}`, { headers, signal: signal() });
  const j = (await res.json()) as Record<string, string>;
  if (j?.Code && j.Code !== "Success") throw new Error(`EC2's instance metadata couldn't give the role's credentials: ${j.Code}.`);
  return sessionOf(j);
}

/** The shape ECS, EKS Pod Identity and EC2 answer in. */
function sessionOf(j: Record<string, string>): AwsSession {
  if (!j?.AccessKeyId || !j.SecretAccessKey) throw new Error("The metadata service didn't return a role's credentials.");
  return { accessKeyId: j.AccessKeyId, secretAccessKey: j.SecretAccessKey, sessionToken: j.Token, expiration: Date.parse(j.Expiration) || undefined };
}

/** An OIDC token from a file, checked to look like one before anything is sent: a path can name any file. */
async function tokenFromFile(path: string): Promise<string> {
  const t = (await readFile(path, "utf8").catch(() => Promise.reject(new Error(`Keelson can't read ${path}.`)))).trim();
  if (t.length > 20_000 || !/^[\w-]+\.[\w-]+\.[\w-]+$/.test(t)) throw new Error(`${path} doesn't hold an OIDC token.`);
  return t;
}

/** Google Cloud's metadata server signs an ID token for the machine's service account, for the audience asked. */
async function tokenFromGoogle(audience: string): Promise<string> {
  const url = `http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity?audience=${encodeURIComponent(audience)}&format=full`;
  const res = await machineRequest(url, { headers: { "Metadata-Flavor": "Google" }, signal: AbortSignal.timeout(machineEnv.timeoutMs) }).catch(() => null);
  if (!res?.ok) throw new Error("Google Cloud's metadata server didn't give an identity token. Keelson must run on Google Cloud with a service account.");
  return (await res.text()).trim();
}

/** Azure's instance metadata gives a token of the machine's managed identity, for the application asked. */
async function tokenFromAzure(resource: string): Promise<string> {
  const url = `http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=${encodeURIComponent(resource)}`;
  const res = await machineRequest(url, { headers: { Metadata: "true" }, signal: AbortSignal.timeout(machineEnv.timeoutMs) }).catch(() => null);
  if (!res?.ok) throw new Error("Azure's instance metadata didn't give a managed identity token. Keelson must run on Azure with a managed identity.");
  return String(((await res.json()) as { access_token?: string })?.access_token ?? "");
}

const formOf = (params: Record<string, string>) => new URLSearchParams(params).toString();

/** AssumeRoleWithWebIdentity: unsigned, the token in a form body (never in an address, which may be logged). */
async function webIdentity(roleArn: string, token: () => Promise<string>): Promise<AwsSession> {
  const body = formOf({
    Action: "AssumeRoleWithWebIdentity",
    Version: "2011-06-15",
    RoleArn: roleArn,
    RoleSessionName: SESSION_NAME,
    DurationSeconds: "3600",
    WebIdentityToken: await token(),
  });
  const res = await request(`https://${stsHost()}/`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body,
    signal: AbortSignal.timeout(30_000),
  });
  const text = await res.text();
  if (!res.ok) throw errorOf(res, text);
  return stsSession(parseXml(text));
}

/** The Credentials element of an STS answer. */
function stsSession(doc: XmlNode): AwsSession {
  const c = find(doc, "Credentials");
  const key = text(c, "AccessKeyId");
  const secret = text(c, "SecretAccessKey");
  if (!key || !secret) throw new Error("STS didn't return a session.");
  return {
    accessKeyId: key,
    secretAccessKey: secret,
    sessionToken: text(c, "SessionToken") ?? undefined,
    expiration: Date.parse(text(c, "Expiration") ?? "") || undefined,
  };
}

// ---- sessions

/** One session per way of signing in, shared by every account a credential scans, until it runs out. */
const baseSessions = new Map<string, Credentials>();

/** The identity Keelson signs in as, before assuming any role. */
export function signInCredentials(s: SignIn): Credentials {
  const key = createHash("sha256").update(JSON.stringify(s)).digest("hex");
  let c = baseSessions.get(key);
  if (!c) {
    c = makeSignIn(s);
    baseSessions.set(key, c);
  }
  return c;
}

/** Forgets every shared session (tests, and a machine whose identity changed). */
export const forgetSessions = (): void => baseSessions.clear();

function makeSignIn(s: SignIn): Credentials {
  switch (s.method) {
    case "key":
      return Credentials.of({ accessKeyId: s.accessKeyId, secretAccessKey: s.secretAccessKey });
    case "machine":
      return machineSource().credentials();
    case "rolesAnywhere":
      return new Credentials("IAM Roles Anywhere certificate", () => createSession(s));
    case "oidc": {
      const token =
        s.source === "file" ? () => tokenFromFile(s.tokenFile!) : s.source === "google" ? () => tokenFromGoogle(s.audience) : () => tokenFromAzure(s.audience);
      return new Credentials("OIDC token", () => webIdentity(s.roleArn, token));
    }
  }
}

/** AssumeRole with the entity's external ID, the session capped at SecurityAudit and the ECR pull actions. */
function assumeRole(base: Credentials, roleArn: string, externalId: string | null): Promise<AwsSession> {
  const sts = new AwsClient(base);
  const region = stsRegion();
  return sts
    .xml("sts", region, stsHost(region), "/", {
      Action: "AssumeRole",
      Version: "2011-06-15",
      RoleArn: roleArn,
      RoleSessionName: SESSION_NAME,
      // One role assuming another can't have more than an hour; the session is renewed as it runs out.
      DurationSeconds: "3600",
      ...(externalId ? { ExternalId: externalId } : {}),
      "PolicyArns.member.1.arn": AWS_READ_POLICY_ARN,
      Policy: awsSessionPolicy(),
    })
    .then(stsSession)
    .catch((e) => {
      if (e instanceof AwsError && e.denied)
        throw new AwsError(
          e.status,
          e.code,
          `Keelson couldn't assume ${roleArn}: the role doesn't exist, or its trust policy doesn't let Keelson in with this entity's external ID. ${e.message}`,
        );
      throw e;
    });
}

/** The credentials a scan of `accountId` signs with: the sign-in itself, or the role assumed in that account. */
export function credentialsFor(config: AwsCredentialConfig, accountId: string | null): Credentials {
  const base = signInCredentials(config.signIn);
  if (!config.assume || !accountId) return base;
  const roleArn = awsRoleArn(accountId, config.assume.roleName);
  return new Credentials(`${config.assume.roleName} in ${accountId}`, () => assumeRole(base, roleArn, config.assume!.externalId));
}

/**
 * Whether the role in `accountId` refuses Keelson without the entity's external ID. A role that lets it in with a
 * wrong one would let another entity on this Keelson reach the account, so such an account isn't added. Null when the
 * answer says nothing either way (the role isn't there yet, or STS can't be reached).
 */
export async function requiresExternalId(config: AwsCredentialConfig, accountId: string): Promise<boolean | null> {
  if (!config.assume) return true;
  try {
    // An ID no entity has, which also names itself in the account's CloudTrail.
    await assumeRole(signInCredentials(config.signIn), awsRoleArn(accountId, config.assume.roleName), WRONG_EXTERNAL_ID);
    return false;
  } catch (e) {
    return e instanceof AwsError && e.denied ? true : null;
  }
}

/** Who Keelson signs in as, and how a role's trust policy names it. */
export async function trusteeOf(config: AwsCredentialConfig): Promise<AwsTrustee> {
  const client = new AwsClient(signInCredentials(config.signIn));
  const doc = await client.query("sts", HOME_REGION, "GetCallerIdentity");
  const identity = text(find(doc, "Arn")) ?? "";
  const account = text(find(doc, "Account")) ?? "";
  const session = /^arn:aws:sts::\d{12}:assumed-role\/([^/]+)\//.exec(identity);
  if (!session) return { identity, account, arn: identity, roleName: null };
  // A role's session doesn't carry the role's path. The sign-in may name the role; else IAM is asked (SecurityAudit allows iam:GetRole).
  const named = "roleArn" in config.signIn ? config.signIn.roleArn : machineEnv.vars().AWS_ROLE_ARN;
  if (named?.endsWith(`/${session[1]}`)) return { identity, account, arn: named, roleName: session[1] };
  const arn = await client
    .query("iam", HOME_REGION, "GetRole", { RoleName: session[1] })
    .then((d) => text(find(d, "Role"), "Arn"))
    .catch(() => null);
  return { identity, account, arn: arn ?? null, roleName: session[1] };
}

/** The accounts of an organization, read from its management account or a delegated administrator through the role there. */
export async function organizationAccounts(config: AwsCredentialConfig): Promise<{ id: string; name: string }[]> {
  const org = config.assume?.organization;
  if (!org) return [];
  const client = new AwsClient(credentialsFor(config, org), org);
  const out: { id: string; name: string }[] = [];
  let next: string | undefined;
  do {
    const page = await client.rpc("organizations", HOME_REGION, "ListAccounts", { MaxResults: 20, ...(next ? { NextToken: next } : {}) });
    for (const a of page?.Accounts ?? []) {
      // State replaces Status, which AWS stops returning; a suspended or closing account can't be read.
      if ((a.State ?? a.Status) === "ACTIVE" && /^\d{12}$/.test(String(a.Id))) out.push({ id: String(a.Id), name: String(a.Name || a.Id) });
    }
    next = page?.NextToken || undefined;
  } while (next);
  return out;
}
