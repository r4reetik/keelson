// What a credential is and reaches, for the Add accounts flow: who it signs in as,
// the accounts it can scan (its own, the ones typed in, or an organization's), what
// it can read in each, and the trust policy a role needs to let it in. An access key
// belongs to one account; a role assumed in each account reaches as many as trust it.

import { AwsClient, type AwsError } from "./client.ts";
import { AWS_SOURCES, AWS_SOURCE_KEYS, HOME_REGION } from "./sources.ts";
import { AWS_CHECKS } from "./catalog.ts";
import {
  credentialsFor,
  machineSource,
  organizationAccounts,
  parseAwsCredential,
  requiresExternalId,
  signInCredentials,
  trusteeOf,
  type AwsCredentialConfig,
} from "./credentials.ts";
import { find, text } from "../../core/xml.ts";
import { awsRoleArn, awsRoleTemplate, awsTrustPolicy, AWS_ROLE_NAME } from "../../shared/aws.ts";
import type { MachineIdentity, PermissionProbe, TokenInfo, TrustSetup } from "../../shared/api.ts";

/** The config a credential holds, or the reason it can't be used. */
function configOf(token: string): AwsCredentialConfig {
  const c = parseAwsCredential(token);
  if (typeof c === "string") throw new Error(c);
  return c;
}

/** A client for the credential in `accountId`: its own identity, or the role it assumes there. */
export function clientFor(token: string, accountId = ""): AwsClient {
  return new AwsClient(credentialsFor(configOf(token), accountId || null), accountId);
}

async function identityOf(client: AwsClient): Promise<{ account: string; root: boolean }> {
  const doc = await client.query("sts", HOME_REGION, "GetCallerIdentity");
  return { account: text(find(doc, "Account")) ?? "", root: /:root$/.test(text(find(doc, "Arn")) ?? "") };
}

/** Roles checked for the external ID while choosing accounts; every account's is checked once more before it is added. */
const CHECK_FIRST = 10;

export async function verifyAws(token: string, accountIds: string[]): Promise<TokenInfo> {
  const c = parseAwsCredential(token);
  if (typeof c === "string") return { valid: false, kind: null, message: c };
  let root = false;
  try {
    ({ root } = await identityOf(new AwsClient(signInCredentials(c.signIn))));
  } catch (e) {
    const err = e as AwsError;
    return {
      valid: false,
      kind: null,
      message:
        c.signIn.method === "key" && err.denied
          ? "AWS didn't accept this access key. Check that it is active and that the secret was copied completely."
          : err.message,
    };
  }
  if (c.assume) {
    // A role that lets Keelson in with any external ID would let another entity on this Keelson reach the account.
    for (const id of accountIds.slice(0, CHECK_FIRST)) {
      if ((await requiresExternalId(c, id)) === false)
        return {
          valid: false,
          kind: null,
          message: `${awsRoleArn(id, c.assume.roleName)} lets Keelson in without this entity's external ID, so another entity on this Keelson could use it. Add the sts:ExternalId condition to its trust policy, as the template does.`,
        };
    }
  }
  // "account": the key is the root user's, which checks report on their own.
  return { valid: true, kind: c.signIn.method === "key" ? (root ? "account" : "user") : "role", status: "active", expiresOn: null };
}

/**
 * Before accounts are added: every role refuses Keelson without the entity's external ID. Returns the first account
 * whose role doesn't, or null.
 */
export async function lenientRole(token: string, accountIds: string[]): Promise<string | null> {
  const c = configOf(token);
  if (!c.assume) return null;
  for (const id of accountIds) if ((await requiresExternalId(c, id)) === false) return id;
  return null;
}

/** The accounts the credential can scan, named by their alias or their organization's name for them. */
export async function listAwsAccounts(token: string): Promise<{ id: string; name: string }[]> {
  const c = configOf(token);
  const own = new AwsClient(signInCredentials(c.signIn));
  if (!c.assume || (!c.assume.accounts.length && !c.assume.organization)) {
    const { account } = await identityOf(own);
    if (!account) return [];
    const client = c.assume ? new AwsClient(credentialsFor(c, account), account) : own;
    const alias = await client
      .query("iam", HOME_REGION, "ListAccountAliases")
      .then((d) => text(find(d, "AccountAliases"), "member"))
      .catch(() => null);
    return [{ id: account, name: alias ?? account }];
  }
  const fromOrg = await organizationAccounts(c);
  const named = new Map(fromOrg.map((a) => [a.id, a.name]));
  // Typed accounts are named by their first scan (the account's alias); the organization names its own.
  for (const id of c.assume.accounts) if (!named.has(id)) named.set(id, id);
  return [...named].map(([id, name]) => ({ id, name }));
}

/** One request per source with a probe, and the checks each source powers. A role that can't be assumed is said once. */
export async function probeAws(token: string, accountId: string): Promise<PermissionProbe[]> {
  const c = configOf(token);
  const client = new AwsClient(credentialsFor(c, accountId), accountId);
  if (c.assume) {
    try {
      await client.ready();
    } catch (e) {
      return [
        {
          source: `The role ${c.assume.roleName}`,
          permission: "a trust policy that lets Keelson assume it with this entity's external ID",
          powers: "Every check in this account",
          ok: false,
          status: (e as AwsError).status,
          message: (e as Error).message,
        },
      ];
    }
  }
  return Promise.all(
    AWS_SOURCE_KEYS.filter((k) => AWS_SOURCES[k].probe).map(async (k): Promise<PermissionProbe> => {
      const s = AWS_SOURCES[k];
      const titles = [...new Set(AWS_CHECKS.filter((c) => c.requires?.includes(k)).map((c) => c.title))];
      const base = {
        source: s.label,
        permission: s.permission,
        powers: titles.length ? `${titles.length} check${titles.length === 1 ? "" : "s"}, e.g. ${titles.slice(0, 2).join("; ")}` : "Inventory",
      };
      try {
        await s.probe!(client);
        return { ...base, ok: true };
      } catch (e) {
        const err = e as AwsError;
        return { ...base, ok: false, status: err.status, message: err.message };
      }
    }),
  );
}

/** What a role in each account must trust for this credential and entity: its policy and a CloudFormation template. */
export async function awsTrust(token: string, externalId: string): Promise<TrustSetup | null> {
  const c = parseAwsCredential(token);
  if (typeof c === "string") return null;
  const t = await trusteeOf(c);
  const roleName = c.assume?.roleName ?? AWS_ROLE_NAME;
  // The trust policy names the user or role, not the session AWS sees: show what it names.
  const identity = t.arn ?? (t.roleName ? `the role ${t.roleName} in ${t.account}` : t.identity);
  return { identity, externalId, roleName, policy: awsTrustPolicy(t, externalId), template: awsRoleTemplate(t, externalId, roleName) };
}

/** The identity of the machine Keelson runs on, when it has one. */
export async function awsMachineIdentity(): Promise<MachineIdentity> {
  const source = machineSource();
  if (source.label === "none")
    return { found: false, label: null, identity: null, message: "AWS_EC2_METADATA_DISABLED is set, and no other AWS role is given to Keelson." };
  try {
    const t = await trusteeOf({ signIn: { method: "machine" }, assume: null });
    return { found: true, label: source.label, identity: t.identity, message: null };
  } catch (e) {
    return { found: false, label: source.label, identity: null, message: (e as Error).message };
  }
}
