// AWS as a provider: scanned with signed GET requests, and POST only for the read
// actions client.ts names. Keelson signs in with an access key, this machine's
// role, a certificate (IAM Roles Anywhere) or an OIDC token (./credentials.ts),
// and may assume a role in each account it scans, with the entity's external ID.
// Give the key's user or the role AWS's managed SecurityAudit policy, and the three
// ECR read actions for pulling images when Trivy should scan them (./images.ts).
// What runs inside instances comes from Inspector and Systems Manager (./hosts.ts),
// whose reads SecurityAudit already grants; who last changed what fails, from
// CloudTrail's event history (./changes.ts).

import { collectAws } from "./inventory.ts";
import { withOrgLimits } from "./limits.ts";
import { scanAwsImages } from "./images.ts";
import { scanAwsHosts } from "./hosts.ts";
import { addressHolders, machines } from "./holders.ts";
import { readChanges } from "./changes.ts";
import { evaluateAws } from "./engine.ts";
import { AWS_CHECKS } from "./catalog.ts";
import { awsMachineIdentity, awsTrust, clientFor, lenientRole, listAwsAccounts, probeAws, verifyAws } from "./permissions.ts";
import { bindAwsCredential, parseAwsCredential, requiresExternalId } from "./credentials.ts";
import { addressHistory, awsLinks, hostedDomains, ownAddresses, regionRows, resourceView } from "./views.ts";
import { PROVIDER_INFO } from "../../shared/providers.ts";
import type { Provider, ScanInput } from "../types.ts";
import { createHash } from "node:crypto";

export const aws: Provider = {
  info: PROVIDER_INFO.aws,
  checks: AWS_CHECKS.map((c) => ({ ...c, provider: "aws" as const })),
  tokenHelp: () => ({ url: "https://console.aws.amazon.com/iam/home#/users/create", templateUrl: null }),
  verify: verifyAws,
  listAccounts: listAwsAccounts,
  probe: probeAws,
  async scan({ token, account, engine, previous, cache, toolDir, onProgress }) {
    const client = clientFor(token, account.id);
    try {
      onProgress({ phase: `Signing in (${client.signedInWith})` });
      await client.ready();
      await refusesOtherEntities(token, account.id, cache);
      // Applied here too, so the resource rows say what the checks say about who is an administrator.
      const inv = withOrgLimits(await collectAws(client, onProgress, cache), engine.related ?? {});
      if (inv.accountId !== account.id)
        throw new Error(`This ${client.signedInWith} reaches AWS account ${inv.accountId}, not ${account.id}. Replace the credential on the Accounts page.`);
      // Addresses the account held at its last complete scan and doesn't now were released: DNS that still points at them is dangling.
      // Scans from before this history existed only stored the addresses they shared, which is the same list.
      const before = previous?.addressHistory ?? (previous?.links?.awsAddresses ? { held: previous.links.awsAddresses, released: [] } : null);
      const history = addressHistory(before, inv.skippedRegions.length ? null : ownAddresses(inv), inv.now);
      inv.released = history.released;
      await scanAwsImages(client, inv, { cache, toolDir, related: engine.related ?? {}, onProgress, previous: previous?.images });
      await scanAwsHosts(client, inv, { cache, toolDir, onProgress });
      onProgress({ phase: "Evaluating checks" });
      const evaluation = evaluateAws(inv, engine);
      const failures = evaluation.findings.filter((f) => !f.pass);
      // Who last changed what fails, from CloudTrail's event history: never part of a check.
      const changes = await readChanges(client, inv, failures, { cache, onProgress });
      return {
        accountName: inv.accountName,
        evaluation,
        snapshot: {
          regions: regionRows(inv, failures),
          resources: resourceView(inv, failures),
          links: awsLinks(inv),
          ownedDomains: hostedDomains(inv),
          addressHistory: history,
          addressHolders: addressHolders(inv),
          machines: machines(inv),
          images: inv.images?.snapshot,
          securityCenter: evaluation.securityCenter,
          changes,
        },
        coverage: [...client.coverage.values()].map((c) =>
          c.ok ? c : { ...c, skippedChecks: AWS_CHECKS.filter((ch) => ch.requires?.includes(c.key)).map((ch) => ch.id) },
        ),
        calls: client.calls,
        backlog: inv.images?.later ?? null,
      };
    } catch (e) {
      throw Object.assign(e as Error, { calls: client.calls });
    }
  },
  ownedDomains: (snap) => snap.ownedDomains ?? [],
  bind: bindAwsCredential,
  trust: awsTrust,
  unbound: lenientRole,
  machine: awsMachineIdentity,
};

/**
 * Once per role and external ID, the first scan checks the role refuses Keelson with another external ID: one that
 * doesn't would let another entity on this Keelson in. The answer is kept, so later scans don't ask again (each wrong
 * try is a failed AssumeRole in the account's CloudTrail).
 */
async function refusesOtherEntities(token: string, accountId: string, cache: ScanInput["cache"]): Promise<void> {
  const c = parseAwsCredential(token);
  if (typeof c === "string" || !c.assume) return;
  const key = `extid:${createHash("sha256").update(`${c.assume.roleName}\0${c.assume.externalId}`).digest("hex").slice(0, 16)}`;
  if (cache.get<boolean>(key)) return;
  const ok = await requiresExternalId(c, accountId);
  if (ok === false)
    throw new Error(
      `The role ${c.assume.roleName} in ${accountId} lets Keelson in without this entity's external ID, so another entity on this Keelson could use it. Add the sts:ExternalId condition to its trust policy.`,
    );
  if (ok) cache.put(key, true);
}
