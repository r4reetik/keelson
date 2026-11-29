// Google Workspace as a provider: one account per organization, read as one of its
// super administrators through domain-wide delegation, with read-only scopes only
// (src/shared/googleworkspace.ts), and GET requests only.

import { collectWorkspace } from "./inventory.ts";
import { evaluateWorkspace } from "./engine.ts";
import { WORKSPACE_CHECKS } from "./catalog.ts";
import { WorkspaceClient } from "./client.ts";
import { listWorkspaceAccounts, probeWorkspace, verifyWorkspace } from "./permissions.ts";
import { ownedDomains, resourceView, workspaceLinks } from "./views.ts";
import { PROVIDER_INFO } from "../../shared/providers.ts";
import type { Provider } from "../types.ts";

export const googleworkspace: Provider = {
  info: PROVIDER_INFO.googleworkspace,
  checks: WORKSPACE_CHECKS.map((c) => ({ ...c, provider: "googleworkspace" as const })),
  tokenHelp: () => ({ url: "https://admin.google.com/ac/owl/domainwidedelegation", templateUrl: null }),
  verify: (token) => verifyWorkspace(token),
  listAccounts: listWorkspaceAccounts,
  probe: probeWorkspace,
  async scan({ token, account, engine, onProgress }) {
    const client = new WorkspaceClient(token);
    try {
      const inv = await collectWorkspace(client, onProgress);
      if (inv.accountId !== account.id)
        throw new Error(
          `This administrator belongs to Google Workspace organization ${inv.customerId}, not ${account.id.replace(/^gws_/, "")}. Replace the credential on the Accounts page.`,
        );
      onProgress({ phase: "Evaluating checks" });
      const evaluation = evaluateWorkspace(inv, engine);
      const failures = evaluation.findings.filter((f) => !f.pass);
      return {
        accountName: inv.name,
        evaluation,
        snapshot: { resources: resourceView(inv, failures), links: workspaceLinks(inv), ownedDomains: ownedDomains(inv) },
        coverage: [...client.coverage.values()].map((c) =>
          c.ok ? c : { ...c, skippedChecks: WORKSPACE_CHECKS.filter((ch) => ch.requires?.includes(c.key)).map((ch) => ch.id) },
        ),
        calls: client.calls + client.tokens.requests,
      };
    } catch (e) {
      throw Object.assign(e as Error, { calls: client.calls });
    }
  },
  ownedDomains: (snap) => snap.ownedDomains ?? [],
};
