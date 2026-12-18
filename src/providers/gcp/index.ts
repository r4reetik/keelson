// Google Cloud as a provider: one account per project, read with a service account
// that has Keelson's custom role (src/shared/gcp.ts), through GET requests and the
// read methods Google only offers as POST, and nothing else.

import { collectGcp } from "./inventory.ts";
import { scanGcpImages } from "./images.ts";
import { addressHolders, machines } from "./holders.ts";
import { evaluateGcp } from "./engine.ts";
import { GCP_CHECKS } from "./catalog.ts";
import { GcpClient } from "./client.ts";
import { listGcpProjects, probeGcp, verifyGcp } from "./permissions.ts";
import { gcpAddressHistory, gcpLinks, hostedDomains, resourceView } from "./views.ts";
import { PROVIDER_INFO } from "../../shared/providers.ts";
import type { Provider } from "../types.ts";

export const gcp: Provider = {
  info: PROVIDER_INFO.gcp,
  checks: GCP_CHECKS.map((c) => ({ ...c, provider: "gcp" as const })),
  tokenHelp: () => ({ url: "https://console.cloud.google.com/iam-admin/serviceaccounts", templateUrl: null }),
  verify: (token) => verifyGcp(token),
  listAccounts: listGcpProjects,
  probe: probeGcp,
  async scan({ token, account, engine, previous, cache, toolDir, onProgress }) {
    const client = new GcpClient(token, account.id);
    try {
      const inv = await collectGcp(client, onProgress);
      // Addresses the project held at its last complete scan and doesn't now were released: DNS that still points at them is dangling.
      const history = gcpAddressHistory(previous?.addressHistory, inv);
      inv.released = history.released;
      await scanGcpImages(client, inv, { cache, toolDir, related: engine.related ?? {}, onProgress, previous: previous?.images });
      onProgress({ phase: "Evaluating checks" });
      const evaluation = evaluateGcp(inv, engine);
      const failures = evaluation.findings.filter((f) => !f.pass);
      return {
        accountName: inv.projectName === inv.projectId ? inv.projectId : `${inv.projectName} (${inv.projectId})`,
        evaluation,
        snapshot: {
          resources: resourceView(inv, failures),
          links: gcpLinks(inv),
          ownedDomains: hostedDomains(inv),
          addressHistory: history,
          addressHolders: addressHolders(inv),
          machines: machines(inv),
          images: inv.containerImages?.snapshot,
          securityCenter: evaluation.securityCenter,
        },
        coverage: [...client.coverage.values()].map((c) =>
          c.ok ? c : { ...c, skippedChecks: GCP_CHECKS.filter((ch) => ch.requires?.includes(c.key)).map((ch) => ch.id) },
        ),
        calls: client.calls + client.tokens.requests,
        backlog: inv.containerImages?.later ?? null,
      };
    } catch (e) {
      throw Object.assign(e as Error, { calls: client.calls });
    }
  },
  ownedDomains: (snap) => snap.ownedDomains ?? [],
};
