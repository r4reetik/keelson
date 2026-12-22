// GitHub as a provider: organizations scanned through a GitHub App the user
// registers with read permissions only. Keelson asks for a read-only installation
// token on each scan; every other request is GET.

import { GithubClient } from "./client.ts";
import { collectGithub } from "./inventory.ts";
import { evaluateGithub } from "./engine.ts";
import { GITHUB_CHECKS } from "./catalog.ts";
import { listGithubAccounts, orgIdOf, probeGithub, verifyGithubApp } from "./permissions.ts";
import { addressHolders, runnerNames } from "./runners.ts";
import { githubLinks, repoRows } from "./views.ts";
import { githubAppTemplate } from "../../shared/github.ts";
import { PROVIDER_INFO } from "../../shared/providers.ts";
import type { Provider } from "../types.ts";
import { saveDependencyViews } from "../../core/sbom/index.ts";
import type { AccountCache } from "../../store/repo.ts";

/**
 * GitHub scans read container images until 0.27.3, and what they kept of each stays in the account's cache with nothing
 * to prune it: an organization's can be many megabytes. A cache without any costs one lookup per prefix.
 */
const IMAGE_CACHE = ["img:", "imgsbom:", "imgprov:", "ghcrman:", "imgindex"];
function forgetImages(cache: AccountCache): void {
  for (const prefix of IMAGE_CACHE) for (const key of cache.keys(prefix)) cache.delete(key);
}

export const github: Provider = {
  info: PROVIDER_INFO.github,
  checks: GITHUB_CHECKS.map((c) => ({ ...c, provider: "github" as const })),
  tokenHelp: () => ({ url: "https://github.com/settings/apps", templateUrl: githubAppTemplate(null) }),
  verify: (token) => verifyGithubApp(token),
  listAccounts: listGithubAccounts,
  probe: probeGithub,
  async scan({ token, account, engine, cache, toolDir, onProgress }) {
    const client = new GithubClient(token);
    try {
      onProgress({ phase: "Connecting to the organization" });
      await client.connect(orgIdOf(account.id));
      const inv = await collectGithub(client, account.id, onProgress, { cache, toolDir });
      forgetImages(cache);
      onProgress({ phase: "Evaluating checks" });
      const evaluation = evaluateGithub(inv, engine);
      const failures = evaluation.findings.filter((f) => !f.pass);
      saveDependencyViews(inv.dependencies, inv.unreadable, cache);
      return {
        accountName: inv.accountName,
        evaluation,
        snapshot: {
          repos: repoRows(inv, failures),
          links: githubLinks(inv),
          addressHolders: addressHolders(inv),
          runners: runnerNames(inv),
        },
        coverage: [...client.coverage.values()].map((c) =>
          c.ok ? c : { ...c, skippedChecks: GITHUB_CHECKS.filter((ch) => ch.requires?.includes(c.key)).map((ch) => ch.id) },
        ),
        calls: client.calls,
      };
    } catch (e) {
      throw Object.assign(e as Error, { calls: client.calls });
    }
  },
  ownedDomains: () => [],
};
