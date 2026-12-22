// What every provider gives the rest of Keelson. The scanner, the account routes
// and the Add accounts flow only talk to providers through this interface, so adding a
// provider (Microsoft Azure, Microsoft 365, Okta…) means implementing it once and
// listing it in ./index.ts. See "Adding a provider" in CONTRIBUTING.md.

import type { Evaluation } from "../core/engine.ts";
import type { EngineOptions, ProgressEvent } from "../core/types.ts";
import type { ImageBacklog } from "../core/images.ts";
import type { CheckMeta } from "../core/checks/define.ts";
import type { Coverage, LinkKey, MachineIdentity, PermissionProbe, ScanSnapshot, TokenInfo, TrustSetup } from "../shared/api.ts";
import type { ProviderId, ProviderInfo } from "../shared/providers.ts";
import type { Account, AccountCache } from "../store/repo.ts";

export interface CheckDef extends CheckMeta<string> {
  id: string;
  provider: ProviderId;
}

export interface ScanInput {
  /** The credential as the vault stores it: a token, or a provider's several fields joined (see PROVIDER_INFO.fields). */
  token: string;
  account: Account;
  engine: EngineOptions;
  /** Send probes to the account's own hostnames (Settings → Live checks). */
  probeTakeovers: boolean;
  /** What the account's last finished scan stored, for providers that compare a scan with the one before it. */
  previous: ScanSnapshot | null;
  /** What the provider kept for this account in earlier scans (GitHub's SBOMs), to reuse and update. */
  cache: AccountCache;
  /** A folder for scanners' own data that outlives a scan (Grype's vulnerability database); null keeps nothing on disk. */
  toolDir: string | null;
  onProgress: (p: ProgressEvent) => void;
}

export interface ScanOutput {
  /** The account's name at the provider, to keep Keelson's copy current. */
  accountName: string | null;
  evaluation: Evaluation;
  /** Provider-specific parts of the snapshot (zones, projects, links…). */
  snapshot: Omit<ScanSnapshot, "accountName" | "coverage" | "checks">;
  coverage: Coverage[];
  calls: number;
  /** Images the scan's time didn't reach. The scanner reads them in the background, then scans the account again for their findings. */
  backlog?: ImageBacklog | null;
}

export interface Provider {
  info: ProviderInfo;
  checks: CheckDef[];
  /** Where to create the credential, and a pre-filled template when the provider has one, with the permissions it can't carry. */
  tokenHelp(accountId: string | null): { url: string; templateUrl: string | null; addByHand?: string[] };
  verify(token: string, accountIds: string[]): Promise<TokenInfo>;
  /** Accounts (or teams) the credential can read, for the setup picker. */
  listAccounts(token: string): Promise<{ id: string; name: string }[]>;
  probe(token: string, accountId: string): Promise<PermissionProbe[]>;
  scan(input: ScanInput): Promise<ScanOutput>;
  /**
   * For a platform people host themselves (PROVIDER_INFO.selfHosted): the origin a credential's requests go to
   * ("https://git.example.com"), or null when the credential doesn't hold one. The Networks page tests it, and a scan
   * through a network asks it before starting.
   */
  instanceOf?(token: string): string | null;
  /** Domains an account's latest snapshot shows it owns: they count as internal email domains for the entity's other accounts. */
  ownedDomains(snapshot: ScanSnapshot): string[];
  /**
   * For a credential that reaches accounts through a role each of them trusts for one entity (AWS): the credential with
   * that entity's external ID in it. The server calls it with the ID of the entity the accounts go to, so the browser
   * never chooses it. A credential that assumes no role comes back unchanged.
   */
  bind?(token: string, externalId: string): string;
  /** What a role in each account must trust for this credential and entity, shown while adding accounts. */
  trust?(token: string, externalId: string): Promise<TrustSetup | null>;
  /**
   * The first of `accountIds` whose role lets the credential in without the entity's external ID, so another entity
   * could use it; null when every role refuses. Asked before accounts are added.
   */
  unbound?(token: string, accountIds: string[]): Promise<string | null>;
  /** The identity of the machine Keelson runs on, for a way to sign in that uses it (PROVIDER_INFO methods with `machine`). */
  machine?(): Promise<MachineIdentity>;
  /**
   * Lists from the entity's other accounts that this provider starts from (Sonar). When it is added, the entity's
   * accounts whose latest scan predates one of them are scanned again first.
   */
  reads?: LinkKey[];
}
