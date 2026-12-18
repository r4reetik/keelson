// The store's domain operations, one repository per concern:
//   repo.settings   instance settings and check overrides
//   repo.entities   companies or teams that own accounts
//   repo.accounts   Cloudflare accounts
//   repo.scans      scan lifecycle, trends and retention
//   repo.findings   findings with triage, and each finding's timeline
//   repo.users      the people who sign in, and their roles
//   repo.cache      what providers keep between scans (GitHub's SBOMs)
//   repo.networks   the networks requests can leave through, and which one each platform uses
//   repo.addresses  known addresses: ranges people name with tags, for labelling who rules let in
//   repo.sso        single sign-on providers, and which of their people is which user
//   repo.saved      saved SQL queries and dashboards
//
// The repositories whose rows the SQL data layer reads say what they changed on
// repo.changes once the write commits (src/store/changes.ts).

import type { Store } from "./db.ts";
import { SettingsRepo } from "./settings.ts";
import { AccountRepo, EntityRepo, type Account, type Entity } from "./accounts.ts";
import { ScanRepo } from "./scans.ts";
import { FindingRepo } from "./findings.ts";
import { UserRepo } from "./users.ts";
import { CacheRepo } from "./cache.ts";
import { NetworkRepo } from "./networks.ts";
import { AddressRepo } from "./addresses.ts";
import { SsoRepo } from "./sso.ts";
import { SavedRepo } from "./saved.ts";
import { type Change, Changes } from "./changes.ts";
import { resolveScope, type ResolvedScope } from "../shared/scope.ts";

export type { Account, Entity, EntityNotifications, EntityUpdate } from "./accounts.ts";
export { DEFAULT_NOTIFICATIONS } from "./accounts.ts";
export { DEFAULT_SETTINGS, type Overrides } from "./settings.ts";
export type { StoredFinding, TriagePatch } from "./findings.ts";
export type { DoneScan } from "./scans.ts";
export type { User } from "./users.ts";
export type { AccountCache } from "./cache.ts";
export type { Network, NewNetwork } from "./networks.ts";
export type { NewKnownAddress } from "./addresses.ts";
export type { SsoProvider, NewSsoProvider } from "./sso.ts";
export type { Settings } from "../shared/api.ts";
export { displayName } from "../shared/scope.ts";

/** What the dashboard is looking at: every included account, one entity, or one account. */
export type Scope = ResolvedScope<Account, Entity>;

export class Repo {
  readonly store: Store;
  readonly settings: SettingsRepo;
  readonly entities: EntityRepo;
  readonly accounts: AccountRepo;
  readonly scans: ScanRepo;
  readonly findings: FindingRepo;
  readonly users: UserRepo;
  readonly cache: CacheRepo;
  readonly networks: NetworkRepo;
  readonly addresses: AddressRepo;
  readonly sso: SsoRepo;
  readonly saved: SavedRepo;
  /** What changed in the control store, told after each write commits. */
  readonly changes = new Changes();

  constructor(store: Store) {
    this.store = store;
    // A write's change is told once its transaction commits, and never when it rolls back.
    const emit = (c: Change): void =>
      store.afterCommit(() => {
        // Which addresses are an entity's own comes from its accounts' latest scans.
        if (c.kind === "scan" || c.kind === "accounts") this.addresses.accountsChanged();
        this.changes.emit(c);
      });
    this.settings = new SettingsRepo(store, emit);
    this.entities = new EntityRepo(store, emit);
    this.accounts = new AccountRepo(store, emit);
    this.scans = new ScanRepo(store, emit);
    this.findings = new FindingRepo(store, emit);
    this.users = new UserRepo(store);
    this.cache = new CacheRepo(store);
    this.networks = new NetworkRepo(store);
    this.addresses = new AddressRepo(store, emit);
    this.sso = new SsoRepo(store);
    this.saved = new SavedRepo(store);
  }

  /**
   * The entities and accounts someone limited to `limit` may see (src/store/users.ts), or every one with null.
   * Everything a user reads or changes is looked up here, so another entity's accounts are unknown to them.
   */
  view(limit: number[] | null): { entities: Entity[]; accounts: Account[] } {
    const entities = limit ? this.entities.list().filter((e) => limit.includes(e.id)) : this.entities.list();
    const ids = new Set(entities.map((e) => e.id));
    return { entities, accounts: this.accounts.list().filter((a) => ids.has(a.entityId)) };
  }

  /**
   * "all" (accounts whose entity is included in combined views), "e:<entity id>", "a:<account id>" or a set, among
   * the entities in `limit` (null for every entity); null if unknown there.
   */
  resolveScope(key: string, limit: number[] | null): Scope | null {
    const { accounts, entities } = this.view(limit);
    return resolveScope(accounts, entities, key);
  }
}
