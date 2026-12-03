// Single sign-on: the OpenID Connect providers people sign in through, which of
// a provider's people is which Keelson user, and whether people who aren't admins
// may still use a password. See src/shared/sso.ts for what a provider is.

import type { Store } from "./db.ts";
import { isRole, type Role } from "../shared/roles.ts";
import {
  isPasswordSignIn,
  isSsoAccess,
  isSsoKind,
  SSO_KIND_INFO,
  type PasswordSignIn,
  type SsoAccess,
  type SsoKind,
  type SsoRule,
  type UserIdentity,
} from "../shared/sso.ts";

export interface SsoProvider {
  id: number;
  name: string;
  kind: SsoKind;
  issuer: string;
  clientId: string;
  /** The client secret's ID in the vault, when it has one. */
  secretId: string | null;
  enabled: boolean;
  scopes: string;
  domains: string[];
  access: SsoAccess;
  role: Role;
  entities: number[] | null;
  groupsClaim: string;
  rules: SsoRule[];
  updatedAt: string;
}

export type NewSsoProvider = Omit<SsoProvider, "id" | "updatedAt">;

interface ProviderRecord {
  id: number;
  name: string;
  kind: string;
  issuer: string;
  client_id: string;
  secret_id: string | null;
  enabled: number;
  config: string;
  updated_at: string;
}

const ids = (v: unknown): number[] | null => (Array.isArray(v) ? v.map(Number).filter(Number.isInteger) : null);

function toProvider(r: ProviderRecord): SsoProvider {
  let c: Record<string, unknown> = {};
  try {
    c = JSON.parse(r.config) ?? {};
  } catch {
    /* an unreadable configuration lets nobody in: `invited` with no rules */
  }
  const kind = isSsoKind(r.kind) ? r.kind : "oidc";
  return {
    id: r.id,
    name: r.name,
    kind,
    issuer: r.issuer,
    clientId: r.client_id,
    secretId: r.secret_id,
    enabled: !!r.enabled,
    scopes: typeof c.scopes === "string" && c.scopes ? c.scopes : SSO_KIND_INFO[kind].scopes,
    domains: Array.isArray(c.domains) ? c.domains.map(String) : [],
    // An access this version doesn't know (written by a newer one) lets in only the people an admin added.
    access: isSsoAccess(c.access) ? c.access : "invited",
    role: isRole(c.role) ? c.role : "viewer",
    entities: ids(c.entities),
    groupsClaim: typeof c.groupsClaim === "string" && c.groupsClaim ? c.groupsClaim : "groups",
    rules: Array.isArray(c.rules)
      ? (c.rules as Record<string, unknown>[])
          .filter((x) => x && typeof x.group === "string" && isRole(x.role))
          .map((x) => ({ group: String(x.group), role: x.role as Role, entities: ids(x.entities) }))
      : [],
    updatedAt: r.updated_at,
  };
}

const config = (p: NewSsoProvider) =>
  JSON.stringify({
    scopes: p.scopes,
    domains: p.domains,
    access: p.access,
    role: p.role,
    entities: p.entities,
    groupsClaim: p.groupsClaim,
    rules: p.rules,
  });

const POLICY_KEY = "passwordSignIn";

export class SsoRepo {
  readonly #s: Store;
  constructor(store: Store) {
    this.#s = store;
  }

  list(): SsoProvider[] {
    return this.#s.all<ProviderRecord>("SELECT * FROM sso_providers ORDER BY name COLLATE NOCASE").map(toProvider);
  }

  /** The providers shown on the sign-in page. */
  enabled(): SsoProvider[] {
    return this.list().filter((p) => p.enabled);
  }

  get(id: number): SsoProvider | null {
    const r = this.#s.get<ProviderRecord>("SELECT * FROM sso_providers WHERE id = ?", id);
    return r ? toProvider(r) : null;
  }

  /** The provider with this name, whatever its capitals. */
  byName(name: string): SsoProvider | null {
    const r = this.#s.get<ProviderRecord>("SELECT * FROM sso_providers WHERE name = ? COLLATE NOCASE", name);
    return r ? toProvider(r) : null;
  }

  create(p: NewSsoProvider): SsoProvider {
    const now = new Date().toISOString();
    const { lastInsertRowid } = this.#s.run(
      "INSERT INTO sso_providers (name, kind, issuer, client_id, secret_id, enabled, config, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
      p.name,
      p.kind,
      p.issuer,
      p.clientId,
      p.secretId,
      p.enabled ? 1 : 0,
      config(p),
      now,
      now,
    );
    return this.get(Number(lastInsertRowid))!;
  }

  update(id: number, p: NewSsoProvider): SsoProvider {
    this.#s.run(
      "UPDATE sso_providers SET name = ?, kind = ?, issuer = ?, client_id = ?, secret_id = ?, enabled = ?, config = ?, updated_at = ? WHERE id = ?",
      p.name,
      p.kind,
      p.issuer,
      p.clientId,
      p.secretId,
      p.enabled ? 1 : 0,
      config(p),
      new Date().toISOString(),
      id,
    );
    return this.get(id)!;
  }

  /** Removes a provider and every identity linked through it. */
  remove(id: number): void {
    this.#s.run("DELETE FROM sso_providers WHERE id = ?", id);
  }

  /** The client secrets' IDs, which the vault keeps. */
  secretIds(): string[] {
    return this.#s.all<{ secret_id: string }>("SELECT secret_id FROM sso_providers WHERE secret_id IS NOT NULL").map((r) => r.secret_id);
  }

  /** Whether people who aren't admins may sign in with a password while a provider is on the sign-in page. */
  passwords(): PasswordSignIn {
    const r = this.#s.get<{ value: string }>("SELECT value FROM settings WHERE key = ?", POLICY_KEY);
    const v = r ? (JSON.parse(r.value) as unknown) : null;
    return isPasswordSignIn(v) ? v : "everyone";
  }

  setPasswords(v: PasswordSignIn): void {
    this.#s.run("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", POLICY_KEY, JSON.stringify(v));
  }

  // ---- identities

  /** The user a provider's subject is linked to. */
  userFor(providerId: number, subject: string): number | null {
    return this.#s.get<{ user_id: number }>("SELECT user_id FROM user_identities WHERE provider_id = ? AND subject = ?", providerId, subject)?.user_id ?? null;
  }

  /** Whether a user is already linked to someone at this provider (another subject than the one signing in). */
  linked(userId: number, providerId: number): boolean {
    return !!this.#s.get("SELECT 1 AS x FROM user_identities WHERE user_id = ? AND provider_id = ?", userId, providerId);
  }

  link(providerId: number, subject: string, userId: number, email: string | null): void {
    const now = new Date().toISOString();
    this.#s.run(
      "INSERT INTO user_identities (provider_id, subject, user_id, email, created_at, last_used_at) VALUES (?, ?, ?, ?, ?, ?)",
      providerId,
      subject,
      userId,
      email,
      now,
      now,
    );
  }

  /** Records a sign-in through an identity, with the email it came with this time. */
  used(providerId: number, subject: string, email: string | null): void {
    this.#s.run(
      "UPDATE user_identities SET email = ?, last_used_at = ? WHERE provider_id = ? AND subject = ?",
      email,
      new Date().toISOString(),
      providerId,
      subject,
    );
  }

  /** Forgets a user's identity at a provider: their next sign-in there is matched by email again. */
  unlink(userId: number, providerId: number): boolean {
    return this.#s.run("DELETE FROM user_identities WHERE user_id = ? AND provider_id = ?", userId, providerId).changes > 0;
  }

  /** Forgets everyone's identity at a provider, when its issuer changes. */
  unlinkAll(providerId: number): void {
    this.#s.run("DELETE FROM user_identities WHERE provider_id = ?", providerId);
  }

  /** Each user's identities, by user ID. */
  identities(): Map<number, UserIdentity[]> {
    const rows = this.#s.all<{ user_id: number; provider_id: number; name: string; email: string | null; last_used_at: string | null }>(
      "SELECT i.user_id, i.provider_id, p.name, i.email, i.last_used_at FROM user_identities i JOIN sso_providers p ON p.id = i.provider_id ORDER BY p.name COLLATE NOCASE",
    );
    const out = new Map<number, UserIdentity[]>();
    for (const r of rows)
      out.set(r.user_id, [...(out.get(r.user_id) ?? []), { providerId: r.provider_id, provider: r.name, email: r.email, lastUsedAt: r.last_used_at }]);
    return out;
  }

  /** How many users have signed in through each provider. */
  people(): Map<number, number> {
    return new Map(
      this.#s
        .all<{ provider_id: number; n: number }>("SELECT provider_id, COUNT(*) AS n FROM user_identities GROUP BY provider_id")
        .map((r) => [r.provider_id, r.n]),
    );
  }

  /**
   * The provider whose groups decide a user's role: one with `groups` access they are linked through. Null when their
   * role is set on the Users page.
   */
  managedBy(userId: number): SsoProvider | null {
    const linked = this.#s
      .all<ProviderRecord>("SELECT p.* FROM sso_providers p JOIN user_identities i ON i.provider_id = p.id WHERE i.user_id = ? ORDER BY p.id", userId)
      .map(toProvider);
    return linked.find((p) => p.access === "groups") ?? null;
  }
}
