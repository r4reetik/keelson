// Signing in through a single sign-on provider (src/shared/sso.ts), on top of
// the OpenID Connect client in oidc.ts.
//
// 1. The sign-in page sends the browser to /api/sso/<id>/start, which remembers a
//    state, a nonce and a PKCE verifier in memory for ten minutes, binds the state
//    to this browser with a cookie, and sends it on to the provider.
// 2. The provider sends it back to /api/sso/callback. The state must be one this
//    browser started, used once, and says which provider it was started at: the
//    code goes to that provider, never to one the answer names. An answer that
//    names another issuer (RFC 9207), and an ID token from another, are refused,
//    so one callback serves every provider and can be shown before one is saved.
//    The code is traded for an ID token, which is checked, and the person it names
//    is matched to a user (below).
// 3. A session starts, and the browser goes back to the page it started from.
//
// Who a person is: the provider's subject for them, which never changes, once a
// sign-in has linked it to a user. The first time, the user whose username is the
// email address the provider sends (never one it says is unverified), and only a
// user not already linked to someone else at that provider: an email address can
// be handed to a new person, a subject can't. Someone with no user joins when the
// provider lets anyone in, or when their groups name a role.
//
// What goes wrong is said once on the sign-in page, through a notice kept in
// memory for a few minutes: the address holds only its ID, never the person's
// email address or what the provider said.
// Trying a provider (an admin, from the Users page) runs the same steps and says
// what would happen, without signing anyone in.

import { randomBytes } from "node:crypto";
import type { Context } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import type { Repo } from "../store/repo.ts";
import type { SsoProvider } from "../store/sso.ts";
import type { User } from "../store/users.ts";
import type { TokenVault } from "../config.ts";
import type { Auth } from "./security.ts";
import { authorizationUrl, discover, exchange, issuersOf, OidcError, userInfo, verifyIdToken } from "./oidc.ts";
import { USERNAME } from "./validate.ts";
import { accessFromGroups, emailDomain, SSO_KIND_INFO, type SsoNotice, type SsoTryResult } from "../shared/sso.ts";
import { ROLES, type Role } from "../shared/roles.ts";
import { log } from "../log.ts";

/** One cookie per sign-in under way, named by the start of its state, so two tabs signing in at once don't undo each other. */
const STATE_COOKIE = "keelson_sso_";
const PENDING_MS = 10 * 60_000;
const NOTICE_MS = 5 * 60_000;
const MAX_PENDING = 10_000;
/** Sign-ins one address may have under way, so nobody can push everyone else's out. */
const MAX_PENDING_PER_IP = 10;
const MAX_NOTICES = 1000;
const MAX_GROUPS = 1000;

/** Something the person can be told: what went wrong, in words fit for the sign-in page. */
export class SignInError extends Error {}

interface Pending {
  providerId: number;
  nonce: string;
  verifier: string;
  redirectUri: string;
  returnTo: string;
  /** The admin trying the provider, or null for a real sign-in. */
  tryBy: number | null;
  ip: string;
  exp: number;
}

/** What a provider said about the person who signed in there. */
export interface Person {
  subject: string;
  /** Lowercase, and never one the provider says is unverified. */
  email: string | null;
  emailVerified: boolean | null;
  name: string | null;
  groups: string[] | null;
  /** Google's `hd`: the Workspace domain that manages the account. */
  hostedDomain: string | null;
  claims: string[];
}

/** What a sign-in would do: sign in an existing user or a new one, with what role, or why not. */
export type Plan =
  | { ok: true; existing: User | null; link: boolean; username: string; role: Role; entities: number[] | null; setAccess: boolean }
  | { ok: false; error: string; userId: number | null };

const str = (v: unknown): string | null => (typeof v === "string" && v.trim() ? v.trim() : null);
const isEmail = (v: string | null): v is string => !!v && /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v);

/** A dotted path into the claims (`realm_access.roles`), as a list of names; null when the provider sent nothing there. */
function groupsAt(claims: Record<string, unknown>, path: string): string[] | null {
  let v: unknown = Object.hasOwn(claims, path) ? claims[path] : undefined;
  if (v === undefined)
    v = path.split(".").reduce<unknown>((o, k) => (o && typeof o === "object" && Object.hasOwn(o, k) ? (o as Record<string, unknown>)[k] : undefined), claims);
  if (typeof v === "string") return [v];
  if (!Array.isArray(v)) return null;
  return v
    .filter((g) => typeof g === "string" || typeof g === "number")
    .map(String)
    .slice(0, MAX_GROUPS);
}

/** Who the claims say signed in. */
export function personOf(provider: SsoProvider, claims: Record<string, unknown>): Person {
  const verified =
    claims.email_verified === true || claims.email_verified === "true"
      ? true
      : claims.email_verified === false || claims.email_verified === "false"
        ? false
        : null;
  let email = str(claims.email)?.toLowerCase() ?? null;
  // Entra ID sends the email only when it's added to the token; its user principal name is the organization's own.
  if (!email && provider.kind === "entra") email = str(claims.preferred_username)?.toLowerCase() ?? null;
  if (verified === false || !isEmail(email)) email = null;
  const name = str(claims.name) ?? ([str(claims.given_name), str(claims.family_name)].filter(Boolean).join(" ") || null);
  return {
    subject: String(claims.sub),
    email,
    emailVerified: verified,
    name: name ? name.slice(0, 200) : null,
    groups: groupsAt(claims, provider.groupsClaim),
    hostedDomain: str(claims.hd)?.toLowerCase() ?? null,
    claims: Object.keys(claims).sort(),
  };
}

/** A path in Keelson to go back to: never another site, and never the API. */
export function safeReturn(v: unknown): string {
  const s = typeof v === "string" ? v : "";
  if (!s.startsWith("/") || s.startsWith("//") || s.startsWith("/api/") || s.length > 2000 || /[\\\u0000-\u001f\u007f]/.test(s)) return "/";
  return s;
}

/** A path in Keelson with one query parameter set. */
export const withParam = (path: string, key: string, value: string) => {
  const u = new URL(path, "http://keelson.invalid");
  u.searchParams.set(key, value);
  return `${u.pathname}${u.search}${u.hash}`;
};

export class SingleSignOn {
  readonly #repo: Repo;
  readonly #vault: TokenVault;
  readonly #auth: Auth;
  readonly #pending = new Map<string, Pending>();
  readonly #notices = new Map<string, { exp: number; body: SsoNotice | SsoTryResult; userId: number | null }>();

  constructor(repo: Repo, vault: TokenVault, auth: Auth) {
    this.#repo = repo;
    this.#vault = vault;
    this.#auth = auth;
  }

  /** The address to register with providers: Settings' link URL when one is set, else the one this request came to. */
  redirectUri(c: Context): string {
    const base = this.#repo.settings.get().baseUrl.trim().replace(/\/+$/, "");
    const origin = /^https?:\/\/[^/]+$/i.test(base) ? base : this.#auth.origin(c);
    return `${origin}/api/sso/callback`;
  }

  /** Starts a sign-in: remembers it, binds it to this browser, and returns where to send the browser. */
  async start(c: Context, provider: SsoProvider, o: { returnTo: string; tryBy: number | null }): Promise<string> {
    const meta = await discover(provider.issuer);
    const redirectUri = this.redirectUri(c);
    const started = authorizationUrl(meta, { clientId: provider.clientId, redirectUri, scopes: provider.scopes });
    const now = Date.now();
    const ip = this.#auth.ip(c);
    for (const [k, p] of this.#pending) if (p.exp < now) this.#pending.delete(k);
    const mine = [...this.#pending].filter(([, p]) => p.ip === ip);
    for (const [k] of mine.slice(0, Math.max(0, mine.length - MAX_PENDING_PER_IP + 1))) this.#pending.delete(k);
    if (this.#pending.size >= MAX_PENDING) this.#pending.delete(this.#pending.keys().next().value as string);
    this.#pending.set(started.state, {
      providerId: provider.id,
      nonce: started.nonce,
      verifier: started.verifier,
      redirectUri,
      returnTo: o.returnTo,
      tryBy: o.tryBy,
      ip,
      exp: now + PENDING_MS,
    });
    // Lax, unlike the session's cookie: the provider sends the browser back from another site, and only Lax goes with it.
    setCookie(c, STATE_COOKIE + started.state.slice(0, 12), started.state, {
      httpOnly: true,
      sameSite: "Lax",
      path: "/api/sso",
      secure: this.#auth.secure(c),
      maxAge: PENDING_MS / 1000,
    });
    return started.url;
  }

  /** The sign-in this browser started with this state, taken so it can't be used twice. */
  #take(c: Context, state: string): Pending | null {
    if (!/^[A-Za-z0-9_-]{43}$/.test(state)) return null;
    const name = STATE_COOKIE + state.slice(0, 12);
    const bound = getCookie(c, name) === state;
    deleteCookie(c, name, { path: "/api/sso", secure: this.#auth.secure(c) });
    const p = this.#pending.get(state);
    if (!p) return null;
    // Only this browser may finish it: anyone else holding the provider's answer (a login CSRF) is refused.
    if (!bound) return null;
    this.#pending.delete(state);
    return p.exp >= Date.now() ? p : null;
  }

  /** Finishes a sign-in the provider sent the browser back from, and returns where to send it next. */
  async finish(c: Context): Promise<string> {
    const q = c.req.query();
    const pending = this.#take(c, q.state ?? "");
    const back = pending?.returnTo ?? "/";
    let provider: SsoProvider | null = null;
    try {
      if (!pending) throw new SignInError("This sign-in took too long or was started in another browser. Sign in again.");
      provider = this.#repo.sso.get(pending.providerId);
      if (!provider || (!provider.enabled && pending.tryBy === null))
        throw new SignInError("That way of signing in isn't offered any more. Sign in another way.");
      if (q.error) {
        const code = q.error.replace(/[^\w.-]/g, "").slice(0, 60);
        throw new SignInError(
          code === "access_denied"
            ? `${provider.name} didn't let you in, or the sign-in was cancelled. If you should have access, ask whoever runs ${provider.name} to assign you Keelson.`
            : `${provider.name} refused the sign-in (${code}). Ask an admin to check how Keelson is set up there.`,
        );
      }
      if (!q.code) throw new SignInError(`${provider.name} sent the browser back without an answer. Sign in again.`);
      const meta = await discover(provider.issuer);
      // RFC 9207: an answer that names another issuer was meant for another provider.
      if (q.iss !== undefined ? !issuersOf(meta).includes(q.iss) : meta.authorization_response_iss_parameter_supported)
        throw new SignInError(`The answer didn't come from ${provider.name}. Sign in again.`);
      const secret = provider.secretId ? (this.#vault.get(provider.secretId)?.token ?? null) : null;
      const tokens = await exchange(meta, {
        clientId: provider.clientId,
        clientSecret: secret,
        code: q.code,
        verifier: pending.verifier,
        redirectUri: pending.redirectUri,
      });
      let claims = await verifyIdToken(meta, tokens.idToken, { clientId: provider.clientId, nonce: pending.nonce });
      // What the ID token left out may be in the user info, which must be about the same person.
      const wanted = !str(claims.email) || (provider.access === "groups" && groupsAt(claims, provider.groupsClaim) === null) || pending.tryBy !== null;
      if (wanted && tokens.accessToken) {
        const info = await userInfo(meta, tokens.accessToken);
        if (info && info.sub === claims.sub) claims = { ...info, ...claims };
      }
      const person = personOf(provider, claims);
      const plan = this.plan(provider, person);
      if (pending.tryBy !== null) return withParam("/users", "sso_try", this.notice(tryResult(provider, person, plan), pending.tryBy));
      if (!plan.ok) {
        // Someone the provider no longer lets in (out of every group, outside the domains) is signed out here too.
        if (plan.userId !== null) this.#auth.endSessions(plan.userId);
        throw new SignInError(plan.error);
      }
      const user = this.#apply(provider, person, plan);
      this.#auth.signInThrough(c, user, provider.id);
      log.info(`${user.username} signed in with ${provider.name}${plan.existing ? "" : `, joining as ${plan.role}`}`);
      return back;
    } catch (e) {
      const told = e instanceof SignInError || e instanceof OidcError;
      const message = told ? e.message : "Something went wrong while signing you in. Try again.";
      if (!(e instanceof SignInError)) log.warn(`Sign-in${provider ? ` with ${provider.name}` : ""} failed: ${told ? message : (e as Error).message}`);
      if (pending?.tryBy != null) return withParam("/users", "sso_try", this.notice({ error: message }, pending.tryBy));
      return withParam(back, "sso", this.notice({ error: message }, null));
    }
  }

  /** What a sign-in by this person would do. Changes nothing. */
  plan(provider: SsoProvider, person: Person): Plan {
    const linkedId = this.#repo.sso.userFor(provider.id, person.subject);
    const linked = linkedId === null ? null : this.#repo.users.get(linkedId);
    const refuse = (error: string): Plan => ({ ok: false, error, userId: linked?.id ?? null });
    const who = person.email ?? "Your account";

    if (SSO_KIND_INFO[provider.kind].hostedDomain) {
      if (!provider.domains.length) return refuse(`${provider.name} isn't limited to your organization's domains yet. Ask an admin to name them.`);
      if (!person.hostedDomain || !provider.domains.includes(person.hostedDomain))
        return refuse(`${who} isn't managed by ${provider.domains.join(" or ")}. Sign in with your work account.`);
    } else if (provider.domains.length) {
      const domain = emailDomain(person.email);
      if (!domain || !provider.domains.includes(domain))
        return refuse(
          person.email
            ? `${person.email} isn't in ${provider.domains.join(" or ")}, the domains ${provider.name} lets into Keelson.`
            : `${provider.name} didn't send a verified email address, so Keelson can't tell whether you're in ${provider.domains.join(" or ")}.`,
        );
    }

    let access: { role: Role; entities: number[] | null } | null = null;
    if (provider.access === "groups") {
      access = accessFromGroups(person.groups ?? [], provider.rules, ROLES);
      if (!access)
        return refuse(
          person.groups === null
            ? `${provider.name} didn't send your groups (in the ${provider.groupsClaim} claim), so Keelson can't tell what you may do. Ask an admin to check how Keelson is set up there.`
            : `None of your groups in ${provider.name} gives access to Keelson. Ask an admin to add you to one.`,
        );
      access = { role: access.role, entities: this.#known(access.entities) };
    }

    let existing = linked;
    let link = false;
    if (!existing) {
      if (!person.email)
        return refuse(
          person.emailVerified === false
            ? `${provider.name} says your email address isn't verified, so Keelson can't tell who you are. Verify it there, then sign in again.`
            : `${provider.name} didn't send your email address, so Keelson can't tell who you are. Ask an admin to check that the email scope is allowed.`,
        );
      const byEmail = this.#repo.users.byUsername(person.email);
      if (byEmail) {
        if (this.#repo.sso.linked(byEmail.id, provider.id))
          return refuse(
            `The Keelson account ${person.email} already signs in as someone else at ${provider.name}. Ask an admin to forget that sign-in on the Users page.`,
          );
        existing = byEmail;
        link = true;
      } else if (provider.access === "invited") {
        return refuse(`Keelson has no account for ${person.email}. Ask an admin to add you on the Users page, with that email address as your username.`);
      } else if (!USERNAME.test(person.email)) {
        return refuse(`${person.email} can't be a Keelson username. Ask an admin to add you on the Users page.`);
      }
    }

    if (!existing) {
      const joining = access ?? { role: provider.role, entities: provider.role === "admin" ? null : this.#known(provider.entities) };
      return {
        ok: true,
        existing: null,
        link: true,
        username: person.email!,
        role: joining.role,
        entities: joining.role === "admin" ? null : joining.entities,
        setAccess: false,
      };
    }
    if (!access) return { ok: true, existing, link, username: existing.username, role: existing.role, entities: existing.entities, setAccess: false };
    // Keelson always keeps an admin, even when the last one leaves the provider's admin group.
    if (existing.role === "admin" && access.role !== "admin" && this.#repo.users.admins() < 2) {
      log.warn(`${existing.username} stays an admin though their groups in ${provider.name} no longer say so: Keelson needs at least one admin.`);
      return { ok: true, existing, link, username: existing.username, role: "admin", entities: null, setAccess: false };
    }
    return {
      ok: true,
      existing,
      link,
      username: existing.username,
      role: access.role,
      entities: access.role === "admin" ? null : access.entities,
      setAccess: true,
    };
  }

  /** The entities that still exist, of a limit. */
  #known(entities: number[] | null): number[] | null {
    if (!entities) return null;
    const ids = new Set(this.#repo.entities.list().map((e) => e.id));
    return entities.filter((id) => ids.has(id));
  }

  #apply(provider: SsoProvider, person: Person, plan: Extract<Plan, { ok: true }>): User {
    const { users, sso } = this.#repo;
    return this.#repo.store.tx(() => {
      const user =
        plan.existing ??
        users.create({
          username: plan.username,
          name: person.name,
          role: plan.role,
          entities: plan.entities,
          passwordHash: "",
          mustChangePassword: false,
          createdBy: provider.name,
        });
      if (plan.existing) {
        if (plan.setAccess) users.update(user.id, { role: plan.role, entities: plan.entities });
        if (!user.name && person.name) users.update(user.id, { name: person.name });
        // A one-time password nobody used: signing in through the provider takes its place.
        if (user.mustChangePassword) users.setPassword(user.id, "", false);
      }
      if (plan.link) sso.link(provider.id, person.subject, user.id, person.email);
      else sso.used(provider.id, person.subject, person.email);
      return users.get(user.id)!;
    });
  }

  /** Keeps something to tell the person for a few minutes, and returns its ID. `userId`: only they may read it. */
  notice(body: SsoNotice | SsoTryResult, userId: number | null): string {
    const now = Date.now();
    for (const [k, n] of this.#notices) if (n.exp < now) this.#notices.delete(k);
    if (this.#notices.size >= MAX_NOTICES) this.#notices.delete(this.#notices.keys().next().value as string);
    const id = randomBytes(16).toString("base64url");
    this.#notices.set(id, { exp: now + NOTICE_MS, body, userId });
    return id;
  }

  /** A notice, once. One from trying a provider is only for the admin who tried it. */
  takeNotice(id: string, userId: number | null): SsoNotice | SsoTryResult | null {
    const n = this.#notices.get(id);
    if (!n || n.exp < Date.now() || (n.userId !== null && n.userId !== userId)) return null;
    this.#notices.delete(id);
    return n.body;
  }
}

function tryResult(provider: SsoProvider, person: Person, plan: Plan): SsoTryResult {
  return {
    provider: provider.name,
    subject: person.subject,
    email: person.email,
    emailVerified: person.emailVerified,
    name: person.name,
    groups: person.groups,
    claims: person.claims,
    outcome: plan.ok
      ? { ok: true, username: plan.username, role: plan.role, entities: plan.entities, joins: !plan.existing }
      : { ok: false, error: plan.error },
  };
}
