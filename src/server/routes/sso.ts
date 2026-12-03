// Single sign-on: starting and finishing a sign-in through a provider (open to
// anyone, like the sign-in page), what went wrong with one, and, for admins, the
// providers and whether people who aren't admins may still use a password.
// The client secret goes into the vault and never comes back: a row says only
// whether one is stored.

import type { Context } from "hono";
import type { AppContext, AppEnv } from "../env.ts";
import type { Routes } from "../router.ts";
import { requirePermission, requireSession } from "../middleware.ts";
import { param, passwordSignIn, requireJson, ssoInput } from "../validate.ts";
import { badRequest, conflict, HttpError, notFound } from "../errors.ts";
import { discover, OidcError } from "../oidc.ts";
import { safeReturn, withParam, type SingleSignOn } from "../sso.ts";
import { pruneVault } from "../../networks.ts";
import { log } from "../../log.ts";
import { allowed } from "../../shared/roles.ts";
import type { NewSsoProvider, SsoProvider } from "../../store/repo.ts";
import type { SsoInput, SsoProviderRow, SsoResponse } from "../../shared/sso.ts";

/** `r` is open to anyone, as signing in is; the routes that manage providers add their own guards. */
export function ssoRoutes(r: Routes, { repo, vault, auth }: AppContext, sso: SingleSignOn) {
  const admin = r.with(requireSession(auth), requirePermission("users"));
  const by = (c: Context<AppEnv>) => c.get("user").username || "An admin";
  const target = (c: Context<AppEnv>): SsoProvider => {
    const p = repo.sso.get(Number(param(c, "id")));
    if (!p) throw notFound("That sign-in provider no longer exists.");
    return p;
  };

  const all = (c: Context): SsoResponse => {
    const people = repo.sso.people();
    // An entity removed since a provider named it is left out, so the form can be saved again as it shows.
    const ids = new Set(repo.entities.list().map((e) => e.id));
    const known = (list: number[] | null) => (list ? list.filter((id) => ids.has(id)) : null);
    return {
      providers: repo.sso.list().map(
        (p): SsoProviderRow => ({
          id: p.id,
          name: p.name,
          kind: p.kind,
          issuer: p.issuer,
          clientId: p.clientId,
          hasSecret: !!p.secretId,
          scopes: p.scopes,
          enabled: p.enabled,
          domains: p.domains,
          access: p.access,
          role: p.role,
          entities: known(p.entities),
          groupsClaim: p.groupsClaim,
          rules: p.rules.map((rule) => ({ ...rule, entities: known(rule.entities) })),
          people: people.get(p.id) ?? 0,
        }),
      ),
      passwords: repo.sso.passwords(),
      redirectUri: sso.redirectUri(c),
    };
  };

  /** What to store for a request, given what is stored now. The issuer is checked when it is new. */
  const stored = async (input: SsoInput, before: SsoProvider | null): Promise<NewSsoProvider> => {
    const clash = repo.sso.byName(input.name);
    if (clash && clash.id !== before?.id) throw conflict(`${clash.name} already exists. Pick another name.`);
    if (!before || before.issuer !== input.issuer)
      try {
        await discover(input.issuer);
      } catch (e) {
        throw badRequest(e instanceof OidcError ? e.message : `Couldn't read the provider at ${input.issuer}.`);
      }
    const secretId = input.clientSecret === undefined ? (before?.secretId ?? null) : input.clientSecret ? vault.put(input.clientSecret, null) : null;
    const { clientSecret: _secret, ...rest } = input;
    return { ...rest, secretId };
  };

  /** While password sign-in is for admins only, the last provider can't leave the sign-in page: nobody else could sign in. */
  const keepsOne = (leaving: number) => {
    if (repo.sso.passwords() === "admins" && !repo.sso.enabled().some((p) => p.id !== leaving))
      throw conflict("Only admins can sign in with a password, so this is the only way in for everyone else. Let everyone use a password first.");
  };

  // ---- signing in

  // The sign-in page's button. Trying a provider (?try=1) is an admin's, from the Users page.
  r.get("/api/sso/:id/start", async (c) => {
    if (!auth.required) throw conflict("Sign-in is turned off (KEELSON_AUTH=none), so there is nothing to sign in to.");
    const provider = repo.sso.get(Number(param(c, "id")));
    const trying = c.req.query("try") === "1";
    const user = trying ? auth.user(c) : null;
    if (trying && !(user && !user.mustChangePassword && allowed(user, "users"))) throw new HttpError(403, "Only an admin can try a sign-in provider.", "role");
    const returnTo = safeReturn(c.req.query("return"));
    if (!provider || (!provider.enabled && !trying))
      return c.redirect(withParam(returnTo, "sso", sso.notice({ error: "That way of signing in isn't offered any more." }, null)), 302);
    try {
      return c.redirect(await sso.start(c, provider, { returnTo, tryBy: user?.id ?? null }), 302);
    } catch (e) {
      const message = e instanceof OidcError ? e.message : (e as Error).message;
      log.warn(`Sign-in with ${provider.name} couldn't start: ${message}`);
      const error = `Couldn't reach ${provider.name}: ${message}`;
      return c.redirect(
        trying ? withParam("/users", "sso_try", sso.notice({ error }, user!.id)) : withParam(returnTo, "sso", sso.notice({ error }, null)),
        302,
      );
    }
  });

  r.get("/api/sso/callback", async (c) => c.redirect(await sso.finish(c), 302));

  // What went wrong with a sign-in, or what trying a provider found: once, and the latter only for the admin who tried.
  r.get("/api/sso/notices/:id", (c) => {
    const notice = sso.takeNotice(param(c, "id"), auth.user(c)?.id ?? null);
    if (!notice) throw notFound("That message has expired.");
    return c.json(notice);
  });

  // ---- providers, for admins

  admin.get("/api/sso", (c) => c.json(all(c) satisfies SsoResponse));

  admin.post("/api/sso/providers", async (c) => {
    const input = ssoInput(await requireJson(c), repo.entities.list());
    const p = repo.sso.create(await stored(input, null));
    log.info(`${by(c)} added the sign-in provider ${p.name}`);
    return c.json(all(c) satisfies SsoResponse);
  });

  admin.put("/api/sso/providers/:id", async (c) => {
    const before = target(c);
    const input = ssoInput(await requireJson(c), repo.entities.list());
    if (before.enabled && !input.enabled) keepsOne(before.id);
    const next = await stored(input, before);
    repo.store.tx(() => {
      repo.sso.update(before.id, next);
      // A subject means someone only at the issuer that gave it: another issuer may give it to someone else.
      if (next.issuer !== before.issuer) repo.sso.unlinkAll(before.id);
    });
    if (before.enabled && !next.enabled) auth.endProviderSessions(before.id);
    pruneVault(repo, vault);
    log.info(`${by(c)} changed the sign-in provider ${next.name}`);
    return c.json(all(c) satisfies SsoResponse);
  });

  admin.delete("/api/sso/providers/:id", (c) => {
    const p = target(c);
    if (p.enabled) keepsOne(p.id);
    repo.sso.remove(p.id);
    auth.endProviderSessions(p.id);
    pruneVault(repo, vault);
    log.info(`${by(c)} removed the sign-in provider ${p.name}`);
    return c.json(all(c) satisfies SsoResponse);
  });

  admin.put("/api/sso/passwords", async (c) => {
    const v = passwordSignIn((await requireJson(c)).passwords);
    if (v === "admins" && !repo.sso.enabled().length)
      throw conflict("Add a sign-in provider and show it on the sign-in page first: without one, nobody but admins could sign in.");
    repo.sso.setPasswords(v);
    log.info(`${by(c)} let ${v === "admins" ? "only admins" : "everyone"} sign in with a password`);
    return c.json(all(c) satisfies SsoResponse);
  });
}

/** Why someone can't sign in with their password though it's right: only admins may while a provider is offered. */
export function passwordRefusal(repo: AppContext["repo"]) {
  return (u: { role: string }): string | null => {
    if (u.role === "admin" || repo.sso.passwords() !== "admins") return null;
    const offered = repo.sso.enabled();
    if (!offered.length) return null;
    return `Sign in with ${offered.map((p) => p.name).join(" or ")} instead. Here, only admins sign in with a password.`;
  };
}
