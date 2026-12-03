// User management, for admins: add people with a role, the entities they may see
// and a one-time password (or none, for someone who signs in only through single
// sign-on), change roles and entities, reset passwords, forget a sign-in through
// a provider, remove people. Keelson always keeps one admin, and admins always see
// every entity. A role that a provider's groups decide can't be changed here.

import type { Context } from "hono";
import type { AppContext, AppEnv } from "../env.ts";
import type { Routes } from "../router.ts";
import { requirePermission } from "../middleware.ts";
import { sessionUser } from "../security.ts";
import { entityLimit, param, personName, requireJson, role, username } from "../validate.ts";
import { badRequest, conflict, notFound } from "../errors.ts";
import { hashPassword, oneTimePassword } from "../passwords.ts";
import { log } from "../../log.ts";
import type { User } from "../../store/users.ts";
import { ROLE_INFO } from "../../shared/roles.ts";
import type { OneTimePasswordResponse, UserRow, UsersResponse } from "../../shared/api.ts";

export function userRoutes(r: Routes, { repo, auth }: AppContext) {
  /** Users as the page lists them, with how each signs in. */
  const rows = (users: User[]): UserRow[] => {
    const identities = repo.sso.identities();
    const groups = new Set(
      repo.sso
        .list()
        .filter((p) => p.access === "groups")
        .map((p) => p.id),
    );
    return users.map((u) => {
      const mine = identities.get(u.id) ?? [];
      return {
        ...sessionUser(u),
        createdAt: u.createdAt,
        createdBy: u.createdBy,
        lastLoginAt: u.lastLoginAt,
        identities: mine,
        managedBy: mine.find((i) => groups.has(i.providerId))?.provider ?? null,
      };
    });
  };
  const row = (u: User): UserRow => rows([u])[0];

  const admin = r.with(requirePermission("users"));
  const target = (c: Context<AppEnv>) =>
    repo.users.get(Number(param(c, "id"))) ??
    (() => {
      throw notFound("That user no longer exists.");
    })();
  const by = (c: Context<AppEnv>) => c.get("user").username || null;

  admin.get("/api/users", (c) => c.json({ users: rows(repo.users.list()) } satisfies UsersResponse));

  // Admins hand the one-time password to the person, who replaces it when they first sign in. Someone who signs in
  // through a provider gets none: their username is their email address there, which links them the first time.
  admin.post("/api/users", async (c) => {
    const body = await requireJson(c);
    const name = username(body.username);
    if (repo.users.byUsername(name)) throw conflict(`${name} already has an account. Pick another username.`);
    const r = role(body.role);
    const entities = r === "admin" ? null : entityLimit(body.entities, repo.entities.list());
    const sso = body.signIn === "sso";
    if (sso && !repo.sso.list().length) throw badRequest("Add a single sign-on provider first, under Single sign-on on this page.");
    if (sso && !/^[^@]+@[^@]+\.[^@]+$/.test(name))
      throw badRequest("Someone who signs in with single sign-on needs their email address at the provider as their username.");
    const password = sso ? null : oneTimePassword();
    const user = repo.users.create({
      username: name,
      name: personName(body.name),
      role: r,
      entities,
      passwordHash: password ? await hashPassword(password) : "",
      mustChangePassword: !!password,
      createdBy: by(c),
    });
    log.info(`${by(c) ?? "An admin"} added ${user.username} as ${ROLE_INFO[user.role].label}${sso ? ", to sign in with single sign-on" : ""}`);
    return c.json({ user: row(user), password } satisfies OneTimePasswordResponse);
  });

  admin.patch("/api/users/:id", async (c) => {
    const u = target(c);
    const body = await requireJson(c);
    const next = body.role === undefined ? u.role : role(body.role);
    const managed = repo.sso.managedBy(u.id);
    if (managed && (next !== u.role || body.entities !== undefined))
      throw conflict(
        `${u.username}'s role and entities come from their groups in ${managed.name}, at every sign-in. Change the groups there, or the rules under Single sign-on.`,
      );
    if (u.role === "admin" && next !== "admin" && repo.users.admins() < 2)
      throw conflict("Keelson needs at least one admin. Make someone else an admin first.");
    // Validate everything first, so a rejected request changes nothing.
    const entities = next === "admin" || body.entities === undefined ? undefined : entityLimit(body.entities, repo.entities.list());
    repo.users.update(u.id, { role: next, entities, ...(body.name !== undefined ? { name: personName(body.name) } : {}) });
    if (next !== u.role) log.info(`${by(c) ?? "An admin"} changed ${u.username} from ${ROLE_INFO[u.role].label} to ${ROLE_INFO[next].label}`);
    return c.json({ user: row(repo.users.get(u.id)!) });
  });

  // A new one-time password; the person is signed out everywhere until they use it.
  admin.post("/api/users/:id/password", async (c) => {
    const u = target(c);
    if (u.id === c.get("user").id) throw badRequest("Change your own password from your account menu.");
    const password = oneTimePassword();
    repo.users.setPassword(u.id, await hashPassword(password), true);
    auth.endSessions(u.id);
    log.info(`${by(c) ?? "An admin"} reset the password of ${u.username}`);
    return c.json({ user: row(repo.users.get(u.id)!), password } satisfies OneTimePasswordResponse);
  });

  // Forgets who someone is at a provider: their next sign-in there is matched by email again. They are signed out.
  admin.delete("/api/users/:id/identities/:provider", (c) => {
    const u = target(c);
    const provider = repo.sso.get(Number(param(c, "provider")));
    if (!provider || !repo.sso.unlink(u.id, provider.id)) throw notFound(`${u.username} doesn't sign in with that provider.`);
    auth.endSessions(u.id);
    log.info(`${by(c) ?? "An admin"} forgot ${u.username}'s sign-in with ${provider.name}`);
    return c.json({ user: row(repo.users.get(u.id)!) });
  });

  admin.delete("/api/users/:id", (c) => {
    const u = target(c);
    if (u.id === c.get("user").id) throw badRequest("You can't remove yourself. Ask another admin.");
    if (u.role === "admin" && repo.users.admins() < 2) throw conflict("Keelson needs at least one admin.");
    repo.users.delete(u.id);
    auth.endSessions(u.id);
    log.info(`${by(c) ?? "An admin"} removed ${u.username}`);
    return c.json({ ok: true });
  });
}
