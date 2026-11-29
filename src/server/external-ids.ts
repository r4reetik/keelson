// Each entity's external ID: what a role in one of its AWS accounts requires before
// it lets Keelson in (sts:ExternalId). Keelson makes it, one per entity, and binds
// every credential that assumes roles to the ID of the entity its accounts go to, so
// a role set up for one entity can't be reached from another on the same Keelson,
// even by someone who learned its ID. Kept in the settings table, never in a
// response except to people who can add accounts to that entity.

import { randomBytes } from "node:crypto";
import type { Repo } from "../store/repo.ts";
import { EXTERNAL_ID_PATTERN } from "../shared/aws.ts";

const KEY = "externalIds";

const all = (repo: Repo): Record<string, string> => (repo.settings.raw(KEY) as Record<string, string> | undefined) ?? {};

/** A new external ID, for an entity that doesn't exist yet. */
export const newExternalId = (): string => `keelson-${randomBytes(16).toString("hex")}`;

/** The entity's external ID, made the first time it is asked for. */
export function externalIdOf(repo: Repo, entityId: number): string {
  const ids = all(repo);
  if (ids[entityId]) return ids[entityId];
  const id = newExternalId();
  repo.settings.put(KEY, { ...ids, [entityId]: id });
  return id;
}

/** Whether `id` can be given to a new entity: made by Keelson, and no entity's yet. */
export const freeExternalId = (repo: Repo, id: unknown): id is string =>
  typeof id === "string" && EXTERNAL_ID_PATTERN.test(id) && !Object.values(all(repo)).includes(id);

/** Gives a new entity the external ID its accounts were checked with before it was created. */
export function claimExternalId(repo: Repo, entityId: number, id: string): void {
  repo.settings.put(KEY, { ...all(repo), [entityId]: id });
}

/** Forgets a removed entity's external ID. */
export function forgetExternalId(repo: Repo, entityId: number): void {
  const { [entityId]: _gone, ...rest } = all(repo);
  repo.settings.put(KEY, rest);
}
