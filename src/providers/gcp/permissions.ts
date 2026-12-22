// Key verification, the project picker and the permission probe for the Add
// accounts flow. A service account can be granted Keelson's role on many projects
// (or on their folder or organization), so the accounts it can read are every
// active project it can see.

import { accountIdOf, GcpClient, type GcpError, type Json } from "./client.ts";
import { GCP_SOURCES, GCP_SOURCE_KEYS } from "./sources.ts";
import { GCP_CHECKS } from "./catalog.ts";
import { KEY_FORMAT, parseServiceAccountKey } from "../../core/google-auth.ts";
import type { PermissionProbe, TokenInfo } from "../../shared/api.ts";

export async function verifyGcp(token: string): Promise<TokenInfo> {
  if (!parseServiceAccountKey(token)) return { valid: false, kind: null, message: KEY_FORMAT };
  try {
    // A token proves the key is live; which projects it reads comes next.
    await new GcpClient(token).tokens.token("https://www.googleapis.com/auth/cloud-platform");
    return { valid: true, kind: "user", status: "active", expiresOn: null };
  } catch (e) {
    return { valid: false, kind: null, message: (e as Error).message };
  }
}

/** Every active project the service account can see, by its display name and ID. */
export async function listGcpProjects(token: string): Promise<{ id: string; name: string }[]> {
  const client = new GcpClient(token);
  const projects: Json[] = await client.pages(
    "https://cloudresourcemanager.googleapis.com/v3/projects:search?query=state:ACTIVE&pageSize=500",
    "projects",
    5000,
  );
  return projects
    .filter((p) => p.state === "ACTIVE" && /^projects\/\d+$/.test(String(p.name)))
    .map((p) => ({
      id: accountIdOf(String(p.name).split("/")[1]),
      name: p.displayName && p.displayName !== p.projectId ? `${p.displayName} (${p.projectId})` : String(p.projectId),
    }))
    .sort((a, b) => a.name.localeCompare(b.name));
}

/** One request per source with a probe, and the checks each source powers. */
export async function probeGcp(token: string, accountId: string): Promise<PermissionProbe[]> {
  const client = new GcpClient(token, accountId);
  await client.connect();
  return Promise.all(
    GCP_SOURCE_KEYS.filter((k) => GCP_SOURCES[k].probe).map(async (k): Promise<PermissionProbe> => {
      const s = GCP_SOURCES[k];
      const titles = [...new Set(GCP_CHECKS.filter((c) => c.requires?.includes(k)).map((c) => c.title))];
      const base = {
        source: s.label,
        permission: s.permission,
        powers: titles.length ? `${titles.length} check${titles.length === 1 ? "" : "s"}, e.g. ${titles.slice(0, 2).join("; ")}` : "Inventory",
      };
      try {
        await s.probe!(client);
        return { ...base, ok: true };
      } catch (e) {
        const err = e as GcpError;
        // An API the project hasn't enabled has nothing to read there: not a missing permission.
        if (err.disabled && (err.disabled.project === client.number || err.disabled.project === client.project)) return { ...base, ok: true };
        // Nor is a product that isn't activated: a scan reads it as having nothing.
        if (s.absent?.(err)) return { ...base, ok: true };
        return { ...base, ok: false, status: err.status, message: err.message };
      }
    }),
  );
}
