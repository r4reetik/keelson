// Credential verification, the organization picker and the permission probe for the
// Add accounts flow. A service account with domain-wide delegation acts for one
// Workspace organization, the administrator's, so that is the one account it reads.

import { accountIdOf, BAD_FORMAT, parseCredential, WorkspaceClient, type WorkspaceError } from "./client.ts";
import { customerOf } from "./inventory.ts";
import { WORKSPACE_SOURCES, WORKSPACE_SOURCE_KEYS } from "./sources.ts";
import { WORKSPACE_CHECKS } from "./catalog.ts";
import type { PermissionProbe, TokenInfo } from "../../shared/api.ts";

export async function verifyWorkspace(token: string): Promise<TokenInfo> {
  if (!parseCredential(token)) return { valid: false, kind: null, message: BAD_FORMAT };
  try {
    await customerOf(new WorkspaceClient(token));
    return { valid: true, kind: "user", status: "active", expiresOn: null };
  } catch (e) {
    return { valid: false, kind: null, message: (e as Error).message };
  }
}

export async function listWorkspaceAccounts(token: string): Promise<{ id: string; name: string }[]> {
  const c = await customerOf(new WorkspaceClient(token));
  return [{ id: accountIdOf(c.id), name: c.name === c.domain ? c.domain : `${c.name} (${c.domain})` }];
}

/** One request per source, and the checks each powers: a scope the Admin console didn't grant shows here. */
export async function probeWorkspace(token: string, _accountId: string): Promise<PermissionProbe[]> {
  const client = new WorkspaceClient(token);
  return Promise.all(
    WORKSPACE_SOURCE_KEYS.filter((k) => WORKSPACE_SOURCES[k].probe).map(async (k): Promise<PermissionProbe> => {
      const s = WORKSPACE_SOURCES[k];
      const titles = [...new Set(WORKSPACE_CHECKS.filter((c) => c.requires?.includes(k)).map((c) => c.title))];
      const base = {
        source: s.label,
        permission: s.permission,
        powers: titles.length ? `${titles.length} check${titles.length === 1 ? "" : "s"}, e.g. ${titles.slice(0, 2).join("; ")}` : "Inventory",
      };
      try {
        await s.probe!(client);
        return { ...base, ok: true };
      } catch (e) {
        const err = e as WorkspaceError;
        return { ...base, ok: false, status: err.status, message: err.message };
      }
    }),
  );
}
