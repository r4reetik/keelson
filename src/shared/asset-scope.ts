// An entity's asset scope: the domains and public addresses that are its own, as a
// list to paste into a tool that takes one (a penetration testing agent's "Asset
// scope" box, an attack surface scanner's targets). Such a tool acts on every line,
// some without asking again, so a line is only what the entity's accounts show is
// theirs; what they can't show is named apart with why (src/server/asset-scope.ts).

export interface AssetScope {
  entityId: number;
  entity: string;
  /** Domains someone registers, never a hostname or a subdomain: these tools widen either to the whole domain. */
  domains: string[];
  /** Public addresses the entity's cloud accounts hold. */
  addresses: string[];
  /** What isn't in the list and why: a domain Keelson can't tell is the entity's, or an account it couldn't read in full. */
  leftOut: { name: string; why: string }[];
  /** When the oldest scan the list is from finished; null when no account in view has been scanned. */
  scannedAt: string | null;
}

/** GET /api/export/asset-scope: one list per entity in view, never joined, since each may be a different company. */
export interface AssetScopeResponse {
  entities: AssetScope[];
}

/** The list as it is pasted: one per line with nothing else, since a heading or a comment would be read as a line of its own. */
export const assetScopeText = (s: Pick<AssetScope, "domains" | "addresses">): string => [...s.domains, ...s.addresses].join("\n");
