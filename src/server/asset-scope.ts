// The asset scope of each entity in view (GET /api/export/asset-scope): its domains
// and public addresses, from its accounts' latest scans, for a tool that tests
// whatever it is given. A wrong line there means testing someone else's systems, so
// the list errs on leaving out, and says what it left out.
//
// A domain counts when an account in view hosts its DNS or Google Workspace verified
// it. Not enough: a project or a Pages site that serves it (a customer's domain can
// point there), a Cloudflare zone that isn't active (anyone can add any name), and an
// email domain someone typed. A zone for a subdomain alone isn't given either, because
// these tools take a hostname as its whole domain, which may be someone else's.
//
// An address counts when a cloud account holds it. Not the ones DNS merely points at,
// the ones an account released, the ones something was only seen connecting from, or
// the ones where a platform runs the machine itself (GitHub's runners, Cloudflare
// Gateway's egress).

import { ZONE_LISTS } from "../core/dangling-dns.ts";
import { registrable, sharedPlatformName } from "../providers/internet/discover.ts";
import { LINK_PROVIDER, type LinkKey, type ScanSnapshot } from "../shared/api.ts";
import type { AssetScope } from "../shared/asset-scope.ts";
import { groupBy } from "../shared/collections.ts";
import { PROVIDER_INFO, type ProviderId } from "../shared/providers.ts";
import { displayName, type Repo, type Scope } from "../store/repo.ts";

/** Custom domains that something in the entity serves, whoever they belong to. */
const SERVED = ["vercelDomains", "githubPages", "gitlabPages"] as const satisfies readonly LinkKey[];
/** Each cloud's addresses. A scan that couldn't read all of them leaves its list out, which is how a partial one is told. */
const ADDRESS_LISTS = ["awsAddresses", "alibabaAddresses", "gcpAddresses"] as const satisfies readonly LinkKey[];

/** Names that mean nothing outside a network, and the zones of reverse lookups. */
const NOT_PUBLIC = /(^|\.)(arpa|internal|local|localhost|lan)$/;

const nameOf = (s: string): string => s.trim().toLowerCase().replace(/\.$/, "");
const within = (name: string, domain: string): boolean => name === domain || name.endsWith(`.${domain}`);

/** What one account's latest scan says; `snap` is null for an account that has none. */
export interface ScopeAccount {
  name: string;
  provider: ProviderId;
  snap: Pick<ScanSnapshot, "zones" | "links" | "addressHolders"> | null;
}

export function assetScope(accounts: readonly ScopeAccount[], emailDomains: readonly string[]): Pick<AssetScope, "domains" | "addresses" | "leftOut"> {
  const own = new Set<string>();
  /** Names that may be the entity's, with why they aren't in the list. The first reason given is kept. */
  const maybe = new Map<string, string>();
  const addresses = new Set<string>();
  const unread: AssetScope["leftOut"] = [];
  const doubt = (name: string, why: string) => {
    if (!maybe.has(name)) maybe.set(name, why);
  };

  for (const { name, provider, snap } of accounts) {
    if (!snap) {
      unread.push({ name, why: "Not scanned yet." });
      continue;
    }
    const links = snap.links ?? {};
    const inactive = new Set((snap.zones ?? []).filter((z) => z.status !== "active").map((z) => nameOf(z.name)));
    const hosted = [...(snap.zones ?? []).map((z) => z.name), ...ZONE_LISTS.flatMap((k) => links[k] ?? []), ...(links.workspaceDomains ?? [])];
    for (const zone of new Set(hosted.map(nameOf))) {
      if (inactive.has(zone)) doubt(zone, "Its zone isn't active, so nothing shows the domain is still this entity's.");
      else if (registrable(zone) === zone) own.add(zone);
      else doubt(zone, `Only this subdomain's DNS is in view, and most tools would take in all of ${registrable(zone)}.`);
    }
    for (const k of SERVED)
      for (const { host } of links[k] ?? [])
        doubt(nameOf(host), "A project or site here serves it, but no account in view hosts its DNS. It may be a customer's.");
    const cloud = PROVIDER_INFO[provider].category === "cloud";
    if (cloud) for (const h of snap.addressHolders ?? []) if (!h.seen) addresses.add(h.ip);

    const missing = (lists: readonly LinkKey[]) => lists.some((k) => LINK_PROVIDER[k] === provider && !links[k]);
    const what = [
      ...(missing(ZONE_LISTS) && !snap.zones ? ["domains"] : []),
      ...(missing(ADDRESS_LISTS) || (cloud && !snap.addressHolders) ? ["addresses"] : []),
    ].join(" and ");
    if (what) unread.push({ name, why: `Its last scan couldn't read all of its ${what}, so some may be missing.` });
  }
  for (const d of emailDomains) doubt(nameOf(d), "Set as an email domain of this entity, but no account in view hosts its DNS.");

  // A platform's shared name (*.vercel.app) belongs to the platform, and a name that isn't public is no outside asset.
  const ours = (name: string) => !!name && !sharedPlatformName(name) && !NOT_PUBLIC.test(name);
  const domains = [...own].filter(ours).sort();
  return {
    domains,
    addresses: [...addresses].sort((a, b) => a.localeCompare(b, undefined, { numeric: true })),
    leftOut: [
      ...unread,
      ...[...maybe]
        .filter(([name]) => ours(name) && !domains.some((d) => within(name, d)))
        .map(([name, why]) => ({ name, why }))
        .sort((a, b) => a.name.localeCompare(b.name)),
    ],
  };
}

/** One list per entity with an account in view, in the entities' own order. */
export function assetScopes(repo: Repo, scope: Scope): AssetScope[] {
  const byEntity = groupBy(scope.accounts, (a) => a.entityId);
  return repo.entities.list().flatMap((e) => {
    const accounts = byEntity.get(e.id) ?? [];
    if (!accounts.length) return [];
    const scans = accounts.map((account) => ({ account, scan: repo.scans.latest(account.id) }));
    const finished = scans.flatMap(({ scan }) => (scan ? [scan.finished_at] : [])).sort();
    return [
      {
        entityId: e.id,
        entity: e.name,
        ...assetScope(
          scans.map(({ account, scan }) => ({ name: displayName(account), provider: account.provider, snap: scan?.snap ?? null })),
          e.orgDomains,
        ),
        scannedAt: finished[0] ?? null,
      },
    ];
  });
}
