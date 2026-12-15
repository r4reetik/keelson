// What Sonar saw from outside, joined onto the cloud findings it speaks to. A finding
// about a rule that lets someone in (it records `evidence.admits`: a security group,
// firewall rule, database whitelist) is tied to the public addresses its own account's
// latest scan says the rule reaches, and to the ports it is about; Sonar's latest scan
// of the same entity says whether Shodan saw those ports answering there. Sonar already
// reads the clouds' rules to lower its own findings (NSV-001, NSV-002); this is the
// other direction.
//
// Nothing is asked of anyone and nothing is stored: the join is made when findings are
// read, from snapshots kept per scan, like the known addresses' labels. It never
// changes a severity, and it never crosses entities: Sonar's account is the finding's
// own entity's, and whoever may see a finding's entity may see that account.

import { accountIdForEntity } from "../shared/providers.ts";
import { namedById, type Evidence, type Finding, type ProviderLinks, type ScanSnapshot, type SurfaceAddressRow } from "../shared/api.ts";
import { MAX_SIGHTED_PORTS, MAX_SIGHTINGS, type SightedPort, type Sighting, type SightingStatus, type SightingsView } from "../shared/sightings.ts";
import { addressesNamed, EXPOSURE, portsOf, publicAddressesIn } from "./locate.ts";
import type { Account, Repo } from "../store/repo.ts";

/** What a finding says, from which its addresses and ports are read. */
export type SightingInput = Pick<Finding, "provider" | "checkId" | "title" | "resource" | "detail" | "zone"> & { evidence: Evidence | null };

type Rules = NonNullable<NonNullable<ProviderLinks["awsExposure"]>[number]["open"]>;

/** Sonar's latest scan of an entity: what Shodan said of each address it asked about. */
export interface SonarIndex {
  askedAt: string;
  addresses: Map<string, SurfaceAddressRow["shodan"]>;
}

/** One cloud account's latest scan, reduced to its public addresses: by the rules that reach them, and by what holds them. */
export interface AccountIndex {
  exposure: { ip: string; region: string; open: Rules | null }[];
  rows: { id: string; name: string; region: string; byId: boolean; ips: string[] }[];
  held: Set<string>;
}

const KEPT = 32;
const sonarKept = new WeakMap<Repo, Map<number, SonarIndex>>();
const accountKept = new WeakMap<Repo, Map<number, AccountIndex>>();
const GLOBAL = "Global";

function kept<T>(m: WeakMap<Repo, Map<number, T>>, repo: Repo, id: number, make: () => T): T {
  let cache = m.get(repo);
  if (!cache) m.set(repo, (cache = new Map()));
  let v = cache.get(id);
  if (!v) {
    v = make();
    cache.set(id, v);
    while (cache.size > KEPT) cache.delete(cache.keys().next().value!);
  }
  return v;
}

/**
 * A Sonar scan reduced to what Shodan said of each address, for the entity it watches; null when the scan isn't of
 * that entity's Sonar account. The check is the scan's own, so a caller that hands it another entity's scan by mistake
 * gets nothing from it, never another entity's sightings.
 */
export function sonarIndexOf(scan: { account_id: string; finished_at: string | null; snap: Partial<ScanSnapshot> }, entityId: number): SonarIndex | null {
  if (scan.account_id !== accountIdForEntity(entityId)) return null;
  return {
    askedAt: String(scan.finished_at),
    addresses: new Map((scan.snap.surface?.addresses ?? []).map((a) => [a.ip, a.shodan])),
  };
}

/** Sonar's latest scan of the entity, read once per scan; null when Sonar doesn't watch it or hasn't scanned it yet. */
export function sonarIndex(repo: Repo, entityId: number): SonarIndex | null {
  const id = accountIdForEntity(entityId);
  const account = repo.accounts.get(id);
  if (!account || account.entityId !== entityId) return null;
  const summary = repo.scans.latestSummary(id);
  if (!summary) return null;
  return kept(sonarKept, repo, Number(summary.id), () => {
    const scan = repo.scans.latest(id);
    return (scan && sonarIndexOf(scan, entityId)) ?? { askedAt: String(summary.finished_at), addresses: new Map() };
  });
}

/** A cloud scan's public addresses: its exposure lists (with the open rules that reach each) and resource rows. */
export function accountIndex(snap: Partial<ScanSnapshot>): AccountIndex {
  const links = snap.links ?? {};
  const exposure = EXPOSURE.flatMap((key) => (links[key] as NonNullable<ProviderLinks["awsExposure"]> | undefined) ?? []).map((e) => ({
    ip: e.ip,
    region: e.region,
    open: e.open,
  }));
  const rows = (snap.resources?.rows ?? []).flatMap((r) => {
    // "Public address 203.0.113.70, authorized 0.0.0.0/0, 192.0.2.0/25": the address, not the ranges it lets in.
    const ips = publicAddressesIn(r.exposure ?? "");
    return ips.length ? [{ id: r.id, name: r.name, region: r.region, byId: !!r.byId, ips }] : [];
  });
  return { exposure, rows, held: new Set([...exposure.map((e) => e.ip), ...rows.flatMap((r) => r.ips)]) };
}

const inRegion = (zone: string | null, region: string) => !zone || zone === GLOBAL || region === GLOBAL || zone === region;

const covers = (rules: Rules, port: number) =>
  rules.some((r) => r.protocol === "-1" || r.protocol === "all" || (r.from != null && r.to != null && r.from <= port && port <= r.to));
const allTraffic = (rules: Rules) => rules.some((r) => r.protocol === "-1" || r.protocol === "all" || r.from == null || r.to == null);

/** At most this many ports enumerated from a rule's range: a wider range is about every port. */
const MAX_RANGE = 64;

/** Ports a detail states: "tcp 5432", "tcp:22", "port 8080", "ports 80 or 443", "ports 80, 443 and 8443"; never an address's first part. */
const STATED = /\b(?:ports?|tcp|udp)[\s:]+(\d{1,5}(?![.\d])(?:(?:\s*,\s*|\s+(?:or|and)\s+)\d{1,5}(?![.\d]))*)/gi;
/** "Web traffic" (XP-006, an origin behind Cloudflare) is HTTP and HTTPS. */
const WEB = /\bweb traffic\b/i;

/**
 * The ports a finding is about: services its title names (SSH and RDP for "opens SSH or RDP"), web traffic, and
 * ports its detail states, narrowed to the ones its own rules open when they are known. Null: every port, for a rule
 * that allows all traffic or a finding that names none. Service names in the detail aren't read: a server called
 * "ssh-bastion" behind an all-traffic rule isn't a finding about SSH.
 */
export function aboutPorts(f: Pick<SightingInput, "checkId" | "title" | "detail">, rules: Rules | null): number[] | null {
  const stated = new Set(portsOf({ checkId: f.checkId, title: f.title, detail: "" }).map((p) => p.port));
  if (WEB.test(`${f.title} ${f.detail}`)) for (const port of [80, 443]) stated.add(port);
  for (const m of f.detail.matchAll(STATED))
    for (const n of m[1].match(/\d+/g) ?? []) {
      const port = Number(n);
      if (port > 0 && port < 65536) stated.add(port);
    }
  if (stated.size) {
    const opened = rules ? [...stated].filter((p) => covers(rules, p)) : [];
    return (opened.length ? opened : [...stated]).sort((a, b) => a - b);
  }
  if (!rules?.length || allTraffic(rules)) return null;
  const ports = [...new Set(rules.flatMap((r) => (r.to! - r.from! < MAX_RANGE ? Array.from({ length: r.to! - r.from! + 1 }, (_, i) => r.from! + i) : [])))];
  return ports.length && rules.every((r) => r.to! - r.from! < MAX_RANGE) ? ports.sort((a, b) => a - b) : null;
}

/** What Sonar knows of one address, for a finding about these ports. */
function sightingOf(ip: string, shodan: SurfaceAddressRow["shodan"] | undefined, asked: boolean, about: number[] | null): Sighting {
  const base = { ip, ports: [] as SightedPort[], via: shodan?.via ?? null, lastSeen: shodan?.lastSeen ?? null };
  if (!asked) return { ...base, status: "unasked", via: null, lastSeen: null };
  if (!shodan) return { ...base, status: "unanswered" };
  if (!shodan.seen) return { ...base, status: "nothing" };
  const ports: SightedPort[] = shodan.services ?? shodan.ports.map((port) => ({ port, transport: null, product: null }));
  const seen = about ? ports.filter((p) => about.includes(p.port)) : ports;
  return seen.length
    ? { ...base, status: "seen", ports: seen.slice(0, MAX_SIGHTED_PORTS) }
    : { ...base, status: "quiet", ports: ports.slice(0, MAX_SIGHTED_PORTS) };
}

const ORDER: SightingStatus[] = ["seen", "quiet", "nothing", "unanswered", "unasked"];

/**
 * What Sonar saw on the addresses a finding is about: undefined when it isn't about a rule that lets someone in
 * (no `evidence.admits`), or names no address Keelson can tie to it. Addresses come from the finding's own words,
 * its account's resource rows that it names, and the exposure entries whose open rules belong to the group or
 * firewall rule it names; an address the finding names that neither Sonar nor the account knows is left out.
 */
export function sightingsOf(f: SightingInput, account: AccountIndex, sonar: SonarIndex): SightingsView | undefined {
  if (f.provider === "internet" || !Array.isArray(f.evidence?.admits)) return undefined;
  const ips = new Set<string>();
  const rules: Rules = [];
  // Exposure entries reached by the group or firewall rule the finding names, in its region.
  for (const e of account.exposure) {
    if (!inRegion(f.zone, e.region)) continue;
    const mine = (e.open ?? []).filter((r) => r.groups.some((g) => namedById(f.resource, g)));
    if (!mine.length) continue;
    ips.add(e.ip);
    for (const r of mine) if (!rules.some((x) => x.protocol === r.protocol && x.from === r.from && x.to === r.to)) rules.push(r);
  }
  // A resource row the finding names: a database, an instance.
  for (const r of account.rows)
    if (inRegion(f.zone, r.region) && (namedById(f.resource, r.id) || (!r.byId && f.resource === r.name))) for (const ip of r.ips) ips.add(ip);
  // Addresses the finding names itself, when Sonar or the account knows them.
  for (const ip of addressesNamed(f)) if (sonar.addresses.has(ip) || account.held.has(ip)) ips.add(ip);
  if (!ips.size) return undefined;
  const about = aboutPorts(f, rules.length ? rules : null);
  const items = [...ips]
    .map((ip) => sightingOf(ip, sonar.addresses.get(ip), sonar.addresses.has(ip), about))
    .sort((a, b) => ORDER.indexOf(a.status) - ORDER.indexOf(b.status))
    .slice(0, MAX_SIGHTINGS);
  return { askedAt: sonar.askedAt, about, items, seen: items.some((i) => i.status === "seen") };
}

/**
 * The join for one account's findings in its latest scan: null when Sonar doesn't watch the account's entity, or the
 * account is Sonar's. `scan` is the latest scan when the caller has it; otherwise it is read (and kept) by its ID.
 */
export function sightingsFor(
  repo: Repo,
  account: Pick<Account, "id" | "entityId" | "provider">,
  scan?: { id: number | bigint; snap: Partial<ScanSnapshot> } | null,
): ((f: SightingInput) => SightingsView | undefined) | null {
  if (account.provider === "internet") return null;
  const sonar = sonarIndex(repo, account.entityId);
  if (!sonar) return null;
  const id = scan ? Number(scan.id) : Number(repo.scans.latestSummary(account.id)?.id ?? 0);
  if (!id) return null;
  const idx = kept(accountKept, repo, id, () => accountIndex(scan?.snap ?? repo.scans.latest(account.id)?.snap ?? {}));
  return (f) => sightingsOf(f, idx, sonar);
}

/** A finding with what Sonar saw, when the join has anything to say about it. */
export function withSightings<F extends SightingInput>(
  f: F,
  join: ((f: SightingInput) => SightingsView | undefined) | null,
): F & { sightings?: SightingsView } {
  const sightings = join?.(f);
  return sightings ? { ...f, sightings } : f;
}
