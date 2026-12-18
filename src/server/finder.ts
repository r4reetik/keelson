// The resource finder (src/shared/finder.ts): everything the accounts in view have,
// in one list, counted by kind, and a lookup that says whether an address, a range
// or a hostname is in the entity's infrastructure and how it is tied to it.
//
// The list is made from what the latest scans already stored: each cloud's resource
// rows, Cloudflare's zones, the names in every DNS service, hosted projects,
// repositories, container workloads no row lists, the images Keelson read, and the
// addresses and names Sonar found. An account's rows are made once per scan and
// kept, as the search across the app keeps its index; a request filters and pages
// them. Nothing is read from a platform.
//
// A lookup reads one entity at a time, and only the entities in view: entities are
// different companies, and an address of one says nothing about another.

import type { Account, Entity, Repo, Scope } from "../store/repo.ts";
import { displayName } from "../store/repo.ts";
import { exposedAddresses } from "../shared/api.ts";
import type { AwsLoadBalancerLink, DnsHostRecord, LinkKey, ProviderLinks, ScanSnapshot } from "../shared/api.ts";
import {
  FINDER_CATEGORIES,
  FINDER_EVERY,
  FINDER_PAGE,
  lookupKind,
  workloadRowFinder,
  type FinderCategory,
  type FinderKind,
  type FinderLookup,
  type FinderLookupEntity,
  type FinderRelation,
  type FinderResponse,
  type FinderRow,
} from "../shared/finder.ts";
import { emptyCounts, totalScored, type Severity, type SeverityCounts } from "../shared/severity.ts";
import { haystack, holdsWords, searchWords } from "../shared/search.ts";
import { contains, overlaps, parseCidr, type ParsedCidr } from "../shared/cidr.ts";
import { BUILT_IN, heldSays, isOwnLabel } from "../shared/known-addresses.ts";
import { IMAGE_USE_LABEL, type ImageRow, type WorkloadLink } from "../shared/images.ts";
import { PROVIDER_INFO } from "../shared/providers.ts";
import { entityMap, entityScans, type EntityMap } from "./entity-map.ts";
import { locate } from "./locate.ts";
import { imagesView } from "./images.ts";
import { coverage, latestScans, scanMeta } from "./scope.ts";

interface Entry {
  row: FinderRow;
  /** Its text in lowercase, as a search reads it. */
  hay: string;
  /** The address ranges its rules let in, as its scan stored them. */
  ranges: string[];
}

/** Each account's rows, with the scan and names they were made from. */
const indexes = new WeakMap<Repo, Map<string, { stamp: string; entries: Entry[] }>>();
/** The rows of each images view, made once per view. */
const imageRows = new WeakMap<ImageRow[], Entry[]>();

const DNS_LISTS: LinkKey[] = ["cloudflareDns", "route53Dns", "alidnsDns", "gcpDns"];
const WORKLOADS: LinkKey[] = ["awsWorkloads", "alibabaWorkloads", "gcpWorkloads"];
const LOAD_BALANCERS: LinkKey[] = ["awsLoadBalancers", "alibabaLoadBalancers"];
/** Things AWS's own interface list names a database or a NAT gateway by, which hold an address too. */
const IPV4 = /\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g;
const MAX_RELATIONS = 40;
/** Rules that let in a range wider than this aren't listed as letting an address in: every rule open to the internet would be. */
const WIDEST = { v4: 8, v6: 16 };

const enc = encodeURIComponent;
const host = (s: string) => s.toLowerCase().replace(/\.$/, "");
const list = <T>(links: ProviderLinks | undefined, key: LinkKey) => (links?.[key] as T[] | undefined) ?? [];
const capital = (s: string) => (s ? s[0].toUpperCase() + s.slice(1) : s);

/** Open findings by severity, from the refs an image carries. */
function countsOf(refs: { severity: string; status: string }[]): SeverityCounts {
  const c = emptyCounts();
  for (const r of refs) if (r.status === "open" || r.status === "in_progress") if (r.severity in c) c[r.severity as Severity]++;
  return c;
}

/** Everything one account's latest scan lists, as rows. */
function entriesOf(snap: Partial<ScanSnapshot>, account: Account, entity: Entity | null): Entry[] {
  const out: Entry[] = [];
  const name = displayName(account);
  const base = { provider: account.provider, accountId: account.id, account: name, entityId: account.entityId, entity: entity?.name ?? "" };
  const add = (o: Omit<FinderRow, keyof typeof base | "key">, ranges: string[] = [], extra: (string | null)[] = []) => {
    const row: FinderRow = { ...base, key: `${account.id}|${o.kind}|${o.place ?? ""}|${o.id ?? o.name}`, ...o };
    out.push({ row, ranges, hay: haystack([o.name, o.id, o.kind, o.place, o.exposure, o.detail, name, ...o.addresses, ...extra]) });
  };
  const links = snap.links;

  const rows = snap.resources?.rows ?? [];
  for (const r of rows)
    add(
      {
        category: r.group,
        kind: r.kind,
        name: r.name,
        id: r.id !== r.name ? r.id : null,
        place: r.region,
        exposure: r.exposure,
        detail: r.facts.join(" · ") || null,
        addresses: exposedAddresses(r.exposure),
        findings: r.findings,
        link: r.link,
        page: `/resources?q=${enc(r.id)}`,
        reach: `region=${enc(r.region)}&kind=${enc(r.kind)}&id=${enc(r.id)}`,
      },
      r.ranges ?? [],
      r.facts,
    );

  for (const z of snap.zones ?? [])
    add({
      category: "DNS",
      kind: capital(PROVIDER_INFO[account.provider].resource),
      name: z.name,
      id: null,
      place: null,
      exposure: null,
      detail: [z.planName, `${z.records} ${z.records === 1 ? "record" : "records"}, ${z.proxied} proxied`, z.paused ? "Paused" : ""]
        .filter(Boolean)
        .join(" · "),
      addresses: [],
      findings: z.findings,
      link: null,
      page: `/zones?q=${enc(z.name)}`,
      reach: `zone=${enc(z.name)}`,
    });

  // Names in every DNS service the account runs, one row a name with its records.
  const names = new Map<string, DnsHostRecord[]>();
  for (const key of DNS_LISTS)
    for (const r of list<DnsHostRecord>(links, key)) {
      // Names with a label that starts with an underscore (certificate validation, DKIM) aren't hostnames.
      if (/(^|\.)_/.test(r.host)) continue;
      names.set(host(r.host), [...(names.get(host(r.host)) ?? []), r]);
    }
  for (const [h, recs] of names) {
    const shown = recs.filter((r) => r.type !== "AAAA");
    add({
      category: "DNS",
      kind: "Hostname",
      name: h,
      id: null,
      place: host(recs[0].zone),
      exposure: null,
      detail: shown
        .slice(0, 3)
        .map((r) => `${r.type} ${r.target}${r.proxied ? ", proxied" : ""}`)
        .join(" · "),
      addresses: recs.filter((r) => r.type === "A").map((r) => host(r.target)),
      findings: emptyCounts(),
      link: null,
      page: null,
      reach: `host=${enc(h)}`,
    });
  }

  for (const p of snap.projects ?? [])
    add({
      category: "Compute",
      kind: capital(PROVIDER_INFO[account.provider].resource),
      name: p.name,
      id: null,
      place: null,
      exposure: p.domains.length
        ? `Serves ${p.domains.length === 1 ? p.domains[0] : `${p.domains.length} domains`}`
        : p.productionUrls === "Public"
          ? "Its deployment address is public"
          : null,
      detail: [p.framework, p.git ? `Deploys from ${p.git}` : ""].filter(Boolean).join(" · ") || null,
      addresses: [],
      findings: p.findings,
      link: null,
      page: `/projects?q=${enc(p.name)}`,
      reach: `project=${enc(p.id)}`,
    });
  for (const d of links?.vercelDomains ?? [])
    add({
      category: "DNS",
      kind: "Hostname",
      name: host(d.host),
      id: null,
      place: null,
      exposure: null,
      detail: `Served by ${d.project}`,
      addresses: [],
      findings: emptyCounts(),
      link: null,
      page: null,
      reach: `host=${enc(host(d.host))}`,
    });

  for (const r of snap.repos ?? [])
    add({
      category: "Code",
      kind: "Repository",
      name: r.name,
      id: r.owner ? `${r.owner}/${r.name}` : null,
      place: null,
      exposure: r.visibility === "public" ? "Public: anyone can read it" : null,
      detail: [capital(r.archived ? "archived" : r.visibility), r.protection ? `Default branch: ${r.protection}` : ""].filter(Boolean).join(" · "),
      addresses: [],
      findings: r.findings,
      link: r.url ?? null,
      page: r.dependencies ? `/repositories/${enc(account.id)}/${enc(r.name)}` : `/repositories?q=${enc(r.name)}`,
      reach: `repo=${enc(r.name)}`,
    });

  // Container workloads a cloud doesn't list as rows of their own (an EKS deployment); the ones it does are those rows.
  const rowOf = workloadRowFinder(rows);
  for (const key of WORKLOADS)
    for (const w of list<WorkloadLink>(links, key)) {
      if (rowOf(w) >= 0) continue;
      add({
        category: "Containers",
        kind: w.kind,
        name: w.name,
        id: null,
        place: w.region,
        exposure: w.internet ? `Reached from the internet through ${w.via.join(" and ")}` : null,
        detail:
          [
            w.group ? `In ${w.group}` : "",
            ...w.containers.slice(0, 2).map(
              (c) =>
                c.image
                  .replace(/@sha256:.*/, "")
                  .split("/")
                  .pop() ?? c.image,
            ),
          ]
            .filter(Boolean)
            .join(" · ") || null,
        addresses: [],
        findings: emptyCounts(),
        link: w.link,
        page: null,
        reach: `node=${enc(`wl:${account.id}:${w.region}:${w.group ?? ""}:${w.name}`)}`,
      });
    }

  // What Sonar found from outside: its addresses, and names no DNS service of the entity lists (those are deduplicated later).
  for (const a of snap.surface?.addresses ?? [])
    add({
      category: "Networking",
      kind: "Public address",
      name: a.ip,
      id: null,
      place: null,
      exposure: a.shodan?.ports.length ? `Shodan saw ports ${a.shodan.ports.slice(0, 6).join(", ")} open` : "Seen from the internet",
      detail: [a.resource ?? (a.heldBy ? `Held in ${a.heldBy}` : "Not held in a connected account"), a.hosts.slice(0, 2).join(", ")]
        .filter(Boolean)
        .join(" · "),
      addresses: [a.ip],
      findings: a.findings,
      link: null,
      page: `/surface?view=addresses&q=${enc(a.ip)}`,
      reach: `address=${enc(a.ip)}`,
    });
  for (const h of snap.surface?.hosts ?? [])
    add({
      category: "DNS",
      kind: "Hostname",
      name: host(h.name),
      id: null,
      place: host(h.domain),
      exposure: null,
      detail: [h.points, h.found.length ? `Found in ${h.found.join(", ")}` : ""].filter(Boolean).join(" · "),
      addresses: h.points.match(IPV4) ?? [],
      findings: h.findings,
      link: null,
      page: `/surface?q=${enc(h.name)}`,
      reach: `host=${enc(host(h.name))}`,
    });
  return out;
}

/** An account's rows, made once per scan. Empty before its first scan. */
function accountEntries(repo: Repo, account: Account, entity: Entity | null): Entry[] {
  const latest = repo.scans.latestSummary(account.id);
  if (!latest) return [];
  let kept = indexes.get(repo);
  if (!kept) indexes.set(repo, (kept = new Map()));
  const stamp = `${latest.id}|${displayName(account)}|${entity?.name ?? ""}`;
  const hit = kept.get(account.id);
  if (hit?.stamp === stamp) return hit.entries;
  const scan = repo.scans.latest(account.id);
  if (!scan) return [];
  const entries = entriesOf(scan.snap, account, entity);
  kept.set(account.id, { stamp, entries });
  return entries;
}

/** The images Keelson read, as rows. */
function imageEntries(images: ImageRow[], entityOf: (accountId: string) => Entity | null): Entry[] {
  const hit = imageRows.get(images);
  if (hit) return hit;
  const out = images.map((i): Entry => {
    const tag = i.tags[0] ?? (i.digest ? i.digest.replace(/^sha256:/, "").slice(0, 12) : "untagged");
    const entity = entityOf(i.accountId);
    const vulns = i.summary?.vulns;
    const row: FinderRow = {
      key: `image|${i.id}`,
      provider: i.provider,
      accountId: i.accountId,
      account: i.account,
      entityId: entity?.id ?? 0,
      entity: entity?.name ?? "",
      category: "Containers",
      kind: "Container image",
      name: `${i.repository}:${tag}`,
      id: null,
      place: i.region,
      exposure: i.use === "internet" ? "A workload the internet reaches runs it" : null,
      detail: [IMAGE_USE_LABEL[i.use], vulns ? `${vulns.critical} critical, ${vulns.high} high vulnerabilities` : "Not scanned yet"].join(" · "),
      addresses: [],
      findings: countsOf(i.findings),
      link: null,
      page: `/images/view?id=${enc(i.id)}`,
      reach: `image=${enc(i.id)}`,
    };
    return { row, ranges: [], hay: haystack([row.name, i.registry, i.digest, row.kind, row.detail, i.account, ...i.tags]) };
  });
  imageRows.set(images, out);
  return out;
}

/** A name in several DNS services, and found by Sonar too, is one row: the DNS service's, else the first. */
function onePerName(entries: Entry[]): Entry[] {
  const seen = new Set<string>();
  const out: Entry[] = [];
  for (const e of [...entries.filter((x) => x.row.provider !== "internet"), ...entries.filter((x) => x.row.provider === "internet")]) {
    if (e.row.kind === "Hostname") {
      const key = `${e.row.entityId}|${e.row.name}`;
      if (seen.has(key)) continue;
      seen.add(key);
    }
    out.push(e);
  }
  return out;
}

/** Whether a load balancer rule's host value (with * and ? wildcards) matches a name. */
function hostMatches(pattern: string, name: string): boolean {
  const re = new RegExp(
    `^${pattern
      .toLowerCase()
      .replace(/[.+^${}()|[\]\\]/g, "\\$&")
      .replace(/\*/g, ".*")
      .replace(/\?/g, ".")}$`,
  );
  return re.test(name);
}

const RELATION_ORDER: FinderRelation["kind"][] = ["holds", "target", "routes", "points", "admits", "known", "seen", "released"];

/** Whether a stored range is narrow enough to say it names an address on purpose. */
const narrow = (c: ParsedCidr) => c.bits >= (c.v6 ? WIDEST.v6 : WIDEST.v4);

/** What one entity's infrastructure says about a value: what holds it, what points at or forwards to it, what lets it in, whose it is. */
function lookupIn(
  repo: Repo,
  kind: FinderLookup["kind"],
  value: string,
  m: EntityMap,
  entity: Entity,
  entries: Entry[],
  reachable: (r: FinderRow) => FinderRow,
): FinderLookupEntity {
  const relations: FinderRelation[] = [];
  const add = (r: FinderRelation) => {
    if (relations.length < MAX_RELATIONS && !relations.some((x) => x.kind === r.kind && x.text === r.text)) relations.push(r);
  };
  const book = repo.addresses.book(entity.id);
  const scans = entityScans(m.scans);
  const asRange = kind === "hostname" ? null : parseCidr(value);
  const v = kind === "hostname" ? host(value) : value;
  const within = (ip: string) => {
    const c = parseCidr(ip);
    return !!(c && asRange && contains(asRange, c));
  };
  const rowOf = (e: Entry) => reachable(e.row);
  const who = (e: Entry) => ({ provider: e.row.provider, account: e.row.account });

  // What holds it. A name in DNS doesn't hold an address, it points at it: said as such, with its paths.
  const pointed = new Set<string>();
  for (const e of entries) {
    if (e.row.kind === "Public address" && e.row.provider === "internet") continue;
    if (kind !== "hostname" && e.row.kind === "Hostname") {
      if (!e.row.addresses.some(within)) continue;
      pointed.add(e.row.name);
      add({ kind: "points", text: `${e.row.name} points at it: ${e.row.detail ?? e.row.addresses.find(within)}`, ...who(e), row: rowOf(e) });
      continue;
    }
    if (kind === "hostname" ? e.row.name === v && e.row.kind !== "Hostname" : e.row.addresses.some(within))
      add({
        kind: "holds",
        text: `${e.row.kind} ${e.row.name}${e.row.id ? ` (${e.row.id})` : ""} ${kind === "hostname" ? "answers to it" : `holds ${e.row.addresses.find(within) ?? v}`}`,
        ...who(e),
        row: rowOf(e),
      });
  }

  // DNS records that name it, and load balancers that forward to it or match it in a rule.
  for (const s of scans) {
    for (const key of DNS_LISTS)
      for (const r of list<DnsHostRecord>(s.snap.links, key)) {
        const target = host(r.target);
        const hit = kind === "hostname" ? target === v : within(target) && !pointed.has(host(r.host));
        if (hit)
          add({
            kind: "points",
            text: `${host(r.host)} ${r.type} ${r.target}${r.proxied ? ", proxied by Cloudflare" : ""}`,
            provider: s.provider,
            account: s.account,
            row: null,
          });
        if (kind === "hostname" && host(r.host) === v)
          add({
            kind: "points",
            text: `${v} ${r.type} ${r.target}${r.proxied ? ", proxied by Cloudflare" : ""}`,
            provider: s.provider,
            account: s.account,
            row: null,
          });
      }
    for (const key of LOAD_BALANCERS)
      for (const lb of list<AwsLoadBalancerLink>(s.snap.links, key))
        for (const l of lb.listeners)
          for (const r of l.routes ?? []) {
            if (kind === "hostname" && r.hosts.some((p) => hostMatches(p, v))) {
              const groups = [...new Set((r.targets ?? []).map((t) => t.group).filter(Boolean))];
              add({
                kind: "routes",
                text: `${lb.name} (${lb.internetFacing ? "internet-facing" : "internal"}) sends requests for ${r.hosts.join(" or ")}${r.paths.length ? ` ${r.paths.join(" or ")}` : ""} on ${l.port ?? "?"} ${l.protocol} ${r.action === "forward" ? `to ${groups.length ? `target group ${groups.join(", ")}` : "its targets"}` : `as a ${r.action}`}${r.authenticates ? ", signing visitors in first" : ""}`,
                provider: s.provider,
                account: s.account,
                row: null,
              });
            }
            if (kind !== "hostname")
              for (const t of r.targets ?? [])
                if (within(t.id) || (t.publicIp && within(t.publicIp)))
                  add({
                    kind: "target",
                    text: `${lb.name} (${lb.internetFacing ? "internet-facing" : "internal"}) forwards ${l.port ?? "?"} ${l.protocol} to ${t.name ?? t.id}${t.port != null ? ` on port ${t.port}` : ""}${t.group ? `, in target group ${t.group}` : ""}`,
                    provider: s.provider,
                    account: s.account,
                    row: null,
                  });
          }
  }

  // Rules that let it in, on purpose: ranges narrower than /8 that hold it (or meet the range looked up).
  if (asRange)
    for (const e of entries)
      for (const range of e.ranges) {
        const c = parseCidr(range);
        if (!c || !narrow(c) || !overlaps(c, asRange)) continue;
        add({ kind: "admits", text: `${e.row.kind} ${e.row.name}${e.row.id ? ` (${e.row.id})` : ""} lets in ${range}`, ...who(e), row: rowOf(e) });
        break;
      }

  // What the entity's own addresses in it are for, where no row above holds one: a NAT gateway, a CI runner, a
  // platform's dedicated egress, an office. Only where the platform holds it for the entity does that hold it here.
  if (asRange) {
    const match = book.match(value);
    for (const h of match?.held ?? []) {
      const said = relations.some((r) => r.kind === "holds" && r.account === h.account && r.text.includes(h.ip));
      if (said && (h.kind === "address" || h.kind === "nat")) continue;
      const provider = scans.find((s) => s.accountId === h.accountId)?.provider ?? null;
      add({
        kind: h.seen ? "known" : "holds",
        text: heldSays(h),
        provider,
        account: h.account,
        row: null,
      });
    }
  }

  // Whose it is, by the known addresses the entity sees.
  if (asRange) {
    const labels = (book.admits([value])?.labels ?? []).filter((l) => l !== BUILT_IN.unknown && l !== BUILT_IN.internet && !isOwnLabel(l));
    if (labels.length)
      add({
        kind: "known",
        text: `${value} is ${kind === "range" ? "in ranges listed" : "listed"} under Known addresses as ${labels.join(", ")}`,
        provider: null,
        account: null,
        row: null,
      });
  }

  // What Sonar saw from outside.
  for (const s of scans)
    for (const a of s.snap.surface?.addresses ?? [])
      if (within(a.ip) && a.shodan?.seen)
        add({
          kind: "seen",
          text: `Shodan saw ${a.ip} with ${a.shodan.ports.length ? `ports ${a.shodan.ports.slice(0, 8).join(", ")} open` : "no open ports"}${a.shodan.vulns ? ` and ${a.shodan.vulns} known vulnerabilities` : ""}`,
          provider: "internet",
          account: s.account,
          row: null,
        });

  // Where it is, in a sentence: an address or a name followed the way a finding's are ("In your infrastructure").
  const located =
    kind === "range" ? null : locate({ accountId: "", zone: null, title: "", checkId: "", resource: v, detail: "", evidence: null }, scans, book).items[0];
  if (located?.status === "released")
    for (const step of located.steps) if (step.provider) add({ kind: "released", text: step.value, provider: step.provider, account: step.label, row: null });
  // Something in the entity has it, forwards to it or routes it: that decides, whatever else is said.
  const tied = relations.some((r) => r.kind === "holds" || r.kind === "target" || r.kind === "routes");
  const status: FinderLookupEntity["status"] = tied ? "found" : (located?.status ?? "unknown");
  const summary =
    located && located.status === status
      ? located.summary
      : tied
        ? `In ${entity.name}'s infrastructure: ${relations.find((r) => r.kind === "holds" || r.kind === "target" || r.kind === "routes")!.text}`
        : relations.length
          ? `Nothing in ${entity.name}'s connected accounts holds ${value}, but it is named there`
          : `Nothing in ${entity.name}'s connected accounts names ${value}`;
  // What holds it first, then what leads to it, then what lets it in and whose it is.
  relations.sort((a, b) => RELATION_ORDER.indexOf(a.kind) - RELATION_ORDER.indexOf(b.kind));
  return { entityId: entity.id, entity: entity.name, status, summary, relations };
}

export interface FinderQuery {
  q: string;
  category: string | null;
  /** "<provider>|<kind>". */
  kind: string | null;
  exposed: boolean;
  issues: boolean;
  offset: number;
  /** Every row that matches, for Copy and the CSV, instead of a page; no lookup. */
  every?: boolean;
}

/** The finder for a view: every row, counted, filtered and paged, and a lookup when what was typed is an address, a range or a hostname. */
export function finder(repo: Repo, scope: Scope, limit: number[] | null, query: FinderQuery): FinderResponse {
  const scans = latestScans(repo, scope);
  const entities = new Map(repo.entities.list().map((e) => [e.id, e]));
  const accountEntity = new Map(scope.accounts.map((a) => [a.id, entities.get(a.entityId) ?? null]));
  const own: Entry[] = scans.flatMap((s) => accountEntries(repo, s.account, s.entity));
  const images = scans.length ? imageEntries(imagesView(repo, scope).images, (id) => accountEntity.get(id) ?? null) : [];

  const all = onePerName([...own, ...images]);

  // The inventory at a glance: every kind in view, whatever the filters.
  const kinds = new Map<string, FinderKind>();
  for (const { row } of all) {
    const key = `${row.category}|${row.provider}|${row.kind}`;
    const k = kinds.get(key) ?? { category: row.category, provider: row.provider, kind: row.kind, total: 0, exposed: 0, withFindings: 0 };
    k.total++;
    if (row.exposure) k.exposed++;
    if (totalScored(row.findings)) k.withFindings++;
    kinds.set(key, k);
  }
  const order = (c: FinderCategory) => FINDER_CATEGORIES.indexOf(c);

  // The rows that match: every word typed, or for an address or a range, what holds part of it.
  const looked = lookupKind(query.q);
  const range = looked === "address" || looked === "range" ? parseCidr(query.q.trim()) : null;
  const words = searchWords(query.q);
  const matches = all.filter(({ row, hay }) => {
    if (query.category && row.category !== query.category) return false;
    if (query.kind && `${row.provider}|${row.kind}` !== query.kind) return false;
    if (query.exposed && !row.exposure) return false;
    if (query.issues && !totalScored(row.findings)) return false;
    if (
      range &&
      row.addresses.some((ip) => {
        const c = parseCidr(ip);
        return !!c && contains(range, c);
      })
    )
      return true;
    return holdsWords(hay, words);
  });
  matches.sort(
    (a, b) =>
      order(a.row.category) - order(b.row.category) ||
      totalScored(b.row.findings) - totalScored(a.row.findings) ||
      Number(!!b.row.exposure) - Number(!!a.row.exposure) ||
      a.row.kind.localeCompare(b.row.kind) ||
      a.row.name.localeCompare(b.row.name),
  );

  // Whether each shown row is on its entity's map, so its paths can be asked for.
  const maps = new Map<number, { m: EntityMap; ids: Set<string> } | null>();
  const mapOf = (entityId: number) => {
    if (!maps.has(entityId)) {
      const m = entityMap(repo, entityId, limit);
      maps.set(entityId, m ? { m, ids: new Set(m.structure.drafts.map((d) => d.node.id)) } : null);
    }
    return maps.get(entityId) ?? null;
  };
  const reachable = (row: FinderRow): FinderRow => {
    if (!row.reach) return row;
    const p = new URLSearchParams(row.reach);
    const at = mapOf(row.entityId);
    const id = p.get("kind") ? `res:${row.accountId}:${p.get("region")}:${p.get("kind")}:${p.get("id")}` : p.get("node");
    return id && !at?.ids.has(id) ? { ...row, reach: null } : row;
  };
  const offset = Math.max(0, Math.min(query.offset, Math.max(0, matches.length - 1)));

  let lookup: FinderLookup | null = null;
  if (looked && !query.every) {
    const inView = [...new Set(scope.accounts.map((a) => a.entityId))].map((id) => entities.get(id)).filter((e): e is Entity => !!e);
    lookup = {
      kind: looked,
      value: query.q.trim(),
      entities: inView.flatMap((entity) => {
        const at = mapOf(entity.id);
        if (!at) return [];
        // The whole entity: what holds an address can be in an account of the entity outside the view.
        const entries = onePerName(at.m.scans.flatMap((s) => accountEntries(repo, s.account, s.entity)));
        return [lookupIn(repo, looked, query.q.trim(), at.m, entity, entries, reachable)];
      }),
    };
  }

  return {
    scan: scanMeta(scans),
    kinds: [...kinds.values()].sort((a, b) => order(a.category) - order(b.category) || b.total - a.total || a.kind.localeCompare(b.kind)),
    rows: (query.every ? matches.slice(0, FINDER_EVERY) : matches.slice(offset, offset + FINDER_PAGE)).map((e) => reachable(e.row)),
    total: matches.length,
    all: all.length,
    offset,
    lookup,
    coverage: coverage(scans),
  };
}
