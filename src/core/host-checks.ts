// The checks every cloud runs over what it knows from inside its servers (an EC2
// instance's Amazon Inspector findings, or its package inventory matched with
// Grype): a vulnerability attackers are exploiting, and critical or high ones with
// a fix. One set of definitions, given each platform's own check IDs, like the
// image checks (./image-checks.ts) they mirror.
//
// A finding is one per server. How the internet reaches it sets the severity, as
// for images: the check's own severity when it is internet-facing, one step lower
// inside the network. A server whose inside wasn't read is neither passed nor
// failed, and one whose inside was read only in part can fail but never pass.

import type { CheckMeta, Report } from "./checks/define.ts";
import type { Category } from "./categories.ts";
import type { Confidence, Severity } from "./types.ts";
import type { EvidenceStep } from "../shared/api.ts";
import type { HostVuln } from "../shared/hosts.ts";
import { likelyStep, publicExploitIn } from "../shared/exploitation.ts";

export interface HostCheckIds<K extends string, F extends string> {
  /** A vulnerability on CISA's list of known exploited vulnerabilities. */
  exploited: K;
  /** Critical or high vulnerabilities with a fixed version. */
  fixable: F;
}

const UPDATE =
  "1. Update the packages named here with the operating system's package manager (apt, dnf or yum), or patch the fleet with Systems Manager Patch Manager or your own tooling, and restart what uses them. 2. Where the fix needs a newer image, replace the server from an updated one. 3. Where there is no fix yet, limit who can reach the server until there is.";

/**
 * The host checks' metadata for one platform. `requires.hosts` are the sources that list servers (what the inside is
 * read for); `kev` is CISA's list. The inside's own sources (Inspector, an inventory, Grype) aren't required: a server
 * whose inside couldn't be read is left out, so the others are still judged.
 */
export function hostCheckMeta<K extends string, F extends string, S extends string>(
  ids: HostCheckIds<K, F>,
  requires: { hosts: S[]; kev: S[] },
  o: { category: Category; docs: string; server: string },
): Record<K | F, CheckMeta<S>> {
  return {
    [ids.exploited]: {
      category: o.category,
      severity: "critical",
      docs: o.docs,
      requires: [...requires.hosts, ...requires.kev],
      title: `${o.server[0].toUpperCase()}${o.server.slice(1)} has a vulnerability attackers are exploiting`,
      why: `A package installed on the ${o.server} has a vulnerability on CISA's list of known exploited vulnerabilities (cisa.gov/known-exploited-vulnerabilities-catalog). Attackers already have working exploits for it, and a server the internet reaches is where they try them first.`,
      fix: UPDATE,
    },
    [ids.fixable]: {
      category: o.category,
      severity: "high",
      docs: o.docs,
      requires: requires.hosts,
      title: `${o.server[0].toUpperCase()}${o.server.slice(1)} has critical or high vulnerabilities with a fix`,
      why: `Packages installed on the ${o.server} have known critical or high vulnerabilities, and the operating system's vendor has published fixed versions. Until they are installed, each is a known way in.`,
      fix: UPDATE,
    },
  } as Record<K | F, CheckMeta<S>>;
}

/** One server and what is known from inside it. */
export interface HostInput {
  zone: string | null;
  resource: string;
  link: string | null;
  /** Who read the inside, for the evidence: "Amazon Inspector", "Systems Manager inventory, matched with Grype". */
  source: string;
  scannedAt: string | null;
  os: string | null;
  vulns: HostVuln[];
  /** The inside was read only in part: a failure is reported, a pass isn't. */
  truncated: boolean;
  /** Whether the internet reaches it (null: couldn't tell, judged as inside the network), and how, in words. */
  internet: boolean | null;
  via: string[];
  /** "likely" when the vulnerabilities are matched by Keelson from a package list rather than by the cloud's own scanner. */
  confidence?: Confidence;
}

const lower = (s: Severity): Severity => (s === "critical" ? "high" : s === "high" ? "medium" : "low");
const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;
const packageText = (v: HostVuln) => `${v.pkg} ${v.version}${v.fixedIn ? ` → ${v.fixedIn}` : ""} (${v.id})`;

/** Runs the host checks over the servers whose inside was read. */
export function reportHosts<K extends string, F extends string>(ids: HostCheckIds<K, F>, hosts: HostInput[], report: Report<K | F>): void {
  for (const h of hosts) {
    const at = { zone: h.zone, resource: h.resource, link: h.link };
    const reach = h.internet === true ? `The internet reaches it through ${h.via.join(" and ")}.` : "";
    const chain = (what: string, about: HostVuln[]): EvidenceStep[] => [
      {
        label: "Inside",
        value: `${h.source}${h.os ? `, ${h.os}` : ""}${h.scannedAt ? `, read on ${h.scannedAt.slice(0, 10)}` : ""}${h.truncated ? ", in part" : ""}`,
      },
      { label: "Found", value: what },
      // Which of them a public exploit or FIRST's EPSS says are likely to be used: said here, never a change of severity.
      ...[likelyStep(about)].flatMap((x) => (x ? [x] : [])),
      {
        label: "Reachable",
        value: h.internet === true ? h.via.join("; ") : h.internet === false ? "Only from inside the network" : "Not known: rated as inside the network",
      },
    ];

    // The worst of a finding's vulnerabilities that a public exploit exists for, kept with the finding: an attack path's
    // rating reads it from there (src/shared/attack.ts). It changes nothing of the finding's own severity.
    const exploitOf = (about: HostVuln[]) => {
      const exploit = publicExploitIn(about);
      return exploit ? { exploit } : {};
    };

    const exploited = h.vulns.filter((v) => v.kev);
    if (exploited.length) {
      const what = `${plural(new Set(exploited.map((v) => v.id)).size, "known exploited vulnerability", "known exploited vulnerabilities")}: ${exploited.slice(0, 3).map(packageText).join(", ")}`;
      report(ids.exploited, {
        ...at,
        pass: false,
        severity: h.internet === true ? "critical" : "high",
        confidence: h.confidence,
        detail: `${what}. ${reach}`.trim(),
        evidence: { chain: chain(what, exploited), ...exploitOf(exploited) },
      });
    } else if (!h.truncated) report(ids.exploited, { ...at, pass: true });

    const fixable = h.vulns.filter((v) => v.fixedIn && (v.severity === "critical" || v.severity === "high"));
    if (fixable.length) {
      const critical = new Set(fixable.filter((v) => v.severity === "critical").map((v) => v.id)).size;
      const high = new Set(fixable.filter((v) => v.severity === "high").map((v) => v.id)).size;
      const base: Severity = critical ? "high" : "medium";
      const counts = [critical ? `${critical} critical` : "", high ? `${high} high` : ""].filter(Boolean).join(" and ");
      const what = `${counts} ${critical + high === 1 ? "vulnerability" : "vulnerabilities"} with a fix: ${fixable.slice(0, 3).map(packageText).join(", ")}`;
      report(ids.fixable, {
        ...at,
        pass: false,
        severity: h.internet === true ? base : lower(base),
        confidence: h.confidence,
        detail: `${what}. ${reach}`.trim(),
        evidence: { chain: chain(what, fixable), ...exploitOf(fixable) },
      });
    } else if (!h.truncated) report(ids.fixable, { ...at, pass: true });
  }
}
