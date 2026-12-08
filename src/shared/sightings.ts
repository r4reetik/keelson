// What Sonar saw from outside on the addresses a cloud finding is about: a security
// group, firewall rule or database that lets the internet in on a port says whether
// Shodan, when Sonar last asked it, saw that port answering there. Joined when findings
// are read (src/server/sightings.ts), from the entity's latest scans, never stored with
// a finding, and never a change of severity: Shodan's data is its own scans', and a
// port it didn't report may still be open.

/** One port Shodan reported on an address. */
export interface SightedPort {
  port: number;
  /** "tcp" or "udp"; null when Shodan didn't say (InternetDB). */
  transport: string | null;
  /** "OpenSSH 8.9p1": what answered, when the full API named it. */
  product: string | null;
}

/**
 * What Sonar knows of one address the finding is about:
 * - seen: Shodan reported at least one of the finding's ports answering there (any port, for a finding about every port).
 * - quiet: Shodan knew the address but reported none of the finding's ports; `ports` are the ones it did report.
 * - nothing: Shodan had nothing on the address.
 * - unanswered: Sonar asked, and Shodan couldn't be asked or didn't answer.
 * - unasked: the address is the finding's account's, and Sonar's latest scan didn't ask about it (the account's scan is
 *   newer, or Sonar left the address out).
 */
export type SightingStatus = "seen" | "quiet" | "nothing" | "unanswered" | "unasked";

export interface Sighting {
  ip: string;
  status: SightingStatus;
  /** The ports seen that the finding is about ("seen"), or every port Shodan reported there ("quiet"); at most MAX_SIGHTED_PORTS. */
  ports: SightedPort[];
  /** Which Shodan answered: the full API or InternetDB; null for a scan from before Keelson kept it, or nothing asked. */
  via: "api" | "internetdb" | null;
  /** When Shodan last saw the address: the full API only. */
  lastSeen: string | null;
}

export interface SightingsView {
  /** When the Sonar scan that asked Shodan finished. */
  askedAt: string;
  /** The ports the finding is about; null when it is about every port (a rule that allows all traffic). */
  about: number[] | null;
  /** Seen first, at most MAX_SIGHTINGS addresses. */
  items: Sighting[];
  /** Any address seen: the Findings page's "Seen from the internet" filter. */
  seen: boolean;
}

export const MAX_SIGHTINGS = 10;
export const MAX_SIGHTED_PORTS = 20;

/** The Findings page filter's values, as they read in the menu and on the chip. */
export const SEEN_LABEL = { yes: "Shodan saw it answering", no: "Shodan didn't report it" } as const;
export type SeenFilter = keyof typeof SEEN_LABEL;

/** Whether a finding passes the "Seen from the internet" filter: "no" is only for findings whose addresses Shodan answered for. */
export function matchesSeen(s: SightingsView | null | undefined, want: string): boolean {
  if (!s) return false;
  if (want === "yes") return s.seen;
  if (want === "no") return !s.seen && s.items.some((i) => i.status === "quiet" || i.status === "nothing");
  return true;
}

const isoDay = (s: string) => s.slice(0, 10);

/** "tcp 22 (OpenSSH 8.9p1) and 443", "ports 443 and 5432" when Shodan's InternetDB didn't say the transport. */
export function portsText(ports: SightedPort[], withProducts = true): string {
  const byTransport = new Map<string, SightedPort[]>();
  for (const p of ports) byTransport.set(p.transport ?? "port", [...(byTransport.get(p.transport ?? "port") ?? []), p]);
  const parts = [...byTransport].map(([t, ps]) => {
    const nums = ps.map((p) => `${p.port}${withProducts && p.product ? ` (${p.product})` : ""}`);
    const word = t === "port" && nums.length > 1 ? "ports" : t;
    return `${word} ${nums.length > 1 ? `${nums.slice(0, -1).join(", ")} and ${nums.at(-1)}` : nums[0]}`;
  });
  return parts.join("; ");
}

/** "tcp 22", "tcp 22 or 3389", "any port". */
const aboutText = (about: number[] | null) =>
  !about?.length ? "any port" : `tcp ${about.length > 1 ? `${about.slice(0, -1).join(", ")} or ${about.at(-1)}` : about[0]}`;

const shodanName = (via: Sighting["via"]) => (via === "internetdb" ? "Shodan's InternetDB" : "Shodan");

/**
 * One address in a sentence that says only what is true: what Shodan reported and when, or that it didn't report a
 * port when Sonar asked. Never that a port is closed. `day` formats a date (ISO days by default: the CSV and tests).
 */
export function sightingText(s: Sighting, v: Pick<SightingsView, "askedAt" | "about">, day: (iso: string) => string = isoDay): string {
  const asked = `when Sonar asked on ${day(v.askedAt)}`;
  switch (s.status) {
    case "seen":
      return `${shodanName(s.via)} saw ${portsText(s.ports)} answering on ${s.ip}${s.lastSeen ? `, last on ${day(s.lastSeen)}` : ` (Sonar asked on ${day(v.askedAt)})`}.`;
    case "quiet":
      return `${shodanName(s.via)} didn't report ${aboutText(v.about)} on ${s.ip} ${asked}${s.ports.length ? `; it reported ${portsText(s.ports, false)}` : ""}.`;
    case "nothing":
      return `${shodanName(s.via)} had nothing on ${s.ip} ${asked}.`;
    case "unanswered":
      return `Sonar couldn't get Shodan's answer for ${s.ip} on its scan of ${day(v.askedAt)}.`;
    case "unasked":
      return `Sonar's latest scan, on ${day(v.askedAt)}, didn't ask Shodan about ${s.ip}.`;
  }
}

/** The whole view in one line, for the CSV: what was seen, or what wasn't reported. */
export function sightingsLine(v: SightingsView | null | undefined): string {
  if (!v) return "";
  const shown = v.items.filter((i) => i.status !== "unasked" && i.status !== "unanswered");
  return (shown.length ? shown : v.items).map((i) => sightingText(i, v)).join(" ");
}
