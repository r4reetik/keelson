// The vendors' published address lists for the mock (src/core/public-ranges.ts):
// every file Keelson reads answers here in its vendor's own format, so the
// readers are tried on the shapes they meet, and the mock never opens a
// connection. Every range is fictional: IPv4 from the documentation and
// benchmarking space, and as many IPv6 ranges as a whole copy holds from
// 3fff::/20, set aside for documentation in 2024, one /32 per file. AWS's file
// is also what the mock AWS answers its scans with (dev/mock/aws.ts), so both
// read the same.

import { PUBLIC_SOURCES, type PublicSource } from "../../src/shared/public-ranges.ts";

/** IPv4 ranges a few vendors' lists hold, so the mock shows them by name. */
export const MOCK_VENDOR = {
  /** AWS's EC2 range in the mock, which the mock clouds' addresses and a Google Cloud rule use. */
  aws: "198.51.100.0/24",
  githubHooks: "198.19.200.0/24",
  zscaler: "198.19.204.0/22",
  /** Netskope NewEdge's, apart from the mock's own Netskope egress entry (dev/mock/addresses.ts), which is a customer's dedicated range. */
  netskope: "198.19.212.0/24",
  /** On Netskope's page, in the table after NewEdge's: another product's, which Keelson doesn't read as NewEdge's. */
  netskopeRedTeam: "198.19.213.16/28",
  datadog: "198.19.208.0/25",
  stripe: "198.19.209.10",
  pingdom: "198.19.209.20",
} as const;

/** What the mock answers; tests change it to see how Keelson takes a vendor's failure. */
export const mockRanges = {
  /** Files (by source ID) that answer 503. */
  down: new Set<string>(),
  /** Files that answer something that isn't their list. */
  broken: new Set<string>(),
  /** Files that answer with fewer ranges than a whole copy holds. */
  short: new Set<string>(),
  /** Files whose answer also names a private range and one far too wide for any vendor. */
  bad: new Set<string>(),
  /** Every address asked for, in order. */
  asked: [] as string[],
  /** How many answers were "not modified". */
  notModified: 0,
  /** Changes every file's ranges, as a vendor's next publication does. */
  edition: 1,
};

/** The /32 of 3fff::/20 a file's made-up IPv6 ranges are in. */
const slotOf = (s: PublicSource) => 0x100 + PUBLIC_SOURCES.indexOf(s) * 2 + (mockRanges.edition % 2);
const hex = (n: number) => n.toString(16);

/** n made-up /48s in a file's slot. */
export function filler(slot: number, n: number): string[] {
  return Array.from({ length: n }, (_, i) => `3fff:${hex(slot)}:${hex(i)}::/48`);
}

/** The ranges a file gives each of its lists. */
function rangesOf(s: PublicSource): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  const slot = slotOf(s);
  let at = 0;
  for (const [list, fewest] of Object.entries(s.gives)) {
    const n = mockRanges.short.has(s.id) ? Math.max(0, fewest - 1) : fewest + 2;
    out[list] = filler(slot, n + at).slice(at);
    at += n;
  }
  const v4: Record<string, string> = {
    "github-hooks": MOCK_VENDOR.githubHooks,
    zscaler: MOCK_VENDOR.zscaler,
    netskope: MOCK_VENDOR.netskope,
    datadog: MOCK_VENDOR.datadog,
    "stripe-webhooks": MOCK_VENDOR.stripe,
    pingdom: MOCK_VENDOR.pingdom,
  };
  for (const [list, r] of Object.entries(v4)) if (out[list] && !mockRanges.short.has(s.id)) out[list].unshift(r);
  if (mockRanges.bad.has(s.id)) for (const list of Object.keys(out)) out[list].push("10.1.0.0/16", "40.0.0.0/6", "not a range");
  return out;
}

/** AWS's ip-ranges.json, as the mock AWS answers it too: the EC2 range in AMAZON and EC2, and AMAZON's other ranges in IPv6. */
export function mockAwsRanges(): unknown {
  const s = PUBLIC_SOURCES.find((x) => x.format === "aws")!;
  const r = rangesOf(s);
  // CloudFront's, Route 53's and EC2 Instance Connect's ranges are inside AMAZON's, as they are in AWS's own file.
  const amazon = [...r.aws, ...r.cloudfront, ...r["route53-health"], ...r["ec2-instance-connect"]];
  const v6 = (list: string[], service: string) => list.map((p) => ({ ipv6_prefix: p, region: "us-east-1", service, network_border_group: "us-east-1" }));
  return {
    syncToken: String(mockRanges.edition),
    createDate: "2026-12-09-00-00-00",
    prefixes: [
      { ip_prefix: MOCK_VENDOR.aws, region: "eu-west-1", service: "AMAZON", network_border_group: "eu-west-1" },
      { ip_prefix: MOCK_VENDOR.aws, region: "eu-west-1", service: "EC2", network_border_group: "eu-west-1" },
    ],
    ipv6_prefixes: [
      ...v6(amazon, "AMAZON"),
      ...v6(r.cloudfront, "CLOUDFRONT_ORIGIN_FACING"),
      ...v6(r["route53-health"], "ROUTE53_HEALTHCHECKS"),
      ...v6(r["ec2-instance-connect"], "EC2_INSTANCE_CONNECT"),
    ],
  };
}

/** A file's body in its vendor's format. */
function body(s: PublicSource): string {
  if (mockRanges.broken.has(s.id)) return "<html><body>Service unavailable</body></html>";
  const r = rangesOf(s);
  const one = Object.values(r)[0];
  const split = (list: string[]) => ({ v4: list.filter((x) => !x.includes(":")), v6: list.filter((x) => x.includes(":")) });
  switch (s.format) {
    case "aws":
      return JSON.stringify(mockAwsRanges());
    case "google":
      return JSON.stringify({
        syncToken: "1",
        creationTime: "2026-12-09T00:00:00",
        prefixes: one.map((p) => (p.includes(":") ? { ipv6Prefix: p } : { ipv4Prefix: p })),
      });
    case "oracle":
      return JSON.stringify({
        last_updated_timestamp: "2026-12-09T00:00:00",
        regions: [{ region: "eu-frankfurt-1", cidrs: one.map((cidr) => ({ cidr, tags: ["OCI"] })) }],
      });
    case "csv":
      return `# made-up ranges for the mock\n${one.map((p) => `${p},NL,NL-NH,Amsterdam,`).join("\n")}\n`;
    case "fastly":
      return JSON.stringify({ addresses: split(one).v4, ipv6_addresses: split(one).v6 });
    case "github":
      return JSON.stringify({
        verifiable_password_authentication: false,
        hooks: r["github-hooks"],
        web: r.github.slice(0, 10),
        api: r.github.slice(10, 20),
        git: r.github.slice(20),
        // Azure's shared ranges, which Keelson doesn't read as GitHub's.
        actions: ["3fff:fff::/48"],
      });
    case "atlassian":
      return JSON.stringify({ creationDate: "2026-12-09T00:00:00", items: one.map((cidr) => ({ cidr, product: ["jira"], direction: ["egress"] })) });
    case "okta":
      return JSON.stringify({ us_cell_1: { ip_ranges: one.slice(0, 2) }, eu_cell_1: { ip_ranges: one.slice(2) } });
    case "zscaler":
      return JSON.stringify({
        [new URL(s.url).pathname.split("/")[2]]: {
          "continent : EMEA": { "city : Amsterdam II": one.map((range) => ({ range, vpn: "ams2-vpn.mock.example", gre: "" })) },
        },
      });
    case "netskope": {
      // A documentation page, as Netskope's: a table of NewEdge's ranges, another product's after it, and search data
      // that repeats every range.
      const rows = (list: string[]) => list.map((r) => `<tr><td class="column-1">${r}</td><td class="column-2">${r}</td></tr>`).join("");
      return [
        `<html><head><title>NewEdge IP Ranges for Allowlisting</title></head><body><nav><table><tr><td>192.0.2.0/24</td></tr></table></nav>`,
        `<h1 class="page-title">NewEdge IP Ranges for Allowlisting</h1><p>Allowlist the IP ranges listed below.</p>`,
        `<table><thead><tr><th>CIDR Notation</th><th>IP Address Range</th></tr></thead><tbody>${rows(one)}</tbody></table>`,
        `<h2>AI Red Team IP Ranges for Allowlisting</h2><table><tbody>${rows([MOCK_VENDOR.netskopeRedTeam])}</tbody></table>`,
        `<script>{"ranges":"${[...one, MOCK_VENDOR.netskopeRedTeam].join(",")}"}</script></body></html>`,
      ].join("\n");
    }
    case "microsoft365":
      return JSON.stringify([
        { id: 1, serviceArea: "Exchange", ips: one.slice(0, 5) },
        { id: 2, serviceArea: "Common", urls: ["*.mock.example"] },
        { id: 3, ips: one.slice(5) },
      ]);
    case "datadog":
      return JSON.stringify({
        version: 1,
        synthetics: { prefixes_ipv4: split(one).v4, prefixes_ipv6: split(one).v6.slice(0, 3) },
        webhooks: { prefixes_ipv4: [], prefixes_ipv6: split(one).v6.slice(3) },
        // Where customers send data to, which Keelson doesn't read as Datadog's requests.
        logs: { prefixes_ipv4: ["192.0.2.200/32"], prefixes_ipv6: [] },
      });
    case "stripe":
      return JSON.stringify({ WEBHOOKS: one.map((p) => p.replace(/\/(32|128)$/, "")) });
    case "lines":
      return `${one.map((p) => p.replace(/\/(32|128)$/, "")).join("\n")}\n`;
  }
}

/** Answers every vendor's file. Returns a function that puts the previous fetch back. */
export function installMockRanges(): () => void {
  const real = globalThis.fetch;
  const byUrl = new Map(PUBLIC_SOURCES.map((s) => [new URL(s.url).href, s]));
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(typeof input === "string" || input instanceof URL ? input : input.url);
    const s = byUrl.get(url.href);
    if (!s || (init?.method ?? "GET") !== "GET") return real(input, init);
    mockRanges.asked.push(url.href);
    if (mockRanges.down.has(s.id)) return new Response("Service unavailable", { status: 503 });
    const etag = `"mock-${s.id}-${mockRanges.edition}"`;
    if (new Headers(init?.headers).get("if-none-match") === etag) {
      mockRanges.notModified++;
      return new Response(null, { status: 304, headers: { etag } });
    }
    const type = s.format === "csv" || s.format === "lines" ? "text/plain" : s.format === "netskope" ? "text/html" : "application/json";
    return new Response(body(s), { headers: { "content-type": type, etag } });
  }) as typeof fetch;
  return () => {
    globalThis.fetch = real;
  };
}
