// Public DNS answers for the names the mock platforms' DNS records point at, so a
// scan of a mock account looks them up without the network. Each platform's mock
// answers cloudflare-dns.com for the names in its own table and passes every other
// name on, so it never hides the answers of Sonar's mock (dev/mock/internet.ts).
// test/dangling-dns.test.ts fails when a mock platform's scan asks about a name
// its table doesn't have.

/** How public DNS answers a name: its status for an A lookup (0 exists, 3 NXDOMAIN), and for SOA when that differs. */
export interface MockName {
  status: number;
  /** 2 (SERVFAIL) or 5 (REFUSED): the nameservers a subdomain is delegated to don't serve it. */
  soa?: number;
}

export type MockDoh = Record<string, MockName>;

export const EXISTS: MockName = { status: 0 };
export const NXDOMAIN: MockName = { status: 3 };
/** A delegated subdomain whose nameservers answer SERVFAIL for it. */
export const LAME: MockName = { status: 2, soa: 2 };

/** The answer for a DoH request whose name is in the table; null for any other request. */
export function mockDoh(url: URL, table: MockDoh): Response | null {
  if (url.hostname !== "cloudflare-dns.com") return null;
  const name = (url.searchParams.get("name") || "").toLowerCase().replace(/\.$/, "");
  const entry = table[name];
  if (!entry) return null;
  const type = url.searchParams.get("type") || "A";
  const status = type === "SOA" ? (entry.soa ?? entry.status) : entry.status;
  // TEST-NET-1: an address that is nobody's.
  const answers = status === 0 && type === "A" ? [{ name, type: 1, TTL: 300, data: "192.0.2.53" }] : [];
  return new Response(JSON.stringify({ Status: status, Answer: answers }), { headers: { "content-type": "application/dns-json" } });
}
