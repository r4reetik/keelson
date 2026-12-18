// Known addresses for the mock (src/shared/known-addresses.ts): a zero trust
// service's egress ranges and a partner bank's for every entity, an office and a
// colocated server for Mock Group only, and an office for Other Ltd that Mock
// Group's findings must never name. The mock clouds' rules admit these ranges beside 0.0.0.0/0, so
// findings read "open to Head office, Netskope and the internet". Every range is
// one set aside for documentation or benchmarking, so none is anyone's.

import type { Repo } from "../../src/store/repo.ts";

/** Netskope's stand-in egress ranges (benchmarking space), a partner bank's (TEST-NET-1), and an office's. */
export const MOCK_KNOWN = {
  netskope: "198.18.0.0/23",
  netskope6: "2001:db8:5e00::/40",
  bank: "192.0.2.0/25",
  office: "192.0.2.128/28",
  /** Other Ltd's office: admitted by Mock Group's database group, where it must read as Unknown. */
  otherOffice: "198.19.7.0/24",
  /** The staging and VPN server at a hosting provider (dev/mock/internet.ts), which no connected account holds. */
  colo: "203.0.113.40",
} as const;

/**
 * The AWS account's NAT gateway goes out through this address, which nobody names: Alibaba Cloud's RDS whitelist and a
 * Cloud SQL instance's authorized networks let it in, so its private machines reach them, and scans say whose it is.
 */
export const MOCK_AWS_NAT_IP = "198.51.100.90";

/**
 * Where the rest of Mock Group's own traffic comes from, one per platform that says. The first four are held for it
 * alone; others may share the last three. The mock clouds' allowlists name them, so a page can say whose each is.
 */
export const MOCK_OWN = {
  /** GitHub's larger runner, "linux-large", with static addresses. */
  githubRunners: "198.51.100.112/30",
  /** The Vercel team's Secure Compute network. */
  vercel: "198.51.100.93",
  /** Cloudflare Gateway's dedicated egress. */
  gateway: "198.51.100.94",
  accelerator: "198.51.100.96",
  /** A GitLab runner on somebody's desk, seen connecting through this address. */
  gitlabRunner: "198.51.100.95",
  /** A Cloudflare Tunnel's connector (dev/mock/cloudflare.ts) and an office named as a Gateway location. */
  tunnel: "203.0.113.50",
  branch: "198.51.100.120/29",
} as const;

export function seedKnownAddresses(repo: Repo): void {
  const entity = (name: string) => repo.entities.list().find((e) => e.name === name)?.id ?? null;
  const by = "admin";
  repo.addresses.put({ cidr: MOCK_KNOWN.netskope, entityId: null, tags: ["Netskope"], note: "Egress ranges, from the Netskope tenant" }, by);
  repo.addresses.put({ cidr: MOCK_KNOWN.netskope6, entityId: null, tags: ["Netskope"], note: null }, by);
  repo.addresses.put({ cidr: MOCK_KNOWN.bank, entityId: null, tags: ["Partner bank", "Payments"], note: "Allowlisted for payout callbacks" }, by);
  const group = entity("Mock Group");
  if (group) {
    repo.addresses.put({ cidr: MOCK_KNOWN.office, entityId: group, tags: ["Head office"], note: "Office NAT" }, by);
    repo.addresses.put({ cidr: `${MOCK_KNOWN.colo}/32`, entityId: group, tags: ["Colocation"], note: "Staging and VPN servers at a hosting provider" }, by);
  }
  const other = entity("Other Ltd");
  if (other) repo.addresses.put({ cidr: MOCK_KNOWN.otherOffice, entityId: other, tags: ["Other Ltd office"], note: null }, by);
}
