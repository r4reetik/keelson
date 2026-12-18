// Where an organization's CI jobs come from, for known addresses
// (src/shared/known-addresses.ts). A larger runner GitHub hosts can have static
// address ranges that only this organization's jobs use, so an allowlist that
// names one lets in its own CI. GitHub gives no address for a self-hosted runner,
// only its name: the entity's cloud machines are looked through for it when an
// address is labelled (src/store/own-addresses.ts). GitHub's standard runners
// share Azure's addresses with everyone, so they are never the organization's.

import { holdersOf } from "../../core/addresses.ts";
import type { AddressHolder } from "../../shared/known-addresses.ts";
import type { GithubInventory } from "./types.ts";

export const addressHolders = (inv: GithubInventory): AddressHolder[] =>
  holdersOf(
    (inv.hostedRunners ?? []).flatMap((r) => r.ranges.map((ip): AddressHolder => ({ ip, what: `GitHub-hosted runner ${r.name}`, region: "", kind: "runner" }))),
  );

/** The names of every self-hosted runner, the organization's and its repositories' own. */
export const runnerNames = (inv: GithubInventory): string[] => [
  ...new Set([...(inv.runners ?? []), ...inv.repos.flatMap((r) => r.runners ?? [])].map((r) => r.name).filter(Boolean)),
];
