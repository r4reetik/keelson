// A group's CI runners and where each connects from, for known addresses
// (src/shared/known-addresses.ts): its own and its subgroups', its projects', and
// on an instance its users host the instance's too (gitlab.com's instance runners
// are GitLab's own, for everyone). GitLab says which address a runner's machine
// was last seen at, one request per runner. That is where it connects from, not
// an address it holds: an office's or a provider's NAT can be behind it, so the
// label says whose it is and nothing is decided from it. A runner with no such
// address is looked for by name among the entity's cloud machines
// (src/store/own-addresses.ts).

import { holdersOf } from "../../core/addresses.ts";
import { pool } from "../../core/cloudflare.ts";
import { runnersText, type AddressHolder } from "../../shared/known-addresses.ts";
import type { GitlabClient, GitlabError, Json } from "./client.ts";
import type { GitlabInventory, GitlabProject, GitlabRunner } from "./types.ts";

/** Runners whose machines are asked about: one request each. An autoscaled fleet is one runner with many machines. */
const MAX_RUNNERS = 200;
const CONCURRENCY = 6;
/** gitlab.com's own address: its instance runners run everyone's jobs. */
const SAAS = "https://gitlab.com";

const nameOf = (r: Json): string => String(r?.description || r?.name || `#${r?.id}`);

export async function readRunners(client: GitlabClient, projects: GitlabProject[]): Promise<GitlabRunner[] | null> {
  const found = new Map<number, Json>();
  let complete = true;
  const list = async (path: string) => {
    const got = await client.list<Json>("runners", path);
    if (!got) complete = false;
    for (const r of got ?? []) if (r?.id && r.paused !== true) found.set(Number(r.id), r);
  };
  const active = projects.filter((p) => !p.archived);
  // A group's list has its own runners and its parents', never its subgroups': each group that holds a project is asked.
  const groups = new Set([client.groupId, ...active.flatMap((p) => p.groupId ?? [])]);
  await pool(
    [
      ...[...groups].map((id) => `/groups/${id}/runners?type=group_type`),
      ...active.map((p) => `/projects/${p.id}/runners?type=project_type`),
      ...(client.base === SAAS ? [] : [`/groups/${client.groupId}/runners?type=instance_type`]),
    ],
    CONCURRENCY,
    list,
  );

  const runners = new Map<number, GitlabRunner>([...found].map(([id, r]) => [id, { name: nameOf(r), ips: r.ip_address ? [String(r.ip_address)] : [] }]));
  const online = [...found.values()].filter((r) => r.online === true).slice(0, MAX_RUNNERS);
  await pool(online, CONCURRENCY, async (r) => {
    try {
      const machines = await client.raw(`/runners/${Number(r.id)}/managers?per_page=100`);
      const ips = (Array.isArray(machines) ? (machines as Json[]) : []).flatMap((m) => (m?.status === "online" && m.ip_address ? [String(m.ip_address)] : []));
      runners.get(Number(r.id))!.ips.push(...ips);
    } catch (e) {
      // An instance runner's machines are told only to the instance's administrators, and an older GitLab has no such list.
      if (r.runner_type === "instance_type" || (e as GitlabError).status === 404) return;
      client.note("runners", false, e);
      complete = false;
    }
  });
  const all = [...runners.values()].map((r) => ({ ...r, ips: [...new Set(r.ips)] })).sort((a, b) => a.name.localeCompare(b.name));
  return complete || all.length ? all : null;
}

export const addressHolders = (inv: GitlabInventory): AddressHolder[] => {
  const at = new Map<string, string[]>();
  for (const r of inv.runners ?? []) for (const ip of r.ips) at.set(ip, [...(at.get(ip) ?? []), r.name]);
  return holdersOf([...at].map(([ip, names]): AddressHolder => ({ ip, what: runnersText(names), region: "", kind: "runner", seen: true })));
};

/** The names of the runners with no public address of their own to say. */
export const runnerNames = (inv: GitlabInventory): string[] => {
  const placed = new Set(addressHolders(inv).map((h) => h.ip));
  return [...new Set((inv.runners ?? []).filter((r) => !r.ips.some((ip) => placed.has(ip))).map((r) => r.name))];
};
