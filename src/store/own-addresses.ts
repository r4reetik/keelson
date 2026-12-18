// An entity's own public addresses: what each of its accounts' latest finished
// scans says it holds (ScanSnapshot.addressHolders), and its CI runners that a
// platform only names, found by that name among its cloud machines. Known
// addresses use them to say that a rule lets in the entity's own machines. Never
// another entity's: an address is only "own" inside the entity whose account
// holds it, and a runner is only looked for among that entity's machines.
//
// A snapshot can be tens of megabytes and these are small lists inside it, so
// they are taken out by SQLite and kept until the account's next scan, once per
// store: the SQL data's writer makes a Repo for every batch and shares it too.

import { createHash } from "node:crypto";
import type { Store } from "./db.ts";
import type { ScanSnapshot } from "../shared/api.ts";
import { OWN_LABELS, runnersText, type AddressHolder, type CloudMachine, type HeldAddress } from "../shared/known-addresses.ts";
import { displayName } from "../shared/scope.ts";

/** What one account's scan says of addresses: the parts of its snapshot this reads. */
export type AddressParts = Pick<ScanSnapshot, "addressHolders" | "machines" | "runners">;

const KEPT = new WeakMap<Store, Map<string, { scanId: number; parts: AddressParts }>>();

const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x) => typeof x === "string") : []);

/** The parts as a snapshot holds them; a row in another shape is left out rather than failing the page. */
function readParts(json: string | null | undefined): AddressParts {
  let parts: unknown;
  try {
    parts = JSON.parse(json || "[]");
  } catch {
    return {};
  }
  const [holders, machines, runners] = (Array.isArray(parts) ? parts : []) as unknown[];
  const rows = <T>(v: unknown) => (Array.isArray(v) ? v : []) as Partial<T>[];
  return {
    addressHolders: rows<AddressHolder>(holders).flatMap((h) =>
      typeof h?.ip === "string" && typeof h.what === "string"
        ? [
            {
              ip: h.ip,
              what: h.what,
              region: String(h.region ?? ""),
              kind: h.kind && Object.hasOwn(OWN_LABELS, h.kind) ? h.kind : "address",
              ...(h.seen ? { seen: true as const } : {}),
            },
          ]
        : [],
    ),
    machines: rows<CloudMachine>(machines).flatMap((m) =>
      typeof m?.what === "string" ? [{ what: m.what, region: String(m.region ?? ""), names: strings(m.names), ips: strings(m.ips) }] : [],
    ),
    runners: strings(runners),
  };
}

/** An AWS or Alibaba Cloud instance ID inside a longer name, as autoscaled runners are often called. */
const INSTANCE_ID = /(?:^|[^a-z0-9])(i-[0-9a-z]{8,})(?=$|[^0-9a-z])/;

/**
 * The machines a runner's name can be: the one whose ID it carries, else the ones called that. Several machines can
 * share a name; they count only when they all go out through the same addresses, since then it doesn't matter which it is.
 */
function machinesOf(name: string, byName: ReadonlyMap<string, CloudMachine[]>): CloudMachine[] {
  const k = name.trim().toLowerCase();
  const id = INSTANCE_ID.exec(k)?.[1];
  // AWS's hostnames come with their domain on some systems: ip-10-0-1-5.ec2.internal.
  const found = (id && byName.get(id)) || byName.get(k) || byName.get(/^(ip-\d[\d-]*)\./.exec(k)?.[1] ?? "") || [];
  const same = new Set(found.map((m) => [...m.ips].sort().join(" ")));
  return same.size === 1 ? found : [];
}

/**
 * Every own address of one entity, from what each of its accounts' scans say: what they hold, and where the runners a
 * platform only names go out, when one of the entity's cloud machines has that name.
 */
export function joinOwn(accounts: readonly { id: string; name: string; parts: AddressParts }[]): HeldAddress[] {
  const byName = new Map<string, CloudMachine[]>();
  for (const a of accounts) for (const m of a.parts.machines ?? []) for (const n of new Set(m.names)) byName.set(n, [...(byName.get(n) ?? []), m]);
  return accounts.flatMap((a) => {
    const by = { accountId: a.id, account: a.name };
    const held = (a.parts.addressHolders ?? []).map((h): HeldAddress => ({ ...h, ...by }));
    const runsAt = new Map<string, { names: string[]; machine: CloudMachine }>();
    for (const name of byName.size ? (a.parts.runners ?? []) : []) {
      const [machine] = machinesOf(name, byName);
      for (const ip of machine?.ips ?? []) {
        const at = runsAt.get(ip);
        if (at) at.names.push(name);
        else runsAt.set(ip, { names: [name], machine });
      }
    }
    const have = new Set(held.map((h) => h.ip));
    for (const [ip, { names, machine }] of runsAt) {
      if (have.has(ip)) continue;
      const what = `${runnersText(names)}${names.length === 1 ? ` on ${machine.what}` : ""}`;
      held.push({ ip, what, region: machine.region, kind: "runner", ...by });
    }
    return held;
  });
}

/** Every public address the entity's accounts hold, with the account by the name the app shows. */
export function ownAddresses(store: Store, entityId: number): HeldAddress[] {
  let kept = KEPT.get(store);
  if (!kept) KEPT.set(store, (kept = new Map()));
  const accounts = store.all<{ id: string; name: string; alias: string | null; scan: number | null }>(
    `SELECT a.id, a.name, a.alias,
       (SELECT s.id FROM scans s WHERE s.account_id = a.id AND s.status = 'done' ORDER BY s.id DESC LIMIT 1) AS scan
     FROM accounts a WHERE a.entity_id = ? ORDER BY a.position, a.added_at, a.id`,
    entityId,
  );
  return joinOwn(
    accounts.flatMap((a) => {
      if (a.scan == null) return [];
      let had = kept.get(a.id);
      if (had?.scanId !== a.scan) {
        // One read of the snapshot for the three: each json_extract would parse all of it again.
        const row = store.get<{ parts: string | null }>(
          "SELECT json_extract(snapshot, '$.addressHolders', '$.machines', '$.runners') AS parts FROM scans WHERE id = ?",
          a.scan,
        );
        had = { scanId: a.scan, parts: readParts(row?.parts) };
        kept.set(a.id, had);
      }
      return [{ id: a.id, name: displayName(a), parts: had.parts }];
    }),
  );
}

/** A hash of the addresses and what each is for: it changes exactly when the labels they give do. "" for none. */
export function ownAddressesVersion(held: readonly HeldAddress[]): string {
  if (!held.length) return "";
  const rows = [...new Set(held.map((h) => `${h.ip} ${h.kind}${h.seen ? " seen" : ""}`))].sort();
  return createHash("sha256").update(rows.join("\n")).digest("hex").slice(0, 32);
}

/** Drops what is kept: for whoever rewrites a done scan's snapshot behind the store, as a test does. */
export const forgetOwnAddresses = (store: Store): void => void KEPT.delete(store);
