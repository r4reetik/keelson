// The public addresses an AWS account holds, and what holds each: its NAT
// gateways (a regional one has no network interface, so they are listed on their
// own), instances, load balancers and databases, Elastic IPs, and the two
// services whose addresses EC2 doesn't list (Lightsail, Global Accelerator). An
// allowlist that names one of them lets in the account's own machines, which is
// what known addresses say with it (src/shared/known-addresses.ts). An internet
// gateway has no address of its own: it only translates the public addresses of
// what is behind it, which are all here.
//
// And the account's machines by the names a CI runner on one could carry, with
// the addresses each goes out through: its own, or the NAT gateway its subnet's
// default route leads to. That is how a runner GitHub only names is found.

import { holdersOf } from "../../core/addresses.ts";
import { items, text, type XmlNode } from "../../core/xml.ts";
import type { AddressHolder, AddressKind, CloudMachine } from "../../shared/known-addresses.ts";
import type { AwsClient, Json } from "./client.ts";
import { rpcAll } from "./services.ts";
import type { AwsElasticIp, AwsInventory, AwsNatGateway, AwsRegion } from "./types.ts";
import { resourceOf } from "./views.ts";

/** The value of a resource's Name tag. */
const nameTag = (n: XmlNode): string | null =>
  text(
    items(n, "tagSet").find((t) => text(t, "key") === "Name"),
    "value",
  ) || null;

/** A NAT gateway with its public addresses; null for a private one, and for one that is gone or never worked. */
export function toNatGateway(n: XmlNode): AwsNatGateway | null {
  const state = text(n, "state");
  if (state === "deleted" || state === "failed") return null;
  const publicIps = items(n, "natGatewayAddressSet").flatMap((a) => text(a, "publicIp") ?? []);
  return publicIps.length ? { id: text(n, "natGatewayId") ?? "", name: nameTag(n), publicIps } : null;
}

/** An Elastic IP with what it is attached to. `serviceManaged` "rnat" is a regional NAT gateway's. */
export function toElasticIp(n: XmlNode): AwsElasticIp | null {
  const ip = text(n, "publicIp");
  if (!ip) return null;
  return {
    ip,
    name: nameTag(n),
    interfaceId: text(n, "networkInterfaceId"),
    instanceId: text(n, "instanceId"),
    managedBy: text(n, "serviceManaged"),
  };
}

/** Lightsail's instances and static IPs in one region. Nothing else of an instance is kept: its answer names its SSH key and user. */
export async function readLightsail(client: AwsClient, region: string): Promise<NonNullable<AwsRegion["lightsail"]>> {
  const [instances, statics] = await Promise.all([
    rpcAll(client, "lightsail", region, "GetInstances", {}, "instances", ["nextPageToken", "pageToken"]),
    rpcAll(client, "lightsail", region, "GetStaticIps", {}, "staticIps", ["nextPageToken", "pageToken"]),
  ]);
  return [
    ...instances.flatMap((i: Json) => (i?.publicIpAddress ? [{ what: `Lightsail instance ${i.name}`, ip: String(i.publicIpAddress) }] : [])),
    ...statics.flatMap((s: Json) =>
      s?.ipAddress
        ? [
            {
              what: s.isAttached && s.attachedTo ? `Lightsail instance ${s.attachedTo}` : `Lightsail static IP ${s.name} that nothing uses`,
              ip: String(s.ipAddress),
            },
          ]
        : [],
    ),
  ];
}

/** Global Accelerator's accelerators, from its one endpoint. */
export async function readAccelerators(client: AwsClient): Promise<NonNullable<AwsInventory["accelerators"]>> {
  const list = await rpcAll(client, "globalaccelerator", "us-west-2", "ListAccelerators", { MaxResults: 100 }, "Accelerators");
  return list.map((a: Json) => ({
    name: String(a?.Name ?? ""),
    ips: (Array.isArray(a?.IpSets) ? a.IpSets : []).flatMap((s: Json) => (Array.isArray(s?.IpAddresses) ? s.IpAddresses.map(String) : [])),
  }));
}

const named = (word: string, name: string | null, id: string): string => `${word} ${name && id ? `${name} (${id})` : name || id}`.trim();

/** AWS's own words on a NAT gateway's interface: "Interface for NAT Gateway nat-0123…". */
const natIn = (description: string | null): string => /\bnat-[0-9a-z]+/.exec(description ?? "")?.[0] ?? "";

function inRegion(r: AwsRegion): (AddressHolder | null)[] {
  const holder = (ip: string | null | undefined, what: string, kind: AddressKind = "address"): AddressHolder | null =>
    ip ? { ip, what, region: r.name, kind } : null;
  // An instance or interface a subnet's default route points at forwards other machines' traffic: a NAT instance.
  const forwards = new Set((r.routeTables ?? []).flatMap((t) => t.forwarders ?? []));
  const interfaces = r.interfaces ?? [];
  const kindOf = (forwarder: boolean): AddressKind => (forwarder ? "nat" : "address");
  const ofInterface = (id: string): { what: string; kind: AddressKind } | null => {
    const i = interfaces.find((x) => x.id === id);
    if (!i) return null;
    if (i.kind === "NAT gateway") return { what: named("NAT gateway", null, natIn(i.owner) || i.id), kind: "nat" };
    const forwarder = forwards.has(i.id) || (i.kind === "instance" && !!i.owner && forwards.has(i.owner));
    return { what: resourceOf(r, i.kind, i.owner, i.id), kind: kindOf(forwarder) };
  };
  const instance = (id: string): { what: string; kind: AddressKind } => ({ what: resourceOf(r, "instance", id, id), kind: kindOf(forwards.has(id)) });
  return [
    // First, since they carry the gateway's own name.
    ...(r.natGateways ?? []).flatMap((g) => g.publicIps.map((ip) => holder(ip, named("NAT gateway", g.name, g.id), "nat"))),
    ...interfaces.map((i) => {
      const of = i.publicIp ? ofInterface(i.id) : null;
      return of && holder(i.publicIp, of.what, of.kind);
    }),
    // An interface names only its primary address: an Elastic IP says what its others are attached to.
    ...(r.elasticIps ?? []).map((e) => {
      const of = (e.interfaceId && ofInterface(e.interfaceId)) || (e.instanceId && instance(e.instanceId)) || null;
      if (of) return holder(e.ip, of.what, of.kind);
      if (e.managedBy === "rnat") return holder(e.ip, "NAT gateway", "nat");
      return holder(e.ip, `${named("Elastic IP", e.name, "")}${e.interfaceId || e.instanceId || e.managedBy ? "" : " that nothing uses"}`);
    }),
    ...(r.instances ?? []).map((i) => holder(i.publicIp, instance(i.id).what, instance(i.id).kind)),
    ...(r.lightsail ?? []).map((l) => holder(l.ip, l.what)),
  ];
}

export const addressHolders = (inv: AwsInventory): AddressHolder[] =>
  holdersOf([
    ...inv.regions.flatMap(inRegion),
    ...(inv.accelerators ?? []).flatMap((a) => a.ips.map((ip): AddressHolder => ({ ip, what: `accelerator ${a.name}`, region: "global", kind: "address" }))),
  ]);

/** The public addresses an instance's subnet sends its traffic out through; none when its default route goes anywhere but a NAT gateway Keelson read. */
function outThrough(r: AwsRegion, subnetId: string | null | undefined, vpcId: string | null): string[] {
  const tables = r.routeTables ?? [];
  const table = tables.find((t) => !!subnetId && t.subnets.includes(subnetId)) ?? tables.find((t) => t.main && t.vpcId === vpcId);
  const gateway = table?.natGateway;
  return (gateway && (r.natGateways ?? []).find((g) => g.id === gateway)?.publicIps) || [];
}

/** The instances by their ID, Name tag and AWS's own hostname for their private address; without addresses when the way out isn't known. */
export const machines = (inv: AwsInventory): CloudMachine[] =>
  inv.regions.flatMap((r) =>
    (r.instances ?? []).flatMap((i): CloudMachine[] => {
      const ips = i.publicIp ? [i.publicIp] : outThrough(r, i.subnetId, i.vpcId);
      const names = [i.id, i.name, i.privateIp && `ip-${i.privateIp.replaceAll(".", "-")}`].flatMap((n) => (n ? [n.toLowerCase()] : []));
      return [{ names: [...new Set(names)], what: resourceOf(r, "instance", i.id, i.id), region: r.name, ips }];
    }),
  );
