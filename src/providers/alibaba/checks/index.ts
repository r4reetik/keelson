// Every Alibaba Cloud check module, in the order they run. Adding one: write it
// with defineChecks (./define.ts), list it here, and add a failing case to
// test/alibaba-cases.ts.

import identity from "./identity.ts";
import access from "./access.ts";
import storage from "./storage.ts";
import network from "./network.ts";
import compute from "./compute.ts";
import data from "./data.ts";
import workloads from "./workloads.ts";
import images from "./images.ts";
import secrets from "./secrets.ts";
import edge from "./edge.ts";
import dns from "./dns.ts";
import dangling from "./dangling.ts";
import monitoring from "./monitoring.ts";
import detectors from "./detectors.ts";
import cloudflareLinks from "./cloudflare-links.ts";
import gitlabLinks from "./gitlab-links.ts";
import gcpLinks from "./gcp-links.ts";
import type { CheckModule } from "../../../core/checks/define.ts";

export const ALIBABA_MODULES = [
  identity,
  access,
  storage,
  network,
  compute,
  data,
  workloads,
  images,
  secrets,
  edge,
  dns,
  dangling,
  monitoring,
  detectors,
  cloudflareLinks,
  gitlabLinks,
  gcpLinks,
] as const;

type IdsOf<M> = M extends CheckModule<infer Id, infer _C, infer _S> ? Id : never;
export type AlibabaCheckId = IdsOf<(typeof ALIBABA_MODULES)[number]>;
