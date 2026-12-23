// Every Google Cloud check module, in the order they run. Adding one: write it with
// defineChecks (./define.ts), list it here, and add a failing case to
// test/gcp-cases.ts.

import identity from "./identity.ts";
import federation from "./federation.ts";
import storage from "./storage.ts";
import compute from "./compute.ts";
import network from "./network.ts";
import edge from "./edge.ts";
import data from "./data.ts";
import keys from "./keys.ts";
import gke from "./gke.ts";
import workloads from "./workloads.ts";
import ai from "./ai.ts";
import images from "./images.ts";
import dns from "./dns.ts";
import dangling from "./dangling.ts";
import cloudflareLinks from "./cloudflare-links.ts";
import workspaceLinks from "./workspace-links.ts";
import detectors from "./detectors.ts";
import type { CheckModule } from "../../../core/checks/define.ts";

export const GCP_MODULES = [
  identity,
  detectors,
  federation,
  storage,
  compute,
  network,
  edge,
  data,
  keys,
  gke,
  workloads,
  ai,
  images,
  dns,
  dangling,
  cloudflareLinks,
  workspaceLinks,
] as const;

type IdsOf<M> = M extends CheckModule<infer Id, infer _C, infer _S> ? Id : never;
export type GcpCheckId = IdsOf<(typeof GCP_MODULES)[number]>;
