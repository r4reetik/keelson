// Every AWS check module, in the order they run. Adding one: write it with
// defineChecks (./define.ts), list it here, and add a failing case to
// test/aws-cases.ts.

import identity from "./identity.ts";
import storage from "./storage.ts";
import network from "./network.ts";
import compute from "./compute.ts";
import data from "./data.ts";
import edge from "./edge.ts";
import dns from "./dns.ts";
import dangling from "./dangling.ts";
import monitoring from "./monitoring.ts";
import cloudflareLinks from "./cloudflare-links.ts";
import githubActions from "./github-actions.ts";
import gitlabCi from "./gitlab-ci.ts";
import gitlabPages from "./gitlab-pages.ts";
import gcpLinks from "./gcp-links.ts";
import access from "./access.ts";
import workloads from "./workloads.ts";
import datastores from "./datastores.ts";
import containers from "./containers.ts";
import kubernetes from "./kubernetes.ts";
import images from "./images.ts";
import hosts from "./hosts.ts";
import secrets from "./secrets.ts";
import stored from "./stored.ts";
import messaging from "./messaging.ts";
import logging from "./logging.ts";
import governance from "./governance.ts";
import web from "./web.ts";
import apis from "./apis.ts";
import detectors from "./detectors.ts";
import type { CheckModule } from "../../../core/checks/define.ts";

export const AWS_MODULES = [
  identity,
  access,
  storage,
  network,
  compute,
  workloads,
  containers,
  kubernetes,
  images,
  hosts,
  data,
  datastores,
  secrets,
  stored,
  messaging,
  edge,
  web,
  apis,
  dns,
  dangling,
  monitoring,
  detectors,
  logging,
  governance,
  cloudflareLinks,
  githubActions,
  gitlabCi,
  gitlabPages,
  gcpLinks,
] as const;

type IdsOf<M> = M extends CheckModule<infer Id, infer _C, infer _S> ? Id : never;
export type AwsCheckId = IdsOf<(typeof AWS_MODULES)[number]>;
