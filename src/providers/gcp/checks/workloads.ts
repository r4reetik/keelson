// Cloud Run services and functions: credentials in environment variables, what
// anyone on the internet can call, runtimes Google no longer supports, and the
// service account each runs as. A 2nd gen function is a Cloud Run service, so its
// service's IAM decides who may call it.

import { defineChecks, list, rolesOf, TAKEOVER_ROLES } from "./define.ts";
import type { GcpContext } from "./define.ts";

/** A credential's severity: critical when its pattern is certain, high when only its name says so. */
const secretResult = (secrets: { key: string; kind: string; likely: boolean }[]) => {
  const s = secrets.find((x) => !x.likely) ?? secrets[0];
  return {
    pass: !s,
    severity: s?.likely ? ("high" as const) : undefined,
    confidence: s?.likely ? ("likely" as const) : undefined,
    detail: s ? `${s.kind} in environment variable ${s.key}` : "",
  };
};

export default defineChecks(
  {
    "GCW-001": {
      category: "Secrets",
      severity: "critical",
      docs: "https://cloud.google.com/run/docs/configuring/services/secrets",
      requires: ["functions", "run"],
      title: "Credential stored in a Cloud Run or function environment variable",
      why: "Environment variables are shown to anyone who can view the service or function in the console or API, copied into every revision, and printed by many frameworks when something fails.",
      fix: "1. Rotate the credential: treat it as leaked. 2. Put it in Secret Manager and reference the secret from the service or function (Variables & Secrets → Reference a secret). 3. Deploy a new revision without the variable.",
    },
    "GCW-002": {
      category: "Attack surface",
      severity: "low",
      docs: "https://cloud.google.com/run/docs/securing/managing-access#making_a_service_public",
      requires: ["functions", "run"],
      title: "Anyone on the internet can call the service or function",
      why: "allUsers holds the invoker role and ingress allows all traffic, so anyone who finds its URL can call it with no sign-in. That's right for a public website or webhook; for an internal API it is an open door.",
      fix: "If it isn't meant to be public: remove allUsers from its Permissions, set ingress to internal (or internal and load balancing), and have callers authenticate with an identity token.",
    },
    "GCW-003": {
      category: "Identity & access",
      severity: "high",
      docs: "https://cloud.google.com/run/docs/securing/service-identity",
      requires: ["functions", "run", "iam"],
      attackPath: true,
      title: "Public service or function runs as an account that can take over the project",
      why: "Anyone on the internet can call it, and its service account holds Owner, Editor or a role that grants roles. A bug in its code, or in a library it uses, hands an attacker that account's token, and with it the project.",
      fix: "Give the service or function its own service account with only the roles it needs (Security → Service account), and deploy a new revision.",
    },
    "GCW-004": {
      category: "Platform",
      severity: "medium",
      docs: "https://cloud.google.com/functions/docs/runtime-support",
      requires: ["functions"],
      title: "Function runs on a runtime Google no longer supports",
      why: "The runtime is deprecated or decommissioned: its language version and base image get no security fixes, and Google may stop deploying it.",
      fix: "Move the function to a supported runtime version, test it, and deploy it again.",
    },
    "GCW-005": {
      category: "Identity & access",
      severity: "medium",
      docs: "https://cloud.google.com/run/docs/securing/service-identity#per-service-identity",
      requires: ["functions", "run"],
      title: "Service or function runs as the Compute Engine default service account",
      why: "Without a service account of its own, it runs as the default one, which usually holds Editor. Every bug in it can then change almost anything in the project.",
      fix: "Create a service account for it with only the roles it needs, set it under Security → Service account, and deploy a new revision.",
    },
  },
  (ctx: GcpContext, report) => {
    const { inv, d } = ctx;
    const defaultSa = `${inv.projectNumber}-compute@developer.gserviceaccount.com`;
    const takeover = (sa: string | null) => (sa ? rolesOf(ctx, `serviceAccount:${sa}`).filter((r) => TAKEOVER_ROLES.has(r)) : []);
    const items = [
      ...(inv.runServices ?? []).map((s) => ({
        kind: "Cloud Run service",
        ...s,
        open: s.public && s.ingress === "all",
        link: d.run(s.region, s.name),
        deprecated: null as boolean | null,
        runtime: "",
      })),
      ...(inv.functions ?? []).map((f) => ({
        kind: "function",
        ...f,
        open: f.public && f.ingress === "ALLOW_ALL",
        link: d.function(f.region, f.name),
        deprecated: f.deprecatedRuntime,
      })),
    ];
    // A 2nd gen function appears twice, as a function and as its Cloud Run service: judge it once, as the function.
    const fnServices = new Set((inv.functions ?? []).filter((f) => f.service).map((f) => `${f.region}/${f.service!.split("/").pop()}`));
    for (const x of items) {
      if (x.kind === "Cloud Run service" && fnServices.has(`${x.region}/${x.name}`)) continue;
      const where = { zone: x.region, resource: `${x.kind} ${x.name}`, link: x.link };
      report("GCW-001", { ...where, ...secretResult(x.secrets) });
      report("GCW-002", {
        ...where,
        pass: !x.open,
        confidence: x.open ? "likely" : undefined,
        detail: x.open ? `allUsers may invoke it, ingress allows all traffic${x.url ? ` (${x.url})` : ""}` : "",
      });
      if (inv.projectIam && x.open) {
        const roles = takeover(x.serviceAccount ?? defaultSa);
        report("GCW-003", {
          ...where,
          pass: !roles.length,
          detail: roles.length ? `Runs as ${x.serviceAccount ?? defaultSa}, which holds ${list(roles)}` : "",
        });
      }
      if (x.deprecated != null)
        report("GCW-004", { ...where, pass: !x.deprecated, detail: x.deprecated ? `Runtime ${x.runtime} is deprecated or decommissioned` : "" });
      const isDefault = !x.serviceAccount || x.serviceAccount === defaultSa;
      report("GCW-005", { ...where, pass: !isDefault, detail: isDefault ? `Runs as ${defaultSa}` : "" });
    }
  },
);
