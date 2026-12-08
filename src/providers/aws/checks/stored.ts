// Credentials stored in configuration that anyone who can read it sees in clear
// text: CloudFormation stacks, Parameter Store parameters that should be
// SecureStrings, and the environment and definitions of Elastic Beanstalk, Batch,
// Step Functions, Glue, Amplify and App Runner. Each is its own check, because each
// is its own source (Amplify's needs a permission SecurityAudit doesn't grant) and
// each is fixed in its own place. Findings name where a credential is and its kind,
// never its value; a place found only by a secret-looking name is "likely".

import { defineChecks } from "./define.ts";
import type { ScannedConfig } from "../types.ts";
import type { Severity } from "../../../core/types.ts";

/** Places named in a finding before the rest are only counted. */
const SHOWN = 5;

const ROTATE = "1. Rotate the credential: anyone who could read the configuration has seen it.";

export default defineChecks(
  {
    "ASC-010": {
      category: "Secrets",
      severity: "high",
      docs: "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/security-best-practices.html#creds",
      requires: ["cloudformation"],
      title: "Credential in a CloudFormation stack",
      why: "A stack's parameters (unless NoEcho), outputs and template are readable by anyone who can view the stack, including read-only roles, and they stay in every change set and in the template's history.",
      fix: `${ROTATE} 2. Store it in Secrets Manager or Parameter Store and reference it with a dynamic reference ({{resolve:secretsmanager:…}}), or make the parameter NoEcho. 3. Don't put credentials in outputs. 4. Update the stack.`,
    },
    "ASC-011": {
      category: "Secrets",
      severity: "medium",
      docs: "https://docs.aws.amazon.com/systems-manager/latest/userguide/sysman-paramstore-securestring.html",
      requires: ["ssmParameters"],
      title: "Parameter Store parameter named like a secret isn't encrypted",
      why: "A String parameter is stored and shown in clear text: anyone allowed to read parameters sees its value, without needing a KMS key. Its name says it holds a secret.",
      fix: "Recreate it as a SecureString (Systems Manager → Parameter Store → the parameter: a parameter's type can't be changed in place), give the readers kms:Decrypt on its key, and rotate the value if it is a credential.",
    },
    "ASC-012": {
      category: "Secrets",
      severity: "high",
      docs: "https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/AWSHowTo.secrets.env-vars.html",
      requires: ["beanstalk"],
      title: "Credential in an Elastic Beanstalk environment's properties",
      why: "Environment properties are shown in clear text to anyone who can view the environment's configuration, and are saved in its configuration templates.",
      fix: `${ROTATE} 2. Store it in Secrets Manager or Parameter Store and reference it as an environment secret (Configuration → Updates, monitoring, and logging → Environment properties, source Secrets Manager or SSM Parameter Store).`,
    },
    "ASC-013": {
      category: "Secrets",
      severity: "high",
      docs: "https://docs.aws.amazon.com/batch/latest/userguide/specifying-sensitive-data.html",
      requires: ["batch"],
      title: "Credential in an AWS Batch job definition",
      why: "A job definition's environment variables are readable by anyone who can describe job definitions, and every revision keeps them until it is deregistered.",
      fix: `${ROTATE} 2. Move it to Secrets Manager or Parameter Store and pass it under secrets in the container properties. 3. Register a new revision and deregister the ones that hold it.`,
    },
    "ASC-014": {
      category: "Secrets",
      severity: "high",
      docs: "https://docs.aws.amazon.com/step-functions/latest/dg/connect-secrets-manager.html",
      requires: ["stepFunctions"],
      title: "Credential in a Step Functions state machine's definition",
      why: "The definition is readable by anyone who can describe the state machine, and each execution's history can repeat it.",
      fix: `${ROTATE} 2. Store it in Secrets Manager and read it in a task state at run time (the Secrets Manager SDK integration), or use an EventBridge connection for HTTP tasks. 3. Update the definition.`,
    },
    "ASC-015": {
      category: "Secrets",
      severity: "high",
      docs: "https://docs.aws.amazon.com/glue/latest/dg/connection-properties.html",
      requires: ["glue"],
      title: "Credential in a Glue job's arguments",
      why: "A job's default arguments are readable by anyone who can view the job, and show in its run history.",
      fix: `${ROTATE} 2. Store it in Secrets Manager and read it from the job's script, or use a Glue connection that references the secret. 3. Remove the argument.`,
    },
    "ASC-016": {
      category: "Secrets",
      severity: "high",
      docs: "https://docs.aws.amazon.com/amplify/latest/userguide/environment-secrets.html",
      requires: ["amplify"],
      title: "Credential in an Amplify app's environment variables",
      why: "Environment variables are shown in clear text to anyone who can view the app, and build commands can print them into build logs.",
      fix: `${ROTATE} 2. Store it as an Amplify secret (kept in Parameter Store as a SecureString) instead of an environment variable. 3. Remove the variable from the app and its branches.`,
    },
    "ASC-017": {
      category: "Secrets",
      severity: "high",
      docs: "https://docs.aws.amazon.com/apprunner/latest/dg/env-variable.html",
      requires: ["appRunner"],
      title: "Credential in an App Runner service's configuration",
      why: "Plain environment variables and commands are shown in clear text to anyone who can view the service.",
      fix: `${ROTATE} 2. Store it in Secrets Manager or Parameter Store and reference it as an environment variable secret (RuntimeEnvironmentSecrets). 3. Deploy the service again.`,
    },
  },
  ({ inv, d }, report) => {
    /** One finding per thing: every place a credential was found, by name and kind. */
    const judge = (
      id: "ASC-010" | "ASC-012" | "ASC-013" | "ASC-014" | "ASC-015" | "ASC-016" | "ASC-017",
      list: ScannedConfig[] | null | undefined,
      where: (c: ScannedConfig) => { zone: string; resource: string; link: string },
      severity: Severity,
    ) => {
      for (const c of list ?? []) {
        // Not read (past the region's limit): not judged. Read in part: it can fail, never pass.
        if (!c.found || (!c.found.length && c.partial)) continue;
        const likely = c.found.length > 0 && c.found.every((f) => f.likely);
        const shown = c.found.slice(0, SHOWN).map((f) => `${f.where} holds ${f.kind}`);
        const more = c.found.length - shown.length;
        report(id, {
          ...where(c),
          pass: !c.found.length,
          severity: likely ? lower(severity) : undefined,
          confidence: likely ? "likely" : undefined,
          detail: c.found.length ? `${shown.join("; ")}${more ? `; plus ${more} more` : ""}` : "",
          evidence: c.found.length ? { places: c.found.map((f) => ({ where: f.where, kind: f.kind, likely: f.likely })) } : null,
        });
      }
    };
    let parameters = false;
    for (const r of inv.regions) {
      const region = r.name;
      judge(
        "ASC-010",
        r.stacks,
        (c) => ({
          zone: region,
          resource: c.name,
          link: d.console(region, "cloudformation", `/stacks/stackinfo?stackId=${encodeURIComponent(c.id ?? c.name)}`),
        }),
        "high",
      );
      judge(
        "ASC-012",
        r.beanstalkEnvironments,
        (c) => ({
          zone: region,
          resource: c.name,
          link: d.console(region, "elasticbeanstalk", `/environment/dashboard?environmentId=${encodeURIComponent(c.id ?? "")}`),
        }),
        "high",
      );
      judge(
        "ASC-013",
        r.batchJobs,
        (c) => ({ zone: region, resource: c.name, link: d.console(region, "batch", `/job-definition/detail/${encodeURIComponent(c.id ?? c.name)}`) }),
        "high",
      );
      judge(
        "ASC-014",
        r.stateMachines,
        (c) => ({ zone: region, resource: c.name, link: d.console(region, "states", `/statemachines/view/${encodeURIComponent(c.id ?? c.name)}`) }),
        "high",
      );
      judge(
        "ASC-015",
        r.glueJobs,
        (c) => ({ zone: region, resource: c.name, link: d.console(region, "gluestudio", `/editor/job/${encodeURIComponent(c.name)}/details`) }),
        "high",
      );
      judge(
        "ASC-016",
        r.amplifyApps,
        (c) => ({ zone: region, resource: c.name, link: d.console(region, "amplify", `/apps/${encodeURIComponent(c.id ?? "")}/settings/variables`) }),
        "high",
      );
      judge(
        "ASC-017",
        r.appRunnerServices,
        (c) => ({ zone: region, resource: c.name, link: d.console(region, "apprunner", `/services/dashboard?service_arn=${encodeURIComponent(c.id ?? "")}`) }),
        "high",
      );
      parameters ||= !!r.parameters?.count;
      for (const p of r.parameters?.plain ?? [])
        report("ASC-011", {
          zone: region,
          resource: p.name,
          pass: false,
          confidence: "likely",
          detail: `A ${p.type} parameter, so its value is stored in clear text`,
          link: d.console(
            region,
            "systems-manager",
            `/parameters${p.name.startsWith("/") ? "" : "/"}${encodeURIComponent(p.name).replace(/%2F/g, "/")}/description`,
          ),
        });
    }
    // Parameters were read and none is a plain-text secret: one pass for the account.
    if (parameters) report.passIfNone("ASC-011", "parameters");
  },
);

/** One step lower, for a credential found only by its name. */
function lower(s: Severity): Severity {
  return s === "critical" ? "high" : s === "high" ? "medium" : "low";
}
