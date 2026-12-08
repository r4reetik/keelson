// Credentials stored where they shouldn't be, in one region: CloudFormation
// stacks (parameters, outputs, templates), Parameter Store parameters kept as plain
// text under a secret's name, Elastic Beanstalk environment properties, Batch job
// definitions, Step Functions definitions, Glue job arguments, Amplify environment
// variables and App Runner services.
//
// Everything here is scanned in memory with the shared patterns
// (src/core/secret-patterns.ts) and dropped as it is read: only where a credential
// was found and its kind are kept, never a value. Parameter Store is read for names
// and types only (DescribeParameters); a parameter's value is never asked for.
// Amplify's apps carry their basic-auth credentials, which are never read from the
// answer. Lists that cost a request per item (templates, environments' settings,
// definitions, services, branches) are read for the first MAX_ITEMS of a region;
// the rest are listed with `found: null`, or `partial`, and never pass.

import type { AwsClient, Json } from "./client.ts";
import { arr, each, MAX_ITEMS, MAX_PAGES, restAll, rpcAll, str } from "./services.ts";
import { find, items, text, type XmlNode } from "../../core/xml.ts";
import { looksSecret, secretKindIn, secretsInText, secretsInVariables, type SecretFound } from "../../core/secret-patterns.ts";
import type { AwsRegion, FoundSecret, ScannedConfig } from "./types.ts";

type Fields = Pick<
  AwsRegion,
  "stacks" | "parameters" | "beanstalkEnvironments" | "batchJobs" | "stateMachines" | "glueJobs" | "amplifyApps" | "appRunnerServices"
>;

/** Everything this file reads in one region. Each is its own source: one that can't be read is a gap for its check only. */
export async function readStored(client: AwsClient, region: string): Promise<Fields> {
  const [stacks, parameters, beanstalkEnvironments, batchJobs, stateMachines, glueJobs, amplifyApps, appRunnerServices] = await Promise.all([
    client.readIn("cloudformation", [], () => readStacks(client, region)),
    client.readIn("ssmParameters", { count: 0, plain: [] }, () => readParameters(client, region)),
    client.readIn("beanstalk", [], () => readBeanstalk(client, region)),
    client.readIn("batch", [], () => readBatch(client, region)),
    client.readIn("stepFunctions", [], () => readStateMachines(client, region)),
    client.readIn("glue", [], () => readGlueJobs(client, region)),
    client.readIn("amplify", [], () => readAmplify(client, region)),
    client.readIn("appRunner", [], () => readAppRunner(client, region)),
  ]);
  return { stacks, parameters, beanstalkEnvironments, batchJobs, stateMachines, glueJobs, amplifyApps, appRunnerServices };
}

/** One entry per place, the confirmed kind first: a variable found by its value's format outranks one found by its name. */
function distinct(found: SecretFound[]): FoundSecret[] {
  const out = new Map<string, FoundSecret>();
  for (const f of found) {
    const had = out.get(f.where);
    if (!had || (had.likely && !f.likely)) out.set(f.where, { where: f.where, kind: f.kind, likely: f.likely });
  }
  return [...out.values()];
}

/** `{ name, value }` pairs (ECS, Batch, Kubernetes) as one set of variables. */
const pairs = (list: unknown): Record<string, unknown> => Object.fromEntries(arr(list).map((v) => [String(v?.name ?? ""), v?.value]));

/** A Query list paged by NextToken, with the action's own parameters on every page. */
async function queryPages(client: AwsClient, service: string, region: string, action: string, list: string, params: Record<string, string> = {}) {
  const out: XmlNode[] = [];
  let next: string | null = null;
  for (let page = 0; page < MAX_PAGES; page++) {
    const doc: XmlNode = await client.query(service, region, action, next ? { ...params, NextToken: next } : params);
    out.push(...items(find(doc, list)));
    next = text(find(doc, "NextToken"));
    if (!next) break;
  }
  return out;
}

// ---- CloudFormation

async function readStacks(client: AwsClient, region: string): Promise<ScannedConfig[]> {
  const stacks = await queryPages(client, "cloudformation", region, "DescribeStacks", "Stacks");
  return each(
    stacks.map((s, i) => [s, i] as const),
    async ([s, i]) => {
      const name = text(s, "StackName") ?? "";
      const id = text(s, "StackId") ?? name;
      // A NoEcho parameter comes back as "****"; a parameter typed as an SSM parameter carries its resolved value in
      // ResolvedValue, which is never read: ParameterValue then holds the parameter's name.
      const params = Object.fromEntries(
        items(s, "Parameters")
          .map((p) => [text(p, "ParameterKey") ?? "", text(p, "ParameterValue") ?? ""] as const)
          .filter(([, v]) => !/^\*+$/.test(v)),
      );
      const outputs = Object.fromEntries(items(s, "Outputs").map((o) => [text(o, "OutputKey") ?? "", text(o, "OutputValue") ?? ""]));
      const found: SecretFound[] = [...secretsInVariables(params, (k) => `parameter ${k}`), ...secretsInVariables(outputs, (k) => `output ${k}`)];
      // The template costs a request a stack, so only the first MAX_ITEMS are read.
      if (i >= MAX_ITEMS) return { name, id, found: distinct(found), partial: true };
      const doc = await client.query("cloudformation", region, "GetTemplate", { StackName: id });
      found.push(...secretsInText(text(find(doc, "TemplateBody")) ?? "", "template"));
      return { name, id, found: distinct(found) };
    },
    Number.POSITIVE_INFINITY,
  );
}

// ---- Parameter Store

/** A parameter's last path segment, spelled like an environment variable's name ("/prod/db/api-key" → "API_KEY"). */
const parameterWord = (name: string) => (name.split("/").filter(Boolean).pop() ?? name).replace(/[^A-Za-z0-9]+/g, "_").toUpperCase();

async function readParameters(client: AwsClient, region: string): Promise<NonNullable<AwsRegion["parameters"]>> {
  const list = await rpcAll(client, "ssm", region, "DescribeParameters", { MaxResults: 50 }, "Parameters");
  const plain = list
    .map((p) => ({ name: String(p?.Name ?? ""), type: String(p?.Type ?? "") }))
    .filter((p) => p.name && p.type !== "SecureString" && looksSecret(parameterWord(p.name)));
  return { count: list.length, plain };
}

// ---- Elastic Beanstalk

/** Where an environment's own variables live, and where a database it created keeps its password. */
const BEANSTALK_NAMESPACES = new Set(["aws:elasticbeanstalk:application:environment", "aws:rds:dbinstance"]);

async function readBeanstalk(client: AwsClient, region: string): Promise<ScannedConfig[]> {
  const envs = (await queryPages(client, "elasticbeanstalk", region, "DescribeEnvironments", "Environments", { IncludeDeleted: "false" })).filter(
    (e) => text(e, "Status") !== "Terminated",
  );
  const read = await each(envs, async (e) => {
    const app = text(e, "ApplicationName") ?? "";
    const name = text(e, "EnvironmentName") ?? "";
    const doc = await client.query("elasticbeanstalk", region, "DescribeConfigurationSettings", { ApplicationName: app, EnvironmentName: name });
    const vars: Record<string, string> = {};
    for (const setting of items(find(doc, "ConfigurationSettings")))
      for (const o of items(setting, "OptionSettings"))
        if (BEANSTALK_NAMESPACES.has(text(o, "Namespace") ?? "")) vars[text(o, "OptionName") ?? ""] = text(o, "Value") ?? "";
    return { name, id: text(e, "EnvironmentId") ?? undefined, found: distinct(secretsInVariables(vars)) };
  });
  return envs.map((e, i) => read[i] ?? { name: text(e, "EnvironmentName") ?? "", id: text(e, "EnvironmentId") ?? undefined, found: null });
}

// ---- AWS Batch

/** Every container's environment in a job definition, whichever kind of job it is (container, multi-node, ECS, EKS). */
function batchEnvironments(d: Json): Record<string, unknown>[] {
  const kube = (c: Json) => pairs(c?.env);
  return [
    pairs(d?.containerProperties?.environment),
    ...arr(d?.nodeProperties?.nodeRangeProperties).map((n) => pairs(n?.container?.environment)),
    ...arr(d?.ecsProperties?.taskProperties).flatMap((t) => arr(t?.containers).map((c) => pairs(c?.environment))),
    ...[...arr(d?.eksProperties?.podProperties?.containers), ...arr(d?.eksProperties?.podProperties?.initContainers)].map(kube),
  ];
}

async function readBatch(client: AwsClient, region: string): Promise<ScannedConfig[]> {
  const defs: Json[] = [];
  let next: string | null = null;
  for (let page = 0; page < MAX_PAGES; page++) {
    const body: Json = await client.restPost("batch", region, "DescribeJobDefinitions", {
      status: "ACTIVE",
      maxResults: 100,
      ...(next ? { nextToken: next } : {}),
    });
    defs.push(...arr(body?.jobDefinitions));
    next = str(body?.nextToken);
    if (!next) break;
  }
  // Every active revision can still be run, so each is scanned. A job definition is one finding, and a variable is named
  // with the newest revision that holds it.
  const byName = new Map<string, { arn: string; found: Map<string, SecretFound> }>();
  for (const d of [...defs].sort((a, b) => Number(b?.revision ?? 0) - Number(a?.revision ?? 0))) {
    const name = String(d?.jobDefinitionName ?? "");
    const entry = byName.get(name) ?? { arn: String(d?.jobDefinitionArn ?? ""), found: new Map() };
    for (const env of batchEnvironments(d))
      for (const f of secretsInVariables(env)) {
        const had = entry.found.get(f.where);
        if (!had || (had.likely && !f.likely)) entry.found.set(f.where, { ...f, where: `${f.where} (revision ${d?.revision ?? "?"})` });
      }
    byName.set(name, entry);
  }
  return [...byName].map(([name, e]) => ({ name, id: e.arn, found: distinct([...e.found.values()]) }));
}

// ---- Step Functions

async function readStateMachines(client: AwsClient, region: string): Promise<ScannedConfig[]> {
  const list = await rpcAll(client, "states", region, "ListStateMachines", { maxResults: 1000 }, "stateMachines", ["nextToken", "nextToken"]);
  const read = await each(list, async (m) => {
    const arn = String(m?.stateMachineArn ?? "");
    const d = await client.rpc("states", region, "DescribeStateMachine", { stateMachineArn: arn });
    return { name: String(m?.name ?? ""), id: arn, found: distinct(secretsInText(String(d?.definition ?? ""), "definition")) };
  });
  return list.map((m, i) => read[i] ?? { name: String(m?.name ?? ""), id: String(m?.stateMachineArn ?? ""), found: null });
}

// ---- Glue

async function readGlueJobs(client: AwsClient, region: string): Promise<ScannedConfig[]> {
  const jobs = await rpcAll(client, "glue", region, "GetJobs", { MaxResults: 1000 }, "Jobs");
  return jobs.map((j) => {
    // Arguments are named "--name"; the dashes aren't part of what the name says.
    const args = (m: unknown) => Object.fromEntries(Object.entries((m as Record<string, unknown>) ?? {}).map(([k, v]) => [k.replace(/^-+/, ""), v]));
    const label = (k: string) => `argument --${k}`;
    return {
      name: String(j?.Name ?? ""),
      found: distinct([...secretsInVariables(args(j?.DefaultArguments), label), ...secretsInVariables(args(j?.NonOverridableArguments), label)]),
    };
  });
}

// ---- Amplify

async function readAmplify(client: AwsClient, region: string): Promise<ScannedConfig[]> {
  // basicAuthCredentials comes in the same answer; only environmentVariables is read from it.
  const apps = await restAll(client, "amplify", region, "/apps", { maxResults: "100" }, "apps", ["nextToken", "nextToken"]);
  const branches = await each(apps, (a) =>
    restAll(client, "amplify", region, `/apps/${encodeURIComponent(String(a?.appId ?? ""))}/branches`, { maxResults: "50" }, "branches", [
      "nextToken",
      "nextToken",
    ]),
  );
  return apps.map((a, i) => {
    const found = secretsInVariables(a?.environmentVariables ?? {}, (k) => `app variable ${k}`);
    for (const b of branches[i] ?? [])
      found.push(...secretsInVariables(b?.environmentVariables ?? {}, (k) => `${String(b?.branchName ?? "branch")} branch variable ${k}`));
    return { name: String(a?.name ?? a?.appId ?? ""), id: String(a?.appId ?? ""), found: distinct(found), partial: i >= branches.length || undefined };
  });
}

// ---- App Runner

async function readAppRunner(client: AwsClient, region: string): Promise<ScannedConfig[]> {
  const list = await rpcAll(client, "apprunner", region, "ListServices", { MaxResults: 20 }, "ServiceSummaryList");
  const read = await each(list, async (s) => {
    const arn = String(s?.ServiceArn ?? "");
    const svc = (await client.rpc("apprunner", region, "DescribeService", { ServiceArn: arn }))?.Service;
    const image = svc?.SourceConfiguration?.ImageRepository?.ImageConfiguration;
    const code = svc?.SourceConfiguration?.CodeRepository?.CodeConfiguration?.CodeConfigurationValues;
    // RuntimeEnvironmentSecrets hold references to Secrets Manager or Parameter Store, which is where a secret belongs.
    const found: SecretFound[] = [
      ...secretsInVariables(image?.RuntimeEnvironmentVariables ?? {}),
      ...secretsInVariables(code?.RuntimeEnvironmentVariables ?? {}),
    ];
    for (const [where, command] of [
      ["start command", image?.StartCommand ?? code?.StartCommand],
      ["build command", code?.BuildCommand],
    ] as const) {
      const kind = typeof command === "string" ? secretKindIn(command) : null;
      if (kind) found.push({ where, kind, likely: false });
    }
    return { name: String(s?.ServiceName ?? ""), id: arn, found: distinct(found) };
  });
  return list.map((s, i) => read[i] ?? { name: String(s?.ServiceName ?? ""), id: String(s?.ServiceArn ?? ""), found: null });
}
