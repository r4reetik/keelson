// Reading AWS policy documents for what checks need, and nothing more: whether a
// resource policy lets anyone in (and from which addresses), which other accounts
// it lets in, whether a bucket refuses plain HTTP, and which of the actions that
// let an identity give itself more access a policy allows or denies, and which
// data (secrets, parameters, buckets, keys, tables, databases) it lets its holder
// read or change. Callers keep only these conclusions; no document is ever stored.

import { DATA_KINDS, type DataKind } from "../../shared/attack.ts";

export interface Statement {
  Effect?: string;
  Action?: string | string[];
  NotAction?: string | string[];
  Resource?: string | string[];
  NotResource?: string | string[];
  Principal?: string | Record<string, string | string[]>;
  Condition?: Record<string, Record<string, unknown>>;
}

export const list = <T>(v: T | T[] | undefined): T[] => (v == null ? [] : Array.isArray(v) ? v : [v]);

/** The statements of a policy given as JSON text (resource policies) or URL-encoded JSON (IAM). Empty when it can't be read. */
export function statementsOf(policy: string | null | undefined): Statement[] {
  if (!policy) return [];
  for (const text of [policy, safeDecode(policy)]) {
    try {
      const doc = JSON.parse(text);
      return list(doc?.Statement as Statement | Statement[]);
    } catch {
      /* try the next form */
    }
  }
  return [];
}

const safeDecode = (s: string) => {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
};

const hasCondition = (s: Statement) => !!s.Condition && Object.keys(s.Condition).length > 0;
const principals = (s: Statement): string[] =>
  s.Principal === "*" ? ["*"] : s.Principal && typeof s.Principal === "object" ? Object.values(s.Principal).flatMap((v) => list(v)) : [];

// ---- Who a condition lets in

/** Condition keys that say something about the request, not about who sends it: they never narrow "*". Lowercase. */
const NOT_WHO = new Set(["aws:securetransport", "aws:referer", "aws:useragent", "aws:currenttime", "aws:epochtime", "aws:requestedregion", "s3:tlsversion"]);
/** Condition keys that name who sends the request, or from where inside AWS: a positive match on a real value narrows "*". */
const WHO = new Set([
  "aws:principalorgid",
  "aws:principalorgpaths",
  "aws:principalaccount",
  "aws:principalarn",
  "aws:sourceaccount",
  "aws:sourcearn",
  "aws:sourceowner",
  "aws:sourceorgid",
  "aws:sourceorgpaths",
  "aws:sourcevpc",
  "aws:sourcevpce",
  "aws:userid",
  "aws:username",
]);
const ANYWHERE = new Set(["0.0.0.0/0", "::/0"]);

/**
 * What one statement's condition does to "who": it narrows who can use the statement (an organization, an account, a
 * network, named addresses, or a key Keelson doesn't recognise, which it takes to narrow as it always has), or it
 * doesn't (only keys about the request itself, a negated or IfExists operator, a value of "*", an address range of
 * 0.0.0.0/0). When the only narrowing is aws:SourceIp, `ranges` names the addresses it lets in.
 */
export function conditionReach(condition: Statement["Condition"]): { narrows: boolean; ranges: string[] | null } {
  let narrows = false;
  let byAddress: string[] | null = null;
  for (const [rawOp, claims] of Object.entries(condition ?? {})) {
    const op = rawOp.replace(/^For(Any|All)Values:/i, "");
    const negated = /Not/i.test(op);
    const ifExists = /IfExists$/i.test(op);
    for (const [rawKey, value] of Object.entries(claims ?? {})) {
      const key = rawKey.toLowerCase();
      const values = list(value as unknown).map((v) => String(v));
      if (NOT_WHO.has(key)) continue;
      if (key === "aws:sourceip") {
        // NotIpAddress lets in everyone but some; an IP range of anywhere lets in everyone.
        if (negated || ifExists || !/^IpAddress/i.test(op) || values.some((v) => ANYWHERE.has(v))) continue;
        byAddress = [...(byAddress ?? []), ...values];
        continue;
      }
      // A negated operator lets in everyone but those named; IfExists lets in every request without the key, which is
      // every direct request for the source… keys; a value of "*" matches anything.
      if (WHO.has(key) && (negated || ifExists || values.every((v) => /^\*$|^arn:aws[a-z-]*:\*(:\*)*$/i.test(v)))) continue;
      narrows = true;
    }
  }
  if (narrows) return { narrows: true, ranges: null };
  return byAddress ? { narrows: true, ranges: [...new Set(byAddress)] } : { narrows: false, ranges: null };
}

/**
 * A resource policy lets anyone in: an Allow for the principal "*" whose condition, if any, doesn't narrow who (see
 * conditionReach). A condition Keelson doesn't recognise still counts as narrowing.
 */
export const allowsAnyone = (policy: string | null | undefined): boolean =>
  statementsOf(policy).some((s) => s.Effect === "Allow" && principals(s).includes("*") && !conditionReach(s.Condition).narrows);

/**
 * The public address ranges an Allow for "*" admits: ["0.0.0.0/0"] when it lets anyone in, the aws:SourceIp ranges
 * when those are all that narrows it, null when no statement for "*" is narrowed only by address.
 */
export function anyoneFrom(policy: string | null | undefined): string[] | null {
  const out = new Set<string>();
  for (const s of statementsOf(policy)) {
    if (s.Effect !== "Allow" || !principals(s).includes("*")) continue;
    const r = conditionReach(s.Condition);
    if (!r.narrows) out.add("0.0.0.0/0");
    else if (r.ranges) for (const range of r.ranges) out.add(range);
  }
  return out.size ? [...out] : null;
}

/** API Gateway returns a REST API's policy with its quotes escaped: `{\\"Version\\":…}`. */
export const unescaped = (policy: string | null | undefined): string | null | undefined =>
  policy?.includes('\\"') ? policy.replace(/\\(["\\/])/g, "$1") : policy;

/** A statement covers every method of every stage of an API: "*", "execute-api:/*", or an API's ARN followed only by wildcards. */
const wholeApi = (s: Statement): boolean =>
  list(s.Action).some((a) => /^(\*|execute-api:\*|execute-api:invoke)$/i.test(a)) &&
  list(s.Resource).every((r) => {
    if (r === "*") return true;
    const rest = r.replace(/^arn:aws[a-z-]*:execute-api:[^:]*:[^:]*:[^/]+/, "").replace(/^execute-api:/, "");
    return /^\/\*(\/\*)*$/.test(rest);
  });

/**
 * Who an API Gateway resource policy lets call the API: everyone (`anyone`), the address ranges left when an Allow for
 * "*" is narrowed by aws:SourceIp or a Deny refuses everyone outside them (NotIpAddress, API Gateway's usual way to
 * name addresses), or fewer (a VPC endpoint, an organization, named accounts), which is neither. A Deny that covers only
 * some methods or paths doesn't narrow the whole API. The text may come escaped, as API Gateway returns it.
 */
export function apiCallers(policy: string | null | undefined): { anyone: boolean; ranges: string[] | null } {
  const st = statementsOf(unescaped(policy));
  let anyone = false;
  let ranges: string[] = [];
  for (const s of st) {
    if (s.Effect !== "Allow" || !principals(s).includes("*")) continue;
    const r = conditionReach(s.Condition);
    if (!r.narrows) anyone = true;
    else if (r.ranges) ranges.push(...r.ranges);
  }
  if (!anyone && !ranges.length) return { anyone: false, ranges: null };
  for (const s of st) {
    if (s.Effect !== "Deny" || !principals(s).includes("*") || !wholeApi(s)) continue;
    // Refused unless a request comes from these addresses, or from a network or organization it names.
    let outside: string[] | null = null;
    let elsewhere = false;
    for (const [rawOp, claims] of Object.entries(s.Condition ?? {})) {
      const op = rawOp.replace(/^For(Any|All)Values:/i, "");
      for (const [rawKey, value] of Object.entries(claims ?? {})) {
        const key = rawKey.toLowerCase();
        const values = list(value as unknown).map((v) => String(v));
        if (key === "aws:sourceip" && /^NotIpAddress/i.test(op) && !values.some((v) => ANYWHERE.has(v))) outside = [...(outside ?? []), ...values];
        else if (WHO.has(key) && /Not/i.test(op) && values.every((v) => v !== "*")) elsewhere = true;
      }
    }
    if (!s.Condition || !Object.keys(s.Condition).length) return { anyone: false, ranges: null };
    if (!outside && !elsewhere) continue;
    // What is left of "anyone" is the addresses the Deny spares; ranges an Allow named stay as they were.
    if (anyone) ranges = outside ?? [];
    anyone = false;
  }
  return { anyone, ranges: !anyone && ranges.length ? [...new Set(ranges)] : null };
}

/** The 12-digit accounts an Allow names, other than `self`: as an ID or in the ARN of a root, user or role. */
export function otherAccounts(policy: string | null | undefined, self: string): string[] {
  const out = new Set<string>();
  for (const s of statementsOf(policy)) {
    if (s.Effect !== "Allow" || !s.Principal || typeof s.Principal !== "object") continue;
    for (const p of list(s.Principal.AWS)) {
      const id = /^(\d{12})$|^arn:aws[a-z-]*:(?:iam|sts)::(\d{12}):/.exec(p)?.slice(1).find(Boolean);
      if (id && id !== self) out.add(id);
    }
  }
  return [...out].sort();
}

/** A bucket policy refuses requests that don't use TLS: a Deny on aws:SecureTransport "false". */
export const deniesPlainHttp = (policy: string | null | undefined): boolean =>
  statementsOf(policy).some(
    (s) =>
      s.Effect === "Deny" &&
      Object.entries(s.Condition ?? {}).some(
        ([op, claims]) => /^Bool$/i.test(op) && list(claims?.["aws:SecureTransport"] as string | string[]).some((v) => String(v).toLowerCase() === "false"),
      ),
  );

// ---- What an identity can do with IAM

/** Each of these lets an identity give itself, or another identity it controls, more access on its own. */
export const SINGLE = [
  "iam:CreatePolicyVersion",
  "iam:SetDefaultPolicyVersion",
  "iam:AttachUserPolicy",
  "iam:AttachGroupPolicy",
  "iam:AttachRolePolicy",
  "iam:PutUserPolicy",
  "iam:PutGroupPolicy",
  "iam:PutRolePolicy",
  "iam:AddUserToGroup",
  "iam:CreateAccessKey",
  "iam:CreateLoginProfile",
  "iam:UpdateLoginProfile",
  "iam:UpdateAssumeRolePolicy",
];
/** With iam:PassRole, each of these runs code as any role: a new instance, function, stack or job. */
export const WITH_PASS_ROLE = [
  "ec2:RunInstances",
  "lambda:CreateFunction",
  "cloudformation:CreateStack",
  "glue:CreateDevEndpoint",
  "glue:CreateJob",
  "codebuild:CreateProject",
  "sagemaker:CreateNotebookInstance",
  "datapipeline:CreatePipeline",
];
/** The actions administrator access is judged by: with all of these, an identity can grant itself anything else. */
export const TAKEOVER = [...SINGLE, "iam:PassRole"];
/** Every action a policy is reduced to: what escalation paths and administrator access are made of. */
export const DANGEROUS = [...TAKEOVER, ...WITH_PASS_ROLE];

/**
 * The actions that read or change data, by kind (src/shared/attack.ts): what an identity reaches once someone acts as it.
 * The first of each stands for its kind in limits (a Deny, a permission boundary, a service control policy).
 */
export const DATA_ACTIONS: Record<DataKind, string[]> = {
  secrets: ["secretsmanager:GetSecretValue"],
  parameters: ["ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath"],
  objects: ["s3:GetObject"],
  "objects-write": ["s3:PutObject", "s3:DeleteObject"],
  keys: ["kms:Decrypt"],
  tables: ["dynamodb:GetItem", "dynamodb:Query", "dynamodb:Scan"],
  databases: ["rds-db:connect"],
};
/** The action that stands for each kind of data in limits. */
export const dataAction = (kind: DataKind) => DATA_ACTIONS[kind][0];
/** Every action a limit is reduced to: escalation's, and one for each kind of data. */
export const LIMITED = [...DANGEROUS, ...DATA_KINDS.map(dataAction)];

/** Whether an action pattern in a policy ("iam:Put*", "iam:*") covers an action. */
export const covers = (pattern: string, action: string) =>
  new RegExp(
    `^${pattern
      .replace(/[.+^${}()|[\]\\]/g, "\\$&")
      .replace(/\*/g, ".*")
      .replace(/\?/g, ".")}$`,
    "i",
  ).test(action);

/** A statement names an action: through Action, or through NotAction by leaving it out. */
export const statementCovers = (s: Statement, action: string): boolean =>
  s.NotAction != null ? !list(s.NotAction).some((p) => covers(p, action)) : list(s.Action).some((p) => covers(p, action));

/**
 * A policy as escalation and administrator checks need it, and nothing more: whether it grants everything (every action,
 * or all of IAM, on every resource), which of DANGEROUS it allows without a condition on a resource with a wildcard, and
 * which of LIMITED it denies without a condition on every resource. Kept in place of the document.
 */
export interface Reduced {
  full: boolean;
  allow: string[];
  deny: string[];
}

/**
 * What a resource in a policy names, for a kind of data: a secret's, a parameter's, a table's name, a bucket, a key or
 * a database user; "*" when it names every one ("*", "arn:aws:secretsmanager:*:*:secret:*", every bucket's objects).
 */
export function dataName(kind: DataKind, resource: string): string {
  if (resource === "*") return "*";
  const at = (re: RegExp) => re.exec(resource)?.[1] ?? null;
  const name =
    kind === "secrets"
      ? // Secrets Manager adds six characters to a secret's ARN; policies match them with "-??????" or "-*".
        at(/:secret:(.+)$/)?.replace(/-(\?{6}|\*)$/, "")
      : kind === "parameters"
        ? at(/:parameter(\/.*)$/)?.replace(/^\/(\*)$/, "$1")
        : kind === "objects" || kind === "objects-write"
          ? at(/^arn:aws[a-z-]*:s3:::([^/]+)/)
          : kind === "keys"
            ? at(/:((?:key|alias)\/.+)$/)?.replace(/^(?:key|alias)\/\*$/, "*")
            : kind === "tables"
              ? at(/:table\/([^/]+)/)
              : at(/:dbuser:(.+)$/)?.replace(/^\*\/.*$/, "*");
  return name == null ? resource.split(/[:/]/).pop() || "*" : name === "*" || name === "" ? "*" : name;
}

/**
 * The data a set of statements lets its holder read or change, by kind: the names Allows without a condition give
 * ("*" for every one), before any Deny or limit. A NotResource Allows nearly everything, so it counts as every one.
 */
export function dataOf(st: Statement[]): Partial<Record<DataKind, string[]>> {
  const allows = st.filter((s) => s.Effect === "Allow" && !hasCondition(s));
  const out: Partial<Record<DataKind, string[]>> = {};
  for (const kind of DATA_KINDS) {
    const names = new Set<string>();
    for (const s of allows) {
      if (!DATA_ACTIONS[kind].some((a) => statementCovers(s, a))) continue;
      if (s.NotResource != null) names.add("*");
      else for (const r of list(s.Resource)) names.add(dataName(kind, r));
    }
    if (names.size) out[kind] = names.has("*") ? ["*"] : [...names].sort();
  }
  return out;
}

export function reduce(st: Statement[]): Reduced {
  const allows = st.filter((s) => s.Effect === "Allow" && !hasCondition(s) && (s.NotResource != null || list(s.Resource).some((r) => r.includes("*"))));
  const denies = st.filter((s) => s.Effect === "Deny" && !hasCondition(s) && s.NotResource == null && list(s.Resource).includes("*"));
  return {
    full: allows.some(
      (s) => s.NotAction == null && list(s.Resource).includes("*") && list(s.Action).some((a) => a === "*" || a === "*:*" || /^iam:\*$/i.test(a)),
    ),
    allow: DANGEROUS.filter((a) => allows.some((s) => statementCovers(s, a))),
    deny: LIMITED.filter((a) => denies.some((s) => statementCovers(s, a))),
  };
}

/**
 * A policy that limits what others grant (a permission boundary, a service control policy), reduced the other way round:
 * an action counts as allowed when any Allow covers it, with a condition or on named resources too, and as denied only
 * by a Deny without a condition on every resource. So a limit is claimed only where it holds for every request.
 */
export function reduceLimit(st: Statement[]): { allow: string[]; deny: string[] } {
  const allows = st.filter((s) => s.Effect === "Allow");
  const denies = st.filter((s) => s.Effect === "Deny" && !hasCondition(s) && s.NotResource == null && list(s.Resource).includes("*"));
  return {
    allow: LIMITED.filter((a) => allows.some((s) => statementCovers(s, a))),
    deny: LIMITED.filter((a) => denies.some((s) => statementCovers(s, a))),
  };
}

/** Condition keys a data perimeter may also test without letting anyone outside the organization in. Lowercase. */
const PERIMETER_KEYS = new Set([
  "aws:principalorgid",
  "aws:principalisawsservice",
  "aws:sourceorgid",
  "aws:sourceorgpaths",
  "aws:sourceaccount",
  "aws:principalaccount",
]);

/**
 * The actions (of those given) a resource control policy refuses to everyone outside the organization: a Deny for "*" on
 * every resource whose condition is a negated test of aws:PrincipalOrgID, alongside only the keys a data perimeter uses
 * to let AWS's own services through. Anything else in the condition could open a way around it, so it isn't counted.
 */
export function orgOnly(st: Statement[], actions: string[]): string[] {
  const perimeter = st.filter((s) => {
    if (s.Effect !== "Deny" || !principals(s).includes("*") || s.NotResource != null || !list(s.Resource).includes("*")) return false;
    let org = false;
    for (const [op, claims] of Object.entries(s.Condition ?? {}))
      for (const key of Object.keys(claims ?? {})) {
        const k = key.toLowerCase();
        if (!PERIMETER_KEYS.has(k)) return false;
        if (k === "aws:principalorgid" && /^StringNotEquals(IfExists)?$/i.test(op)) org = true;
      }
    return org;
  });
  return actions.filter((a) => perimeter.some((s) => statementCovers(s, a)));
}

/** The escalation paths a test for each action leaves: single actions, or iam:PassRole with a way to run code. */
export function pathsFrom(can: (action: string) => boolean): string[] {
  const out = SINGLE.filter(can);
  if (can("iam:PassRole")) for (const a of WITH_PASS_ROLE) if (can(a)) out.push(`iam:PassRole with ${a}`);
  return out;
}

/**
 * The ways a set of identity policies lets their holder escalate: single actions, or iam:PassRole with a way to run code.
 * Only Allows without a condition on a wildcard resource count, so a policy scoped to named resources isn't reported, and
 * a Deny without a condition takes an action back. Statements that allow everything are left to the administrator checks.
 */
export function escalationPaths(st: Statement[]): string[] {
  const r = reduce(st);
  if (r.full && st.some((s) => s.Effect === "Allow" && !hasCondition(s) && list(s.Action).some((a) => a === "*" || a === "*:*"))) return [];
  return pathsFrom((a) => r.allow.includes(a) && !r.deny.includes(a));
}
