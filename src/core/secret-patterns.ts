// Patterns for credentials written straight into text that should only hold
// commands or configuration: a Vercel build command, an EC2 start-up script, a
// Lambda function's or ECS task's environment variables, a CloudFormation
// template or a state machine's definition. Providers share them, so
// a kind of secret found on one platform is found on the others. The text is only
// held while it is scanned; findings carry the kind, never the value.

/**
 * Credentials written straight into text (a build command, a start-up script), by kind. A reference to a variable (`$NPM_TOKEN`,
 * `${TOKEN}`) is fine and doesn't match. Only the kind is ever reported, never the value.
 */
const LITERAL = String.raw`(?!\$)`;
export const SECRET_IN_TEXT: [string, RegExp][] = [
  ["an npm auth token", new RegExp(String.raw`_authToken=${LITERAL}[^\s'"]{8,}`)],
  ["a GitHub token", /\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})/],
  ["an AWS access key", /\bAKIA[0-9A-Z]{16}\b/],
  ["an Alibaba Cloud AccessKey", /\bLTAI[A-Za-z0-9]{12,30}\b/],
  ["a Slack token", /\bxox[abprs]-[A-Za-z0-9-]{10,}/],
  ["a Stripe secret key", /\b[sr]k_live_[A-Za-z0-9]{16,}/],
  ["a password in a URL", new RegExp(String.raw`[a-z][a-z0-9+.-]*://[^/\s:@]+:${LITERAL}[^@\s/]{3,}@`, "i")],
  ["a bearer token", new RegExp(String.raw`Bearer\s+${LITERAL}[A-Za-z0-9._~+/-]{20,}`)],
  ["a private key", /-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY/],
  ["a token passed on the command line", new RegExp(`--(token|password|api-key)[ =]${LITERAL}[A-Za-z0-9._-]{16,}`)],
];
export const secretKindIn = (text: string): string | null => SECRET_IN_TEXT.find(([, re]) => re.test(text))?.[0] ?? null;

/** Names that usually hold a secret. Public keys meant for browsers (publishable, anon, site keys) are left out. */
const SECRET_NAME =
  /(SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE|API_?KEY|ACCESS_?KEY|_KEY$|^KEY$|CREDENTIAL|DATABASE_URL|POSTGRES_URL|REDIS_URL|MONGODB_URI|_DSN$|CONNECTION_STRING|SIGNING|SALT)/i;
const PUBLIC_NAME = /(PUBLISHABLE|ANON_KEY|SITE_KEY|PUBLIC_KEY|_ID$|_URL$(?<!DATABASE_URL|POSTGRES_URL|REDIS_URL))/i;
export const looksSecret = (key: string): boolean => SECRET_NAME.test(key) && !PUBLIC_NAME.test(key);

/** A value that points at a secret kept elsewhere rather than holding one: an ARN, a parameter path, a reference. */
const REFERENCE = /^(arn:|\/|\$|\{\{resolve:|ssm:|secretsmanager:)/i;

/** A credential found in configuration: where (a variable, a parameter, a template), what kind, never the value. */
export interface SecretFound {
  where: string;
  kind: string;
  /** Only the name looks like a secret; the value matched no known credential format. */
  likely: boolean;
}

/** Keys spelled with dashes or dots ("x-api-key", "db.password") read like environment variables' names. */
const asVariable = (key: string) => key.replace(/[-.]+/g, "_");

/**
 * Every credential in a set of variables, at most one per variable: by its value's format (confirmed), or else by a
 * secret-looking name holding a literal of some length (likely). `label` names each place ("parameter DbPassword").
 */
export function secretsInVariables(vars: Record<string, unknown>, label: (name: string) => string = (n) => n): SecretFound[] {
  const out: SecretFound[] = [];
  for (const [name, raw] of Object.entries(vars)) {
    const value = typeof raw === "string" ? raw : "";
    const kind = secretKindIn(`${name}=${value}`);
    if (kind) out.push({ where: label(name), kind, likely: false });
    else if (looksSecret(asVariable(name)) && value.length >= 8 && !REFERENCE.test(value))
      out.push({ where: label(name), kind: "a secret-looking value", likely: true });
  }
  return out;
}

/** Keys in configuration text whose value names a thing rather than holds it: a secret's name, ARN, ID or path. */
const NAMES_A_THING = /(name|arn|id|ids|path|prefix|type|length|policy|version|url|uri|field|header|location|rotation|description|parameter|ref)$/i;
/** `"key": "value"` in JSON and `key: value` in YAML, where the value is one literal word. */
const JSON_PAIR = /"([A-Za-z0-9_.$-]{2,64})"\s*:\s*"([^"\s\\]{8,})"/g;
const YAML_PAIR = /^[ \t-]*([A-Za-z0-9_.-]{2,64})[ \t]*:[ \t]*["']?([^\s"'#!&*|>{[\]][^\s"'#]{7,}?)["']?[ \t]*$/gm;

/**
 * Every kind of credential in a piece of configuration text (a template, a state machine's definition): each format
 * found (confirmed), else each key that looks like a secret with a literal value (likely), named `<where>: <key>`.
 * The text is only held while it is scanned.
 */
export function secretsInText(text: string, where: string): SecretFound[] {
  const out: SecretFound[] = SECRET_IN_TEXT.filter(([, re]) => re.test(text)).map(([kind]) => ({ where, kind, likely: false }));
  if (out.length) return out;
  const keys = new Set<string>();
  for (const re of [JSON_PAIR, YAML_PAIR])
    for (const [, key, value] of text.matchAll(re)) {
      if (key.endsWith(".$") || keys.has(key)) continue;
      if (looksSecret(asVariable(key)) && !NAMES_A_THING.test(key) && !REFERENCE.test(value)) {
        keys.add(key);
        out.push({ where: `${where}: ${key}`, kind: "a secret-looking value", likely: true });
      }
    }
  return out;
}

/**
 * The first credential in a set of environment variables: by its value's format (confirmed), or else by a secret-looking
 * name with a literal value of some length (likely). Only the variable's name and the kind are returned, never the value.
 */
export function secretInVariables(vars: Record<string, unknown>): { where: string; kind: string; likely: boolean } | null {
  let byName: { where: string; kind: string; likely: boolean } | null = null;
  for (const [name, raw] of Object.entries(vars)) {
    const value = typeof raw === "string" ? raw : "";
    const kind = secretKindIn(`${name}=${value}`);
    if (kind) return { where: name, kind, likely: false };
    if (!byName && looksSecret(name) && value.length >= 8 && !REFERENCE.test(value)) byName = { where: name, kind: "a secret-looking value", likely: true };
  }
  return byName;
}
