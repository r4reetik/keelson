// AWS Signature Version 4, with node:crypto and nothing else. Keelson only reads:
// GET for the APIs that take it, and a POST with a JSON body only for the read
// actions of APIs that answer nothing but POST (the client names them; see
// client.ts). test/aws.test.ts checks both against AWS's published example
// signatures. Temporary credentials (a role's) carry a session token, sent and
// signed as X-Amz-Security-Token. IAM Roles Anywhere signs the same canonical
// request with a certificate's key instead (rolesanywhere.ts).

import { createHash, createHmac } from "node:crypto";

export interface AwsCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  /** Temporary credentials only (a role's session): sent with every request. */
  sessionToken?: string;
}

export interface SignInput {
  host: string;
  /** The path as it is sent, already percent-encoded. */
  path: string;
  /** Query parameters, unencoded. A subresource such as S3's `?acl` is a key with an empty value. */
  query: Record<string, string>;
  /** Headers to sign besides Host and X-Amz-Date. */
  headers?: Record<string, string>;
  region: string;
  service: string;
  now?: Date;
}

const EMPTY_SHA256 = createHash("sha256").update("").digest("hex");
const hmac = (key: string | Buffer, data: string) => createHmac("sha256", key).update(data).digest();
const sha256 = (data: string) => createHash("sha256").update(data).digest("hex");

/** RFC 3986 encoding as AWS wants it: everything but letters, digits and -_.~ is escaped. */
export const awsEncode = (s: string) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);

/** The query string in AWS's canonical form (sorted, strictly encoded), which is also how it is sent. */
export const canonicalQuery = (query: Record<string, string>) =>
  Object.keys(query)
    .sort()
    .map((k) => `${awsEncode(k)}=${awsEncode(query[k])}`)
    .join("&");

/** The headers of a signed GET, including Authorization. Host is implied by the URL. */
export function signGet(creds: AwsCredentials, input: SignInput): Record<string, string> {
  return sign(creds, input, "GET", "");
}

/** The headers of a signed request with a body (a read action of a POST-only API), including Authorization. */
export function signPost(creds: AwsCredentials, input: SignInput, body: string): Record<string, string> {
  return sign(creds, input, "POST", body);
}

/** The pieces both signatures are made from: the headers sent, their names in order, and the canonical request. */
export function canonicalRequest(input: SignInput, method: "GET" | "POST", body: string, extra: Record<string, string> = {}) {
  const amzDate = (input.now ?? new Date()).toISOString().replace(/[-:]|\.\d{3}/g, "");
  const date = amzDate.slice(0, 8);
  const headers: Record<string, string> = { host: input.host, "x-amz-date": amzDate };
  for (const [k, v] of Object.entries({ ...input.headers, ...extra })) headers[k.toLowerCase()] = v.trim();
  const names = Object.keys(headers).sort();
  const canonical = [
    method,
    input.path,
    canonicalQuery(input.query),
    ...names.map((n) => `${n}:${headers[n]}`),
    "",
    names.join(";"),
    body ? sha256(body) : EMPTY_SHA256,
  ].join("\n");
  const scope = `${date}/${input.region}/${input.service}/aws4_request`;
  return { headers, names, canonical, amzDate, date, scope };
}

export const sha256Hex = sha256;

function sign(creds: AwsCredentials, input: SignInput, method: "GET" | "POST", body: string): Record<string, string> {
  const { headers, names, canonical, amzDate, date, scope } = canonicalRequest(
    input,
    method,
    body,
    creds.sessionToken ? { "x-amz-security-token": creds.sessionToken } : {},
  );
  const toSign = ["AWS4-HMAC-SHA256", amzDate, scope, sha256(canonical)].join("\n");
  const key = hmac(hmac(hmac(hmac(`AWS4${creds.secretAccessKey}`, date), input.region), input.service), "aws4_request");
  const signature = createHmac("sha256", key).update(toSign).digest("hex");
  const { host: _host, ...sent } = headers;
  return { ...sent, Authorization: `AWS4-HMAC-SHA256 Credential=${creds.accessKeyId}/${scope}, SignedHeaders=${names.join(";")}, Signature=${signature}` };
}

export { EMPTY_SHA256 };
