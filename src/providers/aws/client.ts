// Read-only AWS client. Requests are signed GETs wherever the API takes them: the
// Query APIs (IAM, STS, EC2, RDS, load balancers, ElastiCache, Redshift, SNS) take
// their action in the query string, and the REST APIs (S3, CloudFront, Route 53,
// Lambda, GuardDuty, EKS, OpenSearch…) are read with GET by design. Services whose
// APIs answer only POST (CloudTrail, KMS, Config, ECS, Inspector…) are read with a signed
// POST, and only for the read actions named in READ_ACTIONS: rpc() and restPost() refuse any other, and
// test/aws.test.ts fails on a POST for an action that isn't Describe…, List…,
// Get… or BatchGet…, or CloudTrail's LookupEvents, named in NAMED_READS. Every call is recorded under a coverage label, like the other
// providers' clients.
//
// Limits: at most 8 requests in flight. Throttling answers and 5xx are retried
// with a growing pause; network errors are retried twice. Credentials are asked
// for before each request (./session.ts), so a role's session is renewed before it
// ends, and once more if AWS says it already has.

import { AWS_SOURCES, HOME_REGION, type AwsSourceKey } from "./sources.ts";
import { awsEncode, canonicalQuery, eksToken, EMPTY_SHA256, signGet, signPost, type AwsCredentials } from "./sigv4.ts";
import { Credentials } from "./session.ts";
import { find, parseXml, text, type XmlNode } from "../../core/xml.ts";
import { CREDENTIAL_SEPARATOR } from "../../shared/providers.ts";
import type { Coverage } from "../../shared/api.ts";
import { request } from "../../core/net.ts";

const MAX_IN_FLIGHT = 8;
const TIMEOUT_MS = 30_000;
/** A raw JSON payload from a REST-JSON API; inventory.ts turns it into the typed shapes in types.ts. */
export type Json = any;

/** The API version each Query service is asked for. */
const QUERY_VERSION: Record<string, string> = {
  iam: "2010-05-08",
  sts: "2011-06-15",
  ec2: "2016-11-15",
  rds: "2014-10-31",
  elasticloadbalancing: "2015-12-01",
  elasticache: "2015-02-02",
  redshift: "2012-12-01",
  sns: "2010-03-31",
  cloudformation: "2010-05-15",
  elasticbeanstalk: "2010-12-01",
};

/** APIs that answer only POST (AWS's JSON protocol): their target prefix, JSON version and endpoint. */
const RPC: Record<string, { target: string; json: "1.0" | "1.1"; host?: string; signing?: string }> = {
  cloudtrail: { target: "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101", json: "1.1" },
  kms: { target: "TrentService", json: "1.1" },
  config: { target: "StarlingDoveService", json: "1.1" },
  acm: { target: "CertificateManager", json: "1.1" },
  secretsmanager: { target: "secretsmanager", json: "1.1" },
  ecr: { target: "AmazonEC2ContainerRegistry_V20150921", json: "1.1", host: "api.ecr" },
  ecs: { target: "AmazonEC2ContainerServiceV20141113", json: "1.1" },
  dynamodb: { target: "DynamoDB_20120810", json: "1.0" },
  "cognito-idp": { target: "AWSCognitoIdentityProviderService", json: "1.1" },
  "cognito-identity": { target: "AWSCognitoIdentityService", json: "1.1" },
  wafv2: { target: "AWSWAF_20190729", json: "1.1" },
  ssm: { target: "AmazonSSM", json: "1.1" },
  codebuild: { target: "CodeBuild_20161006", json: "1.1" },
  events: { target: "AWSEvents", json: "1.1" },
  sagemaker: { target: "SageMaker", json: "1.1", host: "api.sagemaker" },
  sqs: { target: "AmazonSQS", json: "1.0" },
  // One endpoint for the whole partition, signed for us-east-1: rpc("organizations", "us-east-1", …).
  organizations: { target: "AWSOrganizationsV20161128", json: "1.1" },
  states: { target: "AWSStepFunctions", json: "1.0" },
  glue: { target: "AWSGlue", json: "1.1" },
  apprunner: { target: "AppRunner", json: "1.0" },
  lightsail: { target: "Lightsail_20161128", json: "1.1" },
  // One endpoint for every region, in us-west-2: rpc("globalaccelerator", "us-west-2", …).
  globalaccelerator: { target: "GlobalAccelerator_V20180706", json: "1.1" },
};

/**
 * The only actions Keelson sends to POST-only APIs: every one reads. rpc() refuses anything else, so a write can't be
 * sent by mistake, and test/aws.test.ts checks every POST a scan sends against this list.
 */
export const READ_ACTIONS: Record<string, readonly string[]> = {
  // LookupEvents reads CloudTrail's event history (who changed a failing finding's resource, ./changes.ts). It is in
  // SecurityAudit, and is the one read whose name doesn't start like the others (NAMED_READS).
  cloudtrail: ["DescribeTrails", "GetTrailStatus", "LookupEvents"],
  kms: ["ListKeys", "DescribeKey", "GetKeyRotationStatus", "GetKeyPolicy"],
  config: ["DescribeConfigurationRecorderStatus"],
  acm: ["ListCertificates"],
  secretsmanager: ["ListSecrets", "GetResourcePolicy"],
  // GetAuthorizationToken changes nothing: it returns a registry login, valid for 12 hours, that can do what the key's
  // user can (pull, with the policy Keelson asks for). Trivy pulls images with it, so it never gets the access key.
  // BatchGetImage returns an image's manifest (which layers and, for an index, which platforms it has), never its layers.
  // GetDownloadUrlForLayer returns a link to one layer, valid for a short while. Keelson asks for it only for the layer
  // of a build attestation that holds its provenance statement (./images.ts), never for a layer of an image. Both are
  // among the three pull actions Trivy already needs (AWS_IMAGE_ACTIONS), so no permission is added.
  ecr: [
    "DescribeRepositories",
    "GetRepositoryPolicy",
    "GetRegistryScanningConfiguration",
    "DescribeImages",
    "GetAuthorizationToken",
    "BatchGetImage",
    "GetDownloadUrlForLayer",
  ],
  ecs: ["ListClusters", "ListServices", "DescribeServices", "DescribeTaskDefinition"],
  dynamodb: ["ListTables", "DescribeContinuousBackups"],
  "cognito-idp": ["ListUserPools", "DescribeUserPool"],
  "cognito-identity": ["ListIdentityPools", "DescribeIdentityPool", "GetIdentityPoolRoles"],
  wafv2: ["ListWebACLs", "GetWebACL", "GetLoggingConfiguration", "ListResourcesForWebACL"],
  // DescribeInstanceInformation lists the instances Systems Manager manages, with their operating system; ListInventoryEntries
  // reads one instance's AWS:Application inventory (the packages installed: name, version, release, architecture). Both are
  // in SecurityAudit. GetInventory, which isn't, is never asked for.
  // DescribeParameters lists Parameter Store parameters' names and types, never their values (GetParameter* is never sent).
  ssm: ["ListDocuments", "DescribeDocumentPermission", "DescribeInstanceInformation", "ListInventoryEntries", "DescribeParameters"],
  codebuild: ["ListProjects", "BatchGetProjects"],
  events: ["ListEventBuses"],
  sagemaker: ["ListNotebookInstances", "DescribeNotebookInstance"],
  sqs: ["ListQueues", "GetQueueAttributes"],
  // The accounts of an organization, read from its management account or a delegated administrator, to offer them all;
  // which organization an account is in (any account may ask); and, from the management account or a delegated
  // administrator, its service control and resource control policies and where they are attached. All in SecurityAudit
  // (organizations:Describe*, organizations:List*).
  organizations: [
    "ListAccounts",
    "DescribeOrganization",
    "ListRoots",
    "ListPolicies",
    "DescribePolicy",
    "ListTargetsForPolicy",
    "ListOrganizationalUnitsForParent",
    "ListAccountsForParent",
  ],
  // Amazon Inspector: whether EC2 scanning is on, which instances it covers and when it last scanned them, and its active
  // package vulnerability findings. All three are in SecurityAudit. Its REST-JSON API answers only POST (restPost()).
  inspector2: ["BatchGetAccountStatus", "ListCoverage", "ListFindings"],
  // Configuration scanned in memory for credentials, and dropped as it is read: state machines' definitions, Glue jobs'
  // arguments, App Runner services' environment variables, Batch job definitions' container environment. All in
  // SecurityAudit. Batch's REST-JSON API answers only POST (restPost()).
  states: ["ListStateMachines", "DescribeStateMachine"],
  glue: ["GetJobs"],
  apprunner: ["ListServices", "DescribeService"],
  batch: ["DescribeJobDefinitions"],
  // GuardDuty's own findings, active and not archived: which ones (ListFindings) and what each is (GetFindings). Both
  // in SecurityAudit (guardduty:List*, guardduty:Get*). Its REST-JSON API answers these only as POST (restPost()).
  guardduty: ["ListFindings", "GetFindings"],
  // IAM Access Analyzer's findings, from the analyzers the account already has: external access (ListFindings) and
  // unused access (ListFindingsV2, authorized by access-analyzer:ListFindings). Both in SecurityAudit. Never an
  // analyzer created, nor an access check run (CheckNoPublicAccess and its kind), nor a finding archived.
  "access-analyzer": ["ListFindings", "ListFindingsV2"],
  // The account's own public addresses outside EC2: Lightsail's instances and static IPs, and accelerators' anycast
  // addresses. All in SecurityAudit (lightsail:GetInstances, lightsail:GetStaticIps, globalaccelerator:List*).
  lightsail: ["GetInstances", "GetStaticIps"],
  globalaccelerator: ["ListAccelerators"],
  // Bedrock's agents and knowledge bases, by name and status, and whether the account has a security contact (its name,
  // email address and phone number are in the answer and dropped as it is read). All in SecurityAudit; these REST-JSON
  // APIs answer them only as POST (restPost()).
  "bedrock-agent": ["ListAgents", "ListKnowledgeBases"],
  account: ["GetAlternateContact"],
};

/**
 * REST-JSON APIs that answer only POST, by path: what restPost() sends, and how test/aws.test.ts tells which action a
 * POST without an X-Amz-Target header is. Every action here is also in READ_ACTIONS.
 */
export const REST_POSTS: Record<string, Record<string, string>> = {
  inspector2: { BatchGetAccountStatus: "/status/batch/get", ListCoverage: "/coverage/list", ListFindings: "/findings/list" },
  batch: { DescribeJobDefinitions: "/v1/describejobdefinitions" },
  // A {name} is filled from restPost()'s `at`, one path segment each.
  guardduty: { ListFindings: "/detector/{detectorId}/findings", GetFindings: "/detector/{detectorId}/findings/get" },
  "access-analyzer": { ListFindings: "/finding", ListFindingsV2: "/findingv2" },
  "bedrock-agent": { ListAgents: "/agents/", ListKnowledgeBases: "/knowledgebases/" },
  account: { GetAlternateContact: "/getAlternateContact" },
};
/** REST-JSON services whose requests are signed under another service's name than their host's. */
const SIGNED_AS: Record<string, string> = { "bedrock-agent": "bedrock" };

/** Which REST_POSTS action a POST to this path is, or null: a {name} stands for any one segment. */
export function restPostAction(service: string, pathname: string): string | null {
  for (const [action, template] of Object.entries(REST_POSTS[service] ?? {}))
    if (new RegExp(`^${template.replace(/[.*+?^$()|[\]\\]/g, "\\$&").replace(/\{[^/]+\}/g, "[^/]+")}$`).test(pathname)) return action;
  return null;
}
/** What every read action's name starts with. */
export const READ_ACTION = /^(Describe|List|Get|BatchGet)[A-Z]/;
/** Reads whose names don't start that way, by name: each one checked in AWS's API reference to change nothing. */
export const NAMED_READS: Record<string, readonly string[]> = { cloudtrail: ["LookupEvents"] };
/** Whether Keelson sends this action of a POST-only API: a read it names, never anything else. */
export const isReadAction = (service: string, action: string): boolean =>
  !!READ_ACTIONS[service]?.includes(action) && (READ_ACTION.test(action) || !!NAMED_READS[service]?.includes(action));
/** Services with one endpoint for every region. */
const GLOBAL_HOST: Record<string, string> = { iam: "iam.amazonaws.com", sts: "sts.amazonaws.com" };
const THROTTLED = /^(Throttling|ThrottlingException|RequestLimitExceeded|TooManyRequestsException|SlowDown|RequestThrottled)$/;
const DENIED =
  /^(AccessDenied|AccessDeniedException|UnauthorizedOperation|AuthFailure|OptInRequired|InvalidClientTokenId|UnrecognizedClientException|SubscriptionRequiredException)$/;
/** AWS says the session the request was signed with has ended: it is renewed and the request sent once more. */
const EXPIRED = /^(ExpiredToken|ExpiredTokenException|RequestExpired)$/;

export class AwsError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
  /** The thing asked for isn't set up: no password policy, no bucket policy. */
  get notFound(): boolean {
    return this.status === 404 || this.code.startsWith("NoSuch") || /(NotFound|Nonexistent\w*)Exception$/.test(this.code);
  }
  /** The service has no endpoint in this region: it isn't offered there, so there is nothing to read. */
  get noEndpoint(): boolean {
    return this.code === "NoEndpoint";
  }
  /** The access key isn't allowed to read it, or the region isn't open to it. */
  get denied(): boolean {
    return this.status === 401 || this.status === 403 || DENIED.test(this.code);
  }
}

/**
 * An access key as the vault stores it: "<access key ID>:<secret access key>". Null when it isn't a long-lived key
 * pair: temporary keys (ASIA…) pasted by hand need a session token and expire within hours. Keelson gets temporary
 * keys itself, from a role (./credentials.ts), and renews them.
 */
export function parseCredentials(token: string): AwsCredentials | null {
  const at = token.indexOf(CREDENTIAL_SEPARATOR);
  if (at < 0) return null;
  const accessKeyId = token.slice(0, at).trim();
  const secretAccessKey = token.slice(at + 1).trim();
  return /^AKIA[A-Z0-9]{12,28}$/.test(accessKeyId) && /^[A-Za-z0-9/+=]{30,80}$/.test(secretAccessKey) ? { accessKeyId, secretAccessKey } : null;
}

interface Request {
  service: string;
  region: string;
  host: string;
  path: string;
  query: Record<string, string>;
  headers?: Record<string, string>;
  /** A JSON body: only rpc() and restPost() set one, for a read action of a POST-only API. */
  body?: string;
  /** `path` is already percent-encoded. */
  encoded?: boolean;
}

export class AwsClient {
  calls = 0;
  readonly coverage = new Map<AwsSourceKey, Coverage & { key: AwsSourceKey }>();
  /** The 12-digit account the key belongs to; S3's account-level settings are addressed by it. */
  accountId: string;
  readonly #creds: Credentials;
  #inFlight = 0;
  #queue: (() => void)[] = [];

  constructor(creds: AwsCredentials | Credentials, accountId = "") {
    this.#creds = creds instanceof Credentials ? creds : Credentials.of(creds);
    this.accountId = accountId;
  }

  /** How the client signs in, for messages ("access key", "ECS task role"). */
  get signedInWith(): string {
    return this.#creds.label;
  }

  /** Signs in (assumes the role, asks the machine), so a scan that can't fails at once with why, before any read. */
  async ready(): Promise<void> {
    await this.#creds.get();
  }

  /** A Query API action: IAM, STS, EC2, RDS and load balancers. GET, with the action in the query string. */
  query(service: string, region: string, action: string, params: Record<string, string> = {}): Promise<XmlNode> {
    const host = GLOBAL_HOST[service] ?? `${service}.${region}.amazonaws.com`;
    return this.xml(service, GLOBAL_HOST[service] ? HOME_REGION : region, host, "/", { Action: action, Version: QUERY_VERSION[service], ...params });
  }

  /** A REST-XML read: S3, CloudFront, Route 53. */
  async xml(
    service: string,
    region: string,
    host: string,
    path: string,
    query: Record<string, string> = {},
    headers?: Record<string, string>,
  ): Promise<XmlNode> {
    return parseXml(await this.#send({ service, region, host, path, query, headers }));
  }

  /**
   * A REST-JSON read: Lambda, GuardDuty, EKS, OpenSearch ("es"), EFS ("elasticfilesystem"), MQ, MSK ("kafka"), Amplify. Each
   * segment of `path` is encoded, unless `encoded` says the caller did (a segment holding an ARN, whose "/" is part of it).
   */
  async json(service: string, region: string, path: string, query: Record<string, string> = {}, encoded = false): Promise<Json> {
    const body = await this.#send({ service: SIGNED_AS[service] ?? service, region, host: `${service}.${region}.amazonaws.com`, path, query, encoded });
    return body ? JSON.parse(body) : null;
  }

  /**
   * The token an EKS cluster's API takes, for the identity this client signs in as (see kubernetes.ts). Made here, so a
   * role's session is renewed before it ends like any other request's.
   */
  async kubernetesToken(cluster: string, region: string): Promise<string> {
    return eksToken(await this.#creds.get(), cluster, region);
  }

  /**
   * A read action of an API that answers only POST. Refuses any action not in READ_ACTIONS, so nothing but a read can be
   * sent; the body holds the action's parameters.
   */
  async rpc(service: string, region: string, action: string, params: Json = {}): Promise<Json> {
    const api = RPC[service];
    if (!api || !isReadAction(service, action)) throw new Error(`${service}:${action} isn't a read action Keelson sends`);
    const host = `${api.host ?? service}.${region}.amazonaws.com`;
    const body = await this.#send({
      service: api.signing ?? (api.host ? api.host.split(".").pop()! : service),
      region,
      host,
      path: "/",
      query: {},
      headers: { "content-type": `application/x-amz-json-${api.json}`, "x-amz-target": `${api.target}.${action}` },
      body: JSON.stringify(params),
    });
    return body ? JSON.parse(body) : null;
  }

  /**
   * A read action of a REST-JSON API that answers only POST (Inspector, Batch, GuardDuty's findings, Access Analyzer's).
   * Refuses any action not in READ_ACTIONS and REST_POSTS, like rpc(); the body holds the action's parameters, and `at`
   * the parts of its path (GuardDuty's detector ID).
   */
  async restPost(service: string, region: string, action: string, params: Json = {}, at: Record<string, string> = {}): Promise<Json> {
    const template = REST_POSTS[service]?.[action];
    if (!template || !isReadAction(service, action)) throw new Error(`${service}:${action} isn't a read action Keelson sends`);
    const path = template.replace(/\{([^/]+)\}/g, (_, name: string) => {
      const v = at[name];
      if (!v || v.includes("/")) throw new Error(`${service}:${action} needs a ${name}`);
      return v;
    });
    const body = await this.#send({
      service: SIGNED_AS[service] ?? service,
      region,
      host: `${service}.${region}.amazonaws.com`,
      path,
      query: {},
      headers: { "content-type": "application/json" },
      body: JSON.stringify(params),
    });
    return body ? JSON.parse(body) : null;
  }

  /** S3's raw answer, for subresources that answer JSON (a bucket policy). */
  s3Text(region: string, path: string, query: Record<string, string>): Promise<string> {
    return this.#send({ service: "s3", region, host: region === HOME_REGION ? "s3.amazonaws.com" : `s3.${region}.amazonaws.com`, path, query });
  }

  /** S3, path-style, so bucket names with dots work. `query` holds the subresource: `{ acl: "" }`. */
  s3(region: string, path: string, query: Record<string, string>): Promise<XmlNode> {
    return this.xml("s3", region, region === HOME_REGION ? "s3.amazonaws.com" : `s3.${region}.amazonaws.com`, path, query);
  }

  /** S3's account-level API, which is addressed by account ID. */
  s3Control(path: string): Promise<XmlNode> {
    return this.xml("s3", HOME_REGION, `${this.accountId}.s3-control.${HOME_REGION}.amazonaws.com`, path, {}, { "x-amz-account-id": this.accountId });
  }

  /** Runs a read; null when the thing isn't set up (404, NoSuch…). Other errors are thrown. */
  async optional<T>(fn: () => Promise<T>): Promise<T | null> {
    try {
      return await fn();
    } catch (e) {
      if (e instanceof AwsError && e.notFound) return null;
      throw e;
    }
  }

  /** Runs a read with coverage: null when the access key can't read it. */
  async read<T>(source: AwsSourceKey, fn: () => Promise<T>): Promise<T | null> {
    try {
      const out = await fn();
      this.note(source, true);
      return out;
    } catch (e) {
      this.note(source, false, e);
      return null;
    }
  }

  /**
   * A read of a regional service: like read(), but a region where the service isn't offered (no endpoint) gives `empty`
   * and isn't a coverage gap.
   */
  async readIn<T>(source: AwsSourceKey, empty: T, fn: () => Promise<T>): Promise<T | null> {
    try {
      const out = await fn();
      this.note(source, true);
      return out;
    } catch (e) {
      if (e instanceof AwsError && e.noEndpoint) return empty;
      this.note(source, false, e);
      return null;
    }
  }

  /** Like read(), but "not set up" is null and unreadable is undefined, and only the latter is a coverage gap. */
  async readOptional<T>(source: AwsSourceKey, fn: () => Promise<T>): Promise<T | null | undefined> {
    try {
      const out = await this.optional(fn);
      this.note(source, true);
      return out;
    } catch (e) {
      this.note(source, false, e);
      return undefined;
    }
  }

  /** Records whether a source was readable. The first failure sticks, as in the other clients. */
  note(source: AwsSourceKey, ok: boolean, err?: unknown): void {
    const prev = this.coverage.get(source);
    if (prev && !prev.ok) return;
    const { label, permission } = AWS_SOURCES[source];
    this.coverage.set(
      source,
      ok
        ? { key: source, label, permission, ok: true }
        : { key: source, label, permission, ok: false, status: (err as AwsError)?.status || 0, message: String((err as Error)?.message || err).slice(0, 200) },
    );
  }

  /** Sends one signed request (GET, or POST for an rpc() or restPost() read) and returns the body. Throws AwsError. */
  async #send(req: Request): Promise<string> {
    await this.#acquire();
    try {
      let renewed = false;
      for (let attempt = 0; ; attempt++) {
        this.calls++;
        const qs = canonicalQuery(req.query);
        const path = req.encoded ? req.path : req.path.split("/").map(awsEncode).join("/");
        // SigV4 signs every service's path encoded twice, except S3's. It only differs where a segment held a character
        // that had to be escaped, such as an ARN's ":" and "/".
        const signed = req.service === "s3" ? path : path.split("/").map(awsEncode).join("/");
        const creds = await this.#creds.get();
        let res: Response;
        try {
          res = await request(`https://${req.host}${path}${qs ? `?${qs}` : ""}`, {
            method: req.body != null ? "POST" : "GET",
            signal: AbortSignal.timeout(TIMEOUT_MS),
            headers:
              req.body != null
                ? signPost(creds, { ...req, path: signed }, req.body)
                : signGet(creds, { ...req, path: signed, headers: { ...req.headers, "x-amz-content-sha256": EMPTY_SHA256 } }),
            body: req.body,
          });
        } catch (e) {
          // A host that doesn't resolve is a service AWS doesn't offer in this region.
          const cause = (e as { cause?: { code?: string } }).cause?.code;
          if (cause === "ENOTFOUND") throw new AwsError(0, "NoEndpoint", `${req.host} doesn't exist`);
          if (attempt < 2) {
            await sleep(1000 * (attempt + 1));
            continue;
          }
          throw new AwsError(0, "NetworkError", `Network error: ${(e as Error).message}`);
        }
        const body = await res.text();
        if (res.ok) return body;
        const err = errorOf(res, body);
        if (EXPIRED.test(err.code) && creds.sessionToken && !renewed) {
          renewed = true;
          this.#creds.expire();
          continue;
        }
        if ((THROTTLED.test(err.code) || res.status === 429 || res.status >= 500) && attempt < 4) {
          await sleep(500 * 2 ** attempt);
          continue;
        }
        throw err;
      }
    } finally {
      this.#release();
    }
  }

  async #acquire(): Promise<void> {
    while (this.#inFlight >= MAX_IN_FLIGHT) await new Promise<void>((r) => this.#queue.push(r));
    this.#inFlight++;
  }

  #release(): void {
    this.#inFlight--;
    this.#queue.shift()?.();
  }
}

/** AWS reports errors as XML (Query, REST-XML) or JSON (REST-JSON), each with a code and a message. */
export function errorOf(res: Response, body: string): AwsError {
  let code = "";
  let message = "";
  try {
    if (body.trimStart().startsWith("<")) {
      const doc = parseXml(body);
      const err = find(doc, "Error") ?? doc;
      code = text(err, "Code") ?? "";
      message = text(err, "Message") ?? "";
    } else if (body) {
      const j = JSON.parse(body);
      // "AccessDeniedException:http://…" in the header, "com.amazon.coral.service#AccessDeniedException" in the body.
      code =
        String(res.headers.get("x-amzn-errortype") || j.__type || j.code || "")
          .split(":")[0]
          .split("#")
          .pop() ?? "";
      message = String(j.message || j.Message || "");
    }
  } catch {
    /* an unparseable error body: fall back to the status */
  }
  return new AwsError(res.status, code || String(res.status), message || code || res.statusText || "Request failed");
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, Math.max(0, ms)));
