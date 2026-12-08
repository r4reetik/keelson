// Who last changed the resource behind a finding: the latest write event the
// platform's own activity log holds for it (AWS CloudTrail's event history),
// reduced as it is read to what was called, when, by whom and how. The scan
// looks it up for failing findings (src/providers/aws/changes.ts) and keeps it
// in its snapshot; findings get it when they are read (src/server/changes.ts),
// like who a rule lets in. Never the request, the response, the source address
// or the raw event. Portable: no node: imports and no DOM.

/** How the call was made, judged from the event's user agent and the service that made it for someone. */
export type ChangeHow = "console" | "cli" | "sdk" | "cloudformation" | "terraform" | "service" | "unknown";

/** Who made the call, as the event says. */
export type ChangeIdentity = "root" | "user" | "role" | "federated" | "service" | "other";

export interface ResourceChange {
  /** The API call: "AuthorizeSecurityGroupIngress". */
  event: string;
  /** ISO time of the call. */
  at: string;
  region: string;
  kind: ChangeIdentity;
  /** An IAM user's or federated user's name. */
  user: string | null;
  /** The role an assumed-role session is of. */
  role: string | null;
  /** The session's name: for IAM Identity Center, the person's user name (often an email address). */
  session: string | null;
  /** The last four characters of the access key the call was signed with. */
  key: string | null;
  how: ChangeHow;
  /** The AWS service that made the call for someone ("cloudformation.amazonaws.com"). */
  service: string | null;
  /** The event in the platform's console. */
  link: string | null;
}

/** One resource's lookup. */
export interface ResourceChanges {
  /** The name the activity log was asked about: an ID ("sg-0abc…") or a name. */
  name: string;
  region: string;
  /** When Keelson asked. */
  lookedUpAt: string;
  /** The latest write event, or null when none was among the events read. */
  last: ResourceChange | null;
  /** Whether every event of the log's window was read (false: the lookup stopped at its page limit). */
  complete: boolean;
  /** The activity log's history for this resource in the console. */
  history: string | null;
  /** The findings this answers, as `changeKey(zone, resource)`. */
  for: string[];
}

/** What a scan stored: one entry per failing finding's resource it has an answer for. */
export interface ChangesView {
  resources: ResourceChanges[];
  /** Failing findings' resources left for the next scan by the per-region limit. */
  waiting: number;
  /** How many days of events the log keeps. */
  days: number;
  /** The log's name, as its platform calls it: "CloudTrail event history". */
  log: string;
}

/** What a finding gets when it is read. */
export interface LastChange extends Omit<ResourceChanges, "for"> {
  days: number;
  log: string;
  /** The person to suggest as owner: an Identity Center user, a session named like an email address, an IAM user. */
  person: string | null;
}

export const changeKey = (zone: string | null, resource: string): string => `${zone ?? ""}\0${resource}`;

/** An IAM Identity Center role: "AWSReservedSSO_<permission set>_<hash>". */
const SSO_ROLE = /^AWSReservedSSO_(.+)_[0-9a-f]{8,}$/;

/** The permission set an IAM Identity Center role stands for, or null for any other role. */
export const permissionSetOf = (role: string | null): string | null => (role ? (SSO_ROLE.exec(role)?.[1] ?? null) : null);

/** Who to suggest as the finding's owner: a person, never a role, a machine or a service. */
export function personOf(c: ResourceChange): string | null {
  if (c.kind === "role") return c.session && (permissionSetOf(c.role) || c.session.includes("@")) ? c.session : null;
  if (c.kind === "user" || c.kind === "federated") return c.user;
  return null;
}

/** "jane@corp.example (IAM Identity Center, AdministratorAccess)", "Role deployer (session run-42)", "IAM user ci". */
export function changeWho(c: ResourceChange): string {
  const key = c.key ? `, access key …${c.key}` : "";
  switch (c.kind) {
    case "root":
      return `The root user${key ? ` (${key.slice(2)})` : ""}`;
    case "user":
      return `IAM user ${c.user ?? "unknown"}${key ? ` (${key.slice(2)})` : ""}`;
    case "federated":
      return `Federated user ${c.user ?? "unknown"}`;
    case "service":
      return c.service ?? "An AWS service";
    case "role": {
      const set = permissionSetOf(c.role);
      if (set) return `${c.session ?? "Someone"} (IAM Identity Center, ${set})`;
      return c.session ? `${c.session}, as role ${c.role ?? "unknown"}` : `Role ${c.role ?? "unknown"}`;
    }
    default:
      return c.user ?? c.session ?? "Someone";
  }
}

const HOW: Record<ChangeHow, string> = {
  console: "in the console",
  cli: "with the AWS CLI",
  sdk: "with an AWS SDK",
  cloudformation: "through CloudFormation",
  terraform: "with Terraform",
  service: "",
  unknown: "",
};

/** "in the console", "through autoscaling.amazonaws.com", or "". */
export const changeHow = (c: ResourceChange): string => (c.how === "service" && c.service && c.kind !== "service" ? `through ${c.service}` : HOW[c.how]);

/** One line for a finding: who did what, how and when, or that no change was found. */
export function changeLine(c: Pick<LastChange, "last" | "name" | "complete" | "days">, date: (iso: string) => string): string {
  const l = c.last;
  if (!l)
    return c.complete
      ? `No change to ${c.name} found in the last ${c.days} days of events.`
      : `No change to ${c.name} found among the most recent events Keelson read.`;
  const how = changeHow(l);
  return `${changeWho(l)} called ${l.event}${how ? ` ${how}` : ""} on ${date(l.at)}.`;
}
