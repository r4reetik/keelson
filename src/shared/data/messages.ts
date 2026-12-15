// Every sentence a query, an export or a data route answers with, so the two
// backends, the routes, the web and the tests can't word the same thing two ways.
// Functions take only names: a table or function name the user wrote, a catalog name,
// a version, or a limit, never a value from the data. Sentences only an operator reads
// (a configuration problem, a failed check) are written where they are made.

export const MSG = {
  // Text checks
  empty: "Write a query to run.",
  tooLong: "The query is too long: Keelson runs queries of up to 100,000 characters.",
  nul: "Queries and values can't contain the NUL character.",
  readOnly: "Keelson's SQL only reads: start the query with SELECT, WITH or VALUES.",
  oneStatement: "Run one query at a time: remove what follows the first ;",
  params: "Use :name for parameters.",
  unterminated: "The query has a string, quoted name or comment that isn't closed.",
  notPortable: (what: string): string => `Keelson's SQL doesn't accept ${what}, which its two databases read differently.`,
  // Names
  noTable: (name: string, suggestion: string | null): string =>
    `There's no table ${name}. The schema lists the tables you can read.${suggestion ? ` Did you mean ${suggestion}?` : ""}`,
  noFunction: (name: string): string => `There's no function ${name} in Keelson's SQL.`,
  cantRead: "Keelson's SQL can't read that.",
  denied: (name: string): string => `Keelson's SQL doesn't offer ${name}.`,
  renamed: (old: string, now: string, version: string): string => `${old} was renamed to ${now} in ${version}. Change the query to use the new name.`,
  removed: (name: string, version: string): string => `${name} was removed from Keelson's SQL data in ${version}.`,
  arriving: "This column arrives when Keelson finishes rebuilding its SQL data.",
  usesRenamed: (old: string, now: string, version: string): string => `This query uses ${old}, which was renamed to ${now} in ${version}.`,
  usesRemoved: (name: string): string => `This query uses ${name}, which this Keelson no longer has.`,
  // Running
  tooLarge: "The query is too large to run.",
  failed: "The query failed.",
  timeout: (seconds: number): string =>
    `The query took longer than ${seconds} seconds and was stopped. Narrow it with WHERE or LIMIT, or ask an admin to raise KEELSON_QUERY_TIMEOUT.`,
  memory: (mb: number): string =>
    `The query needed more than ${mb} MB of memory and was stopped. Narrow it with WHERE or LIMIT, or ask an admin to raise KEELSON_QUERY_MEMORY.`,
  temp: (mb: number): string =>
    `The query needed more than ${mb} MB of temporary disk space and was stopped. Narrow it with WHERE or LIMIT, or ask an admin to raise KEELSON_QUERY_TEMP_MB.`,
  diskFull: "The disk that holds Keelson's data is full.",
  pressure: "Keelson stopped this query to finish saving data. Run it again.",
  crashed: "The query stopped unexpectedly.",
  oom: "The system stopped the query for lack of memory.",
  quarantined: "This query stopped Keelson's SQL process twice and won't be run again for an hour.",
  tempFolder: "The query can't run: its temporary folder is missing.",
  setting: "The query changed a connection setting Keelson relies on.",
  closure: "This view covers more than 500 entities, more than Keelson's SQLite store can query at once. Narrow the view, or ask an admin about PostgreSQL.",
  plan: "Show plan is available with Keelson's built-in SQLite store only.",
  // Availability
  busy: "Keelson's SQL is busy. Try again in a moment.",
  off: "SQL is turned off on this Keelson.",
  limited: "SQL isn't available to people limited to some entities on this Keelson. Ask an admin.",
  preparing: "Keelson is preparing its SQL data. This takes a few minutes the first time.",
  moving: "The SQL data is applying a change. Try again in a moment.",
  restarting: "Keelson's SQL is restarting. Try again in a moment.",
  stopping: "Keelson is stopping.",
  unreachable: "Keelson's SQL data can't be reached right now. Admins can see why in Settings.",
  unreadable: "The SQL data can't be read for this view.",
  // A request's body, checked before the plane sees it, and the bulk triage lookup
  paramsObject: "Send the parameters' values as an object of names and values.",
  tooManyParams: (max: number): string => `A query takes at most ${max} parameters.`,
  paramTooLong: (name: string, max: number): string => `The value of :${name} is too long: values are up to ${max.toLocaleString("en-US")} characters.`,
  paramNotNumber: (name: string): string => `The value of :${name} isn't a number Keelson can use.`,
  paramType: (name: string): string => `The value of :${name} must be text, a number, true, false or empty.`,
  paramMissing: (name: string): string => `Give a value for :${name}.`,
  paramUnused: (name: string): string => `The query doesn't use :${name}. Remove its value.`,
  planFlag: "Show plan is either on or off.",
  rows: (max: number): string => `Ask for 1 to ${max.toLocaleString("en-US")} rows: KEELSON_QUERY_ROWS sets the most a query returns.`,
  filename: (max: number): string => `A file name is up to ${max} characters.`,
  triageMax: (max: number): string => `Ask for at most ${max} findings at a time.`,
  // Notes under a result
  notApplicable: "Doesn't apply to the accounts in view.",
  sonarOff: "Sonar isn't watching this entity from the internet.",
  // Saved queries and dashboards
  queryGone: "This query no longer exists.",
  dashboardGone: "This dashboard no longer exists.",
  queryChanged: "Someone changed this query since you opened it. Reload to see their version.",
  dashboardChanged: "Someone changed this dashboard since you opened it. Reload to see their version.",
  queriesFull: (max: number): string =>
    `You already keep ${max.toLocaleString("en-US")} saved queries, the most one person can. Delete some you no longer use, then save again.`,
  dashboardsFull: (max: number): string =>
    `You already keep ${max.toLocaleString("en-US")} dashboards, the most one person can. Delete some you no longer use, then try again.`,
  /**
   * Refusing to restore a deleted item because its owner already keeps as many as one may. Whoever restores it may not
   * be its owner (an admin, or an Analyst it is shared with), so the message says whose items are full.
   */
  restoreFull: (what: "saved queries" | "dashboards", max: number, whose: "yours" | "theirs" | "nobody's"): string => {
    const n = `${max.toLocaleString("en-US")} ${what}`;
    if (whose === "yours") return `You already keep ${n}, the most one person can. Delete some you no longer use, then restore this one.`;
    if (whose === "theirs") return `Its owner already keeps ${n}, the most one person can. It can be restored once they delete some they no longer use.`;
    return `Keelson already keeps ${n} without an owner, the most it keeps. Delete some of them, then restore this one.`;
  },
  sharedWithoutSignIn: "Without sign-in, saved queries and dashboards are shared with everyone who can open Keelson.",
  newerDashboard: "This dashboard is from a newer Keelson. Upgrade Keelson to import it.",
} as const;
