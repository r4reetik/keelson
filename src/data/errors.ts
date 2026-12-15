// The three ways a query or an export can be refused or fail, and how each becomes
// an HTTP status and a log line's outcome. Engines, the gate and the plane throw these;
// the data routes catch them and answer with toHttp(), so a refused query never reaches
// the server's error logging with its stack, and anything else is a bug answered 500.

/** What became of a query or export, for its log line. */
export type QueryOutcome =
  | "ok"
  | "query"
  | "timeout"
  | "memory"
  | "temp"
  | "disk"
  | "cancelled"
  | "pressure"
  | "crash"
  | "quarantined"
  | "busy"
  | "moving"
  | "unavailable";

/** 400 code "query". outcome is "query" unless a guard stopped the query: timeout, memory, temp, pressure, crash, quarantined. */
export class QueryError extends Error {
  /** A 0-based UTF-16 offset in the SQL as written. */
  readonly position: number | null;
  readonly outcome: QueryOutcome;
  constructor(message: string, position: number | null = null, outcome: QueryOutcome = "query") {
    super(message);
    this.name = "QueryError";
    this.position = position;
    this.outcome = outcome;
  }
}

/** 503 code "data". outcome is "unavailable" unless "moving" (an account in the query's scope is moving between entities) or "disk"
 *  (the disk is below its floor). */
export class DataUnavailable extends Error {
  /** Seconds. */
  readonly retryAfter: number | null;
  readonly outcome: QueryOutcome;
  constructor(message: string, retryAfter: number | null = null, outcome: QueryOutcome = "unavailable") {
    super(message);
    this.name = "DataUnavailable";
    this.retryAfter = retryAfter;
    this.outcome = outcome;
  }
}

/** 429 code "busy". */
export class Busy extends Error {
  readonly retryAfter: number;
  constructor(message: string, retryAfter = 5) {
    super(message);
    this.name = "Busy";
    this.retryAfter = retryAfter;
  }
}

/** Every message is cut to 300 characters: a server's own message can be long. A pair of UTF-16 units that make
 *  one character is never split. */
function cut(message: string): string {
  if (message.length <= 300) return message;
  let end = 299;
  const last = message.charCodeAt(end - 1);
  if (last >= 0xd800 && last <= 0xdbff) end--;
  return `${message.slice(0, end)}…`;
}

/** The status for an error; null for anything else (a bug: the route answers 500 without the error's text). */
export function toHttp(
  e: unknown,
): { status: 400 | 429 | 503; code: "query" | "busy" | "data"; message: string; position?: number; retryAfter?: number } | null {
  if (e instanceof QueryError) {
    return { status: 400, code: "query", message: cut(e.message), ...(e.position === null ? {} : { position: e.position }) };
  }
  if (e instanceof Busy) return { status: 429, code: "busy", message: cut(e.message), retryAfter: e.retryAfter };
  if (e instanceof DataUnavailable) {
    return { status: 503, code: "data", message: cut(e.message), ...(e.retryAfter === null ? {} : { retryAfter: e.retryAfter }) };
  }
  return null;
}

/** The log line's outcome: "cancelled" when the request's signal aborted, whatever was thrown; else the error's outcome
 *  ("busy" for Busy); "ok" for no error; "crash" for an unknown error. */
export function outcomeOf(e: unknown, aborted: boolean): QueryOutcome {
  if (aborted) return "cancelled";
  if (e === undefined || e === null) return "ok";
  if (e instanceof QueryError || e instanceof DataUnavailable) return e.outcome;
  if (e instanceof Busy) return "busy";
  return "crash";
}
