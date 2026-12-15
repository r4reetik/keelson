// The SQL data's routes: the schema and coverage of a view, running a query and
// exporting its result as CSV, the data layer's status, an admin's rebuild and check,
// and the current triage of findings a query found, for changing them in bulk. They are
// scoped like every page (?scope=, or `scope` in a POST's body), without needing an
// account, since the schema can be read before one is connected (app.ts).
//
// A failure of the data layer never reaches onError: each route turns it into a status
// with toHttp() and answers it itself, so a refused query is never logged with a stack.
// The plane writes the one log line a query or an export gets.

import { createReadStream } from "node:fs";
import { stat } from "node:fs/promises";
import type { Context } from "hono";
import type { AppContext, AppEnv } from "../env.ts";
import type { Routes } from "../router.ts";
import { HttpError } from "../errors.ts";
import { requirePermission } from "../middleware.ts";
import { latestScans, scopeFindings } from "../scope.ts";
import { FINGERPRINT, requireJson, validateExport, validateQuery, type QueryLimits } from "../validate.ts";
import { log } from "../../log.ts";
import { dataConfig } from "../../data/config.ts";
import { toHttp } from "../../data/errors.ts";
import type { DataPlane } from "../../data/plane.ts";
import type { DataConfig, PlaneRequest } from "../../data/types.ts";
import type { CoverageResponse, DataStatus, FindingsTriageResponse, QueryTrailer, SchemaResponse } from "../../shared/data/api.ts";
import { MSG } from "../../shared/data/messages.ts";
import type { SessionUser } from "../../shared/api.ts";
import type { Scope } from "../../store/repo.ts";

/** How much of a result the route holds before it sends the status, so an early failure gets its own: one engine chunk. */
const HOLD_BYTES = 1_048_576;
/** Fingerprints one GET /api/findings/triage may ask for. */
const MAX_TRIAGE_FINGERPRINTS = 200;

/**
 * The sentences of failures that aren't the query's own (503 with code "data": the disk, the connection to PostgreSQL,
 * a move, a restart). A trailer carries only a message and a position (QueryErrorBody), so a failure held within the
 * first megabyte is told by its sentence, which MSG makes exact.
 */
const DATA_FAILURES: ReadonlySet<string> = new Set([MSG.diskFull, MSG.unreachable, MSG.restarting, MSG.preparing, MSG.stopping, MSG.moving, MSG.unreadable]);

/**
 * A plane that says its own configuration: read when it is there. DataPlane keeps its configuration to itself, so its
 * limits come from its status and the environment.
 */
interface PlaneWithConfig {
  readonly config: DataConfig;
}

/** The status without a data plane: SQL is off on this Keelson. */
const OFF: DataStatus = { backend: "off", state: "off", sql: false, generation: null, builtAt: null, updatedAt: null, behind: [], progress: null };

/**
 * The HttpError a data-layer failure answers with (toHttp in src/data/errors.ts), with Retry-After when Keelson knows when to try again.
 * Anything toHttp doesn't know is a bug: 500 without its text, logged by its class only, since a message could hold a value.
 * The one exception is the abort of a request that went away (gone): nobody reads the answer, and the plane's own log
 * line already says the query was cancelled.
 */
function answerFor(e: unknown, what: string, gone?: AbortSignal): HttpError {
  if (e instanceof HttpError) return e;
  const h = toHttp(e);
  if (!h) {
    if (!gone?.aborted) log.error(`data ${what} failed: ${e instanceof Error ? e.constructor.name : typeof e}`);
    return new HttpError(500, "Internal error");
  }
  return new HttpError(h.status, h.message, h.code, {
    ...(h.position === undefined ? {} : { position: h.position }),
    ...(h.retryAfter === undefined ? {} : { headers: { "Retry-After": String(h.retryAfter) } }),
  });
}

/** A file name as the request gave it, cleaned to letters, digits, - and _; null when nothing is left. */
function cleanFilename(name: string | null): string | null {
  if (name === null) return null;
  const clean = name
    .replace(/[^A-Za-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 80);
  return clean || null;
}

/**
 * A response body from a generator. A client that goes away calls `onCancel` at once: a generator waiting for the
 * engine's next chunk can't run its own cleanup until that chunk comes, so the stop can't wait for it.
 */
function streamOf(chunks: AsyncGenerator<Uint8Array>, onCancel: () => void): ReadableStream<Uint8Array> {
  let cancelled = false;
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        const next = await chunks.next();
        if (cancelled) return;
        if (next.done) controller.close();
        else controller.enqueue(next.value);
      } catch (e) {
        if (!cancelled) controller.error(e);
      }
    },
    cancel() {
      cancelled = true;
      onCancel();
      chunks.return(undefined).catch(() => {});
    },
  });
}

/** Runs `fn` once, however many times the returned function is called. */
function once(fn: () => Promise<void>): () => Promise<void> {
  let done: Promise<void> | null = null;
  return () => {
    done ??= fn().catch((e: unknown) => log.warn(`data export cleanup failed: ${e instanceof Error ? e.constructor.name : typeof e}`));
    return done;
  };
}

export function dataRoutes(r: Routes, ctx: AppContext): void {
  const query = r.with(requirePermission("query"));
  const admin = r.with(requirePermission("settings"));
  // KEELSON_QUERY_ROWS as main.ts reads it for the plane: only for a plane that doesn't say its own configuration.
  const envRows = dataConfig(process.env, null).config.rows;

  /** The plane, for a user who may use SQL here: 503 code "data" without one, 403 code "role" when sqlFor says no. */
  const planeFor = (c: Context<AppEnv>): DataPlane => {
    const data = ctx.data;
    if (!data) throw new HttpError(503, MSG.off, "data");
    let may: boolean;
    try {
      may = data.sqlFor(c.get("user"));
    } catch (e) {
      throw answerFor(e, "access");
    }
    if (!may) throw new HttpError(403, MSG.limited, "role");
    return data;
  };

  /**
   * What a request is checked against (validate.ts): the backend that runs it and the most rows a query may return, from the
   * plane's own configuration (PlaneRequest.limit is 1 to config.rows), so a plane built with other settings than the
   * environment's is held to its own.
   */
  const limitsOf = (data: DataPlane, user: SessionUser, scope: Scope): QueryLimits => {
    const config = (data as Partial<Pick<PlaneWithConfig, "config">>).config;
    if (config) return { backend: config.backend === "postgres" ? "postgres" : "sqlite", rows: config.rows };
    let backend: DataStatus["backend"] = "sqlite";
    try {
      backend = data.status(user, scope).backend;
    } catch {
      // The plane answers its own failure when the query reaches it; until then SQLite's rules are the stricter ones.
    }
    return { backend: backend === "postgres" ? "postgres" : "sqlite", rows: envRows };
  };

  /** The gate shares slots by person, or by address without sign-in, whose proxy user is 0 (src/data/gate.ts). */
  const gateKeyOf = (c: Context<AppEnv>): string => {
    const user = c.get("user");
    return user.id > 0 ? `u:${user.id}` : `a:${ctx.auth.ip(c)}`;
  };

  /** An AbortController that follows the request: a client that goes away stops its query or export. */
  const followRequest = (c: Context<AppEnv>): AbortController => {
    const ac = new AbortController();
    const signal = c.req.raw.signal;
    if (signal.aborted) ac.abort();
    else signal.addEventListener("abort", () => ac.abort(), { once: true });
    return ac;
  };

  r.get("/api/data/schema", (c) => {
    const data = planeFor(c);
    try {
      return c.json(data.schema(c.get("scope")) satisfies SchemaResponse);
    } catch (e) {
      throw answerFor(e, "schema");
    }
  });

  r.get("/api/data/coverage", (c) => {
    const data = planeFor(c);
    try {
      return c.json(data.coverage(c.get("scope")) satisfies CoverageResponse);
    } catch (e) {
      throw answerFor(e, "coverage");
    }
  });

  query.post("/api/data/query", async (c) => {
    const data = planeFor(c);
    const user = c.get("user");
    const scope = c.get("scope");
    const limits = limitsOf(data, user, scope);
    const q = validateQuery(await requireJson(c), limits);
    const req: PlaneRequest = { user, gateKey: gateKeyOf(c), scope, sql: q.sql, params: q.params, limit: q.limit, plan: q.plan };
    const ac = followRequest(c);
    let result: Awaited<ReturnType<DataPlane["query"]>>;
    try {
      result = await data.query(req, ac.signal);
    } catch (e) {
      throw answerFor(e, "query", c.req.raw.signal);
    }

    // Hold up to a megabyte of rows, so a statement that fails early still gets its own status.
    const rows = result.rows[Symbol.asyncIterator]();
    const held: Uint8Array[] = [];
    let heldBytes = 0;
    let ended = false;
    try {
      while (heldBytes < HOLD_BYTES) {
        const next = await rows.next();
        if (next.done) {
          ended = true;
          break;
        }
        held.push(next.value);
        heldBytes += next.value.byteLength;
      }
    } catch (e) {
      ac.abort();
      throw answerFor(e, "query", c.req.raw.signal);
    }
    let trailer: QueryTrailer | null = null;
    if (ended) {
      try {
        trailer = await result.trailer;
      } catch (e) {
        throw answerFor(e, "query", c.req.raw.signal);
      }
      if (trailer.error) {
        // A failure that isn't the query's own (the disk, the connection, a move) is 503 code data, as before the head.
        if (DATA_FAILURES.has(trailer.error.message)) throw new HttpError(503, trailer.error.message, "data");
        throw new HttpError(400, trailer.error.message, "query", trailer.error.position === null ? {} : { position: trailer.error.position });
      }
    }

    const encoder = new TextEncoder();
    const columns = result.columns;
    const pending = result.trailer;
    /** The body in QueryResult's key order: the columns, the rows as they come, then the plane's trailer. */
    async function* body(): AsyncGenerator<Uint8Array> {
      let finished = false;
      try {
        yield encoder.encode(`{"columns":${JSON.stringify(columns)},"rows":[`);
        for (const chunk of held) yield chunk;
        let failure: unknown = null;
        if (!ended) {
          try {
            for (;;) {
              const next = await rows.next();
              if (next.done) break;
              yield next.value;
            }
          } catch (e) {
            failure = e;
          }
        }
        let end: QueryTrailer;
        try {
          end = trailer ?? (await pending);
        } catch (e) {
          failure ??= e;
          end = {
            truncated: false,
            elapsedMs: 0,
            backend: limits.backend,
            tables: [],
            notes: [],
            freshness: { state: "ready", generation: 0, version: "", asOf: null, behind: [], frozenAt: null },
            plan: null,
            error: null,
          };
        }
        const error = end.error ?? (failure === null ? null : { message: toHttp(failure)?.message ?? MSG.failed, position: null });
        const tail = JSON.stringify({
          truncated: end.truncated,
          elapsedMs: end.elapsedMs,
          backend: end.backend,
          tables: end.tables,
          notes: end.notes,
          freshness: end.freshness,
          plan: end.plan,
          error,
        });
        yield encoder.encode(`],${tail.slice(1)}`);
        finished = true;
      } finally {
        // The client went away mid-result: stop the statement and free its slot.
        if (!finished) {
          ac.abort();
          await rows.return?.();
        }
      }
    }
    return new Response(
      streamOf(body(), () => ac.abort()),
      { status: 200, headers: { "content-type": "application/json; charset=utf-8" } },
    );
  });

  query.post("/api/data/export", async (c) => {
    const data = planeFor(c);
    const user = c.get("user");
    const scope = c.get("scope");
    const limits = limitsOf(data, user, scope);
    const q = validateExport(await requireJson(c), limits);
    const req: PlaneRequest = { user, gateKey: gateKeyOf(c), scope, sql: q.sql, params: q.params, limit: limits.rows, plan: false };
    const ac = followRequest(c);
    let file: Awaited<ReturnType<DataPlane["exportCsv"]>>;
    try {
      file = await data.exportCsv(req, ac.signal);
    } catch (e) {
      throw answerFor(e, "export", c.req.raw.signal);
    }
    // The file never outlives the response: removed once sent, or when the client goes away first.
    const cleanup = once(() => file.cleanup());
    ac.signal.addEventListener("abort", () => void cleanup(), { once: true });
    let size: number;
    try {
      size = (await stat(file.file)).size;
    } catch (e) {
      await cleanup();
      throw answerFor(e, "export", c.req.raw.signal);
    }
    const name = cleanFilename(q.filename) ?? `keelson-query-${new Date().toISOString().slice(0, 10)}`;
    const path = file.file;
    async function* send(): AsyncGenerator<Uint8Array> {
      try {
        for await (const chunk of createReadStream(path)) yield chunk as Uint8Array;
      } finally {
        await cleanup();
      }
    }
    return new Response(
      streamOf(send(), () => void cleanup()),
      {
        status: 200,
        headers: {
          "content-type": "text/csv; charset=utf-8",
          "content-disposition": `attachment; filename="${name}.csv"`,
          "content-length": String(size),
          "x-keelson-truncated": String(file.truncated),
          // How many rows the file holds, so the web can say it without knowing KEELSON_QUERY_EXPORT_ROWS.
          "x-keelson-rows": String(file.rowCount),
        },
      },
    );
  });

  r.get("/api/data/status", (c) => {
    const data = ctx.data;
    if (!data) return c.json(OFF);
    try {
      return c.json(data.status(c.get("user"), c.get("scope")) satisfies DataStatus);
    } catch (e) {
      throw answerFor(e, "status");
    }
  });

  admin.post("/api/data/rebuild", (c) => {
    const data = planeFor(c);
    try {
      data.rebuild();
    } catch (e) {
      throw answerFor(e, "rebuild");
    }
    return c.json({ ok: true }, 202);
  });

  admin.post("/api/data/check", (c) => {
    const data = planeFor(c);
    // The result shows in the status when it is done.
    void data.recheck().catch((e: unknown) => log.warn(`data check failed: ${e instanceof Error ? e.constructor.name : typeof e}`));
    return c.json({ ok: true }, 202);
  });

  // Each finding's current fields from the control store, never the data store, which can lag behind a triage change.
  // A fingerprint that isn't one, isn't in the view or no longer exists is left out, so nothing about other
  // views can be learned.
  r.get("/api/findings/triage", (c) => {
    planeFor(c);
    const asked = c.req.queries("fp") ?? [];
    if (asked.length > MAX_TRIAGE_FINGERPRINTS) throw new HttpError(400, MSG.triageMax(MAX_TRIAGE_FINGERPRINTS), "query");
    const wanted = new Set(asked.filter((fp) => FINGERPRINT.test(fp)));
    const { repo } = ctx;
    // Only the scans that hold one of them: the scope's latest scans, each read in full by scopeFindings, as the pages do.
    const holding = new Set<number>();
    for (const fp of wanted) {
      const where = repo.findings.locate(fp);
      if (where) holding.add(where.scanId);
    }
    const scans = holding.size ? latestScans(repo, c.get("scope")).filter((s) => holding.has(s.scan.id)) : [];
    const findings = scopeFindings(repo, scans, repo.settings.get()).filter((f) => wanted.has(f.fingerprint));
    return c.json({ findings } satisfies FindingsTriageResponse);
  });
}
