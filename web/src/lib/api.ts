// Fetch wrapper and data hooks.

import { useCallback, useEffect, useRef, useState } from "react";
import type { ApiError } from "../../../src/shared/api.ts";
import { shownFor, type Fetched } from "../../../src/shared/fetched.ts";

export class HttpError extends Error {
  readonly status: number;
  readonly body: Partial<ApiError>;
  readonly #retryAfter: number | null;
  constructor(status: number, body: Partial<ApiError>, retryAfter: number | null = null) {
    super(String(body?.error || `Request failed (${status})`));
    this.status = status;
    this.body = body;
    this.#retryAfter = retryAfter;
  }
  /** What kind of refusal it is (ApiError.code), or null. */
  get code(): ApiError["code"] | null {
    return this.body?.code ?? null;
  }
  /** For code "query": where in the SQL the error points, as a string index. */
  get position(): number | null {
    return typeof this.body?.position === "number" ? this.body.position : null;
  }
  /** Seconds to wait before asking again, from the Retry-After header; null when the server didn't say. */
  get retryAfter(): number | null {
    return this.#retryAfter;
  }
}

/** Retry-After in seconds: a number of seconds, or an HTTP date. */
export function parseRetryAfter(value: string | null): number | null {
  if (!value) return null;
  if (/^\d+$/.test(value.trim())) return Number(value.trim());
  const at = Date.parse(value);
  return Number.isNaN(at) ? null : Math.max(0, Math.ceil((at - Date.now()) / 1000));
}

const listeners = new Set<(e: HttpError) => void>();
/**
 * The codes the app shell reacts to (sign-in, setup, an unknown scope, a password to change, a role that changed). SQL's
 * own codes (query, data, busy, conflict) are handled where the request was made, so a failing widget never refetches
 * the session.
 */
const SHELL_CODES: ReadonlySet<string> = new Set(["setup", "scope", "auth", "password", "role"]);
/** Lets the app shell react to sign-in, setup and unknown-scope errors from any request. */
export const onApiError = (fn: (e: HttpError) => void) => {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
};

/** The error a response that isn't ok stands for, after telling the shell when it is one of its codes. */
export async function errorOf(res: Response): Promise<HttpError> {
  const body = await res.json().catch(() => ({}));
  const err = new HttpError(res.status, body, parseRetryAfter(res.headers.get("retry-after")));
  if (body?.code && SHELL_CODES.has(body.code)) listeners.forEach((l) => l(err));
  return err;
}

export async function api<T = unknown>(path: string, init: { method?: string; body?: unknown; signal?: AbortSignal } = {}): Promise<T> {
  const res = await fetch(path, {
    method: init.method || "GET",
    headers: init.body !== undefined ? { "content-type": "application/json" } : undefined,
    body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
    credentials: "same-origin",
    signal: init.signal,
  });
  if (!res.ok) throw await errorOf(res);
  return (await res.json().catch(() => ({}))) as T;
}

/**
 * Fetches `path` and refetches when it or `key` changes. A newer request
 * cancels an older one, so a slow response never overwrites a newer view.
 * `reload` refetches while keeping the previous data on screen.
 *
 * `keep` is for a list whose filters are part of its path (a search box): while the path changes within the same
 * `keep`, the rows already on screen stay there, with `stale` set, until the new ones arrive. Without it the list
 * was emptied and drawn again for every search, which is what made typing in a large list feel stuck.
 */
export function useApi<T>(path: string | null, key: unknown = null, { keep = null }: { keep?: string | null } = {}) {
  // Data and errors remember the path they came from: after switching views, the previous view's numbers
  // must not sit under the new view's name while it loads.
  const [result, setResult] = useState<Fetched<T>>({ path: null, keep: null, data: null, error: null });
  const { data, error, stale } = shownFor(result, path, keep);
  const setData = useCallback(
    (next: T | null | ((prev: T | null) => T | null)) =>
      setResult((r) => ({ ...r, path, data: typeof next === "function" ? (next as (prev: T | null) => T | null)(r.path === path ? r.data : null) : next })),
    [path],
  );
  const [loading, setLoading] = useState(path != null);
  const inflight = useRef<AbortController | null>(null);

  const reload = useCallback(async () => {
    inflight.current?.abort();
    if (!path) {
      setLoading(false);
      return;
    }
    const ctl = new AbortController();
    inflight.current = ctl;
    setLoading(true);
    try {
      const d = await api<T>(path, { signal: ctl.signal });
      if (!ctl.signal.aborted) setResult({ path, keep, data: d, error: null });
    } catch (e) {
      // A failed refresh keeps what's on screen and reports the error alongside it.
      if (!ctl.signal.aborted) setResult((r) => ({ path, keep, data: r.path === path ? r.data : null, error: e as Error }));
    } finally {
      if (!ctl.signal.aborted) setLoading(false);
    }
  }, [path, keep]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: `key` is an explicit refetch trigger, compared by value
  useEffect(() => {
    void reload();
    return () => inflight.current?.abort();
  }, [reload, JSON.stringify(key)]);
  return { data, error, loading, stale, reload, setData };
}

/** Downloads an export under the server's file name. Throws the server's error, so a page can show it as a toast instead of replacing itself with it. */
export async function downloadFile(url: string, fallbackName = "export"): Promise<void> {
  const res = await fetch(url);
  if (!res.ok) throw new Error(((await res.json().catch(() => null)) as { error?: string } | null)?.error || `HTTP ${res.status}`);
  const name = /filename="([^"]+)"/.exec(res.headers.get("content-disposition") || "")?.[1] || fallbackName;
  const a = document.createElement("a");
  a.href = URL.createObjectURL(await res.blob());
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
