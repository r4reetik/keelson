// The app shell's shared state: session, signed-in user and scope. Pages read it with
// useShell(); useScopedApi() fetches scoped data and refetches after each scan.
//
// The scan status is kept apart (useScanStatus, useScanStatusPart): it changes every
// two seconds during a scan, and whatever reads it is drawn again each time. The rest
// of the shell is one object that stays the same until the session, the view or the
// data changes, so a page with a long table isn't drawn again because a scan moved on.

import { createContext, useContext, useSyncExternalStore } from "react";
import { useApi, withScope, type Permission, type ScanStatus, type Session, type View } from "./lib.ts";

export interface Shell {
  session: Session;
  refreshSession: () => Promise<void>;
  /** Increments whenever a scan finishes, so pages refetch. */
  dataVersion: number;
  /** Scans the current view, or the given scope key (an account's row scans just that account); `every` scans every account in every entity. */
  startScan: (scopeKey?: string, opts?: { every?: boolean }) => Promise<void>;
  /** What the dashboard is looking at: all included accounts, one entity, or one account. */
  view: View;
  setScope: (key: string) => void;
  /** Adds the current scope to an API path. */
  scoped: (path: string) => string;
  /** More than one account is in view, so pages show which account each row belongs to. */
  multi: boolean;
  /** Accounts on more than one platform are in view, so rows say which platform they are from. */
  mixed: boolean;
  /** Whether the signed-in user's role may make this kind of change. Controls it can't use are hidden or disabled. */
  can: (permission: Permission) => boolean;
  /** An admin limited the user to some entities: they can't create, remove or arrange entities, or change what applies to every entity. */
  limited: boolean;
  /** No account is in view, because none the user can see is connected yet. Pages that need one show GetStarted instead. */
  empty: boolean;
}

export const ShellContext = createContext<Shell | null>(null);

// The scan status, outside React's tree: the shell publishes each answer, and a component subscribes to the whole of
// it or to one part. There is one shell, so one status.
let scanStatus: ScanStatus | null = null;
const statusWatchers = new Set<() => void>();
const watchStatus = (cb: () => void) => {
  statusWatchers.add(cb);
  return () => {
    statusWatchers.delete(cb);
  };
};

/** The shell's: publishes the status it was just given. The same object as before tells nobody. */
export function publishScanStatus(next: ScanStatus | null | ((prev: ScanStatus | null) => ScanStatus | null)): void {
  const value = typeof next === "function" ? next(scanStatus) : next;
  if (value === scanStatus) return;
  scanStatus = value;
  for (const w of statusWatchers) w();
}

export function useShell(): Shell {
  const s = useContext(ShellContext);
  if (!s) throw new Error("useShell() outside the app shell");
  return s;
}

/**
 * The scan in progress, or the last one. Read it only where it is shown (the top bar, Run scan, a page's "scanning"
 * line): a component that reads it is drawn again every time a scan moves on.
 */
export function useScanStatus(): ScanStatus | null {
  return useSyncExternalStore(watchStatus, () => scanStatus);
}

/**
 * One part of the scan status, as text, a number or a flag: whether a scan is running, which account it is on. The
 * component is drawn again only when that part changes, not each time the scan's progress does. A page that only
 * needs to know when to ask for its data again reads the status this way.
 */
export function useScanStatusPart<T extends string | number | boolean | null>(pick: (status: ScanStatus | null) => T): T {
  return useSyncExternalStore(watchStatus, () => pick(scanStatus));
}

/**
 * GET a scoped API path; refetches when the scope changes, a scan finishes, or `key` changes. `keep` names a list
 * that keeps its rows on screen while its next ones load (see `useApi`); another view's rows are never kept.
 */
export function useScopedApi<T>(path: string | null, key: unknown = null, { keep }: { keep?: string } = {}) {
  const { view, dataVersion } = useShell();
  return useApi<T>(path ? withScope(path, view.key) : null, [dataVersion, key], { keep: keep ? `${view.key}|${keep}` : null });
}
