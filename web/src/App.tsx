// The app shell: session gate (create the admin, sign in, replace a one-time
// password), sidebar, top bar with the scope switcher, scan progress and the user
// menu, and the router. Pages are listed in routes.tsx. With no account connected
// yet the shell still opens: pages that need one show how to add it (GetStarted).

import { Fragment, Suspense, memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Breadcrumbs,
  Button,
  ButtonGroup,
  DropdownMenu,
  Empty,
  LayerCard,
  LinkProvider,
  Sidebar,
  Toasty,
  Tooltip,
  TooltipProvider,
  useKumoToastManager,
} from "@cloudflare/kumo";
import {
  ArrowCircleUpIcon,
  ArrowsClockwiseIcon,
  BuildingsIcon,
  CaretDownIcon,
  CaretUpDownIcon,
  CheckSquareIcon,
  GearIcon,
  PlugsIcon,
  GlobeIcon,
  KeyIcon,
  SignOutIcon,
  UserCircleIcon,
  MinusSquareIcon,
  MoonIcon,
  SquareIcon,
  SquaresFourIcon,
  StackIcon,
  SunIcon,
  WarningIcon,
} from "@phosphor-icons/react";
import {
  adoptScope,
  allowed,
  ROLE_INFO,
  useScrollToHash,
  api,
  ago,
  defaultScope,
  link,
  navigate,
  onApiError,
  plural,
  resolveView,
  scopeKeyFor,
  PROVIDER_INFO,
  providerList,
  toggleAccounts,
  useLocation,
  useMode,
  useScopeKey,
  withScope,
  type Permission,
  type ScanRequest,
  type ScanStatus,
  type Session,
} from "./lib.ts";
import { ShellContext, publishScanStatus, useScanStatus, useScanStatusPart, useShell, type Shell } from "./shell.tsx";
import { keepSame } from "../../src/shared/fetched.ts";
import { NAV_GROUPS, ROUTES, ReportPage, matchRoute, routeShown } from "./routes.tsx";
import { AppLink, Loading, NoRows, Page, ProviderIcon, usePageNameFor } from "./components/ui.tsx";
import { MSG } from "../../src/shared/data/messages.ts";
import { forgetDrafts } from "./lib/query.ts";
import { Wordmark } from "./components/brand.tsx";
import { FullListProvider } from "./components/full-list.tsx";
import { ReachProvider } from "./components/reach.tsx";
import { GlobalSearch, SearchButton } from "./components/global-search.tsx";
import { GetStarted, NoAccountsYet } from "./pages/Setup.tsx";
import { ChangePasswordDialog, ChangePasswordPage, LoginPage, SignupPage } from "./pages/Login.tsx";

export function App() {
  return (
    <Toasty>
      <TooltipProvider delay={300}>
        <LinkProvider component={AppLink}>
          <FullListProvider>
            <ReachProvider>
              <Root />
            </ReachProvider>
          </FullListProvider>
        </LinkProvider>
      </TooltipProvider>
    </Toasty>
  );
}

function Root() {
  const [session, setSession] = useState<Session | null>(null);
  const [failed, setFailed] = useState<string | null>(null);
  const refreshSession = useCallback(async () => {
    try {
      const next = await api<Session>("/api/session");
      // A refresh that changed nothing keeps the same object, so nothing that reads the session is drawn again.
      setSession((prev) => keepSame(prev, next));
      setFailed(null);
    } catch (e) {
      setFailed((e as Error).message);
    }
  }, []);
  useEffect(() => {
    void refreshSession();
  }, [refreshSession]);
  // Sign-in, setup and unknown-scope errors from any request refresh the session.
  useEffect(() => onApiError(() => void refreshSession()), [refreshSession]);
  const { path } = useLocation();

  if (failed) return <Unreachable error={failed} retry={refreshSession} />;
  if (!session) return <Loading />;
  if (session.setupRequired) return <SignupPage codeRequired={session.setupCodeRequired} onDone={refreshSession} />;
  if (!session.user) return <LoginPage signIn={session.signIn} onDone={refreshSession} />;
  if (session.user.mustChangePassword) return <ChangePasswordPage user={session.user} onDone={refreshSession} />;
  // Nothing connected yet still opens the app; the report has nothing to show, so it opens the app too.
  return <AppShell session={session} refreshSession={refreshSession} standalone={path === "/report" && !!session.accounts?.length} />;
}

/** How often the app asks again while the server doesn't answer. */
const RETRY_SECONDS = 5;

/**
 * Before the app has a session, the server didn't answer. In the same frame as signing in, and it keeps asking:
 * a server that is restarting (an upgrade, or a change while developing) comes back on its own.
 */
function Unreachable({ error, retry }: { error: string; retry: () => Promise<void> }) {
  const [busy, setBusy] = useState(false);
  const again = useCallback(async () => {
    setBusy(true);
    await retry();
    setBusy(false);
  }, [retry]);
  useEffect(() => {
    const t = setInterval(() => void again(), RETRY_SECONDS * 1000);
    return () => clearInterval(t);
  }, [again]);
  return (
    <div className="flex min-h-full items-center justify-center bg-kumo-canvas px-4 py-10">
      <div className="w-full max-w-md">
        <div className="mb-6 flex justify-center">
          <Wordmark />
        </div>
        <LayerCard className="py-8">
          <Empty
            icon={<PlugsIcon size={40} className="text-kumo-inactive" />}
            title="Can't reach the Keelson server"
            description={`It may be restarting or stopped. Keelson tries again every ${RETRY_SECONDS} seconds. If this stays, start the server again or read its logs (docker logs keelson).`}
            contents={
              <div className="flex flex-col items-center gap-2">
                <Button variant="secondary" loading={busy} onClick={() => void again()}>
                  Try now
                </Button>
                <span className="text-xs text-kumo-subtle">Last answer: {error}</span>
              </div>
            }
          />
        </LayerCard>
      </div>
    </div>
  );
}

/** Status checks that fail in a row before the app says the server is unreachable. */
const POLL_FAILURES_SHOWN = 3;

function AppShell({ session, refreshSession, standalone }: { session: Session; refreshSession: () => Promise<void>; standalone: boolean }) {
  useScrollToHash();
  const [dataVersion, setDataVersion] = useState(0);
  // Kumo's toast manager is a new object on every render. Read through a ref it never makes `poll` new: as a
  // dependency it did, so the effect below asked for the status again after every answer, dozens of times a second,
  // and every page was drawn again each time.
  const toastManager = useKumoToastManager();
  const toasts = useRef(toastManager);
  toasts.current = toastManager;
  const wasRunning = useRef(false);
  const lastScan = useRef<number | null>(null);
  const lastFinished = useRef<{ scope: string; at: string | null } | null>(null);
  const failedPolls = useRef(0);
  const [key, setScope] = useScopeKey();
  // A removed account or entity falls back to the default view, and so does an empty one: "All accounts" holds nothing
  // for someone whose entities are all kept separate (a user limited to such an entity, or a link from someone else).
  const view = useMemo(() => {
    const picked = key ? resolveView(session, key) : null;
    return picked?.accounts.length ? picked : (resolveView(session, defaultScope(session)) ?? picked)!;
  }, [session, key]);
  const scope = view.key;
  const scoped = useCallback((path: string) => withScope(path, scope), [scope]);
  // The URL always says which scope it shows, so it can be shared.
  useEffect(() => adoptScope(scope), [scope]);

  // No account in view means nothing to scan, and the scoped API needs one.
  const empty = view.accounts.length === 0;
  const poll = useCallback(async () => {
    if (empty) return publishScanStatus(null);
    try {
      const s = await api<ScanStatus>(withScope("/api/scan/status", scope));
      // The same answer as last time keeps the same object: nothing that shows the status is drawn again.
      publishScanStatus((prev) => keepSame(prev, s));
      if (wasRunning.current && !s.running) {
        setDataVersion((v) => v + 1);
        if (s.lastFailed && Date.parse(s.lastFailed.finishedAt) > Date.now() - 10 * 60_000) {
          toasts.current.add({ title: `Scan of ${s.lastFailed.account} failed`, description: s.lastFailed.error, variant: "error" });
        } else toasts.current.add({ title: "Scan complete", description: "Findings and scores are up to date.", variant: "success" });
        void refreshSession();
      } else if (s.running && lastScan.current != null && s.scanId != null && s.scanId !== lastScan.current) {
        // One account of a queue finished and the next began: its results are in, though the queue goes on (an account
        // with images to scan can take half an hour, and the pages showed the scan before until every account was done).
        setDataVersion((v) => v + 1);
        void refreshSession();
      } else if (!s.running && lastFinished.current?.scope === scope && lastFinished.current.at && s.lastScanAt && s.lastScanAt !== lastFinished.current.at) {
        // A scan began and ended between two checks (a scheduled one, or the one that follows images read in the background).
        setDataVersion((v) => v + 1);
        void refreshSession();
      }
      lastFinished.current = { scope, at: s.lastScanAt };
      lastScan.current = s.running ? s.scanId : null;
      wasRunning.current = s.running;
      if (failedPolls.current >= POLL_FAILURES_SHOWN) toasts.current.add({ title: "Connected to Keelson again", variant: "success" });
      failedPolls.current = 0;
    } catch (e) {
      // A server that stopped mid-scan would otherwise leave "Scanning…" on screen forever.
      if (++failedPolls.current === POLL_FAILURES_SHOWN) {
        publishScanStatus((s) => s && { ...s, running: false });
        toasts.current.add({ title: "Can't reach Keelson", description: `${(e as Error).message}. Checking again in a moment.`, variant: "error" });
      }
    }
  }, [scope, refreshSession, empty]);

  // Images read in the background take about half a minute each: their count needn't be asked for as often as a scan's phase.
  // Only the pace is read here, so the shell itself isn't drawn again each time a scan moves on.
  const every = useScanStatusPart((s) => (s?.running ? 2000 : s?.background ? 10_000 : 30_000));
  useEffect(() => {
    void poll();
    const t = setInterval(poll, every);
    return () => clearInterval(t);
  }, [poll, every]);

  const startScan = useCallback(
    async (scopeKey?: string, opts?: { every?: boolean }) => {
      try {
        const body: ScanRequest = { scope: scopeKey ?? scope, ...(opts?.every && { every: true }) };
        await api("/api/scan", { method: "POST", body });
        wasRunning.current = true;
        await poll();
      } catch (e) {
        toasts.current.add({ title: "Couldn't start a scan", description: (e as Error).message, variant: "error" });
      }
    },
    [poll, scope],
  );

  const user = session.user ?? { role: "viewer" as const, entities: null };
  const limited = !!user.entities;
  // Every role may query, but only where this Keelson offers SQL to them: without it, SQL and Dashboards and
  // every control that needs them hide.
  const sql = session.sql;
  const can = useCallback(
    (p: Permission) => (p === "query" && !sql ? false : allowed({ role: user.role, entities: limited ? [] : null }, p)),
    [user.role, limited, sql],
  );
  // One object until something in it changes. The scan status isn't in it (shell.tsx), so a status check draws only what shows the status.
  const shell = useMemo<Shell>(
    () => ({
      session,
      refreshSession,
      dataVersion,
      startScan,
      view,
      setScope,
      scoped,
      multi: view.accounts.length > 1,
      mixed: new Set(view.accounts.map((a) => a.provider)).size > 1,
      can,
      limited,
      empty,
    }),
    [session, refreshSession, dataVersion, startScan, view, setScope, scoped, can, limited, empty],
  );
  if (standalone)
    return (
      <ShellContext.Provider value={shell}>
        <Suspense fallback={<Loading />}>
          <ReportPage params={{}} />
        </Suspense>
      </ShellContext.Provider>
    );

  return (
    <ShellContext.Provider value={shell}>
      <Frame />
    </ShellContext.Provider>
  );
}

/**
 * The sidebar, the top bar and the page. Memoized, with nothing passed in: each part reads the shell or the scan
 * status itself, so the shell holding new state (a status check, a toast) draws only the parts that show it.
 */
const Frame = memo(function Frame() {
  return (
    <Sidebar.Provider defaultOpen collapsible="icon" className="h-svh overflow-hidden">
      <Nav />
      <div id="scroll-root" className="flex h-svh min-w-0 flex-1 flex-col overflow-y-auto">
        <TopBar />
        <main className="flex-1 bg-kumo-canvas">
          <Suspense fallback={<Loading />}>
            <Router />
          </Suspense>
        </main>
      </div>
      <GlobalSearch />
    </Sidebar.Provider>
  );
});

function Router() {
  const { path } = useLocation();
  const { can, empty, session } = useShell();
  const m = matchRoute(path);
  // Name the tab and history entry after the page, or after what the page says it shows (a dashboard's title).
  const named = usePageNameFor(path);
  const label = named ?? m?.route.label;
  useEffect(() => {
    document.title = label ? `${label} · Keelson` : "Keelson";
  }, [label]);
  if (!m)
    return (
      <Page title="Page not found">
        <NoRows>There's nothing at this address.</NoRows>
      </Page>
    );
  if (m.route.permission && !can(m.route.permission))
    return (
      <Page title={m.route.label}>
        <NoRows>
          {/* Every role may query: when SQL isn't there, it is this Keelson that doesn't offer it, not the role. */}
          {m.route.permission === "query" && session.sqlReason
            ? session.sqlReason === "limited"
              ? MSG.limited
              : MSG.off
            : "Your role can't open this page. Ask an admin if you need it."}
        </NoRows>
      </Page>
    );
  // Before any account is connected, the Overview shows how to start and other pages that need one say so.
  if (empty && !m.route.global && !m.route.withoutAccounts)
    return m.route.path === "/" ? (
      <GetStarted />
    ) : (
      <Page title={m.route.label}>
        <NoAccountsYet />
      </Page>
    );
  const P = m.route.page;
  return <P params={m.params} />;
}

const isActive = (path: string, to: string) => (to === "/" ? path === "/" : path === to || path.startsWith(`${to}/`));

function Nav() {
  const { path } = useLocation();
  const { session, view, can } = useShell();
  const current = matchRoute(path)?.route;
  // Pages for one provider only show when the view has an account on it, so none show before an account is connected.
  const inView = new Set(view.accounts.map((a) => a.provider));
  const shown = (r: (typeof ROUTES)[number]) => routeShown(r, inView, can);
  return (
    <Sidebar>
      <Sidebar.Header className="flex h-14 items-center border-b border-kumo-hairline">
        {/* The mark sits on the same centre line as the menu icons below it, expanded or collapsed. */}
        <a {...link("/")} className="flex items-center gap-2 px-2.5 group-data-[state=collapsed]/sidebar:px-1">
          <Wordmark />
        </a>
      </Sidebar.Header>
      <Sidebar.Content>
        {NAV_GROUPS.filter((g) => ROUTES.some((r) => r.group === g && shown(r))).map((g) => (
          <Sidebar.Group key={g}>
            <Sidebar.GroupLabel>{g}</Sidebar.GroupLabel>
            <Sidebar.Menu>
              {ROUTES.filter((r) => r.group === g && shown(r)).map((r) => (
                <Sidebar.MenuButton
                  key={r.path}
                  icon={r.icon}
                  {...link(r.path)}
                  active={isActive(path, current?.parent || r.path) && (current?.parent ? r.path === current.parent : true)}
                  tooltip={r.providers ? `${r.label} (${providerList(r.providers)})` : r.label}
                >
                  {/* A page that belongs to one platform says so with that platform's icon. */}
                  <span className="flex min-w-0 flex-1 items-center gap-2">
                    <span className="flex-1 truncate">{r.label}</span>
                    {r.providers?.map((p) => (
                      <span key={p} title={`${PROVIDER_INFO[p].label} only`} className="inline-flex">
                        <ProviderIcon provider={p} className="h-3.5 w-3.5 text-kumo-inactive" />
                      </span>
                    ))}
                  </span>
                </Sidebar.MenuButton>
              ))}
            </Sidebar.Menu>
          </Sidebar.Group>
        ))}
      </Sidebar.Content>
      {/* Two lines of text don't fit Kumo's one-row footer height, so it grows to fit them. The text lines up with the
          group labels and menu icons above it. */}
      <Sidebar.Footer className="h-auto min-h-12 py-3">
        <div className="px-2.5 text-xs leading-relaxed whitespace-normal text-kumo-subtle group-data-[state=collapsed]/sidebar:hidden">
          <span className="flex flex-wrap items-center gap-x-1.5">
            Keelson {session.version}
            {session.update?.latest && (
              <a
                {...link("/settings#updates")}
                title={`Keelson ${session.update.latest.version} is available${session.update.breaking ? ", with breaking changes" : ""}`}
                className={`inline-flex items-center gap-1 font-medium whitespace-nowrap ${session.update.breaking ? "text-kumo-warning" : "text-kumo-link"}`}
              >
                {session.update.breaking ? <WarningIcon weight="fill" aria-hidden /> : <ArrowCircleUpIcon weight="fill" aria-hidden />}
                {session.update.latest.version} available
              </a>
            )}
          </span>
          Not affiliated with any platform.
        </div>
      </Sidebar.Footer>
    </Sidebar>
  );
}

function TopBar() {
  const { session, empty } = useShell();
  const status = useScanStatus();
  const { path } = useLocation();
  const [mode, setMode] = useMode();
  const route = matchRoute(path)?.route;
  const named = usePageNameFor(path);
  const parent = route?.parent ? ROUTES.find((r) => r.path === route.parent) : null;
  const running = !!status?.running;
  const name = (id: string | null) => session.accounts?.find((a) => a.id === id)?.display || "account";
  const several = (session.accounts?.length || 0) > 1;
  // Images a scan had no time for are read once no scan is running; a scan's own progress comes first.
  const reading = !running ? status?.background : null;
  const progress = running
    ? `${several ? `${name(status!.accountId)}: ` : ""}${status?.phase || "Scanning"}${status?.total ? ` (${status.done}/${status.total})` : ""}${status?.queued.length ? `, ${status.queued.length} more queued` : ""}…`
    : reading
      ? `${several ? `${name(reading.accountId)}: ` : ""}${reading.checking ? "Checking older images against the newer vulnerability data" : "Reading the remaining images"} in the background (${reading.done}/${reading.total})${reading.queued ? `, ${plural(reading.queued, "more account")} after it` : ""}…`
      : status?.lastScanAt
        ? `Last scan ${ago(status.lastScanAt)}`
        : "Not scanned yet";
  return (
    // h-14 includes the bottom border, like the sidebar header beside it, so the two lines meet.
    // What it shows follows its own width (@container), not the window's, since the open sidebar takes a good part of that.
    <div className="no-print @container sticky top-0 z-10 h-14 shrink-0 border-b border-kumo-hairline bg-kumo-base">
      <div className="flex h-full items-center gap-3 px-4">
        <Sidebar.Trigger />
        <Breadcrumbs size="sm" className="min-w-0">
          {empty ? (
            <span className="shrink-0 text-kumo-subtle">No accounts yet</span>
          ) : route?.global ? (
            <span className="shrink-0 text-kumo-subtle">Applies to every account</span>
          ) : (
            <>
              <ScopeSwitcher />
              <ProviderSwitch />
            </>
          )}
          {/* In a narrow bar the sidebar and the page's heading name the page; the scope gets the room. */}
          {route && (
            <span className="hidden @2xl:contents">
              <Breadcrumbs.Separator />
              {parent && (
                <>
                  <a {...link(parent.path)} className="shrink-0 text-kumo-subtle hover:text-kumo-default">
                    {parent.label}
                  </a>
                  <Breadcrumbs.Separator />
                </>
              )}
              <Breadcrumbs.Current>{named ?? route.label}</Breadcrumbs.Current>
            </span>
          )}
        </Breadcrumbs>
        {!empty && (
          // Only the room the rest leaves: a long scan phase mustn't squeeze the view pickers.
          <span
            className="hidden max-w-md min-w-0 grow-[999] basis-0 truncate text-right text-sm text-kumo-subtle @4xl:inline"
            aria-live="polite"
            title={progress}
          >
            {progress}
          </span>
        )}
        <div className="ml-auto flex shrink-0 items-center gap-2">
          <SearchButton />
          <Tooltip
            content={mode === "dark" ? "Light mode" : "Dark mode"}
            render={
              <Button
                variant="ghost"
                size="sm"
                shape="square"
                aria-label="Toggle color mode"
                icon={mode === "dark" ? <SunIcon /> : <MoonIcon />}
                onClick={() => setMode(mode === "dark" ? "light" : "dark")}
              />
            }
          />
          <ScanButton />
          <UserMenu />
        </div>
      </div>
      {/* A narrower bar has no room for the progress line; a thin strip below shows it while scanning or reading images, over the page. */}
      {(running || reading) && (
        <div className="truncate border-y border-kumo-hairline bg-kumo-base px-4 py-1 text-xs text-kumo-subtle @4xl:hidden" aria-hidden>
          {progress}
        </div>
      )}
    </div>
  );
}

/**
 * "Run scan" scans what's in view: the selected account, or the entity or "All accounts"
 * when one of those is selected. The menu beside it scans more: the whole entity, or every
 * account in every entity (including entities kept out of "All accounts").
 */
function ScanButton() {
  const { session, startScan, view, can } = useShell();
  const status = useScanStatus();
  const accounts = session.accounts || [];
  if (!can("scan") || !accounts.length) return null;
  const busy = !!status?.running && !!status?.inScope;
  const entityAccounts = view.entity ? accounts.filter((a) => a.entityId === view.entity!.id) : [];
  const entityCount = new Set(accounts.map((a) => a.entityId)).size;
  const what =
    view.kind === "account"
      ? view.label
      : view.kind === "selection"
        ? `the ${plural(view.accounts.length, "account")} ticked in the view`
        : `the ${plural(view.accounts.length, "account")} in ${view.kind === "all" ? "All accounts" : view.label}`;
  const primary = (
    <Button
      variant="primary"
      size="sm"
      icon={<ArrowsClockwiseIcon />}
      loading={busy}
      disabled={busy}
      onClick={() => startScan()}
      aria-label={busy ? "Scanning" : "Run scan"}
    >
      {/* In a narrow bar the icon alone, so the view picker beside it can show the entity's name. */}
      <span className="hidden @xl:inline">{busy ? "Scanning" : "Run scan"}</span>
    </Button>
  );
  if (accounts.length < 2) return primary;
  return (
    <ButtonGroup aria-label="Run scan">
      <Tooltip content={`Scans ${what}`} render={primary} />
      <DropdownMenu>
        <DropdownMenu.Trigger render={<Button variant="primary" size="sm" shape="square" aria-label="More ways to scan" icon={<CaretDownIcon />} />} />
        <DropdownMenu.Content align="end" className="min-w-72">
          {view.kind === "account" && (
            <DropdownMenu.Item icon={<GlobeIcon />} onClick={() => startScan()}>
              <span className="flex-1 truncate">Scan {view.label}</span>
              <span className="text-kumo-subtle">This account</span>
            </DropdownMenu.Item>
          )}
          {view.entity && entityAccounts.length > 1 && (
            <DropdownMenu.Item icon={<BuildingsIcon />} onClick={() => startScan(scopeKeyFor.entity(view.entity!.id))}>
              <span className="flex-1 truncate">Scan all of {view.entity.name}</span>
              <span className="text-kumo-subtle">{plural(entityAccounts.length, "account")}</span>
            </DropdownMenu.Item>
          )}
          {view.kind === "all" && (
            <DropdownMenu.Item icon={<SquaresFourIcon />} onClick={() => startScan()}>
              <span className="flex-1">Scan All accounts</span>
              <span className="text-kumo-subtle">{plural(view.accounts.length, "account")}</span>
            </DropdownMenu.Item>
          )}
          <DropdownMenu.Item icon={<SquaresFourIcon />} onClick={() => startScan(undefined, { every: true })}>
            <span className="flex-1">Scan every account</span>
            <span className="text-kumo-subtle">
              {plural(accounts.length, "account")} in {plural(entityCount, "entity", "entities")}
            </span>
          </DropdownMenu.Item>
        </DropdownMenu.Content>
      </DropdownMenu>
    </ButtonGroup>
  );
}

/** Who is signed in, with their role, changing their password and signing out. Not shown when a proxy does sign-in. */
function UserMenu() {
  const { session, refreshSession } = useShell();
  const [changing, setChanging] = useState(false);
  const user = session.user;
  if (!session.authRequired || !user) return null;
  const signOut = async () => {
    // The next person on this browser never sees this user's SQL.
    forgetDrafts(user.id);
    await api("/api/logout", { method: "POST", body: {} }).catch(() => {});
    await refreshSession();
  };
  return (
    <>
      <DropdownMenu>
        <DropdownMenu.Trigger
          render={
            <Button variant="ghost" size="sm" icon={<UserCircleIcon />} aria-label={`Signed in as ${user.username}`}>
              {/* In a narrow bar the icon alone, like Run scan, so the view picker keeps its room. */}
              <span className="hidden max-w-32 truncate @3xl:inline">{user.username}</span>
            </Button>
          }
        />
        <DropdownMenu.Content align="end" className="min-w-60">
          <DropdownMenu.Group>
            <DropdownMenu.Label>
              <span className="block truncate font-medium text-kumo-default">{user.name || user.username}</span>
              <span className="block truncate font-normal text-kumo-subtle">
                {user.name ? `${user.username} · ` : ""}
                {ROLE_INFO[user.role].label}
              </span>
            </DropdownMenu.Label>
          </DropdownMenu.Group>
          <DropdownMenu.Separator />
          {/* Someone who signs in only through single sign-on has no password to change. */}
          {user.hasPassword && (
            <DropdownMenu.Item icon={<KeyIcon />} onClick={() => setChanging(true)}>
              Change password
            </DropdownMenu.Item>
          )}
          <DropdownMenu.Item icon={<SignOutIcon />} onClick={() => void signOut()}>
            Sign out
          </DropdownMenu.Item>
        </DropdownMenu.Content>
      </DropdownMenu>
      {changing && <ChangePasswordDialog onClose={() => setChanging(false)} />}
    </>
  );
}

/** A tick box as a menu row draws it: ticked, empty, or partly ticked when only some of what it stands for is in view. */
function Tick({ state }: { state: boolean | "some" }) {
  const Icon = state === true ? CheckSquareIcon : state === "some" ? MinusSquareIcon : SquareIcon;
  return <Icon weight={state ? "fill" : "regular"} className={`h-4 w-4 shrink-0 ${state ? "text-kumo-brand" : "text-kumo-subtle"}`} aria-hidden />;
}

/** One row of a picker: a tick box and what it stands for. Ticking doesn't close the menu, so several can be changed in one go. */
function TickRow({ state, onToggle, className, children }: { state: boolean | "some"; onToggle: () => void; className?: string; children: React.ReactNode }) {
  return (
    <DropdownMenu.Item
      role="menuitemcheckbox"
      aria-checked={state === "some" ? "mixed" : state}
      closeOnClick={false}
      className={className}
      icon={<Tick state={state} />}
      onClick={onToggle}
    >
      {children}
    </DropdownMenu.Item>
  );
}

/** Whether all, some or none of these accounts are in view. */
const tickState = (ids: string[], inView: Set<string>): boolean | "some" => {
  const n = ids.filter((id) => inView.has(id)).length;
  return n === 0 ? false : n === ids.length ? true : "some";
};

/**
 * Chooses which accounts the dashboard shows, with tick boxes: an entity ticks every account in it, and each
 * account can be ticked on its own. With a single account it's just a label.
 */
function ScopeSwitcher() {
  const { session, view, setScope } = useShell();
  const accounts = session.accounts || [],
    entities = session.entities || [];
  const inView = new Set(view.accounts.map((a) => a.id));
  // One icon per level: a single account, one entity (all or part of it), or accounts from several.
  const icon =
    view.accounts.length === 1 || accounts.length < 2 ? (
      <ProviderIcon provider={view.accounts[0]?.provider ?? "cloudflare"} className="h-4 w-4 text-kumo-default" />
    ) : view.entity ? (
      <BuildingsIcon className="shrink-0" />
    ) : (
      <SquaresFourIcon className="shrink-0" />
    );
  if (accounts.length < 2) {
    return (
      <span className="inline-flex min-w-0 items-center gap-1.5 text-kumo-subtle">
        {icon}
        <span className="truncate">{view.label}</span>
      </span>
    );
  }
  const all = resolveView(session, "all")!;
  const excluded = entities.filter((e) => !e.includeInAll && accounts.some((a) => a.entityId === e.id));
  const providerCount = new Set(accounts.map((a) => a.provider)).size;
  const toggle = (ids: string[], on: boolean) => {
    const key = toggleAccounts(session, view, ids, on);
    if (key) setScope(key);
  };
  // What the selection is part of, so "2 of 3" can be shown when it isn't the whole of it.
  const whole = view.entity ? accounts.filter((a) => a.entityId === view.entity!.id).length : all.accounts.length;
  const one = view.accounts.length === 1 ? view.accounts[0] : null;
  const owner = one ? entities.find((e) => e.id === one.entityId) : null;
  return (
    <DropdownMenu>
      <DropdownMenu.Trigger
        render={
          <button
            type="button"
            aria-label="Choose accounts to show"
            className="-mx-1.5 inline-flex min-w-0 cursor-pointer items-center gap-1.5 rounded-md px-1.5 py-1 text-kumo-default hover:bg-kumo-tint"
          >
            {icon}
            {one && owner && <span className="hidden min-w-0 max-w-40 shrink-[4] truncate text-kumo-subtle @3xl:inline">{owner.name} /</span>}
            <span className="min-w-0 max-w-56 truncate font-medium">{view.label}</span>
            {!one && (
              <span className="hidden shrink-0 whitespace-nowrap text-kumo-subtle @xl:inline">
                {view.accounts.length < whole ? `${view.accounts.length} of ${whole}` : view.accounts.length}
              </span>
            )}
            <CaretUpDownIcon className="shrink-0 text-kumo-subtle" />
          </button>
        }
      />
      <DropdownMenu.Content align="start" className="max-h-[70vh] min-w-80 overflow-y-auto">
        {all.accounts.length > 0 && (
          <>
            <TickRow
              state={tickState(
                all.accounts.map((a) => a.id),
                inView,
              )}
              onToggle={() => setScope("all")}
            >
              <span className="flex-1 font-medium">All accounts</span>
              <span className="text-kumo-subtle">{all.accounts.length}</span>
            </TickRow>
            {excluded.length > 0 && <div className="px-2 pb-1.5 pl-9 text-xs text-kumo-subtle">Leaves out {excluded.map((e) => e.name).join(", ")}</div>}
            <DropdownMenu.Separator />
          </>
        )}
        {entities
          .filter((e) => accounts.some((a) => a.entityId === e.id))
          .map((e, i) => {
            const mine = accounts.filter((a) => a.entityId === e.id);
            const ids = mine.map((a) => a.id);
            const state = tickState(ids, inView);
            return (
              <Fragment key={e.id}>
                {i > 0 && <DropdownMenu.Separator />}
                {/* Ticking the entity ticks every account in it; the accounts sit indented beneath it. */}
                <TickRow state={state} onToggle={() => toggle(ids, state !== true)}>
                  <BuildingsIcon className="h-4 w-4 shrink-0 text-kumo-subtle" />
                  <span className="flex-1 truncate font-medium">{e.name}</span>
                  <span className="shrink-0 text-kumo-subtle">{e.includeInAll ? plural(mine.length, "account") : "Kept separate"}</span>
                </TickRow>
                {mine.map((a) => (
                  <TickRow key={a.id} className="pl-8" state={inView.has(a.id)} onToggle={() => toggle([a.id], !inView.has(a.id))}>
                    <ProviderIcon provider={a.provider} />
                    <span className="flex-1 truncate">{a.display}</span>
                    {providerCount > 1 && <span className="text-kumo-subtle">{PROVIDER_INFO[a.provider].label}</span>}
                  </TickRow>
                ))}
              </Fragment>
            );
          })}
        <DropdownMenu.Separator />
        <DropdownMenu.Item icon={<GearIcon />} onClick={() => navigate("/accounts")}>
          Manage accounts and entities
        </DropdownMenu.Item>
      </DropdownMenu.Content>
    </DropdownMenu>
  );
}

/**
 * The same selection, by platform: ticking a platform ticks every account on it, and each account can be ticked
 * on its own (a platform can hold several). It lists the platforms of the entities in view, and is only shown
 * when they have more than one; it scales to any number of platforms.
 */
function ProviderSwitch() {
  const { session, view, setScope } = useShell();
  const accounts = session.accounts || [],
    entities = session.entities || [];
  const inView = new Set(view.accounts.map((a) => a.id));
  // The entities being looked at: unticking a platform keeps it listed, so it can be ticked again.
  const owners = new Set(view.accounts.map((a) => a.entityId));
  const pool = accounts.filter((a) => owners.has(a.entityId));
  const platforms = [...new Set(pool.map((a) => a.provider))];
  if (platforms.length < 2) return null;
  const shown = platforms.filter((p) => pool.some((a) => a.provider === p && inView.has(a.id)));
  const toggle = (ids: string[], on: boolean) => {
    const key = toggleAccounts(session, view, ids, on);
    if (key) setScope(key);
  };
  return (
    <>
      <Breadcrumbs.Separator />
      <DropdownMenu>
        <DropdownMenu.Trigger
          render={
            <button
              type="button"
              aria-label="Choose platforms to show"
              className="-mx-1.5 inline-flex min-w-0 shrink-0 cursor-pointer items-center gap-1.5 rounded-md px-1.5 py-1 text-kumo-default hover:bg-kumo-tint"
            >
              {shown.length === 1 ? <ProviderIcon provider={shown[0]} className="h-4 w-4 text-kumo-default" /> : <StackIcon className="shrink-0" />}
              {/* In a narrow bar the icon names the platform, so the entity beside it keeps room for its name. */}
              <span className="hidden font-medium @2xl:inline">
                {shown.length === 1 ? PROVIDER_INFO[shown[0]].label : shown.length === platforms.length ? "All platforms" : `${shown.length} platforms`}
              </span>
              <CaretUpDownIcon className="shrink-0 text-kumo-subtle" />
            </button>
          }
        />
        <DropdownMenu.Content align="start" className="max-h-[70vh] min-w-72 overflow-y-auto">
          {platforms.map((p, i) => {
            const mine = pool.filter((a) => a.provider === p);
            const ids = mine.map((a) => a.id);
            const state = tickState(ids, inView);
            return (
              <Fragment key={p}>
                {i > 0 && <DropdownMenu.Separator />}
                <TickRow state={state} onToggle={() => toggle(ids, state !== true)}>
                  <ProviderIcon provider={p} />
                  <span className="flex-1 font-medium">{PROVIDER_INFO[p].label}</span>
                  <span className="shrink-0 text-kumo-subtle">{plural(mine.length, PROVIDER_INFO[p].account, PROVIDER_INFO[p].accounts)}</span>
                </TickRow>
                {mine.map((a) => (
                  <TickRow key={a.id} className="pl-8" state={inView.has(a.id)} onToggle={() => toggle([a.id], !inView.has(a.id))}>
                    <span className="flex-1 truncate">{a.display}</span>
                    {owners.size > 1 && <span className="text-kumo-subtle">{entities.find((e) => e.id === a.entityId)?.name}</span>}
                  </TickRow>
                ))}
              </Fragment>
            );
          })}
        </DropdownMenu.Content>
      </DropdownMenu>
    </>
  );
}
