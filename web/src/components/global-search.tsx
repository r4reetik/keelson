// The search across the app: one box, opened from the top bar, with Ctrl+K (⌘K on
// a Mac) or "/", that finds a page, an account, a finding, a hostname, an address,
// a resource, a repository, a check, an image, a package or a vulnerability, and
// goes to it.
//
// It must never hold up typing, whatever the size of the instance:
//  - what is typed stays in the box; the server is asked once typing pauses, and
//    the request for the previous search is dropped when the next starts (useApi);
//  - pages, accounts, saved queries and dashboards are matched in the browser, at
//    low priority (the last two from the lists this person sees, fetched as it opens);
//  - the server is asked for two parts at once, and each shows as it arrives:
//    what scans hold in memory comes back in milliseconds, what scanners found in
//    repositories and images may be read from disk first, with a spinner meanwhile;
//  - results stay on screen, dimmed, until the next ones arrive, and a group lists
//    its best few with a row that opens them all on their own page.
//
// Nothing of the palette is mounted until it is opened: the shortcut and the
// button only flip a flag.

import { useDeferredValue, useEffect, useMemo, useState, useSyncExternalStore, type ReactNode } from "react";
import { Button, CommandPalette, Link, Loader } from "@cloudflare/kumo";
import {
  AddressBookIcon,
  ArrowRightIcon,
  ArrowsClockwiseIcon,
  BroadcastIcon,
  BuildingsIcon,
  CubeFocusIcon,
  DatabaseIcon,
  CubeIcon,
  FileTextIcon,
  GitBranchIcon,
  GlobeIcon,
  ListChecksIcon,
  MagnifyingGlassIcon,
  MapPinIcon,
  PackageIcon,
  PlusIcon,
  ShareNetworkIcon,
  ShieldWarningIcon,
  SquaresFourIcon,
  StackIcon,
  WarningDiamondIcon,
} from "@phosphor-icons/react";
import type { DashboardsResponse, SavedQueriesResponse } from "../../../src/shared/data/api.ts";
import {
  carryScope,
  haystack,
  holdsWords,
  lookupKind,
  matchRanges,
  matchRank,
  MAX_SEARCH,
  MIN_SEARCH,
  navigate,
  num,
  plural,
  PROVIDER_INFO,
  resolveView,
  scopeKeyFor,
  SEARCH_KIND_INFO,
  SEARCH_TEXT,
  searchRows,
  searchWords,
  STATUS_LABEL,
  useApi,
  withScope,
  type SearchGroup,
  type SearchHit,
  type SearchKind,
  type SearchResponse,
} from "../lib.ts";
import { useShell } from "../shell.tsx";
import { ROUTES, routeShown } from "../routes.tsx";
import { ProviderIcon, SeverityBadge } from "./ui.tsx";
import { SEARCH_PAUSE_MS } from "./search.tsx";

// ---- opening it: a flag outside React, so the button and the shortcut cost nothing until they are used

let isOpen = false;
const watchers = new Set<() => void>();
const setOpen = (next: boolean) => {
  if (next === isOpen) return;
  isOpen = next;
  for (const w of watchers) w();
};
const subscribe = (cb: () => void) => {
  watchers.add(cb);
  return () => {
    watchers.delete(cb);
  };
};

/** Opens the search across the app. */
export const openSearch = () => setOpen(true);

const onMac = () => /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent);

/** The top bar's way in: a button that says what it does and its shortcut, an icon alone on phones. */
export function SearchButton() {
  const keys = onMac() ? "⌘K" : "Ctrl K";
  return (
    <Button
      variant="secondary"
      size="sm"
      icon={<MagnifyingGlassIcon />}
      onClick={openSearch}
      aria-label="Search everything"
      aria-keyshortcuts="Control+K Meta+K"
      title={`Search findings, hosts, resources and pages (${keys})`}
    >
      {/* The icon alone until the bar has room: the view pickers beside it keep theirs. */}
      <span className="hidden xl:inline">Search</span>
      <kbd className="hidden rounded bg-kumo-recessed px-1.5 py-0.5 font-sans text-xs text-kumo-subtle 2xl:inline">{keys}</kbd>
    </Button>
  );
}

/** Mounted once in the shell: listens for the shortcut, and draws the palette only while it is open. */
export function GlobalSearch() {
  const open = useSyncExternalStore(subscribe, () => isOpen);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen(!isOpen);
        return;
      }
      // "/" opens it too, unless something is being typed.
      if (e.key !== "/" || e.metaKey || e.ctrlKey || e.altKey || isOpen) return;
      if (e.target instanceof HTMLElement && e.target.closest("input, textarea, select, [contenteditable], [role=combobox], [role=listbox]")) return;
      e.preventDefault();
      setOpen(true);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  // Navigating (a result, Back) closes it.
  return open ? <Palette close={() => setOpen(false)} /> : null;
}

// ---- what it lists

interface Item {
  id: string;
  title: string;
  detail?: string;
  icon: ReactNode;
  /** A badge or a word at the row's end. */
  end?: ReactNode;
  /** Marks the words typed in the title. */
  marks?: boolean;
  /** Does what the row says; `newTab` when it was asked for with Ctrl or ⌘. */
  go: (newTab: boolean) => void;
}

interface Group {
  id: string;
  label: string;
  /** Results of a search the server hasn't answered again yet: dimmed until it has. */
  stale?: boolean;
  /** How well its best row answers what was typed (matchRank): the group with the best answer is listed first. */
  rank: number;
  items: Item[];
}

const KIND_ICON: Record<SearchKind, typeof GlobeIcon> = {
  finding: ShieldWarningIcon,
  host: GlobeIcon,
  address: BroadcastIcon,
  resource: CubeIcon,
  repo: GitBranchIcon,
  zone: GlobeIcon,
  project: StackIcon,
  loadBalancer: ShareNetworkIcon,
  domain: GlobeIcon,
  region: MapPinIcon,
  image: CubeFocusIcon,
  package: PackageIcon,
  vulnerability: WarningDiamondIcon,
  imageVulnerability: WarningDiamondIcon,
  check: ListChecksIcon,
  knownAddress: AddressBookIcon,
};

const ICON = "h-4 w-4";
/** The search box, to hand the focus back to: Kumo's input takes no ref. */
const BOX_ID = "keelson-search-box";
/** Pages, accounts and actions listed for a search: these are shortcuts, and the rest of the list is what was looked for. */
const LOCAL_SHOWN = 4;
/** Saved queries and dashboards listed for a search, as many as the server lists of a kind; the rest are a row away. */
const SAVED_SHOWN = 5;
const NO_QUERIES: SavedQueriesResponse["queries"] = [];
const NO_DASHBOARDS: DashboardsResponse["dashboards"] = [];

function Palette({ close }: { close: () => void }) {
  const { session, view, can, setScope, startScan, empty, mixed } = useShell();
  const [text, setText] = useState("");
  // What the server is asked for: what is typed, once typing pauses.
  const [term, setTerm] = useState("");
  useEffect(() => {
    const next = text.trim().slice(0, MAX_SEARCH);
    if (next === term) return;
    const timer = setTimeout(() => setTerm(next), SEARCH_PAUSE_MS);
    return () => clearTimeout(timer);
  }, [text, term]);

  // The view searched: the one the app shows, or every account when that is asked for from the footer.
  const [wide, setWide] = useState(false);
  const all = useMemo(() => resolveView(session, "all"), [session]);
  const canWiden = !!all && all.accounts.length > view.accounts.length && view.kind !== "all";
  const scope = wide && canWiden ? "all" : view.key;
  const searched = scope === view.key ? view : all!;

  const asks = !empty && term.length >= MIN_SEARCH;
  const path = (part: "quick" | "deep") => (asks ? withScope(`/api/search?part=${part}&q=${encodeURIComponent(term)}`, scope) : null);
  const quick = useApi<SearchResponse>(path("quick"), null, { keep: `search|quick|${scope}` });
  const deep = useApi<SearchResponse>(path("deep"), null, { keep: `search|deep|${scope}` });

  // Matching pages and accounts waits for a gap in typing: the box itself is never held up by the list.
  const typed = useDeferredValue(text);
  const words = useMemo(() => searchWords(typed), [typed]);

  const local = useMemo<Group[]>(() => {
    const to = (href: string) => (newTab: boolean) => {
      if (newTab) window.open(carryScope(href), "_blank", "noopener");
      else navigate(href);
      close();
    };
    const inView = new Set(view.accounts.map((a) => a.provider));
    const byName = <T,>(rows: T[], name: (r: T) => string, more: (r: T) => (string | null | undefined)[]) =>
      (words.length ? rows.filter((r) => holdsWords(haystack([name(r), ...more(r)]), words)) : rows)
        .map((r) => ({ r, rank: matchRank(name(r), words) }))
        .sort((a, b) => b.rank - a.rank)
        .map((x) => x.r);

    const pages = byName(
      ROUTES.filter((r) => routeShown(r, inView, can)),
      (r) => r.label,
      (r) => [r.group, ...(r.providers ?? []).map((p) => PROVIDER_INFO[p].label)],
    ).map(
      (r): Item => ({
        id: `page:${r.path}`,
        title: r.label,
        detail: r.group,
        icon: <r.icon className={ICON} />,
        marks: true,
        go: to(r.path),
      }),
    );

    const actions: Item[] = byName(
      [
        ...(can("scan") && !empty
          ? [{ title: "Run scan", more: "scan now rescan", icon: <ArrowsClockwiseIcon className={ICON} />, run: () => void startScan() }]
          : []),
        ...(can("accounts")
          ? [{ title: "Add accounts", more: "connect platform credential", icon: <PlusIcon className={ICON} />, run: () => navigate("/accounts/add") }]
          : []),
        ...(!empty ? [{ title: "Audit report", more: "print pdf export", icon: <FileTextIcon className={ICON} />, run: () => navigate("/report") }] : []),
      ],
      (a) => a.title,
      (a) => [a.more],
    ).map((a) => ({
      id: `action:${a.title}`,
      title: a.title,
      icon: a.icon,
      marks: true,
      go: () => {
        a.run();
        close();
      },
    }));

    // Accounts and entities are only listed once something is typed: the picker in the top bar lists them all.
    const entities = session.entities ?? [];
    const accounts = session.accounts ?? [];
    const several = accounts.length > 1;
    const show = (key: string) => () => {
      setScope(key);
      close();
    };
    const places: Item[] = !words.length
      ? []
      : [
          ...byName(
            entities.filter((e) => several && accounts.some((a) => a.entityId === e.id)),
            (e) => e.name,
            () => ["entity"],
          ).map(
            (e): Item => ({
              id: `entity:${e.id}`,
              title: e.name,
              detail: `Entity · ${plural(accounts.filter((a) => a.entityId === e.id).length, "account")} · show it`,
              icon: <BuildingsIcon className={ICON} />,
              marks: true,
              go: show(scopeKeyFor.entity(e.id)),
            }),
          ),
          ...byName(
            several ? accounts : [],
            (a) => a.display,
            (a) => [a.name, a.id, PROVIDER_INFO[a.provider].label, entities.find((e) => e.id === a.entityId)?.name],
          ).map(
            (a): Item => ({
              id: `account:${a.id}`,
              title: a.display,
              detail: `${PROVIDER_INFO[a.provider].label} ${PROVIDER_INFO[a.provider].account} · ${entities.find((e) => e.id === a.entityId)?.name ?? ""} · show it`,
              icon: <ProviderIcon provider={a.provider} className={ICON} />,
              marks: true,
              go: show(scopeKeyFor.account(a.id)),
            }),
          ),
        ];

    // Each list is already best answer first, so its first row says how good the group is.
    const made = (id: string, label: string, items: Item[]): Group => ({
      id,
      label,
      rank: items.length ? matchRank(items[0].title, words) : 0,
      items: words.length ? items.slice(0, LOCAL_SHOWN) : items,
    });
    // An address, a range or a hostname: the Resource finder says whether it is anywhere in the infrastructure, and how.
    const value = typed.trim();
    const looked = !empty ? lookupKind(value) : null;
    const lookup: Group[] = looked
      ? [
          {
            id: "lookup",
            label: "Look it up",
            // Above everything: what was typed is a value to look up, not a word to match.
            rank: Number.MAX_SAFE_INTEGER,
            items: [
              {
                id: `lookup:${value}`,
                title: `Find ${value} in your infrastructure`,
                detail: "Resource finder · what holds it, what points at it, what lets it in",
                icon: <MagnifyingGlassIcon className={ICON} />,
                go: to(`/find?q=${encodeURIComponent(value)}`),
              },
            ],
          },
        ]
      : [];
    return [
      ...lookup,
      made("pages", words.length ? "Pages" : "Go to", pages),
      made("places", "Accounts and entities", places),
      made("actions", "Actions", actions),
    ].filter((g) => g.items.length);
  }, [words, typed, session, view, can, empty, setScope, startScan, close]);

  // Saved queries and dashboards: matched here like pages and accounts, by the text their own pages search, from the
  // lists this person sees. They are never in the server's index, which is per account and scan.
  const sql = can("query");
  const savedQueries = useApi<SavedQueriesResponse>(sql ? "/api/queries" : null);
  const dashboards = useApi<DashboardsResponse>(sql ? "/api/dashboards" : null);
  const saved = useMemo<Group[]>(() => {
    if (!words.length) return [];
    const to = (href: string) => (newTab: boolean) => {
      if (newTab) window.open(carryScope(href), "_blank", "noopener");
      else navigate(href);
      close();
    };
    const best = <T extends { title: string }>(rows: T[]) =>
      rows
        .map((r) => ({ r, rank: matchRank(r.title, words) }))
        .sort((a, b) => b.rank - a.rank)
        .map((x) => x.r);
    const who = (m: { mine: boolean; owner: string | null }) => (m.mine ? "yours" : m.owner ? `by ${m.owner}` : "shared with you");
    const group = <T extends { title: string }>(id: string, label: string, rows: T[], item: (r: T) => Item, more: { title: string; href: string }) => {
      const items = rows.slice(0, SAVED_SHOWN).map(item);
      // The rest are on the kind's own page, with the search applied.
      if (rows.length > SAVED_SHOWN) items.push({ id: `${id}:more`, title: more.title, icon: <ArrowRightIcon className={ICON} />, go: to(more.href) });
      return { id, label: `${label} · ${num(rows.length)}`, rank: rows.length ? matchRank(rows[0].title, words) : 0, items };
    };
    const q = encodeURIComponent(typed.trim());
    const queries = best(searchRows(savedQueries.data?.queries ?? NO_QUERIES, typed, SEARCH_TEXT.savedQuery));
    const boards = best(searchRows(dashboards.data?.dashboards ?? NO_DASHBOARDS, typed, SEARCH_TEXT.dashboard));
    return [
      group(
        "savedQueries",
        "Saved queries",
        queries,
        (r): Item => ({
          id: `query:${r.id}`,
          title: r.title,
          detail: ["Saved query", who(r), r.description].filter(Boolean).join(" · "),
          icon: <DatabaseIcon className={ICON} />,
          marks: true,
          go: to(`/sql?query=${r.id}`),
        }),
        { title: `See all ${plural(queries.length, "saved query", "saved queries")}`, href: `/sql?find=${q}` },
      ),
      group(
        "dashboards",
        "Dashboards",
        boards,
        (r): Item => ({
          id: `dashboard:${r.id}`,
          title: r.title,
          detail: ["Dashboard", r.builtin ? "built in" : who(r), plural(r.widgets, "widget")].join(" · "),
          icon: <SquaresFourIcon className={ICON} />,
          marks: true,
          go: to(`/dashboards/${encodeURIComponent(r.id)}`),
        }),
        { title: `See all ${plural(boards.length, "dashboard")}`, href: `/dashboards?q=${q}` },
      ),
    ].filter((g) => g.items.length);
  }, [words, typed, savedQueries.data, dashboards.data, close]);

  const found = useMemo<Group[]>(() => {
    const go = (href: string) => (newTab: boolean) => {
      // A result belongs to the view that was searched, which the link says when it isn't the one on screen.
      const target = scope === view.key ? href : withScope(href, scope);
      if (newTab) window.open(carryScope(target), "_blank", "noopener");
      else navigate(target);
      close();
    };
    const row = (kind: SearchKind, h: SearchHit): Item => {
      const Icon = KIND_ICON[kind];
      return {
        id: `${kind}:${h.key}`,
        title: h.title,
        detail: h.detail,
        icon: <Icon className={ICON} />,
        marks: true,
        end: (
          <>
            {h.status && h.status !== "open" && <span className="text-xs whitespace-nowrap text-kumo-subtle">{STATUS_LABEL[h.status]}</span>}
            {h.severity && <SeverityBadge severity={h.severity} />}
            {mixed && h.provider && <ProviderIcon provider={h.provider} className="h-3.5 w-3.5" />}
          </>
        ),
        go: go(h.href),
      };
    };
    const group = (g: SearchGroup, stale: boolean): Group => {
      const info = SEARCH_KIND_INFO[g.kind];
      const items = g.hits.map((h) => row(g.kind, h));
      // The rest of a kind is on its own page, with the search applied.
      if (g.total > g.hits.length)
        items.push({
          id: `${g.kind}:more`,
          title: `See all ${plural(g.total, info.noun[0], info.noun[1])}`,
          icon: <ArrowRightIcon className={ICON} />,
          go: go(g.more),
        });
      return { id: g.kind, label: `${info.label} · ${num(g.total)}`, stale, rank: g.hits.length ? matchRank(g.hits[0].title, searchWords(term)) : 0, items };
    };
    if (!asks) return [];
    return [...(quick.data?.groups ?? []).map((g) => group(g, quick.stale)), ...(deep.data?.groups ?? []).map((g) => group(g, deep.stale))];
  }, [asks, term, quick.data, quick.stale, deep.data, deep.stale, scope, view.key, mixed, close]);

  // Pages first, then what was found, then accounts and actions; a group whose best row answers better moves up (the
  // sort keeps that order among equals), so a page or an account typed by name is still the first row.
  const groups = useMemo(() => {
    const pages = local.filter((g) => g.id === "pages");
    const rest = local.filter((g) => g.id !== "pages");
    return [...pages, ...found, ...saved, ...rest].sort((a, b) => b.rank - a.rank);
  }, [local, found, saved]);
  // Typing is ahead of the search, or the server is still answering.
  const waiting = text.trim().slice(0, MAX_SEARCH) !== term || (asks && (quick.loading || deep.loading));
  const marks = useMemo(() => searchWords(typed), [typed]);
  const failed = quick.error ?? deep.error;
  const short = !empty && text.trim().length > 0 && text.trim().length < MIN_SEARCH;

  return (
    <CommandPalette.Root<Group, Item>
      open
      onOpenChange={(o) => !o && close()}
      items={groups}
      value={text}
      onValueChange={setText}
      itemToStringValue={(g) => g.label}
      getSelectableItems={(gs) => gs.flatMap((g) => g.items)}
      onSelect={(item, { newTab }) => item.go(newTab)}
    >
      <CommandPalette.Input
        id={BOX_ID}
        placeholder="Search findings, hosts, addresses, resources, packages, pages…"
        aria-label="Search everything"
        maxLength={MAX_SEARCH}
        trailing={
          // The same size whether it spins or not, so the box doesn't shift.
          <span className="flex size-5 items-center justify-center">
            {waiting && (
              <span role="status" aria-label="Searching" className="flex">
                <Loader size="sm" />
              </span>
            )}
          </span>
        }
      />
      <CommandPalette.List>
        <CommandPalette.Results>
          {(group: Group) => (
            <CommandPalette.Group key={group.id} items={group.items} className={group.stale ? "opacity-60" : undefined}>
              <CommandPalette.GroupLabel>{group.label}</CommandPalette.GroupLabel>
              <CommandPalette.Items>
                {(item: Item) => (
                  <CommandPalette.Item key={item.id} value={item} onClick={(e) => item.go(e.metaKey || e.ctrlKey)}>
                    <span className="flex shrink-0 items-center text-kumo-subtle">{item.icon}</span>
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-base text-kumo-default">
                        {item.marks ? <CommandPalette.HighlightedText text={item.title} highlights={matchRanges(item.title, marks)} /> : item.title}
                      </span>
                      {item.detail && <span className="block truncate text-sm text-kumo-subtle">{item.detail}</span>}
                    </span>
                    {item.end && <span className="flex shrink-0 items-center gap-2">{item.end}</span>}
                  </CommandPalette.Item>
                )}
              </CommandPalette.Items>
            </CommandPalette.Group>
          )}
        </CommandPalette.Results>
        <CommandPalette.Empty>
          {short
            ? `Type at least ${MIN_SEARCH} characters.`
            : waiting
              ? "Searching…"
              : `Nothing in ${searched.label} matches “${text.trim()}”.${canWiden && !wide ? " Search All accounts from the line below." : ""}`}
        </CommandPalette.Empty>
        {/* What isn't an answer yet, said under the ones that are. Not a result: it can't be picked. */}
        {failed && asks && <p className="px-2 pt-3 text-sm text-kumo-danger">Couldn't search: {failed.message}</p>}
        {asks && !failed && deep.loading && !quick.loading && (
          <p className="flex items-center gap-2 px-2 pt-3 text-sm text-kumo-subtle" role="status">
            <Loader size="sm" /> Looking in dependencies and images…
          </p>
        )}
        {short && groups.length > 0 && (
          <p className="px-2 pt-3 text-sm text-kumo-subtle">Type at least {MIN_SEARCH} characters to search findings and inventory.</p>
        )}
      </CommandPalette.List>
      <CommandPalette.Footer>
        <span className="hidden shrink-0 whitespace-nowrap md:inline">↑↓ move · Enter open · {onMac() ? "⌘" : "Ctrl"}+Enter new tab · Esc close</span>
        {!empty && (
          <span className="ml-auto flex min-w-0 items-center gap-2 pl-3">
            <span className="truncate">
              In {searched.label}
              {searched.accounts.length > 1 ? ` (${plural(searched.accounts.length, "account")})` : ""}
            </span>
            {canWiden && (
              <Link
                variant="plain"
                className="shrink-0 whitespace-nowrap"
                render={
                  <button
                    type="button"
                    // The box keeps the focus, so Enter and the arrows still act on the results after the view changes.
                    onMouseDown={(e) => e.preventDefault()}
                    onClick={() => {
                      setWide(!wide);
                      document.getElementById(BOX_ID)?.focus();
                    }}
                  />
                }
              >
                {wide ? `Search ${view.label} only` : "Search All accounts"}
              </Link>
            )}
          </span>
        )}
      </CommandPalette.Footer>
    </CommandPalette.Root>
  );
}
