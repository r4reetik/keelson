// The web app keeps to Kumo where Kumo has the component (AGENTS.md, Web UI
// conventions). These read the source, so a hand-made stand-in fails here before it
// reaches a page: links are Kumo's Link, routed through the app by LinkProvider, and
// the screen shown before the app has a session is built from Kumo's parts too.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { shownFor, type Fetched } from "../src/shared/fetched.ts";
import { copiesOf, csvOf, matching, type TextColumn } from "../src/shared/lists.ts";
import type { DataStatus, Freshness, ParamDef, QueryNote, TableUse } from "../src/shared/data/api.ts";
import type { Widget } from "../src/shared/data/dashboard.ts";
import { MSG } from "../src/shared/data/messages.ts";

const WEB = "web/src";

function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? sources(join(dir, e.name)) : e.name.endsWith(".tsx") ? [join(dir, e.name)] : [],
  );
}

/** Every opening tag of an element in a file, whole, however many lines it spans. */
function tags(text: string, name: string): string[] {
  const out: string[] = [];
  for (const m of text.matchAll(new RegExp(`<${name}[\\s>]`, "g"))) {
    let depth = 0;
    let i = m.index + name.length + 1;
    for (; i < text.length; i++) {
      if (text[i] === "{") depth++;
      else if (text[i] === "}") depth--;
      else if (text[i] === ">" && depth === 0) break;
    }
    out.push(text.slice(m.index, i + 1));
  }
  return out;
}

test("links are Kumo's Link, not anchors or buttons styled to look like one", () => {
  const handMade: string[] = [];
  for (const file of sources(WEB))
    for (const name of ["a", "button"])
      for (const tag of tags(readFileSync(file, "utf8"), name))
        if (/className=\{?["`][^"`]*\btext-kumo-link\b/.test(tag)) handMade.push(`${file}: ${tag.replace(/\s+/g, " ").slice(0, 100)}`);
  assert.deepEqual(handMade, [], "use <Link href> (or <Link render={<button …/>}> for an action) from @cloudflare/kumo");
});

test("Kumo's links route in-app hrefs through the app", () => {
  const app = readFileSync(join(WEB, "App.tsx"), "utf8");
  assert.match(app, /<LinkProvider component=\{AppLink\}>/);
});

test("the screen for an unreachable server is built from Kumo's parts", () => {
  const app = readFileSync(join(WEB, "App.tsx"), "utf8");
  const screen = app.slice(app.indexOf("function Unreachable("), app.indexOf("/** Status checks that fail"));
  for (const part of ["<LayerCard", "<Empty", "<Button", "<Wordmark"]) assert.ok(screen.includes(part), `uses ${part}`);
});

test("copying goes through copyText, which still works on a team server over plain HTTP", () => {
  // Browsers offer navigator.clipboard only on HTTPS and localhost; copyText falls back to a text field elsewhere.
  const direct = sources(WEB).filter((file) => !file.endsWith("selection.tsx") && readFileSync(file, "utf8").includes("navigator.clipboard"));
  assert.deepEqual(direct, [], "use copyText or CopyMenu from web/src/components/selection.tsx");
});

test("lists that offer row checkboxes act on the selection with the shared selection bar", () => {
  // Findings predates the shared bar and keeps its own, with bulk triage; every other list uses SelectionBar.
  const own = sources(join(WEB, "pages")).filter((file) => {
    const text = readFileSync(file, "utf8");
    return /<Checkbox[\s>]/.test(text) && !text.includes("SelectionBar") && !file.endsWith("Findings.tsx") && !file.endsWith("Users.tsx");
  });
  assert.deepEqual(own, [], "pick rows with SelectRow and SelectPage, and act on them in SelectionBar");
});

test("the Images page's tables don't redraw when only the scan status changed", () => {
  // The shell refreshes the scan status every two seconds during a scan, and every page that reads the shell is drawn
  // again. Fifty rows of images cost about 90 ms each time on a real registry until the tables were memoized.
  const page = readFileSync(join(WEB, "pages/Images.tsx"), "utf8");
  for (const table of ["ImagesTable", "WorkloadsTable", "VulnerabilitiesTable", "ComponentsTable"])
    assert.match(page, new RegExp(`const ${table} = memo\\(`), `${table} is wrapped in memo`);
  // A memoized table only skips the redraw when its props are the same objects: the selection must be one.
  assert.match(
    readFileSync(join(WEB, "components/selection.tsx"), "utf8"),
    /return useMemo\(/,
    "useSelection returns the same object until the selection changes",
  );
});

test("a list keeps its rows while the next ones load, and never shows another list's", () => {
  // Emptying the table and drawing fifty rows again for every pause in typing is what made search feel stuck.
  const last: Fetched<string[]> = { path: "/api/images/components?q=open", keep: "all|components", data: ["openssl"], error: null };
  assert.deepEqual(shownFor(last, "/api/images/components?q=open", "all|components"), { data: ["openssl"], error: null, stale: false });
  assert.deepEqual(
    shownFor(last, "/api/images/components?q=opens", "all|components"),
    { data: ["openssl"], error: null, stale: true },
    "the same list with another search keeps its rows, marked stale",
  );
  assert.equal(shownFor(last, "/api/images/vulnerabilities?q=opens", "all|vulnerabilities").data, null, "another tab's rows don't show through");
  assert.equal(shownFor(last, "/api/images/components?q=opens", "e:2|components").data, null, "nor another view's");
  assert.equal(shownFor(last, "/api/overview", null).data, null, "a page that doesn't ask to keep rows starts empty, as before");
  assert.equal(shownFor(last, null, "all|components").stale, false);
  const failed: Fetched<string[]> = { ...last, error: new Error("no") };
  assert.equal(shownFor(failed, "/api/images/components?q=opens", "all|components").error, null, "an error belongs to the search it came from");
});

test("lists the server searches use the shared search box", () => {
  // The box waits for a pause in typing, never rewrites what is being typed, and shows that a search is running. A
  // plain input bound to the address asked the server on every key, and lost keys while the list was drawn.
  const box = readFileSync(join(WEB, "components/search.tsx"), "utf8");
  assert.match(box, /setTimeout\(\(\) => ask\(term\), SEARCH_PAUSE_MS\)/, "a search waits for a pause in typing");
  assert.match(box, /role="status" aria-label="Searching"/, "and says so while it runs");
  for (const page of ["Images.tsx", "Dependencies.tsx"]) {
    const text = readFileSync(join(WEB, "pages", page), "utf8");
    assert.match(text, /<SearchBox\s/, `${page} searches through SearchBox`);
    assert.match(text, /\{ keep: tab \}/, `${page} keeps its rows while the next ones load`);
    assert.match(text, /useDeferredValue\(/, `${page} draws new rows at low priority, so typing isn't held up`);
  }
  // Any page whose list is paged on the server and searched there.
  const typedIntoAddress = sources(join(WEB, "pages")).filter((file) => {
    const text = readFileSync(file, "utf8");
    return /offset=|"offset"/.test(text) && tags(text, "Input").some((tag) => /params\.get\("q"\)/.test(tag));
  });
  assert.deepEqual(typedIntoAddress, [], "a list searched on the server takes its search from SearchBox");
});

test("a list in full is filtered, copied a column at a time and exported with more than the table shows", () => {
  interface Image {
    name: string;
    hosts: string[];
    digest: string;
  }
  const columns: TextColumn<Image>[] = [
    { label: "Image", value: (i) => i.name, copy: { label: "Images", what: ["image", "images"] } },
    { label: "Hostnames", value: (i) => i.hosts, copy: { label: "Hostnames", what: ["hostname", "hostnames"] } },
    { label: "Digest", value: (i) => i.digest, csvOnly: true },
  ];
  const rows: Image[] = [
    { name: "registry/web:1.4.2", hosts: ["shop.example", "www.shop.example"], digest: "sha256:a1" },
    { name: "registry/api:2.0", hosts: [], digest: "sha256:b2" },
    { name: "registry/web:1.4.1", hosts: ["shop.example"], digest: "sha256:c3" },
  ];
  assert.deepEqual(matching(rows, columns, "  "), rows, "nothing typed leaves the list as it is");
  assert.deepEqual(
    matching(rows, columns, "WEB shop").map((r) => r.name),
    ["registry/web:1.4.2", "registry/web:1.4.1"],
    "every word typed, in any column, whatever its case",
  );
  assert.deepEqual(
    matching(rows, columns, "sha256:b2").map((r) => r.name),
    ["registry/api:2.0"],
    "found by a column only the CSV shows",
  );
  assert.deepEqual(csvOf(rows.slice(0, 2), columns), [
    ["Image", "Hostnames", "Digest"],
    ["registry/web:1.4.2", "shop.example www.shop.example", "sha256:a1"],
    ["registry/api:2.0", "", "sha256:b2"],
  ]);
  const copies = copiesOf(columns);
  assert.deepEqual(
    copies.map((c) => c.label),
    ["Images", "Hostnames"],
    "a column is offered under Copy only when it says so",
  );
  assert.deepEqual(copies[1].lines(rows), ["shop.example", "www.shop.example"], "one value per line, each once, none for a row that has none");
});

test("a row that names the first few of a group opens the rest", () => {
  // "and 43 more" as plain text left no way to see or copy the other 43 without an export.
  const plain: string[] = [];
  for (const file of sources(WEB)) {
    if (file.endsWith("full-list.tsx")) continue;
    const lines = readFileSync(file, "utf8").split("\n");
    lines.forEach((line, n) => {
      // The count written into a string: text can't be clicked.
      if (/and \$\{num\([^`]*\)\} more/.test(line)) plain.push(`${file}:${n + 1}`);
      // The count in JSX: it is a MoreLink's own text.
      if (/and \{num\(.*\)\} more/.test(line) && !lines.slice(Math.max(0, n - 2), n + 1).some((l) => /<MoreLink[\s>]/.test(l))) plain.push(`${file}:${n + 1}`);
    });
  }
  assert.deepEqual(plain, [], "say how many more there are with MoreLink or MoreNames (web/src/components/full-list.tsx), which open them all");
  const dialog = readFileSync(join(WEB, "components/full-list.tsx"), "utf8");
  assert.match(dialog, /<CopyMenu /, "the list in full copies a column as lines");
  assert.match(dialog, /downloadCsv\(list\.file, csvOf\(found, list\.columns\)\)/, "and downloads every column as CSV");
  assert.match(readFileSync(join(WEB, "App.tsx"), "utf8"), /<FullListProvider>/, "one dialog for the app, not one per row");
});

test("the shell asks for the scan status on a timer, never again after every answer", () => {
  // Kumo's toast manager is a new object on every render. As a dependency of the status check it made the check new on
  // every render too, so its effect ran again after each answer: about seventy requests a second, with every page that
  // read the shell drawn again each time. That, more than any one table, is what made the whole app lag.
  const unstable: string[] = [];
  for (const file of sources(WEB))
    readFileSync(file, "utf8")
      .split("\n")
      .forEach((line, n) => {
        // `toasts` (not `toasts.add`, `toasts.current`) inside a dependency list.
        if (/\[[^\]]*\btoasts\b(?!\.)[^\]]*\]/.test(line)) unstable.push(`${file}:${n + 1}`);
      });
  assert.deepEqual(unstable, [], "read Kumo's toast manager through a ref (toasts.current.add) in anything a hook depends on");

  const app = readFileSync(join(WEB, "App.tsx"), "utf8");
  assert.match(app, /publishScanStatus\(\(prev\) => keepSame\(prev, s\)\)/, "an answer that changed nothing tells nobody");
  assert.match(app, /const shell = useMemo<Shell>\(/, "the shell is one object until something in it changes");
  assert.match(app, /const Frame = memo\(/, "and the sidebar, top bar and page aren't drawn again for the shell's own state");

  // The status isn't part of the shell every page reads: a scan moving on draws only what shows it.
  const shell = readFileSync(join(WEB, "shell.tsx"), "utf8");
  const iface = shell.slice(shell.indexOf("export interface Shell {"), shell.indexOf("export const ShellContext"));
  assert.doesNotMatch(iface, /\bstatus\b/, "useShell() doesn't carry the scan status");
  assert.match(shell, /export function useScanStatusPart</, "a page reads the one part of the status it needs");
  const readsAll = sources(join(WEB, "pages")).filter((file) => /useScanStatus\(\)/.test(readFileSync(file, "utf8")));
  assert.deepEqual(readsAll, [], "pages read a part of the scan status (useScanStatusPart), so its progress doesn't draw them again");
});

test("a list that grows with an account is drawn a page at a time", () => {
  // Filtering thousands of rows is quick; drawing them is what lags. Every row of these lists used to be drawn at once.
  for (const page of ["Findings", "Zones", "Projects", "Regions", "Resources", "Repositories", "Surface", "Checks", "Scans"])
    assert.match(readFileSync(join(WEB, "pages", `${page}.tsx`), "utf8"), /usePaged\(/, `${page} draws one page of its rows`);

  const findings = readFileSync(join(WEB, "pages/Findings.tsx"), "utf8");
  // A check that fails in thousands of places is one group: opening it must not draw thousands of rows.
  assert.match(findings, /usePaged\(group\.items, group\.id, IN_GROUP\)/, "the findings under a group that is opened are paged");
  assert.match(findings, /usePaged\(groups, /, "and so are the groups");
  for (const part of ["FindingsTable", "FindingRow", "FindingCard", "GroupRow", "GroupBody", "GroupedTable"])
    assert.match(findings, new RegExp(`const ${part} = memo\\(`), `${part} is memoized`);
  // The phone layout and the table were both drawn and one hidden with CSS: twice the work for every row.
  assert.match(findings, /useNarrow\(\)/, "one layout is drawn, chosen by the window's width");
  assert.doesNotMatch(findings, /sm:hidden/, "not both, with one hidden");
});

test("searching a list never redraws it on every key", () => {
  // A plain input bound to the address filtered and drew the list again for each key. SearchBox keeps what is typed to
  // itself and tells the page once typing pauses.
  const plain: string[] = [];
  for (const file of sources(join(WEB, "pages")))
    for (const tag of tags(readFileSync(file, "utf8"), "Input"))
      if (/aria-label=\{?[`"]Search/.test(tag) && !file.endsWith("AddAccounts.tsx")) plain.push(`${file}: ${tag.replace(/\s+/g, " ").slice(0, 80)}`);
  assert.deepEqual(plain, [], "a list's search is a SearchBox (web/src/components/search.tsx)");
});

test("a hint on every row of a list is a title, not a Tooltip", () => {
  // A Kumo Tooltip mounts a component, with its listeners, for each row.
  const ui = readFileSync(join(WEB, "components/ui.tsx"), "utf8");
  assert.doesNotMatch(ui, /<Tooltip[\s>]/, "the shared badges (confidence, reopened, a stat's hint) carry a title");
  for (const [page, fn] of [
    ["Compliance.tsx", "ControlStatusBadge"],
    ["Repositories.tsx", "Dependencies"],
  ]) {
    const text = readFileSync(join(WEB, "pages", page), "utf8");
    const body = text.slice(text.indexOf(`function ${fn}(`));
    assert.doesNotMatch(body.slice(0, body.indexOf("\n}\n")), /<Tooltip[\s>]/, `${fn} in ${page}`);
  }
});

test("a way in's label stays inside its step's box on an attack path", () => {
  // Kumo's Badge is one line that never shrinks. "Remote administration or a database open" ran 14px out of a box held to
  // 16rem, over the arrow to the next step.
  const chain = readFileSync(join(WEB, "components/attack-paths.tsx"), "utf8");
  assert.match(chain, /const FITS = "max-w-full whitespace-normal";/, "a label too long for its box wraps");
  const steps = chain.slice(chain.indexOf("export function AttackChainSteps("), chain.indexOf("export function WaysIn("));
  const badges = tags(steps, "Badge");
  assert.ok(badges.length >= 2, "the chain draws its ways in as badges");
  for (const badge of badges) assert.match(badge, /className=\{FITS\}/, badge);
});

test("layouts that put a fixed width beside text follow their own width, not the window's", () => {
  // The open sidebar takes 16rem of the window. With "md:", at 820px Settings gave its text a column of 50px, the top
  // bar's pickers were drawn over each other, and a page's buttons left the page.
  const part = (file: string, from: string, to: string) => {
    const text = readFileSync(join(WEB, file), "utf8");
    const start = text.indexOf(from);
    const end = text.indexOf(to, start + 1);
    assert.ok(start >= 0 && end > start, `${file} still has ${from}`);
    return text.slice(start, end);
  };
  const layouts: [string, string][] = [
    ["Page", part("components/ui.tsx", "export function Page(", "\n}\n")],
    ["SettingRow", part("components/ui.tsx", "export function SettingRow(", "\n}\n")],
    ["TopBar", part("App.tsx", "function TopBar()", "\n}\n")],
    ["PlatformCard's grid", part("pages/AddAccounts.tsx", "<section key={g.key}", "</section>")],
    ["Triaged's list", part("pages/Triaged.tsx", "const GRID =", ";") + part("pages/Triaged.tsx", '<div className="@container">', "</ul>")],
  ];
  for (const [name, text] of layouts) {
    assert.match(text, /@container\b/, `${name} measures its own width`);
    assert.doesNotMatch(text, /[\s"`](?:sm|md|lg|xl|2xl):(?:flex-row|grid|inline|contents|hidden|justify)/, `${name} asks for the window's width`);
  }
  for (const [name, text] of [
    ["ScanButton", part("App.tsx", "function ScanButton()", "\n}\n")],
    ["ScopeSwitcher", part("App.tsx", "function ScopeSwitcher()", "\n}\n")],
    ["ProviderSwitch", part("App.tsx", "function ProviderSwitch()", "\n}\n")],
    ["UserMenu", part("App.tsx", "function UserMenu()", "\n}\n")],
  ])
    assert.doesNotMatch(text, /[\s"`](?:sm|md|lg|xl|2xl):inline/, `${name} is in the top bar, so it shows what the bar has room for`);
});

test("the search across the app is one palette that never holds up typing", () => {
  const app = readFileSync(join(WEB, "App.tsx"), "utf8");
  assert.match(app, /<GlobalSearch \/>/, "mounted once, in the shell");
  assert.match(app, /<SearchButton \/>/, "with a way in from the top bar");
  const palette = readFileSync(join(WEB, "components/global-search.tsx"), "utf8");
  assert.match(palette, /<CommandPalette\.Root</, "Kumo's command palette, not a hand-made one");
  assert.match(palette, /return open \? <Palette close=/, "nothing of it is mounted until it is opened");
  assert.match(palette, /setTimeout\(\(\) => setTerm\(next\), SEARCH_PAUSE_MS\)/, "the server is asked once typing pauses");
  assert.match(palette, /useDeferredValue\(text\)/, "pages and accounts are matched at low priority");
  for (const part of ["quick", "deep"])
    assert.ok(palette.includes(`{ keep: \`search|${part}|\${scope}\` }`), `the ${part} results stay on screen until the next arrive`);
  assert.match(palette, /Looking in dependencies and images/, "what is still being read says so, with a spinner");
  assert.match(palette, /routeShown\(r, inView, can\)/, "it offers the pages the sidebar offers, no others");
});

// ── The SQL page and dashboards ─────────────────────────────────────────────────

/** The web app's files for SQL and dashboards. */
const SQL_FILES = [
  "pages/Sql.tsx",
  "pages/Dashboards.tsx",
  "pages/Dashboard.tsx",
  "components/sql-editor.tsx",
  "components/query-results.tsx",
  "components/schema-browser.tsx",
  "components/widgets.tsx",
  "components/widget-charts.tsx",
  "components/share-dialog.tsx",
  "components/saved-dialogs.tsx",
  "components/params.tsx",
].map((f) => join(WEB, f));
const read = (file: string) => readFileSync(join(WEB, file), "utf8");

test("results and dashboards are drawn a page at a time, and not again for nothing", () => {
  // A query answers up to thousands of rows, and a dashboard runs a dozen widgets whose results arrive one by one.
  const results = read("components/query-results.tsx");
  assert.match(results, /export const ResultTable = memo\(/, "a result's table is memoized");
  assert.match(results, /usePaged\(/, "and drawn fifty rows at a time");
  const sql = read("pages/Sql.tsx");
  assert.match(sql, /<ResultTable /, "the SQL page draws its result with it");
  assert.match(sql, /const onTriaged = useCallback\(/, "with props that stay the same objects");
  assert.match(read("components/widgets.tsx"), /export const WidgetCard = memo\(/, "a widget isn't drawn again when another's result arrives");
  assert.match(read("components/widgets.tsx"), /<ResultTable\s/, "a table widget is paged like a result");
  assert.match(read("components/widget-charts.tsx"), /export const WidgetChart = memo\(/, "nor is its chart");
  const dashboard = read("pages/Dashboard.tsx");
  assert.match(dashboard, /<WidgetCard\s/, "the dashboard draws its widgets as WidgetCards");
  assert.match(dashboard, /const env = useMemo<WidgetEnv>\(/, "with one environment until something in it changes");
  assert.match(dashboard, /useScanStatusPart\(/, "and reads only the part of the scan status it needs");
  const list = read("pages/Dashboards.tsx");
  assert.match(list, /usePaged\(/, "the list of dashboards is paged");
  assert.match(list, /const Row = memo\(/, "its rows are memoized");
  assert.match(read("components/schema-browser.tsx"), /usePaged\(/, "the schema's tables are paged");
  assert.match(read("components/saved-dialogs.tsx"), /usePaged\(/, "and so are the queries to open");
});

test("SQL results and widgets never write HTML or reach an address safeHref didn't check", () => {
  const raw = sources(WEB).filter((file) => readFileSync(file, "utf8").includes("dangerouslySetInnerHTML"));
  assert.deepEqual(raw, [join(WEB, "components/sql-editor.tsx")], "only the editor sets HTML, which Shiki made from the SQL");
  const copyButtons = sources(WEB).filter((file) => readFileSync(file, "utf8").includes("showCopyButton"));
  assert.deepEqual(copyButtons, [], "Kumo's copy button uses navigator.clipboard; copy with copyText");

  for (const file of ["components/query-results.tsx", "components/widgets.tsx", "components/widget-charts.tsx"]) {
    const text = read(file);
    assert.deepEqual(tags(text, "a"), [], `${file} links with Kumo's Link, which AppLink routes in the app`);
    for (const tag of tags(text, "Link").filter((t) => /target="_blank"/.test(t)))
      assert.match(tag, /href=\{href\.url\}/, `${file}: an address outside Keelson comes from safeHref (${tag.replace(/\s+/g, " ")})`);
  }
  for (const file of ["components/query-results.tsx", "components/widgets.tsx"]) assert.match(read(file), /safeHref\(/, `${file} checks every link`);

  const opened: string[] = [];
  for (const file of SQL_FILES)
    for (const name of ["Link", "a"])
      for (const tag of tags(readFileSync(file, "utf8"), name))
        if (/target="_blank"/.test(tag) && !/rel="noopener noreferrer"/.test(tag)) opened.push(`${file}: ${tag.replace(/\s+/g, " ").slice(0, 100)}`);
  assert.deepEqual(opened, [], 'a link that opens a tab says rel="noopener noreferrer"');
});

test("the SQL draft belongs to one person on a browser", () => {
  assert.match(read("pages/Sql.tsx"), /localStorage\.getItem\(draftKey\(userId\)\)/, "the draft is read under the user's own key");
  assert.match(read("pages/Sql.tsx"), /<SqlWorkspace key=\{session\.user\?\.id/, "and another person signing in starts the page again");
  assert.match(read("App.tsx"), /forgetDrafts\(user\.id\)/, "signing out forgets it");
  assert.match(read("pages/Sql.tsx"), /sessionStorage|takeHandoff\(\)/, "SQL handed over from a dashboard never travels in the address");
});

/** The SQL page's own logic, run here: imported by address, so the server's typecheck (which has no DOM) leaves the web app's files alone. */
const query: any = await import(new URL("../web/src/lib/query.ts", import.meta.url).href);
const { HttpError }: any = await import(new URL("../web/src/lib/api.ts", import.meta.url).href);
const tick = () => new Promise((resolve) => setImmediate(resolve));

const PARAMS: ParamDef[] = [
  { name: "severity", label: "Severity", type: "severity", multiple: true, default: ["critical", "high"] },
  { name: "since", label: "Since", type: "date", default: null },
  { name: "days", label: "Days", type: "number", default: 30 },
  { name: "who", label: "Owner", type: "text", default: null, required: true },
];

test("parameters go into the address and come back as they were", () => {
  assert.deepEqual(
    query.paramsFromUrl(PARAMS, new URLSearchParams("query=3")),
    { severity: '["critical","high"]', since: null, days: 30, who: null },
    "defaults",
  );
  const values = { severity: '["low","medium"]', since: "2026-02-28", days: 7, who: "Ana & Bo" };
  const url = query.paramsToUrl(PARAMS, values, new URLSearchParams("query=3&p.old=1&x=y"));
  assert.equal(url.get("query"), "3");
  assert.equal(url.get("x"), "y", "other keys stay");
  assert.equal(url.has("p.old"), false, "a parameter the query doesn't have leaves");
  assert.deepEqual(url.getAll("p.severity"), ["low", "medium"], "a list is one key per value");
  assert.deepEqual(query.paramsFromUrl(PARAMS, url), values);

  const short = query.paramsToUrl(PARAMS, { severity: '["critical","high"]', since: null, days: null, who: "x" }, new URLSearchParams());
  assert.equal(short.has("p.severity"), false, "a value equal to the default is left out");
  assert.equal(short.has("p.since"), false);
  assert.deepEqual(short.getAll("p.days"), [""], "none, where the default is something, is written empty");
  assert.equal(query.paramsFromUrl(PARAMS, short).days, null, "and read back as none");

  assert.deepEqual(
    query.paramsFromUrl(PARAMS, new URLSearchParams("p.since=2026-02-30&p.days=abc&p.severity=bogus")),
    { severity: '["critical","high"]', since: null, days: 30, who: null },
    "a value the parameter can't take is left for its default",
  );
  assert.equal(query.isDate("2028-02-29"), true);
  assert.equal(query.isDate("2026-02-29"), false);
});

test("a query is sent exactly the parameters its SQL uses, and asks for the required ones", () => {
  const { params, missing } = query.bindParams(PARAMS, { who: "", days: 7, extra: "x" }, ["who", "days", "since"]);
  assert.deepEqual(params, { who: null, days: 7, since: null });
  assert.deepEqual(
    missing.map((d: ParamDef) => d.name),
    ["who"],
  );
  assert.equal(query.missingText(missing), "Fill in Owner to run this.");
  assert.equal(query.missingText([]), "");
});

test("a dashboard runs at most two widgets at a time, and a widget that leaves stops waiting", async () => {
  const run = query.widgetQueue(2);
  let active = 0;
  let most = 0;
  const started: number[] = [];
  const finish = new Map<number, () => void>();
  const job = (n: number) => () =>
    new Promise<number>((resolve) => {
      active++;
      most = Math.max(most, active);
      started.push(n);
      finish.set(n, () => {
        active--;
        resolve(n);
      });
    });
  const stays = new AbortController();
  const leaves = new AbortController();
  const one = run(job(1), stays.signal);
  const two = run(job(2), stays.signal);
  const three = run(job(3), leaves.signal);
  const four = run(job(4), stays.signal);
  await tick();
  assert.deepEqual(started, [1, 2], "two run, the others wait");
  leaves.abort();
  await assert.rejects(three, (e: unknown) => query.isAbort(e), "one that leaves the queue is told at once");
  finish.get(1)!();
  assert.equal(await one, 1);
  await tick();
  assert.deepEqual(started, [1, 2, 4], "the next in line takes the slot; the one that left never runs");
  finish.get(2)!();
  finish.get(4)!();
  assert.deepEqual(await Promise.all([two, four]), [2, 4]);
  assert.equal(most, 2);
  const gone = new AbortController();
  gone.abort();
  await assert.rejects(run(job(5), gone.signal), (e: unknown) => query.isAbort(e));
  assert.equal(started.includes(5), false);
});

test("a busy server or a data store applying a change is asked again, quietly, after Retry-After", async () => {
  const waits: number[] = [];
  const wait = async (ms: number) => {
    waits.push(ms);
  };
  const signal = new AbortController().signal;
  const busy = new HttpError(429, { error: MSG.busy }, 3);
  const moving = new HttpError(503, { error: MSG.moving, code: "data" });
  const restarting = new HttpError(503, { error: MSG.restarting, code: "data" });
  let calls = 0;
  const out = await query.retrying(
    async () => {
      calls++;
      if (calls === 1) throw busy;
      if (calls === 2) throw moving;
      if (calls === 3) throw restarting;
      return "rows";
    },
    { signal, busyTries: 1, moveTries: 3, jitter: false, wait },
  );
  assert.equal(out, "rows");
  assert.deepEqual(waits, [3000, 2000, 2000], "Retry-After when the server says, 2 s for a move when it doesn't");

  calls = 0;
  await assert.rejects(
    query.retrying(
      async () => {
        calls++;
        throw busy;
      },
      { signal, busyTries: 1, moveTries: 3, jitter: false, wait },
    ),
    (e: unknown) => e === busy,
  );
  assert.equal(calls, 2, "a 429 is asked again as many times as allowed, then shown");

  const building = new HttpError(503, { error: MSG.preparing, code: "data" });
  calls = 0;
  await assert.rejects(
    query.retrying(
      async () => {
        calls++;
        throw building;
      },
      { signal, busyTries: 1, moveTries: 3, jitter: false, wait },
    ),
    (e: unknown) => e === building,
  );
  assert.equal(calls, 1, "a store that is building isn't a moment's wait: the page waits on its status instead");

  waits.length = 0;
  calls = 0;
  await query.retrying(
    async () => {
      if (calls++ === 0) throw new HttpError(429, { error: MSG.busy });
      return 1;
    },
    { signal, busyTries: 2, moveTries: 0, jitter: true, random: () => 0.5, wait },
  );
  assert.deepEqual(waits, [6000], "5 s for a 429 that doesn't say, and widgets refused together come back apart");

  const stopped = new AbortController();
  stopped.abort();
  calls = 0;
  await assert.rejects(
    query.retrying(
      async () => {
        calls++;
        throw busy;
      },
      { signal: stopped.signal, busyTries: 5, moveTries: 5, jitter: false, wait },
    ),
  );
  assert.equal(calls, 1, "a run that was stopped isn't asked again");

  assert.equal(query.isMove(moving), true);
  assert.equal(query.isMove(new HttpError(503, { error: MSG.moving, code: "query" })), false);
  assert.equal(query.isMove(new Error(MSG.moving)), false);
  assert.equal(query.isBusy(busy), true);
  assert.equal(query.isBusy(moving), false);
});

test("a store that refuses while its status says it runs queries is asked again less and less often, never in a loop", () => {
  const ready = { state: "ready" };
  // The disk below its floor, an account the view can't read, a missing temporary folder, a PostgreSQL slot backing
  // off: each answers 503 while the status still says ready or updating.
  for (const message of [MSG.diskFull, MSG.unreadable, MSG.tempFolder, MSG.unreachable]) {
    const refusal = new HttpError(503, { error: message, code: "data" });
    assert.equal(query.isUnavailable(refusal), true, message);
    const wait = query.refusedWait(null, refusal, 0);
    assert.deepEqual(wait, { message, at: 0, tries: 1, retryAfter: null, sawDown: false, retrying: false });
    assert.equal(query.afterStatus(wait, ready, 0), wait, "the first status of the wait isn't a go-ahead");
    assert.equal(query.afterStatus(wait, { state: "updating" }, 4999), wait, "nor one within 5 s");
    assert.equal(query.afterStatus(wait, ready, 5000).retrying, true, "5 s later it is sent again");
  }
  assert.equal(query.isUnavailable(new HttpError(503, { error: MSG.moving, code: "data" })), false, "a move is waited out quietly instead");
  assert.equal(query.isUnavailable(new HttpError(429, { error: MSG.busy })), false);

  const diskFull = new HttpError(503, { error: MSG.diskFull, code: "data" });
  const first = query.refusedWait(null, diskFull, 0);
  const sent = query.afterStatus(first, ready, 5000);
  assert.equal(query.afterStatus(sent, ready, 999_999), sent, "nothing else is sent while a try is out");
  assert.equal(query.refusedWait(first, diskFull, 3000), first, "widgets refused together count once");
  const second = query.refusedWait(sent, diskFull, 5100);
  assert.equal(second.tries, 2, "a refused try counts one more");
  assert.equal(query.afterStatus(second, ready, 5100 + 9999).retrying, false);
  assert.equal(query.afterStatus(second, ready, 5100 + 10_000).retrying, true, "and waits twice as long");
  assert.equal(query.retryDelay({ tries: 30, retryAfter: null }), query.WAIT_MAX_MS, "at most 5 minutes");
  assert.equal(query.refusedWait(null, diskFull, 0, 3).tries, 4, "carried on from the last wait until a query answers");

  const later = query.refusedWait(null, new HttpError(503, { error: MSG.unreachable, code: "data" }, 60), 0);
  assert.equal(query.afterStatus(later, ready, 59_999).retrying, false, "never sooner than Retry-After");
  assert.equal(query.afterStatus(later, ready, 60_000).retrying, true);

  // A store seen not running queries (building, restarting, failed) is asked as soon as it runs them again.
  const building = query.refusedWait(null, new HttpError(503, { error: MSG.preparing, code: "data" }, 30), 0);
  const down = query.afterStatus(building, { state: "building" }, 10);
  assert.equal(down.sawDown, true);
  assert.equal(down.retrying, false);
  assert.equal(query.afterStatus(down, { state: "building" }, 20), down);
  assert.equal(query.afterStatus(down, ready, 30).retrying, true, "at once, once it runs queries again");

  // Ten minutes of a status that says ready every 5 s, with every try refused: the page used to ask on every answer.
  let queries = 1;
  let wait = query.refusedWait(null, diskFull, 0);
  for (let t = 0; t <= 600_000; t += query.STATUS_POLL_MS) {
    const next = query.afterStatus(wait, ready, t);
    if (next.retrying) {
      queries++;
      wait = query.refusedWait(next, diskFull, t);
    } else wait = next;
  }
  assert.ok(queries <= 7, `${queries} queries in 10 minutes`);

  for (const file of ["pages/Sql.tsx", "pages/Dashboard.tsx"]) {
    const text = read(file);
    assert.match(text, /useDataWait\(/, `${file} waits for the store with useDataWait`);
    assert.doesNotMatch(text, /runnable\(/, `${file} never runs a query again only because the status says the store answers`);
  }
  assert.match(read("components/query-results.tsx"), /afterStatus\(wait, status, Date\.now\(\)\)/);
  assert.match(read("pages/Dashboard.tsx"), /runQuery\(STORE_PROBE,/, "a dashboard asks one small query before running every widget again");
});

test("Show 1,000 more asks the result's own query for more rows, and a refusal keeps the rows on screen", () => {
  const q = { sql: "SELECT * FROM findings", params: { a: 1 }, limit: query.DEFAULT_LIMIT };
  assert.deepEqual(
    query.requestOf(q),
    { sql: q.sql, params: q.params },
    "the first run asks for the server's default, which KEELSON_QUERY_ROWS may hold lower",
  );
  assert.deepEqual(query.requestOf({ ...q, limit: 2000 }), { sql: q.sql, params: q.params, limit: 2000 });
  assert.deepEqual(query.requestOf(q, true), { sql: q.sql, params: q.params, plan: true });

  const rows = (n: number) => Array.from({ length: n }, (_, i) => [i]);
  assert.equal(query.canShowMore({ truncated: "rows", rows: rows(1000) }, 1000, false), true);
  assert.equal(query.canShowMore({ truncated: "rows", rows: rows(100) }, 1000, false), false, "fewer rows than asked: the server's own limit");
  assert.equal(query.canShowMore({ truncated: "rows", rows: rows(2000) }, 2000, true), false, "not again once refused");
  assert.equal(query.canShowMore({ truncated: "bytes", rows: rows(1000) }, 1000, false), false);
  assert.equal(query.canShowMore({ truncated: false, rows: rows(10) }, 1000, false), false);

  const first = { columns: [], rows: rows(1000), truncated: "rows" };
  const shown = query.shownAfter(query.NOTHING_SHOWN, q, false, { result: first });
  assert.deepEqual(shown, { result: first, query: q, error: null, errorSql: q.sql, noMore: false });
  const refusal = { message: "limit must be from 1 to 1,000.", position: null };
  const more = { ...q, limit: 2000 };
  assert.deepEqual(
    query.shownAfter(shown, more, true, { error: refusal }),
    { result: first, query: q, error: refusal, errorSql: q.sql, noMore: true },
    "a refused 'more' keeps the result and the query it answers",
  );
  assert.deepEqual(query.shownAfter(shown, q, false, { error: refusal }), { result: null, query: null, error: refusal, errorSql: q.sql, noMore: false });
  const bigger = { columns: [], rows: rows(2000), truncated: "rows" };
  assert.deepEqual(query.shownAfter(shown, more, true, { result: bigger }).query, more);

  const sql = read("pages/Sql.tsx");
  assert.match(sql, /send\(\{ \.\.\.shown\.query, limit: shown\.query\.limit \+ MORE_ROWS \}/, "More runs the shown result's SQL and values, not the editor's");
  assert.match(sql, /download\(shown\.query/, "and so does the truncated line's CSV");

  assert.equal(query.widgetLimit("number"), 1);
  for (const kind of ["table", "bar", "line", "donut"]) assert.equal(query.widgetLimit(kind), undefined, `${kind} asks for the server's default`);
});

test("a widget's CSV name stays within what the server keeps", () => {
  assert.equal(query.widgetFileName("Posture", "Score by account"), "Posture - Score by account");
  assert.equal(query.widgetFileName("Posture", ""), "Posture - widget");
  const long = query.widgetFileName("D".repeat(120), "W".repeat(60));
  assert.ok(Array.from(long).length <= 80, long);
  assert.ok(long.endsWith(` - ${"W".repeat(60)}`), "the dashboard's part is shortened first");
  const both = query.widgetFileName("D".repeat(120), "W".repeat(120));
  assert.ok(Array.from(both).length <= 80 && both.startsWith("W"), both);
  assert.ok(Array.from(query.widgetFileName("😀".repeat(120), "x")).length <= 80, "counted in characters, never splitting one");
  assert.match(read("components/widgets.tsx"), /filename: widgetFileName\(env\.dashboard, widget\.title\)/);
});

test("making someone else's item private says it goes back to its owner", () => {
  assert.equal(query.privateText({ mine: true, owner: "ana" }, "query"), "Only you see this query.");
  assert.equal(
    query.privateText({ mine: false, owner: "ana" }, "dashboard"),
    "It goes back to ana, and only they will see it. If ana can no longer see it, it becomes yours instead.",
  );
  assert.equal(query.privateText({ mine: false, owner: null }, "query"), "Its owner's account was removed, so it becomes your own private query.");
  assert.equal(query.privateToast("Weekly", { mine: true, owner: "me" }), "Weekly is private");
  assert.equal(query.privateToast("Weekly", { mine: false, owner: "ana" }), "Weekly went back to ana, and only they see it");
  const dialog = read("components/share-dialog.tsx");
  assert.match(dialog, /privateText\(item, what\)/);
  assert.match(dialog, /privateToast\(item\.title, next\)/);
});

test("a widget that isn't on a page waiting for the store says the 503 itself", () => {
  const diskFull = new HttpError(503, { error: MSG.diskFull, code: "data" });
  assert.deepEqual(query.widgetFailure(diskFull, true), { unavailable: diskFull }, "the dashboard says it once");
  assert.deepEqual(query.widgetFailure(diskFull, false), { error: { message: MSG.diskFull, position: null } }, "the preview says it in itself");
  const busy = { error: { message: query.BUSY_TEXT, position: null } };
  assert.deepEqual(query.widgetFailure(new HttpError(503, { error: MSG.moving, code: "data" }), true), busy);
  assert.deepEqual(query.widgetFailure(new HttpError(429, { error: MSG.busy }), false), busy);
  assert.deepEqual(query.widgetFailure(new HttpError(400, { error: "No such column", code: "query", position: 7 }), true), {
    error: { message: "No such column", position: 7 },
  });
  assert.deepEqual(query.widgetFailure(new Error("cut off"), true), { error: { message: "cut off", position: null } });
  assert.doesNotMatch(read("pages/Dashboard.tsx"), /onUnavailable: \(\) => \{\}/, "the preview doesn't swallow a 503");
});

test("a toast's Undo never writes ?query= into another page's address", () => {
  assert.equal(query.queryAddress("http://k.test/dashboards/7?p.x=1", 5, true), null);
  assert.equal(query.queryAddress("http://k.test/sql?p.a=1&x=2", 5, false), "/sql?x=2&query=5");
  assert.equal(query.queryAddress("http://k.test/sql?p.a=1#top", 5, true), "/sql?p.a=1&query=5#top");
  assert.equal(query.queryAddress("http://k.test/sql?query=5&p.a=1", null, true), "/sql?p.a=1");
  const sql = read("pages/Sql.tsx");
  assert.match(sql, /queryAddress\(location\.href, id, keepValues\)/);
  assert.match(sql, /const onSaved = useCallback\(\(q: SavedQueryDto\) => \{\n\s+if \(!mounted\.current\) return;/);
  assert.match(sql, /const onRestored = useCallback\(\(q: SavedQueryDto\) => \{\n\s+if \(!mounted\.current\) return;/);
});

test("the SQL data's size says the disk floor only where Keelson watches a disk", () => {
  const a = { dataBytes: 1024 ** 3, walBytes: null, freeBytes: null, floorBytes: 512 * 1024 ** 2 };
  assert.deepEqual(query.storeSizeText("postgres", a), { value: "1 GB.", description: undefined }, "PostgreSQL has no local floor");
  assert.deepEqual(query.storeSizeText("postgres", { ...a, dataBytes: null }), { value: "Size unknown.", description: undefined });
  assert.deepEqual(query.storeSizeText("sqlite", { ...a, walBytes: 2048, freeBytes: 20 * 1024 ** 3 }), {
    value: "1 GB, and 2 KB of changes not yet folded in. 20 GB free on its disk.",
    description: "Keelson stops writing to it when the disk has less than 512 MB free.",
  });
  assert.match(read("pages/Settings.tsx"), /storeSizeText\(d\.backend, a\)/);
});

test("a dashboard's number is ui.tsx's Stat, not a copy of it", () => {
  const widgets = read("components/widgets.tsx");
  assert.match(widgets, /<Stat\s/, "drawn with Stat");
  assert.doesNotMatch(widgets, /text-2xl/, "whose value is the one every Stat draws");
  const ui = read("components/ui.tsx");
  const stat = ui.slice(ui.indexOf("export function Stat("), ui.indexOf("export function ScoreMeter("));
  for (const prop of ["actions?: ReactNode", "children?: ReactNode"]) assert.ok(stat.includes(prop), `Stat takes ${prop}`);
});

test("the schema browser groups tables under docs/data.md's headings, in its order", () => {
  const text = read("components/schema-browser.tsx");
  assert.match(text, /<SearchBox [^>]*className="shrink-0 /, "a list longer than the window doesn't squash its search");
  const block = /export const TABLE_GROUPS: Record<TableGroup, string> = \{([^}]*)\}/.exec(text)?.[1] ?? "";
  const titles = [...block.matchAll(/^\s*\w+: "([^"]+)",?$/gm)].map((m) => m[1]);
  assert.equal(titles.length, 9, "one title per group");
  const headings = [...readFileSync("docs/data.md", "utf8").matchAll(/^## (.+)$/gm)].map((m) => m[1].trim());
  const at = titles.map((t) => headings.indexOf(t));
  assert.deepEqual(
    titles.filter((_, i) => at[i] < 0),
    [],
    "every group's title is a heading of docs/data.md",
  );
  assert.deepEqual(
    at,
    [...at].sort((x, y) => x - y),
    "in the same order",
  );
});

test("a chart draws at most 500 of the rows it gets", () => {
  const palette = { categorical: (i: number) => `c${i}`, other: "grey", severity: {} };
  const rows = Array.from({ length: 600 }, (_, i) => [`x${i}`, 1]);
  const bar = query.chartData(rows, { kind: "bar", x: 0, time: false, long: null, series: [{ column: 1, name: "n" }] }, ["text", "integer"], palette);
  assert.equal(bar.xs.length, query.CHART_ROWS);
  const slices = query.donutData(
    rows.map(() => ["a", 1]),
    { kind: "donut", label: 0, value: 1 },
    palette,
  );
  assert.equal(slices[0].value, query.CHART_ROWS);
});

test("a download keeps the server's file name, never a path", () => {
  assert.equal(query.fileNameOf('attachment; filename="findings.csv"'), "findings.csv");
  assert.equal(query.fileNameOf("attachment; filename=plain.csv"), "plain.csv");
  assert.equal(query.fileNameOf("attachment; filename*=UTF-8''r%C3%A9sum%C3%A9.csv; filename=\"resume.csv\""), "résumé.csv", "RFC 6266's filename* first");
  assert.equal(query.fileNameOf('attachment; filename="../../etc/passwd"'), "passwd");
  assert.equal(query.fileNameOf('attachment; filename="..\\\\..\\\\boot.ini"'), "boot.ini");
  assert.equal(query.fileNameOf('attachment; filename="a\u0001b.csv"'), "ab.csv");
  assert.equal(query.fileNameOf('attachment; filename=".."'), null);
  assert.equal(query.fileNameOf("attachment"), null);
  assert.equal(query.fileNameOf(null), null);
});

test("sizes and values read the way people say them", () => {
  assert.equal(query.formatBytes(0), "0 bytes");
  assert.equal(query.formatBytes(1), "1 byte");
  assert.equal(query.formatBytes(512), "512 bytes");
  assert.equal(query.formatBytes(1024), "1 KB");
  assert.equal(query.formatBytes(1536), "1.5 KB");
  assert.equal(query.formatBytes(10 * 1024), "10 KB");
  assert.equal(query.formatBytes(1.5 * 1024 ** 3), "1.5 GB");
  assert.equal(query.formatBytes(1024 ** 6), "1,024 PB");
  assert.equal(query.formatBytes(null), "—");
  assert.equal(query.formatBytes(Number.NaN), "—");

  assert.equal(query.numberOf(" -1.5e3 "), -1500, "PostgreSQL's numerics arrive as text");
  assert.equal(query.numberOf("12abc"), null);
  assert.equal(query.numberOf(Number.POSITIVE_INFINITY), null);
  assert.equal(query.numberOf(true), null);
  assert.equal(query.formatValue(0.42, "percent"), "42%", "a percentage is a fraction, as the app shows rates");
  assert.equal(query.formatValue("1536", "bytes"), "1.5 KB");
  assert.equal(query.formatValue(1234), "1,234");
  assert.equal(query.formatValue(49.26667), "49.3", "a mean isn't more exact than what it is the mean of");
  assert.equal(query.formatValue(0.934), "0.934", "below 1 the decimals are what it says");
  assert.equal(query.formatValue(null), "Unknown");
  assert.equal(query.formatValue("n/a"), "n/a");
});

test("where an error points, in lines and characters as people count them", () => {
  const sql = "SELECT 1\nFROM findingz\nWHERE x";
  assert.deepEqual(query.lineColumn(sql, sql.indexOf("findingz")), { line: 2, column: 6 });
  assert.deepEqual(query.lineColumn(sql, 0), { line: 1, column: 1 });
  assert.deepEqual(query.lineColumn(sql, 999), { line: 3, column: 8 }, "a position past the end is the end");
  const emoji = "SELECT '😀', x";
  assert.deepEqual(query.lineColumn(emoji, emoji.indexOf("x")), { line: 1, column: 13 }, "an emoji is one character");
  assert.equal(query.atText(sql, sql.indexOf("findingz")), "at line 2, column 6");
});

test("what a result and the data store's status say", () => {
  const time = (iso: string) => `T(${iso})`;
  const fresh: Freshness = { state: "ready", generation: 3, version: "3.10", asOf: null, behind: [], frozenAt: null };
  assert.equal(query.freshnessText(fresh, time), null);
  assert.equal(
    query.freshnessText({ ...fresh, state: "behind", behind: [{ id: "a", name: "A" }] }, time),
    "1 account's latest scan isn't in the SQL data yet.",
  );
  assert.equal(
    query.freshnessText(
      {
        ...fresh,
        state: "behind",
        behind: [
          { id: "a", name: "A" },
          { id: "b", name: "B" },
        ],
      },
      time,
    ),
    "2 accounts' latest scans aren't in the SQL data yet.",
  );
  assert.equal(
    query.freshnessText({ ...fresh, state: "rebuilding", frozenAt: "2026-12-01T00:00:00Z" }, time),
    "Results are from before T(2026-12-01T00:00:00Z). Keelson is rebuilding its SQL data.",
  );

  const status = (s: Partial<DataStatus>): DataStatus => ({
    backend: "sqlite",
    state: "ready",
    sql: true,
    generation: 1,
    builtAt: null,
    updatedAt: null,
    behind: [],
    progress: null,
    ...s,
  });
  assert.equal(query.statusText(status({ state: "building", progress: { done: 3, total: 10 } }), "x"), "Keelson is building its SQL data (3 of 10 accounts).");
  assert.equal(query.statusText(status({ state: "building" }), "x"), MSG.preparing);
  assert.equal(query.statusText(status({ state: "failed" }), "x"), MSG.unreachable);
  assert.equal(query.statusText(status({ state: "off" }), "x"), MSG.off);
  assert.equal(query.statusText(null, MSG.moving), MSG.moving, "the 503's own message until the status says more");
  for (const state of ["ready", "updating", "rebuilding"] as const) assert.equal(query.runnable(state), true, state);
  for (const state of ["building", "failed", "off", "stopping"] as const) assert.equal(query.runnable(state), false, state);
});

test("a widget says how much of the view its tables could read", () => {
  const use = (t: Partial<TableUse>): TableUse => ({ table: "findings", scope: "account", applies: 4, read: 4, partial: 0, unknown: 0, ...t });
  assert.deepEqual(query.coverageOf({ tables: [use({})], notes: [] }), { notApplicable: false, notRead: false, partial: null, sonarOff: [] });
  assert.deepEqual(
    query.coverageOf({ tables: [use({ table: "a", applies: 5, read: 3, unknown: 2 }), use({ table: "b", applies: 4, read: 1, unknown: 3 })], notes: [] })
      .partial,
    { read: 1, of: 4 },
    "the table read least",
  );
  assert.equal(query.coverageOf({ tables: [use({ applies: 2, read: 0, unknown: 2 })], notes: [] }).notRead, true);
  assert.equal(query.coverageOf({ tables: [use({ applies: 0, read: 0 })], notes: [] }).notApplicable, true, "no account in view has what it reads");
  assert.equal(query.coverageOf({ tables: [use({ scope: "global", applies: null })], notes: [] }).notApplicable, false, "a global table always applies");
  const sonar: QueryNote = { kind: "sonar_off", table: "surface_hosts", text: "Sonar doesn't watch Acme.", accounts: [], entities: [{ id: 2, name: "Acme" }] };
  const off = query.coverageOf({ tables: [use({ table: "surface_hosts", applies: 0, read: 0 })], notes: [sonar] });
  assert.deepEqual(
    off,
    { notApplicable: false, notRead: true, partial: { read: 0, of: 1 }, sonarOff: [{ id: 2, name: "Acme" }] },
    "an entity Sonar doesn't watch wasn't read",
  );

  const note = (text: string, ids: string[]): QueryNote => ({
    kind: "unknown",
    table: "findings",
    text,
    accounts: ids.map((id) => ({ id, name: id, platform: "aws" })),
    entities: [],
  });
  const shared = query.distinctNotes([{ notes: [note("Not read", ["a", "b"])] }, { notes: [note("Not read", ["b", "a"]), note("Other", ["a"])] }]);
  assert.deepEqual(
    shared.map((n: QueryNote) => n.text),
    ["Not read", "Other"],
    "a note several widgets share is said once, in the order it first appears",
  );
});

test("what limits a dashboard is one line, and a list with a row per account and reason", () => {
  const note = (table: string, text: string, names: string[], kind: QueryNote["kind"] = "partial"): QueryNote => ({
    kind,
    table,
    text,
    accounts: kind === "sonar_off" ? [] : names.map((name) => ({ id: name, name, platform: "aws" })),
    entities: kind === "sonar_off" ? names.map((name, i) => ({ id: i + 7, name })) : [],
  });
  assert.deepEqual(query.limitsOf([]), []);
  const one = query.limitsOf([
    note("images", "5 images couldn't be read", ["mock-aws"]),
    note("image_vulnerabilities", "5 images couldn't be read", ["mock-aws"]),
  ]);
  assert.deepEqual(one, [{ name: "mock-aws", kind: "Account", why: "5 images couldn't be read", tables: ["images", "image_vulnerabilities"], watch: null }]);
  assert.equal(query.limitsText(one), "mock-aws: 5 images couldn't be read.", "a single reason is said there and then");

  const several = query.limitsOf([
    note("findings", "Not scanned yet", ["a", "b"], "unknown"),
    note("images", "Couldn't read: ECR", ["a"]),
    note("surface_hostnames", "Sonar isn't watching this entity from the internet.", ["Acme"], "sonar_off"),
  ]);
  assert.equal(several.length, 4, "an account with two reasons has a row for each");
  assert.equal(several.at(-1)?.watch, 7, "the entity Sonar can be turned on for");
  assert.equal(query.limitsText(several), "2 accounts and 1 entity weren't read in full, so some widgets leave something out.");
  assert.doesNotMatch(query.limitsText(several), /_/, "no SQL table name in the line above a dashboard");
  assert.match(
    query.limitsText(query.limitsOf([note("zones", "Doesn't apply to the accounts in view.", [], "not_applicable")])),
    /doesn't apply to the accounts in view/,
  );
  // Both pages that show limits show them this way: a table's name is in the list, never above the widgets.
  assert.doesNotMatch(read("pages/Dashboard.tsx"), /NoteLine/);
  assert.match(read("pages/Dashboard.tsx"), /<LimitsLink /);
});

test("a dashboard's charts share the Overview's typeface and key, and name what they count in words", () => {
  const charts = read("components/widget-charts.tsx");
  for (const [file, text] of [
    ["charts.tsx", read("components/charts.tsx")],
    ["widget-charts.tsx", charts],
  ]) {
    assert.doesNotMatch(text, /echarts=\{echarts\}/, `${file} gives Kumo's charts the app's typeface (appCharts)`);
    assert.match(text, /echarts=\{appCharts\}/, file);
  }
  assert.doesNotMatch(charts, /legend: \{/, "ChartKey is the key, in the app's own text, not one drawn on the canvas");
  assert.match(charts, /replaceMerge/, "a series that is gone leaves the chart");
  assert.equal(query.seriesName("in_progress"), "In progress");
  assert.equal(query.seriesName("accept_until"), "Accepted until");
  assert.equal(query.seriesName("npm"), "npm");
  assert.equal(query.columnLabel("not_scanned_lately"), "Not scanned lately");
  assert.equal(query.columnLabel("http_status"), "HTTP status");
  assert.equal(query.columnLabel("check_id"), "Check ID");
  assert.equal(query.columnLabel("Open findings"), "Open findings", "a heading someone wrote stays as it is");
});

test("a dashboard's cards are as tall as what they hold, without holes, and keep their size while edited", () => {
  const w = (id: string, kind: Widget["kind"], x: number, y: number, width: number, h: number, options?: Widget["options"]): Widget => ({
    id,
    kind,
    title: id,
    x,
    y,
    w: width,
    h,
    ...(options ? { options } : {}),
  });
  const ws = [
    w("n1", "number", 0, 0, 6, 2),
    w("n2", "number", 6, 0, 6, 2),
    // Nothing on row 2.
    w("chart", "line", 0, 3, 6, 4),
    w("beside", "table", 6, 3, 6, 4),
    w("table", "table", 0, 7, 12, 4),
    w("bars", "bar", 0, 11, 12, 5, { horizontal: true }),
  ];
  const seen = query.viewLayout(ws, false);
  assert.deepEqual(
    seen.rows,
    ["auto", "80px", "80px", "80px", "80px", "auto", "auto"],
    "numbers, a table and bars that run across fit; a chart keeps its rows",
  );
  assert.deepEqual(seen.at.get("n2"), { row: 1, span: 1, fits: true });
  assert.deepEqual(seen.at.get("chart"), { row: 2, span: 4, fits: false }, "the empty row above it takes no space");
  assert.deepEqual(seen.at.get("beside"), { row: 2, span: 4, fits: false }, "a table beside a chart is as tall as the chart");
  assert.deepEqual(seen.at.get("bars"), { row: 7, span: 1, fits: true });
  assert.deepEqual(
    query.viewLayout([w("chart", "line", 0, 0, 12, 4)], false, new Set(["chart"])).rows,
    ["auto"],
    "a chart with nothing to draw doesn't hold a hole open",
  );

  // A line needs two points, which a new installation's history doesn't have: it takes the room of its sentence.
  const line = w("trend", "line", 0, 0, 12, 4);
  const result = (rows: unknown[][]) =>
    ({
      columns: [
        { name: "day", type: "date" },
        { name: "Critical", type: "integer" },
      ],
      rows,
    }) as unknown as Parameters<typeof query.nothingToDraw>[1];
  assert.equal(query.nothingToDraw(line, result([])), true);
  assert.equal(query.nothingToDraw(line, result([["2026-12-23", 4]])), true);
  assert.equal(
    query.nothingToDraw(
      line,
      result([
        ["2026-12-22", 5],
        ["2026-12-23", 4],
      ]),
    ),
    false,
  );
  assert.equal(query.nothingToDraw(w("bars", "bar", 0, 0, 12, 4), result([["2026-12-23", 4]])), false, "one bar is a chart");

  const edited = query.viewLayout(ws, true);
  assert.equal(edited.rows.length, 16);
  assert.ok(edited.rows.every((r: string) => r === `${query.ROW_PX}px`));
  assert.deepEqual(edited.at.get("table"), { row: 8, span: 4, fits: false }, "where Move down and Taller put it");
  // One grid for both, so opening edit mode doesn't draw the widgets anew and run every query again.
  assert.equal(read("pages/Dashboard.tsx").match(/<WidgetCard\s/g)?.length, 1);

  // Two side by side where twelve columns don't fit: one that would sit alone takes the row.
  assert.deepEqual([query.gridRoom(960), query.gridRoom(500), query.gridRoom(330)], ["wide", "pair", "one"]);
  const three = [
    w("a", "number", 0, 0, 4, 2),
    w("b", "number", 4, 0, 4, 2),
    w("c", "number", 8, 0, 4, 2),
    w("t", "table", 0, 2, 12, 4),
    w("d", "donut", 0, 6, 6, 4),
  ];
  assert.deepEqual([...query.wholeRows(three)].sort(), ["c", "d", "t"]);
});

const PALETTE = {
  categorical: (i: number) => `c${i}`,
  other: "grey",
  severity: { critical: "sc", high: "sh", medium: "sm", low: "sl", info: "si", unknown: "su" },
};

test("a chart's colours follow what a series is, never the order its rows came in", () => {
  const severities = query.colourOrder(
    [
      { key: "low", total: 50 },
      { key: "critical", total: 1 },
      { key: "unknown", total: 3 },
    ],
    PALETTE,
  );
  assert.deepEqual(severities, {
    coloured: [
      { key: "critical", color: "sc" },
      { key: "low", color: "sl" },
      { key: "unknown", color: "su" },
    ],
    folded: [],
  });
  const platforms = query.colourOrder(
    [
      { key: "github", total: 9 },
      { key: "cloudflare", total: 1 },
    ],
    PALETTE,
  );
  assert.deepEqual(
    platforms.coloured.map((c: { key: string }) => c.key),
    ["cloudflare", "github"],
    "platforms in the pickers' order",
  );
  const items = ["a", "b", "c", "d", "e", "f", "g", "h"].map((key, i) => ({ key, total: i === 7 ? 100 : i }));
  const many = query.colourOrder(items, PALETTE);
  assert.deepEqual(
    many.coloured.map((c: { key: string }) => c.key),
    ["h", "g", "f", "e", "d", "c"],
    "anything else by its total, largest first",
  );
  assert.deepEqual(many.folded, ["b", "a"], "past six, folded into Other");
  assert.deepEqual(query.colourOrder([...items].reverse(), PALETTE), many, "the same series get the same colours in any order");
});

test("a bar or line chart is read from a long result or a wide one", () => {
  const long = { kind: "bar" as const, x: 0, series: [], long: { seriesColumn: 1, valueColumn: 2 }, time: false };
  const rows = [
    ["2026-12-01", "high", 3],
    ["2026-12-01", "critical", 1],
    ["2026-12-02", "high", 2],
    ["2026-12-02", "high", "1"],
  ];
  assert.deepEqual(query.chartData(rows, long, ["text", "text", "integer"], PALETTE), {
    xs: ["2026-12-01", "2026-12-02"],
    series: [
      { key: "critical", name: "Critical", color: "sc", values: [1, null] },
      { key: "high", name: "High", color: "sh", values: [3, 3] },
    ],
    time: false,
  });

  const timed = query.chartData(
    [
      ["2026-12-03", "high", 5],
      ["2026-12-01", "high", 2],
    ],
    { ...long, kind: "line", time: true },
    ["date", "text", "integer"],
    PALETTE,
  );
  assert.deepEqual(timed.xs, [new Date(2026, 11, 1).getTime(), new Date(2026, 11, 3).getTime()], "a time axis runs from the earliest day");
  assert.deepEqual(timed.series[0].values, [2, 5]);

  const wide = {
    kind: "bar" as const,
    x: 0,
    series: [
      { name: "Open", column: 1, key: null },
      { name: "Fixed", column: 2, key: null },
    ],
    long: null,
    time: false,
  };
  const across = query.chartData(
    [
      ["aws", 2, "10"],
      ["github", 1, 5],
    ],
    wide,
    ["text", "integer", "integer"],
    PALETTE,
  );
  assert.deepEqual(across.xs, ["aws", "github"], "a category axis keeps the query's order");
  assert.deepEqual(
    across.series.map((s: { name: string; color: string; values: unknown[] }) => [s.name, s.color, s.values]),
    [
      ["Fixed", "c0", [10, 5]],
      ["Open", "c1", [2, 1]],
    ],
  );
});

test("a donut adds its slices up by label and folds what is past the sixth into Other", () => {
  const rows = [
    ["a", 1],
    ["b", 2],
    ["c", 3],
    ["d", 4],
    ["e", 5],
    ["f", 6],
    ["g", 7],
    ["h", 0],
    ["a", 10],
    [null, 2],
    ["i", -1],
  ];
  const slices = query.donutData(rows, { kind: "donut", label: 0, value: 1 }, PALETTE);
  assert.deepEqual(
    slices.map((s: { name: string; value: number; color: string }) => [s.name, s.value, s.color]),
    [
      ["a", 11, "c0"],
      ["g", 7, "c1"],
      ["f", 6, "c2"],
      ["e", 5, "c3"],
      ["d", 4, "c4"],
      ["c", 3, "c5"],
      ["Other", 4, "grey"],
    ],
  );
});

test("a text widget's markup is read into parts, never HTML", () => {
  assert.deepEqual(query.parseMarkup("Hello **bold `x`** and [docs](https://example.com/a)\nnext line\n\n\n  \nSecond <b>para</b>"), [
    [
      { kind: "text", text: "Hello " },
      {
        kind: "bold",
        children: [
          { kind: "text", text: "bold " },
          { kind: "code", text: "x" },
        ],
      },
      { kind: "text", text: " and " },
      { kind: "link", label: "docs", href: "https://example.com/a" },
      { kind: "break" },
      { kind: "text", text: "next line" },
    ],
    [{ kind: "text", text: "Second <b>para</b>" }],
  ]);
  assert.deepEqual(query.parseMarkup("\n\n  \n"), []);
});

const widget = (w: Partial<Widget>): Widget => ({ id: "w1", kind: "table", title: "T", x: 0, y: 0, w: 12, h: 4, sql: "SELECT 1", ...w });

test("a new widget goes below the others, with its own ID and its kind's size", () => {
  const ws = [widget({ id: "w1", kind: "number", w: 3, h: 2 }), widget({ id: "w3", y: 2 })];
  assert.deepEqual(query.newWidget(ws, { kind: "bar", title: "C", sql: "SELECT 3" }), {
    id: "w4",
    kind: "bar",
    title: "C",
    sql: "SELECT 3",
    x: 0,
    y: 6,
    w: 6,
    h: 4,
  });
  assert.deepEqual(query.newWidget([], { kind: "number", title: "N", sql: "SELECT 1" }), {
    id: "w1",
    kind: "number",
    title: "N",
    sql: "SELECT 1",
    x: 0,
    y: 0,
    w: 3,
    h: 2,
  });

  const severity = PARAMS[0];
  assert.deepEqual(query.mergeParams([severity], [{ ...severity, label: "Other label" }, PARAMS[1]]), [severity, PARAMS[1]], "a dashboard keeps its own setup");
  assert.deepEqual(
    query.paramsInUse(["since_days", "severity"], [severity, PARAMS[2]]),
    [severity, { name: "since_days", label: "Since days", type: "text", default: null }],
    "a dashboard saves the parameters its widgets use: those it had as they were, a new one as text",
  );
  assert.equal(query.copyTitle("Weekly"), "Copy of Weekly");
  assert.equal(query.copyTitle("x".repeat(200)).length, 120, "a copy's title stays within 120 characters");
});

test("a widget moves and resizes on the grid by keys and by the Layout menu", () => {
  const w = widget({ x: 0, y: 0, w: 6, h: 4 });
  assert.equal(query.nudge(w, "left"), null, "it can't leave the grid");
  assert.equal(query.nudge(w, "up"), null);
  assert.deepEqual(query.nudge(w, "right"), { ...w, x: 1 });
  assert.deepEqual(query.nudge(w, "down"), { ...w, y: 1 });
  const right = widget({ x: 6, w: 6 });
  assert.equal(query.nudge(right, "right"), null);
  assert.deepEqual(query.nudge(right, "wider"), { ...right, x: 5, w: 7 }, "against the right edge it grows to the left");
  assert.equal(query.nudge(widget({ w: 12 }), "wider"), null);
  assert.equal(query.nudge(widget({ w: 1 }), "narrower"), null);
  assert.equal(query.nudge(widget({ h: 12 }), "taller"), null);
  assert.equal(query.nudge(widget({ h: 1 }), "shorter"), null);
  assert.equal(query.nudge(widget({ y: 200 }), "down"), null);

  assert.equal(query.keyStep("ArrowLeft", false), "left");
  assert.equal(query.keyStep("ArrowLeft", true), "narrower");
  assert.equal(query.keyStep("ArrowRight", true), "wider");
  assert.equal(query.keyStep("ArrowUp", true), "shorter");
  assert.equal(query.keyStep("ArrowDown", true), "taller");
  assert.equal(query.keyStep("Enter", false), null);
  for (const step of Object.keys(query.LAYOUT_STEPS)) assert.ok(query.nudge(widget({ x: 3, y: 3, w: 4, h: 4 }), step), `${step} works away from the edges`);

  const ws = [widget({ id: "b", y: 1, x: 6, w: 6 }), widget({ id: "a", y: 0, x: 6, w: 6 }), widget({ id: "c", y: 1, x: 0, w: 6 })];
  assert.deepEqual(
    query.readingOrder(ws).map((x: Widget) => x.id),
    ["a", "c", "b"],
    "by row, then column: how a screen reader and a phone take them",
  );
  assert.deepEqual(
    ws.map((x) => x.id),
    ["b", "a", "c"],
    "without changing the dashboard's own order",
  );
});

test("a draft and SQL handed over are kept per person, and forgotten at sign-out", () => {
  assert.notEqual(query.draftKey(7), query.draftKey(8));
  assert.ok(query.draftKey(7).includes("7"));
  const store = () => {
    const m = new Map<string, string>();
    return {
      getItem: (k: string) => m.get(k) ?? null,
      setItem: (k: string, v: string) => void m.set(k, String(v)),
      removeItem: (k: string) => void m.delete(k),
      has: (k: string) => m.has(k),
    };
  };
  const before = { local: Object.getOwnPropertyDescriptor(globalThis, "localStorage"), session: Object.getOwnPropertyDescriptor(globalThis, "sessionStorage") };
  const local = store();
  const session = store();
  Object.defineProperty(globalThis, "localStorage", { value: local, configurable: true, writable: true });
  Object.defineProperty(globalThis, "sessionStorage", { value: session, configurable: true, writable: true });
  try {
    query.handOff({ sql: "SELECT 1", title: "From a widget", params: [PARAMS[1]] });
    assert.deepEqual(query.takeHandoff(), { sql: "SELECT 1", title: "From a widget", params: [PARAMS[1]] });
    assert.equal(query.takeHandoff(), null, "it is taken once");
    session.setItem(query.HANDOFF_KEY, "{not json");
    assert.equal(query.takeHandoff(), null);

    local.setItem(query.draftKey(7), "mine");
    local.setItem(query.draftKey(8), "theirs");
    query.handOff({ sql: "SELECT 2", title: "", params: [] });
    query.forgetDrafts(7);
    assert.equal(local.has(query.draftKey(7)), false, "signing out forgets the draft");
    assert.equal(local.has(query.draftKey(8)), true, "and only that person's");
    assert.equal(session.has(query.HANDOFF_KEY), false, "and anything handed over in this tab");
  } finally {
    for (const [name, d] of [
      ["localStorage", before.local],
      ["sessionStorage", before.session],
    ] as const) {
      if (d) Object.defineProperty(globalThis, name, d);
      else delete (globalThis as Record<string, unknown>)[name];
    }
  }
});
