# Contributing to Keelson

Thanks for helping. Bug reports, wrong findings, new checks, docs and UI fixes are all welcome. For anything
bigger than a fix, open an issue or a discussion first so we can agree on the approach before you write code.
Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).

## Setup

You need Node.js 26 LTS (`.nvmrc` pins it; `nvm install` picks it up). The minimum is 26.13.0, the first Node 26 LTS: `MIN_NODE` in `src/node-check.ts`, and `engines` in package.json says the same. Development runs TypeScript directly, with no build step for the server. Keelson is released only as a Docker image, which brings its own Node.js; to try a change the way users run it, build the image with `docker build -t keelson:dev .`.

Fork the repository on GitHub, then:

```bash
git clone https://github.com/<you>/keelson.git
cd keelson
git remote add upstream https://github.com/r4reetik/keelson.git
npm install
npm run dev -- --mock   # mocked data for every platform, nothing kept on disk
npm run dev             # your real accounts, data kept in ./.keelson
```

Both start the API on port 4317 and the web app with hot reload on http://localhost:5173. To open it from a phone or a colleague's machine on the same network, add `--host` (`npm run dev -- --mock --host`): both servers then listen on every interface and Vite prints the address to share. It is plain HTTP, so only do it on a network you trust, and with your real accounts everyone who opens it still has to sign in. To run a second copy beside the first (the mock next to your real accounts, say), give it its own ports: `KEELSON_PORT=4417 KEELSON_WEB_PORT=5273 npm run dev -- --mock`. The mock (`dev/mock/cloudflare.ts`, `dev/mock/vercel.ts`, `dev/mock/aws.ts` and `dev/mock/github.ts`, seeded by `dev/mock/server.ts`) serves Cloudflare accounts, Vercel teams, an AWS account and a GitHub organization in three entities, one of them with every platform, with fictional data that trips every family of checks. You don't need an account on any of them to work on Keelson. If you do scan your own, use a read-only Cloudflare token, and remember that a Vercel token can do whatever your role allows.

Before opening a pull request:

```bash
npm run check           # typecheck, lint and format check, tests
npm run format          # fix formatting
```

## Layout

```
src/
  bin.ts, cli.ts        the keelson command: Node.js version check, then the command line
  main.ts               start(), which wires everything up
  core/                 Cloudflare's client, inventory and checks, and the engine every provider shares (no HTTP server, no database)
    sources.ts          every Cloudflare data source: coverage label, token permission, setup-screen probe
    cloudflare.ts       read-only API client (GET only, plus read-only GraphQL), retries, rate limits, coverage
    inventory.ts        collects one scan's data; analytics.ts holds the GraphQL reads
    cf-types.ts         shapes of the Cloudflare payloads we read
    checks/             check modules (one file per area), registered in checks/index.ts
    engine.ts           runs the modules, de-duplicates, scores
    catalog.ts          the Cloudflare check catalog, derived from the modules
  providers/            the Provider interface (types.ts), the registry (index.ts), every provider's checks (catalog.ts)
    cloudflare.ts       Cloudflare as a provider: an adapter over core/
    vercel/             Vercel: client.ts (GET only), sources.ts, inventory.ts, checks/, views.ts, permissions.ts
    aws/                AWS: client.ts (signed GET, and POST only for named read actions; sigv4.ts), sources.ts, inventory.ts, services.ts, policy.ts, checks/, views.ts, permissions.ts
    alibaba/            Alibaba Cloud: client.ts (signed GET for named read actions only; sign.ts), sources.ts, inventory.ts, policy.ts, checks/, views.ts, permissions.ts
    github/             GitHub: client.ts (GitHub App JWT, one read-only token POST, then GET only), sources.ts, inventory.ts, checks/, views.ts, permissions.ts
  store/                SQLite: migrations (db.ts) and one repository per concern behind Repo
  data/                 the SQL data behind the SQL and Dashboards pages: the plane, the writer and its projectors (project/), SQLite's query processes (sqlite/), Keelson's own PostgreSQL client and engine (postgres/)
  server/               Hono app: routes/, guards in middleware.ts, validation, presentation
  shared/               code shared with the web app: API types, severities, triage, scope, filters; providers.ts says everything the app knows about each provider; data/ is the SQL data's catalog of tables and columns, its helpers and the built-in dashboards
web/src/                React app: routes.tsx lists every page, shell.tsx holds shared state
dev/mock/               mocked provider APIs and scanners, and seeding, for tests and the mock dev server
test/                   node:test suites; fixtures/ and checks/cases.ts for Cloudflare checks, <provider>-cases.ts for the others
```

The decisions behind the project, and the rules that follow from them, are in [AGENTS.md](AGENTS.md). Coding agents read it (Claude Code through `CLAUDE.md`), and so should you. It tells an agent how to work on a contributor's fork, so you can hand your agent a task without repeating the rules. Keep your own preferences for the agent in your personal settings (for Claude Code, a git-ignored `CLAUDE.local.md`), not in AGENTS.md. With Claude Code, `.claude/settings.json` already lets `npm run check`, the tests, formatting and the mock dev server run without asking, and blocks the release commands and reading your local scan data. Put permissions of your own in `.claude/settings.local.json`, which git ignores.

Rules worth knowing:

- **The scanner only reads.** REST calls are GET; Cloudflare's GraphQL is POST but query-only. `test/integration.test.ts`, `test/vercel.test.ts` and `test/aws.test.ts` fail on any other method.
- **Secret values are never read.** Vercel environment variables are listed without `decrypt`, and values, drain headers and URL paths are dropped as the inventory is built. AWS policy documents and Lambda environment variables are dropped the same way, and GitHub secret scanning alerts are read without the secret's value.
- **`src/shared` is portable**: no `node:` imports, no DOM. The server returns its DTOs (`satisfies`), the web imports them as types.
- **Routes carry their guards** (`router.ts`): `routes(app).with(requireSession(auth))`. Moving a route never changes who can reach it.
- **A route that changes something names its permission** (`requirePermission("triage")` and the rest, from `src/shared/roles.ts`), or `anyone` for signing in. Registering a change without one throws, so a new write route can't be open to every role. When you add a kind of change, decide which role it belongs to in `PERMISSION_ROLE`, and hide the control for other roles in the web (`useShell().can`). A user may be limited to some entities: look accounts and entities up through `src/server/access.ts` (`ownAccount`, `ownEntity`, `viewOf`) rather than `repo.accounts.list()`, and add a permission that reaches every entity to `INSTANCE_WIDE`.

## Adding a check

1. Pick the module in `src/core/checks/` for its area, or create one and list it in `checks/index.ts`.
2. Add its metadata next to the others: category, default severity, title, why it matters, how to fix it (write steps as `1. … 2. …`), a `docs` link to developers.cloudflare.com, and `requires`, the data sources it reads.
3. Report results in the module's function: `report("XXX-012", { zone, resource, pass, detail, evidence, link })`. Report passes too, because they count towards the score. Use `confidence: "likely"` for heuristics and traffic, and `"confirmed"` for live probes.
4. If it needs data Keelson doesn't collect yet, add a source to `sources.ts`, the read to `inventory.ts` (GET only), the field to `types.ts`, a mock route in `dev/mock/cloudflare.ts`, and a well-configured default in `test/fixtures/inventory.ts`.
5. Add a failing case to `test/checks/cases.ts`. It's typed by check ID, so it won't compile until you do. `test/contract.test.ts` checks that the case fails, that the baseline fixture passes, and that the metadata is complete.
6. Run `npm run docs` to regenerate `docs/checks.md` and `docs/permissions.md`. A test fails if you forget.
7. List its ID under the security topics it gives evidence for in `src/compliance/topics.ts` (or in `NO_TOPIC` if it gives none), so the compliance checklists pick it up. `test/compliance.test.ts` fails if you forget.

### A compliance framework

A framework is a file in `src/compliance/` listing its controls in the standard's order, each naming the topics in `topics.ts` (and, where a topic is too broad, single checks) that give evidence for it. One open high finding of any mapped check makes the control not compliant, so map only what shows that requirement isn't met. Give a control `evidence`, saying what has to be shown outside Keelson, whenever part of it isn't configuration (a policy, a review, laptops): without it, a control whose checks all hold reads as compliant. Add `configuration: true` beside `evidence` only when the requirement asks for a state of the systems, the checks judge that state itself, and the evidence is the same state elsewhere or paperwork around it: it then reads compliant with the evidence still listed. `topics` must each have been answered for that; put a topic that only adds to it under `supporting`. When it names no topic, say which of its checks answer what it asks in `settles`; a topic does the same in `topics.ts`. A control Keelson can't check has no topics or checks, a `note` saying what it's about and its `evidence`. Add its ID to `FRAMEWORK_IDS` in `src/shared/compliance.ts`, the framework to `FRAMEWORKS` in `src/compliance/index.ts` and its name to `FRAMEWORK_LABEL` in `web/src/components/params.tsx`; the page, API, export and SQL data pick it up. Use the standard's control numbers and short titles, and write every description in your own words: most standards' text is copyrighted.

### A check for another provider

The same steps, in the provider's folder (`src/providers/vercel/`, `src/providers/aws/`, `src/providers/alibaba/`, `src/providers/gcp/`, `src/providers/googleworkspace/`, `src/providers/github/`): a module in `checks/` written with that folder's
`defineChecks`, a `docs` link to the provider's own documentation, `requires` from `sources.ts`, the read in `inventory.ts` (GET only,
values dropped), a mock route in `dev/mock/<id>.ts`, and a failing case in `test/<id>-cases.ts`, which `test/<id>-checks.test.ts` checks
the same way. An AWS, Alibaba Cloud or Google Cloud finding's `zone` is its region, or "Global" for IAM or RAM, object storage settings, firewall rules, the CDN and DNS; a Google Workspace finding's is the organizational unit it applies to; a per-region setting is
only judged where something runs. A GitHub finding's `zone` is its repository, or none for a setting of the whole organization. Checks that compare providers in an entity get an
`XP-` ID and read `related` (see [docs/architecture.md](docs/architecture.md#checks-that-span-providers)).

## Adding a provider

Microsoft Azure, Microsoft 365, Okta and others fit the same shape as Vercel, AWS, Alibaba Cloud, Google Cloud, Google Workspace, GitHub, GitLab and Gitea:

1. Add it to `src/shared/providers.ts`: its ID, and a `PROVIDER_INFO` entry with its label, its words for an account, a resource and a credential, the credential's fields (and `methods`, when the platform has several ways to sign in, such as AWS's access key, machine role, certificate and OIDC token), its API host (and one host of it that always exists, `checkHost`, which the Networks page asks to test a network) and the shape of its account IDs. The UI and the server word everything from that entry, so nothing else should compare a provider's name. Add its mark to `PROVIDER_GLYPH` (`web/src/components/ui.tsx`): the provider's monochrome logo as one 24×24 SVG path, such as the one Simple Icons publishes.
2. Create `src/providers/<id>/` with a read-only client (GET or the provider's read-only equivalent, recording coverage, and sending with `request()` from `src/core/net.ts` rather than `fetch`, so a network chosen for the platform applies), a sources registry, an inventory, check modules written with `checksFor<YourContext, YourSourceKey>()`, a catalog and an engine that ends in `summarize` from `src/core/engine.ts`.
3. Implement `Provider` (`src/providers/types.ts`) in its `index.ts` and list it in `src/providers/index.ts`. The scanner, account routes, Add accounts flow, provider switch, scores, exports and docs pick it up from there.
4. Add a fictional mock API in `dev/mock/<id>.ts`, install it in `installMocks()` and seed an account of it in `seedFullMock()` (both in `dev/mock/seed.ts`, with a `seed<Id>` helper in `dev/mock/accounts.ts`), and tests like `test/aws.test.ts` (only reads, no secret stored) and `test/aws-checks.test.ts` (every check fails on its case).
5. Give its inventory page a route limited to the provider (`providers` in `web/src/routes.tsx`), write the steps for creating its credential in `web/src/components/connect.tsx` (`TOKEN_HELP`), and add its sources and a section to `scripts/docs.ts`. TypeScript points at each of these: they are records keyed by provider, so a new one doesn't compile until it has an entry.
6. If it shares hostnames or resources with another provider, add a list to `ProviderLinks` (`src/shared/api.ts`) and an `XP-` check on each side that can judge it.
7. Its data reaches the SQL data through the projectors in `src/data/project/` ([Adding a table or column](#adding-a-table-or-column)). Only the tables for every platform (`platforms: "all"`, such as `findings`) take its rows on their own. Every other table names the platforms it is for, and its projector leaves out an account on any other, so a table several platforms share (`resources`, `dns_zones` and `dns_records`, the load balancer, address, workload and image tables) holds nothing of the new platform until you add it to that table's `platforms`, and to its `filledBy` when the table has one. Neither list is part of the catalog's shape, so neither rebuilds anything: a new platform's accounts fill the tables at their first scan. When you add a platform installations may already have accounts on (a table that one more platform now fills), bump the group's `PROJECTOR_VERSIONS` as well (step 3 of [Adding a table or column](#adding-a-table-or-column)), so installations rebuild it after the upgrade instead of waiting for each account's next scan. Some projectors also look up, by platform, where it publishes the list they read: add the new platform's lists to `DNS_LISTS`, `CLOUD_LISTS` and `LB_LISTS` (`src/data/project/network.ts`) and `WORKLOADS` (`src/data/project/images.ts`) for each of those tables you add it to; `test/data-projected.test.ts` fails when a table applies to a platform its projector's list doesn't name. Anything only this platform has gets a table of its own, named with its prefix (`PLATFORM_PREFIX`). Name each new `ProviderLinks` list in `LINKS_PROJECTED` (`src/shared/data/projected.ts`), with its tables or why none holds it.
8. Record the decision in `AGENTS.md`, and update the README, `SECURITY.md` and the changelog.

Severity guide: **critical** means it's exploitable now (a takeover, a leaked credential). **High** means a direct path in or a missing core protection. **Medium** is a weakness that needs another failure to matter. **Low** is hardening.

## Adding a table or column

The SQL and Dashboards pages read Keelson's SQL data, a copy of the control store made for queries
([docs/architecture.md](docs/architecture.md#sql-and-dashboards-the-data-store)). Every table and column of it is
described once, in the catalog in `src/shared/data/`, and the writer, both backends, the schema beside the editor and
[docs/data.md](docs/data.md) are made from that description. People save queries and dashboards against these names,
so a name, once it ships, is kept.

1. **Describe it in the catalog.** Tables live in `src/shared/data/tables/`, one file per group (`core`, `findings`,
   `reference`, `inventory`, `code`, `images`, `network`, `exposure`; history tables are in `findings.ts` and filled
   by the writer itself). A table says its `group`, its `scope` (`global`, `entity` or `account`), the `platforms` it
   applies to, a `description`, its `columns`, its `key` and `indexes`, and the coverage sources whose gap makes it
   partial or unknown for an account (`coverage`). Leave out the standard columns (`account_id`, `entity_id`,
   `platform`): `columnsOf()` adds them. Each column has a `type`, whether it is `nullable`, a `description` of one or
   two plain sentences (the unit of a number, and what NULL means when it can be NULL), and a `source` that says where
   its value comes from: `ctl:` (a control store table), `snap:` (a scan's snapshot), `links:`, `cache:`, `code:` or
   `computed:`, then what. Give an enumerated text column its `values` in order, mark personal data `pii: true`, and
   declare `joins` for a column that names another table's row. A table of one platform starts with its prefix
   (`aws_`, `surface_` for Sonar: `PLATFORM_PREFIX`); a table of several has none. When Keelson fills a table on fewer
   platforms than it is for (an AWS-only read of something Alibaba Cloud and Google Cloud have too), list every
   platform it is for in `platforms`, keep its name without a prefix, and name the ones that fill it today in
   `filledBy`: the writer marks it unknown on the others, and its name stays the same when another platform starts
   filling it. Names are snake_case, and nothing is named like a secret: the data store never holds one.
2. **Fill it in a projector**, in the group's file in `src/data/project/`: an account projector reads an account's
   latest scan and its findings, a unit projector one image or repository from the cache, an entity projector what
   joins across an entity's accounts (saying in `alsoReads` what else it reads: triage, known addresses, the day or
   settings, so the writer runs it again when that changes, and never an account's display name), and a global
   projector fills the tables that aren't per account (checks, compliance, known addresses, settings, platforms,
   entities). List the table in the projector's `tables` and give rows with exactly its own columns. A projector is
   pure: it writes nothing and reads no clock but the `today` and `now` it is given. When the scan couldn't read what
   a table holds, give a `status` of `unknown` (or `partial` for part of it), never rows that look complete: a query
   must be able to tell "none" from "not read".
3. **Bump the group's number in `PROJECTOR_VERSIONS`** (`src/shared/data/types.ts`) when a projector gives different
   rows for the same input, such as a fix to how a column is filled, or a platform added to a table's `platforms` or
   `filledBy`. A change of shape (a new table or column, a new type or key) is seen from the catalog itself; the
   platforms a table is for are not its shape. Either way, installations rebuild that group after the upgrade while
   queries keep answering.
4. **Add every new `table.column` to `test/data-names.txt`**, which lists every name that ever shipped. Only ever add
   lines; `test/data-catalog.test.ts` prints the ones to add. To rename, keep the old name in the table's or column's
   `renamedFrom` and date it in `RENAMED_IN` (`src/shared/data/catalog.ts`): it keeps answering for one release line.
   When it goes, move it to `REMOVED` with what it became.
5. **Run `npm run docs`** to regenerate [docs/data.md](docs/data.md). A test fails if you forget.
6. **Test the projector** in its group's test file (`test/data-project-findings.test.ts` for core, findings and
   reference; `test/data-project-inventory.test.ts` for inventory and network; `test/data-project-code.test.ts` for
   code and images; `test/data-project-exposure.test.ts` for reach and attack paths), on the mock's scanned accounts:
   its rows are what the matching page shows for the same scan, and a list the scan couldn't read is `unknown`, not
   empty. If the mock has nothing for the table, give the mock some, so the test doesn't pass on nothing.
   `test/data-catalog.test.ts` checks the rules above, `test/data-projection.test.ts` that each table is written by
   exactly one projector with exactly its columns, and `test/data-secrets.test.ts` that no secret reaches the data.

The tests that need a running PostgreSQL run when `KEELSON_TEST_POSTGRES_URL` names a superuser on a throwaway
PostgreSQL 16 or later (each test makes and drops its own database and roles there); without it they are skipped.

### A starter dashboard

The built-in dashboards everyone sees are `STARTERS` in `src/shared/data/starters.ts`, served as `builtin:<slug>`
and copied by anyone who wants to change one. Add one with a unique `slug`, a `title`, a one-line `description` and a
`definition`: widgets (`number`, `table`, `bar`, `line`, `donut` or `text`) placed on a 12-column grid, each with its
SQL. Keep it small, an example to copy rather than a page. Open with a row of numbers, each with a `note` column that
says what it counts, and leave no holes in the grid. Its SQL must:

- read the same way on SQLite and PostgreSQL, using only catalog tables and columns and the helpers in
  `src/shared/data/helpers.ts`;
- count open findings with `is_open`, and leave out `info` findings where the Overview does;
- select every column it sorts by (one named `<column>_order` is left out of the table when `<column>` is there);
- name columns for people: a table's headings are the names in words (`data_source` reads "Data source").

`test/data-starters.test.ts` checks each widget, runs it on the full mock on both backends, and fails when its rows
differ between them. Examples in docs/data.md are `DATA_DOC_EXAMPLES` in `scripts/data-doc.ts`, held to the same
rules; run `npm run docs` after changing one.

## Pull requests

Work on a branch of your fork, keep it current with `git fetch upstream` and a rebase on `upstream/main`, push it to your fork, and open the pull request against `main`. CI runs `npm run check` and builds and starts the Docker image on it, and the maintainer reviews it. `main` is protected: a pull request merges once those checks and CodeQL pass and the maintainer has approved it, as one squashed commit named by the pull request's title, so write the title as the commit message you'd want (one imperative line that says what changed for the user). A first-time contributor's CI run waits for the maintainer to start it.

- Keep each pull request to one change, with a test that would have caught the bug or covers the feature.
- If it makes or reverses a decision (a dependency, a supported version, a UX pattern, a rule), update [AGENTS.md](AGENTS.md) and its decision log in the same pull request, and say so in the description. Merging it is what accepts the decision.
- Use the mock (`npm run dev -- --mock`) for screenshots. Never commit real account IDs, hostnames, emails or tokens, in code, fixtures or images.
- Add a line under `## Unreleased` in `CHANGELOG.md` for anything a user would notice, marked `**Breaking:**` if users may need to act (see [docs/releasing.md](docs/releasing.md)).

## Releases

Releases are cut from the maintainer's clone with `npm run release -- <patch|minor|major|rc>`, which versions,
commits, tags and pushes `main` and the tag together; the Release workflow then publishes the image to GHCR and
creates the GitHub release. Use `npm run sync` to catch up with GitHub. [docs/releasing.md](docs/releasing.md) covers the steps, release candidates,
breaking changes and the one-time setup; [docs/upgrading.md](docs/upgrading.md) is what users see.
