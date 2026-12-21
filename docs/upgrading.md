# Upgrading

Keelson is released from GitHub. Every release is published as a container image to the GitHub container
registry (`ghcr.io/r4reetik/keelson`), with notes on the [releases page](https://github.com/r4reetik/keelson/releases).
It isn't published to npm.

## How versions work

Keelson follows [semantic versioning](https://semver.org), counted in **release lines**:

| | Before 1.0 | From 1.0 |
|---|---|---|
| A release line | `0.4`, `0.5`… | `1`, `2`… |
| Compatible updates (fixes, new checks, features) | `0.4.0` → `0.4.1` → `0.4.2` | `1.2.0` → `1.3.0` → `1.3.1` |
| Breaking changes, only in a new line | `0.4.x` → `0.5.0` | `1.x` → `2.0.0` |

So **staying on your release line is always safe to automate**, and moving to a new line is a choice you make
after reading its notes. A breaking change is anything that could need you to act:

- a command-line flag or environment variable removed or renamed
- a changed export or alert format (CSV columns, JSON, webhook payloads)
- a token permission that's now required
- a database migration (they only come with a new release line, so going back within a line always works)

Release notes mark each of these with **Breaking:** and say what to do. Before a breaking release, a
**release candidate** (`0.5.0-rc.1`) is published for anyone who wants to try it first. Candidates never
reach `:latest` or the release-line tags.

Deprecations come first where possible: a setting that's going away keeps working for at least one release
line, with a warning in the log saying what replaces it.

## Knowing when there's an update

Keelson checks GitHub shortly after it starts and then once a day, and shows **"0.4.2 available"** in the sidebar, with details, release
notes and the exact upgrade command under **Settings → Updates**. A release with breaking changes is
flagged before you upgrade. The check reads the public list of releases and sends nothing about your
installation; turn it off in Settings, or for a whole deployment with `KEELSON_UPDATE_CHECK=off`.

To be told without opening Keelson, **watch** the repository on GitHub with *Custom → Releases*.

## Docker

Pick the tag that matches how much change you want to take automatically:

| Tag | You get | Breaking changes |
|---|---|---|
| `:0.4` (the release line) | every compatible update in 0.4 | never; **recommended** |
| `:latest` | every stable release | yes, when a new line ships |
| `:0.4.1` | exactly that version | never; you upgrade by changing the tag |
| `:0.5.0-rc.1` | a release candidate, to test | possibly |

From 1.0, the line tag is the major version (`:1`).

**Updating by hand:**

```bash
docker compose pull && docker compose up -d
```

**Updating automatically**, on a line tag. Any scheduler works; with cron:

```cron
# Every day at 04:30, take compatible updates and restart if the image changed.
30 4 * * * cd /srv/keelson && docker compose pull -q && docker compose up -d
```

Image-update tools that watch a registry (Watchtower and similar, or Renovate if you deploy from a Git
repository) work the same way; point them at the line tag, not `:latest`.

## On the AWS deployment

An instance set up with [deploy/aws](../deploy/aws/README.md) takes compatible updates every night by itself, and
goes back to the version before when the new one doesn't answer. `sudo keelsonctl update` takes them now, and offers
the next release line with its release notes; it backs up the database first and restores it if the new version
doesn't start. `sudo keelsonctl rollback` goes back to the version before the last update.

## What happens on upgrade

On start, Keelson applies any database migrations the new version brings, in order, so you can skip
versions: 0.4.0 can go straight to 0.9.0. **Before it changes anything, it copies the database** to
`<data-dir>/backups/keelson-<date>-schema<N>.db` (owner-only, the newest three are kept) and logs where.
Tokens in `credentials.json` are never changed by an upgrade.

**The SQL data** (what the SQL and Dashboards pages read) is made from the database, so an upgrade never needs a
step for it. When a release changes its tables (a new table or column, or a change in how one is filled), Keelson
rebuilds only the groups of tables that changed, in the background. Queries and dashboards keep answering
meanwhile, from the data as it was before the upgrade: they say the results are from before the rebuild, and a
column the release adds says it arrives when the rebuild is done. **Settings → SQL data** shows the rebuild's
progress to admins. The first start of a version with SQL builds all of it, and the two pages say they are preparing
until it is ready.

A table or column renamed in a release keeps answering under its old name for the rest of that release line, so
saved queries and dashboards keep working after the upgrade; they show which name to change. The old name goes in
the next release line, and a query that still uses it then says what it was renamed to.

## Rolling back

Going back to an older version on the **same release line** needs nothing special: run the older image.

Going back across a release line, after the new version changed the database:

1. Stop Keelson.
2. Replace `<data-dir>/keelson.db` with the backup from before the upgrade (the newest file in
   `<data-dir>/backups/`), and delete `keelson.db-wal` and `keelson.db-shm` if they exist.
3. Start the older version.

If you start an older version on a database a newer one already migrated, Keelson refuses to start and
names the backup to restore, rather than misreading your data. Scans and triage made after the upgrade
aren't in the backup.

The SQL data needs no step of its own within a line: a version that finds it built for other tables rebuilds
what differs. After restoring the database from a backup, also delete `<data-dir>/datastore/` (or `datastore/` inside
the folder `KEELSON_DATA_STORE_DIR` names) before you start the older version, so the SQL data holds nothing from after the
upgrade; Keelson builds it again from the database. With the SQL data in PostgreSQL, an admin chooses
**Rebuild now** under **Settings → SQL data** instead.
