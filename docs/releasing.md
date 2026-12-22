# Releasing

For maintainers. Users' side of this is in [upgrading.md](upgrading.md).

## While working

Every user-visible change adds a line under `## Unreleased` at the top of `CHANGELOG.md`, in the commit or pull
request that makes it. Write it for someone running Keelson, not for a reviewer.

Mark anything that may need users to act with `**Breaking:**` and say what to do:

```markdown
- **Breaking:** the `--password-file` flag is gone; set `KEELSON_PASSWORD` instead.
```

That marker matters: the release script refuses to ship it as a compatible update, and running installations
read it from the GitHub release to warn before upgrading.

## Getting a change onto `main`

`main` is protected (see [Setup, once](#setup-once)), and as the repository's admin you bypass the protection.
Day to day that means:

- **Your own work.** Commit on `main` in your clone, then:

  ```bash
  git push origin main
  ```

  GitHub accepts the push and prints that it bypassed the pull request and status check rules; that is expected.
  Nothing checks the push before it lands, so run `npm run check` first. CI, the image build and CodeQL run
  after it; look at them before the next release.
- **Your own work, checked first.** For a change to the Dockerfile, a workflow or a dependency, push a branch
  and open a pull request instead, so the image build and CodeQL run before it reaches `main`. GitHub lets
  nobody approve their own pull request, so merge it as an admin once the checks are green
  (`gh pr merge <number> --squash --admin`, or the bypass option beside the merge button).
- **Someone else's pull request, and Dependabot's.** A first-time contributor's CI run waits for you to allow
  it. When `test`, `docker` and `analyze` pass, review and approve; a new commit needs your approval again.
  Squash-merge it: the pull request's title becomes the commit on `main`, so edit the title first if it doesn't
  say what changed for the user. A pull request opened before a CI job was renamed reports the old name and
  needs a rebase (for Dependabot, comment `@dependabot rebase`).
- **After anything merged on GitHub,** run `npm run sync` before you go on, so your clone has it (see
  [Keeping up with GitHub](#keeping-up-with-github)).

## Cutting a release

From your clone, on `main`, with everything committed:

```bash
npm run release -- minor
```

Pick the bump:

| Bump | When | Example |
|---|---|---|
| `patch` | fixes only | 0.4.1 → 0.4.2 |
| `minor` | new checks or features; before 1.0, also breaking changes or a database migration | 0.4.2 → 0.5.0 |
| `major` | breaking changes, from 1.0 | 1.6.0 → 2.0.0 |
| `rc` | a release candidate of the next line, to try a breaking release first | 0.4.2 → 0.5.0-rc.1, then rc.2… |

To finalise a candidate, release `minor` before 1.0 (0.5.0-rc.2 → 0.5.0) or `major` from 1.0 (2.0.0-rc.1 → 2.0.0). `patch` finalises too; `major` on a 0.x candidate jumps to 1.0.0.

`npm run release -- minor --dry-run` shows the version, what it would merge and push, and the notes, without changing anything.

The command (`scripts/release.ts`):

1. stops unless you're on `main` with nothing uncommitted, so work in progress can't slip into a release;
2. syncs with `origin/main` (see below), so the release has both what's on GitHub and everything you haven't pushed;
3. runs `npm run check`;
4. bumps `package.json` and `package-lock.json`, renames `## Unreleased` to the new version and opens a new
   `## Unreleased`, and on a new release line points the README and deployment guide at it. It stops if there
   are no notes, or if the bump stays on the current release line while the notes mark a breaking change or a
   database migration was added;
5. commits `Release vX.Y.Z`, tags it, and pushes `main` and the tag in one atomic push: both land or neither does.

The tag starts the Release workflow, which runs `npm run check` on it, refuses a tag that isn't on `main`,
pushes the multi-arch image (`linux/amd64`, `linux/arm64`) to `ghcr.io/r4reetik/keelson` with the tags in
[upgrading.md](upgrading.md#docker), and creates the GitHub release with that version's notes (a prerelease for
candidates). Running installations see it within a day. Nothing is published to npm: the image is the only way
Keelson ships, and `package.json` is marked `private` so it can't be published by accident.

**Why from your machine.** The workflow used to commit `Release vX.Y.Z` to `main` on GitHub. That forked `main`
on every release: commits you hadn't pushed were silently left out, and the next `git pull` merged
`CHANGELOG.md` across the rename of `## Unreleased`, moving new notes under the version just released. Now the
release commit is made where your work is, and GitHub only ever receives a `main` that already contains it.
The workflow never commits, and a test fails if it starts to.

## Keeping up with GitHub

`npm run sync` is a `git pull` that knows about releases: it fetches, merges what's new on `origin/main`
(merged pull requests, Dependabot), and if a merge left notes under a version that's already released, it moves
them back under `## Unreleased` (comparing with what that version's tag shipped) and commits the repair. It
stops on a merge conflict and leaves `main` as it was. `npm run release` runs it first, so you rarely need it on
its own.

A plain `git pull` is safe now too, since no release commit is ever made on GitHub. If notes ever do end up under
a released version, the tests fail and say to run `npm run sync`.

## Setup, once

How the repository is set up on GitHub. It is done; this is the record, and what to recreate on a new repository.
`gh api repos/r4reetik/keelson/rulesets` lists the rules.

- **Protected `main`** (the `main` ruleset): no deletion and no force push. A pull request merges only with the
  maintainer's approval as code owner (`.github/CODEOWNERS`), given again after new commits, and with the `test`,
  `docker` and `analyze` checks passing. Repository admins bypass the ruleset: `npm run release` pushes the
  release commit and tag to `main` as you, and so do your own pushes. The workflow itself needs no extra token.
  The ruleset names the checks, so when a CI job is renamed, change its required checks too
  (`test/release.test.ts` names the three).
  The `postgres (16)` and `postgres (19)` jobs, which run the SQL data's tests against a real PostgreSQL, run on every
  pull request and every push to `main` but aren't required checks on `main`: look at them before approving a pull
  request, until they are added to the ruleset.
- **Release tags** (two rulesets on `v*`): only an admin can create one, and nobody can move or delete one,
  admins included. Releases are immutable, so a published release's tag and assets are locked as well. A tag
  whose release can't be published isn't taken back: fix `main` and release the next patch, with the unpublished
  version's notes repeated under `## Unreleased`, since nobody was shown them. To remove a tag
  anyway, turn off "release tags: never moved or deleted" first, and turn it on again after.
- **Merging:** squash only, with the pull request's title as the commit message; merged branches are deleted.
- **Actions:** only GitHub's own actions and Docker's (`docker/*`) may run, and the workflow token is read-only
  unless a job asks for more. A workflow that uses another owner's action won't start until that owner is
  allowed under Settings → Actions. A first-time contributor's run waits for your approval.
- **Security:** Dependabot alerts and security updates, secret scanning with push protection, private
  vulnerability reporting and CodeQL (its workflow) are on.
- **Labels:** `checks` and `false-positive` (the issue forms apply them; GitHub has `bug` and `enhancement`
  already).
- **Features:** issues and discussions on; the wiki and projects off.
- **GHCR:** the `keelson` package is public.

If a release fails halfway (a flaky Docker build, GHCR down), re-run the failed jobs: each publishing step skips
what's already done. If the push itself is refused (someone pushed to `main` a moment earlier), nothing was
published: delete the local tag (`git tag -d vX.Y.Z`), undo the release commit (`git reset --hard HEAD~1`), and run
`npm run release` again; it merges their commits first.

## Breaking changes

Before shipping one:

- Can it be avoided? Accept the old name and the new one for a release line, logging a warning for the
  old one, and remove it in the next line.
- Database changes are new migrations appended to `MIGRATIONS` in `src/store/db.ts`, and they ship only in a
  new release line: an older version refuses a database with migrations it doesn't know, so a patch with one
  would break rolling back within the line (the release script refuses it). Never edit a shipped migration
  (`test/migrations.test.ts` fails if you do), and add its fingerprint to the list in that test.
- Publish an `rc` first, and say in the notes what to test.
- In the notes, say what breaks, who's affected, and the exact steps to take.
