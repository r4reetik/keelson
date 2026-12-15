// Settings from the environment, the defaults that depend on where Keelson runs,
// and the image, which is the only way Keelson ships.

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { defaultDataDir, defaultHost, env, installKind } from "../src/env.ts";
import { networkUrls } from "../src/main.ts";
import { devHost } from "../scripts/dev-host.ts";
import { SCANNER_TOOLS } from "../src/shared/tools.ts";

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");

describe("settings from the environment", () => {
  test("are KEELSON_* variables, and empty counts as unset", () => {
    assert.equal(env("PORT", { KEELSON_PORT: "5000" }), "5000");
    assert.equal(env("PORT", { KEELSON_PORT: "" }), undefined);
    assert.equal(env("PORT", {}), undefined);
  });

  test("KEELSON_INSTALL=docker is the Docker image; anything else runs from a clone", () => {
    assert.equal(installKind({ KEELSON_INSTALL: "docker" }), "docker");
    assert.equal(installKind({}), "source");
  });

  test("the Docker image listens on every interface unless told otherwise", () => {
    assert.equal(defaultHost({}), "127.0.0.1");
    assert.equal(defaultHost({ KEELSON_INSTALL: "docker" }), "0.0.0.0");
    assert.equal(defaultHost({ KEELSON_INSTALL: "docker", KEELSON_HOST: "127.0.0.1" }), "127.0.0.1");
    assert.match(read("Dockerfile"), /KEELSON_INSTALL=docker/);
  });

  test("the data folder is ~/.keelson, KEELSON_DATA_DIR, or /data in the Docker image", () => {
    assert.equal(defaultDataDir("/home/me", {}), join("/home/me", ".keelson"));
    assert.equal(defaultDataDir("/home/me", { KEELSON_DATA_DIR: "/srv/keelson" }), "/srv/keelson");
    assert.equal(defaultDataDir("/home/me", { KEELSON_INSTALL: "docker" }), "/data");
    assert.equal(defaultDataDir("/home/me", { KEELSON_INSTALL: "docker", KEELSON_DATA_DIR: "/srv/keelson" }), "/srv/keelson");
  });
});

describe("sharing Keelson with the local network", () => {
  const interfaces = {
    lo0: [{ address: "127.0.0.1", family: "IPv4", internal: true }],
    en0: [
      { address: "fe80::1", family: "IPv6", internal: false },
      { address: "192.168.1.20", family: "IPv4", internal: false },
    ],
    en7: [{ address: "10.0.0.5", family: "IPv4", internal: false }],
    bridge0: [{ address: "192.168.1.20", family: "IPv4", internal: false }],
  } as unknown as NodeJS.Dict<import("node:os").NetworkInterfaceInfo[]>;

  test("a server on every interface lists the addresses other machines open, once each", () => {
    assert.deepEqual(networkUrls("0.0.0.0", 4317, interfaces), ["http://192.168.1.20:4317", "http://10.0.0.5:4317"]);
    assert.deepEqual(networkUrls("::", 8080, interfaces), ["http://192.168.1.20:8080", "http://10.0.0.5:8080"]);
  });

  test("a server on this machine only, or on one address, lists none", () => {
    assert.deepEqual(networkUrls("127.0.0.1", 4317, interfaces), []);
    assert.deepEqual(networkUrls("192.168.1.20", 4317, interfaces), []);
  });

  test("npm run dev -- --host shares on every interface, or on the address it is given", () => {
    assert.equal(devHost(["--mock"]), null);
    assert.equal(devHost(["--mock", "--host"]), "0.0.0.0");
    assert.equal(devHost(["--host", "--mock"]), "0.0.0.0");
    assert.equal(devHost(["--host", "192.168.1.20"]), "192.168.1.20");
    assert.equal(devHost(["--host=192.168.1.20", "--mock"]), "192.168.1.20");
  });

  test("the dev servers and the mock take the address from KEELSON_HOST, so the page and its API are shared together", () => {
    assert.match(read("scripts/dev.ts"), /KEELSON_HOST: host/);
    assert.match(read("web/vite.config.ts"), /process\.env\.KEELSON_HOST/);
    assert.match(read("dev/mock/server.ts"), /env\("HOST"\) \|\| "127\.0\.0\.1"/);
  });
});

describe("the image, the only way Keelson ships", () => {
  test("nothing is published to npm", () => {
    const pkg = JSON.parse(read("package.json"));
    assert.equal(pkg.name, "keelson");
    assert.equal(pkg.private, true, "private stops an accidental npm publish");
    const wf = read(".github/workflows/release.yml");
    assert.doesNotMatch(wf, /npm publish|NPM_TOKEN|registry\.npmjs\.org/);
    assert.match(wf, /images: ghcr\.io\/\$\{\{ github\.repository \}\}\n/);
  });

  test("the image keeps the node user's uid, so volumes from earlier images stay readable", () => {
    assert.match(read("Dockerfile"), /adduser -u 1000 /);
  });

  test("the image installs every library Node's own Alpine image does, and checks the binary starts", () => {
    // Without libatomic, Node 26 can't load and the container exits at once (CI caught it).
    const dockerfile = read("Dockerfile");
    assert.match(dockerfile, /apk add --no-cache libatomic libstdc\+\+/);
    assert.match(dockerfile, /RUN node --version/);
  });

  test("the image carries every scanner, checked against its published sums for both platforms", () => {
    const dockerfile = read("Dockerfile");
    for (const tool of ["SYFT", "GRYPE", "GRANT", "TRIVY", "AMASS", "ZIZMOR"]) {
      assert.match(dockerfile, new RegExp(`${tool}_VERSION=\\d+\\.\\d+\\.\\d+ `), `${tool}'s version is pinned`);
      for (const arch of ["AMD64", "ARM64"]) assert.match(dockerfile, new RegExp(`${tool}_${arch}=[0-9a-f]{64}`), `${tool} has a sum for ${arch}`);
      // zizmor's GitHub releases are built for glibc; its musl binary is the one its release publishes to PyPI.
      const from =
        tool === "ZIZMOR"
          ? 'https://files\\.pythonhosted\\.org/packages/py3/z/zizmor/zizmor-\\$ZIZMOR_VERSION-py3-none-musllinux_[^"]+\\.whl'
          : `https://github\\.com/[^"]+/v\\$${tool}_VERSION/[^"]+`;
      const fetch = new RegExp(`fetch ${tool.toLowerCase()} "${from}" "\\$${tool}_AMD64" "\\$${tool}_ARM64"`);
      assert.match(dockerfile, fetch, `${tool} is fetched at its pinned version and checked`);
    }
    assert.match(dockerfile, /sha256sum -c -/);
    // One download step for all of them, and each archive is checked before it is unpacked, whatever kind it is.
    assert.equal(dockerfile.match(/wget /g)?.length, 1);
    assert.ok(dockerfile.indexOf("sha256sum -c -") < dockerfile.indexOf("unzip -q") && dockerfile.indexOf("sha256sum -c -") < dockerfile.indexOf("tar -xzf"));
    assert.ok(dockerfile.includes("COPY --from=scanners /out/ /usr/local/bin/"));
    assert.ok(dockerfile.includes("syft version >/dev/null && grype version >/dev/null && grant version >/dev/null"));
    assert.ok(dockerfile.includes("trivy --version >/dev/null && test -x /usr/local/bin/amass && zizmor --version >/dev/null"));
  });

  test("the image carries the license of every scanner it ships, and the notices name what it carries from other projects", () => {
    // The image redistributes other projects' binaries and libraries; their licenses ask for a copy to go with them.
    const dockerfile = read("Dockerfile");
    assert.ok(dockerfile.includes(`test -f "/licenses/$tool/LICENSE" ||`), "a scanner whose archive has no license fails the build");
    assert.ok(dockerfile.includes("COPY --from=scanners /licenses/ /usr/share/licenses/"));
    assert.ok(dockerfile.includes("COPY LICENSE THIRD_PARTY_NOTICES.md /usr/share/licenses/keelson/"));
    assert.match(read(".dockerignore"), /^\*\.md\n!THIRD_PARTY_NOTICES\.md$/m, "the notices are the one Markdown file the build may copy");
    assert.ok(read(".github/workflows/ci.yml").includes(`test -s "/usr/share/licenses/$t/LICENSE"`), "CI looks for them in the built image");

    const notices = read("THIRD_PARTY_NOTICES.md");
    for (const tool of Object.values(SCANNER_TOOLS).filter((t) => t.inImage)) {
      const name = tool.name.split(" ")[0];
      assert.match(notices, new RegExp(`^\\| ${name} \\| https://\\S+ \\| \\S+ \\|$`, "m"), `${name} is in the image`);
    }
    // What the server runs with, and what the web app imports and so compiles in.
    const pkg = JSON.parse(read("package.json"));
    const declared = new Set([...Object.keys(pkg.dependencies), ...Object.keys(pkg.devDependencies)]);
    const shipped = new Set(Object.keys(pkg.dependencies));
    const web = new URL("../web/src/", import.meta.url);
    for (const file of readdirSync(web, { recursive: true, encoding: "utf8" })) {
      if (!/\.(tsx?|css)$/.test(file)) continue;
      for (const [, spec] of readFileSync(new URL(file, web), "utf8").matchAll(/(?:from|import) "([^."][^"]*)"/g)) {
        const name = spec
          .split("/")
          .slice(0, spec.startsWith("@") ? 2 : 1)
          .join("/");
        if (declared.has(name)) shipped.add(name);
      }
    }
    assert.ok(shipped.has("react") && shipped.has("tailwindcss"), "the web app's imports were read");
    for (const name of shipped) assert.ok(notices.includes(`\`${name}\``), `${name} ships in the image and isn't in THIRD_PARTY_NOTICES.md`);
  });

  test("runtime dependencies are plain JavaScript, since the image's build stage runs on the build machine's platform", () => {
    const deps = Object.keys(JSON.parse(read("package.json")).dependencies);
    for (const dep of deps) {
      const meta = JSON.parse(read(`node_modules/${dep}/package.json`));
      assert.ok(!meta.gypfile && !meta.scripts?.install && !meta.scripts?.postinstall, `${dep} builds native code`);
      assert.ok(!meta.optionalDependencies, `${dep} may pull in a platform-specific package`);
    }
  });
});

test("no file holds a key GitHub's push protection would take for a real one", () => {
  // Stripe keys carry no checksum, so a fictional one written out in a mock is refused at push; mocks join theirs from parts.
  // A Google API key has none either: a literal one in a mock was pushed, and opened a secret scanning alert.
  const keys = "[sr]k_(live|test)_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{35}";
  let files: string[] = [];
  try {
    files = execFileSync("git", ["grep", "-I", "-l", "-E", keys], { cwd: new URL("..", import.meta.url), encoding: "utf8" })
      .split("\n")
      .filter(Boolean);
  } catch (e) {
    if ((e as { status?: number }).status !== 1) throw e; // 1: nothing found
  }
  assert.deepEqual(files, []);
});

test("lint reads the repository, not another checkout of it kept inside its folder", () => {
  // A coding agent's session keeps its own checkout in .claude/worktrees/, with a biome.json of its own: Biome took
  // that for a second root configuration and refused to run, so npm run check failed in the checkout around it.
  const root = mkdtempSync(join(tmpdir(), "keelson-lint-"));
  try {
    const inner = join(root, ".claude", "worktrees", "a-session");
    for (const dir of [root, inner]) {
      mkdirSync(join(dir, "src"), { recursive: true });
      for (const file of ["biome.json", ".gitignore"]) cpSync(fileURLToPath(new URL(`../${file}`, import.meta.url)), join(dir, file));
      writeFileSync(join(dir, "src", "a.ts"), "export const a = 1;\n");
    }
    const biome = fileURLToPath(new URL("../node_modules/@biomejs/biome/bin/biome", import.meta.url));
    const run = spawnSync(process.execPath, [biome, "check", "."], { cwd: root, encoding: "utf8" });
    assert.doesNotMatch(run.stdout + run.stderr, /nested root configuration/);
    assert.equal(run.status, 0, run.stdout + run.stderr);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
  // Both halves are needed: git's ignore rules are what Biome follows, and the tracked file is where they are the same for everyone.
  assert.deepEqual(JSON.parse(read("biome.json")).vcs, { enabled: true, clientKind: "git", useIgnoreFile: true });
  assert.ok(read(".gitignore").split("\n").includes(".claude/worktrees/"));
});

test("the former name is gone, except where history keeps it", () => {
  // Released changelog sections must match what each release shipped, and a shipped migration can't change.
  const name = ["edge", "watch"].join("");
  const history = new Set(["CHANGELOG.md", "src/store/db.ts"]);
  let files: string[] = [];
  try {
    files = execFileSync("git", ["grep", "-I", "-l", "-i", name], { cwd: new URL("..", import.meta.url), encoding: "utf8" })
      .split("\n")
      .filter(Boolean);
  } catch (e) {
    if ((e as { status?: number }).status !== 1) throw e; // 1: nothing found
  }
  assert.deepEqual(
    files.filter((f) => !history.has(f)),
    [],
  );
  const changelog = read("CHANGELOG.md");
  const unreleased = changelog.slice(changelog.indexOf("## Unreleased"), changelog.indexOf("\n## ", changelog.indexOf("## Unreleased") + 1));
  assert.doesNotMatch(unreleased, new RegExp(name, "i"), "new changelog notes say Keelson");
});

test("a test is named for what it checks, never for whatever asked for it", () => {
  // A failure prints the names of its suites; a reader of the output can't tell which review was meant, and a suite of
  // whatever one review found gathers behaviours that have nothing else in common.
  const dir = fileURLToPath(new URL("./", import.meta.url));
  const files = (d: string): string[] =>
    readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? files(join(d, e.name)) : e.name.endsWith(".ts") ? [join(d, e.name)] : []));
  const named = /(?<![.\w$])(?:describe|test|it)\(\s*(["'`])((?:(?!\1).)*)\1/g;
  const byReview = /\b(?:the|a|this|our|code|security) review\b|\breview(?:er)?s? (?:found|said|asked)\b/i;
  const found: string[] = [];
  for (const file of files(dir))
    for (const m of readFileSync(file, "utf8").matchAll(named)) if (byReview.test(m[2])) found.push(`${file.slice(dir.length)}: ${m[2]}`);
  assert.deepEqual(found, []);
  // The rule is first tried on what it must refuse and what it lets through.
  assert.ok(byReview.test("what the review found"));
  assert.ok(!byReview.test("whether a repository needs a reviewed change comes from what its platform publishes"));
});
