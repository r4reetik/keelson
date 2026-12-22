// The ready-made deployments in deploy/: keelsonctl's own self-test, deploy.sh's syntax, and that the pieces agree with
// each other and with Keelson (the instance role's reads with src/shared/aws.ts, the answers deploy.sh saves with
// Terraform's variables, the permissions it checks with the deployer policy). Nothing here contacts AWS.

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";
import { AWS_EXTRA_READ_ACTIONS, AWS_IMAGE_ACTIONS } from "../src/shared/aws.ts";

const root = fileURLToPath(new URL("../", import.meta.url));
const aws = join(root, "deploy/aws");
const read = (p: string) => readFileSync(join(aws, p), "utf8");
const has = (cmd: string) => spawnSync(cmd, ["--version"], { encoding: "utf8" }).status === 0;
const keelsonctl = join(aws, "instance/keelsonctl");
const variables = new Set([...read("terraform/variables.tf").matchAll(/^variable "(\w+)"/gm)].map((m) => m[1]));

describe("keelsonctl", () => {
  test("passes its own self-test, on the Python the machine has", { skip: !has("python3") && "python3 isn't installed" }, () => {
    // -I: run in isolation, so nothing in the folder or the environment is imported in its place.
    const run = spawnSync("python3", ["-I", keelsonctl, "selftest"], { encoding: "utf8" });
    assert.equal(run.status, 0, run.stdout + run.stderr);
    assert.match(run.stdout, /^ok: keelsonctl \d+ selftest$/m);
  });

  test("runs on Python 3.9, Ubuntu's oldest and macOS's own: no syntax newer than that", { skip: !has("python3") && "python3 isn't installed" }, () => {
    const run = spawnSync("python3", ["-I", "-c", "import ast,sys; ast.parse(open(sys.argv[1]).read(), feature_version=(3, 9))", keelsonctl], {
      encoding: "utf8",
    });
    assert.equal(run.status, 0, run.stderr);
  });

  test("uses Python's standard library only", () => {
    const imports = [...readFileSync(keelsonctl, "utf8").matchAll(/^(?:import|from) ([\w.]+)/gm)].map((m) => m[1].split(".")[0]);
    const stdlib = new Set([
      "__future__",
      "argparse",
      "datetime",
      "fcntl",
      "http",
      "io",
      "json",
      "os",
      "re",
      "shutil",
      "signal",
      "socket",
      "ssl",
      "subprocess",
      "sys",
      "tarfile",
      "tempfile",
      "time",
      "urllib",
    ]);
    assert.deepEqual(
      imports.filter((m) => !stdlib.has(m)),
      [],
    );
  });

  test("is executable, and its version is a whole number", () => {
    assert.ok(statSync(keelsonctl).mode & 0o111, "chmod +x deploy/aws/instance/keelsonctl");
    assert.match(readFileSync(keelsonctl, "utf8"), /^TOOL_VERSION = \d+$/m);
  });

  test("raises its version whenever it changes since the last release, so instances take the new copy", () => {
    const tag = spawnSync("git", ["describe", "--tags", "--abbrev=0", "--match", "v*"], { cwd: root, encoding: "utf8" });
    if (tag.status !== 0) return; // a shallow clone without tags has nothing to compare with
    const before = spawnSync("git", ["show", `${tag.stdout.trim()}:deploy/aws/instance/keelsonctl`], { cwd: root, encoding: "utf8" });
    if (before.status !== 0) return; // not released yet
    const now = readFileSync(keelsonctl, "utf8");
    if (before.stdout === now) return;
    const version = (text: string) => Number(/^TOOL_VERSION = (\d+)$/m.exec(text)?.[1] ?? 0);
    assert.ok(version(now) > version(before.stdout), `keelsonctl changed since ${tag.stdout.trim()}: raise TOOL_VERSION`);
  });
});

describe("deploy.sh", () => {
  const script = read("deploy.sh");

  test("is valid bash, and executable", { skip: !has("bash") && "bash isn't installed" }, () => {
    const run = spawnSync("bash", ["-n", join(aws, "deploy.sh")], { encoding: "utf8" });
    assert.equal(run.status, 0, run.stderr);
    assert.ok(statSync(join(aws, "deploy.sh")).mode & 0o111, "chmod +x deploy/aws/deploy.sh");
  });

  test("avoids what macOS's bash 3.2 can't read", () => {
    const code = script.replace(/^\s*#.*$/gm, "");
    assert.doesNotMatch(code, /\$\(\([^)]*<</, "<< inside $(( )) is a here-document to bash 3.2");
    assert.doesNotMatch(code, /\$\{\w+:[-+=?][^}]*'/, "a quote inside a :- default expansion is code to bash 3.2");
    assert.doesNotMatch(code, /\bdeclare -A\b|\bmapfile\b|\breadarray\b|\$\{\w+,,\}|\$\{\w+\^\^\}/, "bash 4 only");
    assert.doesNotMatch(code, /\{\d+,(?:25[6-9]|2[6-9]\d|[3-9]\d\d|\d{4,})\}/, "a count over 255 in a regular expression fails on macOS");
  });

  test("never cuts a command's output short, which pipefail turns into a failure", () => {
    // `tf state list | grep -q` failed with SIGPIPE on a real deployment, so a rerun didn't know its own DNS record.
    const code = script.replace(/^\s*#.*$/gm, "");
    assert.doesNotMatch(code, /\|\s*grep\s+-[A-Za-z]*q/, "grep -q stops reading at its first match: read the output whole, or grep ... >/dev/null");
    assert.doesNotMatch(code, /\|\s*head\b/, "head stops reading after its lines: sed -n 1p reads to the end");
    assert.match(script, /^set -euo pipefail$/m);
  });

  test("uses Route 53 only when public DNS asks its nameservers for the zone", { skip: !has("bash") && "bash isn't installed" }, () => {
    // A real account kept a Route 53 zone for a domain Cloudflare serves: a record there is never seen, so Let's Encrypt fails.
    const fn = (name: string) => new RegExp(`^${name}\\(\\) \\{[\\s\\S]*?^\\}`, "m").exec(script)?.[0] ?? "";
    const helpers = script.match(/^(?:trim|lower)\(\) \{.*\}$/gm) ?? [];
    const dir = mkdtempSync(join(tmpdir(), "keelson-deploy-"));
    try {
      // dig +short NS <name> @1.1.1.1, and the zone's own nameservers as Route 53 lists them
      const dig =
        '#!/bin/sh\ncase "$3" in served.example) printf "NS-1.AWSDNS-01.COM.\\nns-2.awsdns-02.net.\\n" ;; elsewhere.example) printf "chip.ns.cloudflare.com.\\n" ;; esac\n';
      writeFileSync(join(dir, "dig"), dig, { mode: 0o755 });
      writeFileSync(join(dir, "aws"), '#!/bin/sh\nprintf "ns-1.awsdns-01.com\\tns-2.awsdns-02.net\\n"\n', { mode: 0o755 });
      const harness = [
        "set -euo pipefail",
        'PROFILE="" REGION=""',
        ...helpers,
        fn("awscli"),
        fn("public_ns"),
        fn("zone_is_live"),
        'for d in served.example elsewhere.example silent.example; do if zone_is_live Z1 "$d"; then echo "$d live"; else echo "$d not: $PUBLIC_NS"; fi; done',
      ].join("\n");
      const run = spawnSync("bash", ["-c", harness], { encoding: "utf8", env: { PATH: `${dir}:/usr/bin:/bin` } });
      assert.equal(run.status, 0, run.stderr);
      assert.deepEqual(run.stdout.trim().split("\n"), [
        "served.example live",
        "elsewhere.example not: chip.ns.cloudflare.com ",
        "silent.example live", // no answer: it can't be told, so Route 53 is used as before
      ]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("never applies a plan that replaces the data disk without its name typed", { skip: !has("bash") && "bash isn't installed" }, () => {
    const fn = (name: string) => new RegExp(`^${name}\\(\\) \\{[\\s\\S]*?^\\}`, "m").exec(script)?.[0] ?? "";
    const plans: Record<string, string> = {
      zone: '  # aws_ebs_volume.data must be replaced\n-/+ resource "aws_ebs_volume" "data" {\n      ~ availability_zone = "x-1b" -> "x-1a" # forces replacement\n',
      gone: "  # aws_ebs_volume.data will be destroyed\n  # (because aws_ebs_volume.data is not in configuration)\n",
      tainted: "  # aws_ebs_volume.data is tainted, so must be replaced\n",
      // Replacing the instance moves the disk's attachment, which keeps the disk.
      instance: "  # aws_instance.this must be replaced\n  # aws_volume_attachment.data must be replaced\n  # aws_ebs_volume.data will be updated in-place\n",
      bucket: "  # aws_s3_object.keelsonctl will be updated in-place\n",
    };
    const dir = mkdtempSync(join(tmpdir(), "keelson-deploy-"));
    try {
      for (const [name, text] of Object.entries(plans)) writeFileSync(join(dir, name), text);
      const harness = [
        "set -euo pipefail",
        'die() { echo "died: $*"; exit 3; }',
        'tf() { cat "$3"; }', // tf show -no-color <plan>
        fn("plan_drops_data"),
        `for p in ${Object.keys(plans).join(" ")}; do if plan_drops_data "${dir}/$p"; then echo "$p drops"; else echo "$p keeps"; fi; done`,
      ].join("\n");
      const run = spawnSync("bash", ["-c", harness], { encoding: "utf8" });
      assert.equal(run.status, 0, run.stderr);
      assert.deepEqual(run.stdout.trim().split("\n"), ["zone drops", "gone drops", "tainted drops", "instance keeps", "bucket keeps"]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
    // Checked before anything is applied, and --yes never answers it.
    const up = fn("cmd_up");
    assert.ok(up.indexOf('plan_drops_data "$plan"') > 0 && up.indexOf('plan_drops_data "$plan"') < up.indexOf('tf apply -input=false "$plan"'));
    assert.match(up, /if \[ "\$YES" = 1 \] \|\| \[ ! -t 0 \]/);
  });

  test("saves only answers Terraform has a variable for", () => {
    const heredoc = /cat >"\$VARS" <<EOF\n([\s\S]*?)\nEOF/.exec(script)?.[1] ?? "";
    const keys = [...heredoc.matchAll(/^(\w+)\s+=/gm)].map((m) => m[1]);
    assert.ok(keys.length > 10, "found the answers");
    assert.deepEqual(
      keys.filter((k) => !variables.has(k)),
      [],
    );
  });

  test("checks permissions the deployer policy grants", () => {
    const policy = JSON.parse(read("deployer-policy.json")) as { Statement: { Effect: string; Action: string | string[] }[] };
    const allowed = policy.Statement.filter((s) => s.Effect === "Allow").flatMap((s) => [s.Action].flat());
    const grants = (action: string) => allowed.some((a) => new RegExp(`^${a.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*")}$`, "i").test(action));
    const checked = [...script.matchAll(/actions="(?:\$actions )?([^"]+)"/g)].flatMap((m) => m[1].split(" ")).filter((a) => a.includes(":"));
    assert.ok(checked.length > 10, "found the actions");
    assert.deepEqual(
      checked.filter((a) => !grants(a)),
      [],
    );
  });
});

describe("Terraform", () => {
  const iam = read("terraform/iam.tf");

  test("keeps the data disk and its subnet in the zone they were made in", () => {
    // The zone is worked out on every run, and can change; a new zone would replace the disk with an empty one.
    for (const [file, resource] of [
      ["storage.tf", 'resource "aws_ebs_volume" "data"'],
      ["network.tf", 'resource "aws_subnet" "public"'],
    ]) {
      const text = read(`terraform/${file}`);
      const block = text.slice(text.indexOf(resource), text.indexOf("\n}\n", text.indexOf(resource)));
      assert.match(block, /ignore_changes = \[availability_zone\]/, `${resource} keeps its zone`);
    }
    assert.match(read("terraform/instance.tf"), /aws_ebs_volume\.data\.availability_zone == local\.subnet_zone/);
  });

  test("gives the instance's role the reads Keelson's AWS session policy adds to SecurityAudit", () => {
    const actions = new Set([...iam.matchAll(/"((?:ecr|amplify):\w+)"/g)].map((m) => m[1]));
    assert.deepEqual([...actions].sort(), [...AWS_IMAGE_ACTIONS, ...AWS_EXTRA_READ_ACTIONS].sort());
  });

  test("never publishes Keelson's own port, and keeps the instance's metadata behind tokens", () => {
    const instance = read("terraform/instance.tf");
    assert.match(instance, /http_tokens\s+=\s+"required"/);
    assert.doesNotMatch(read("terraform/network.tf"), /4317/);
  });

  test("describes security groups and their rules only in the characters EC2 takes", () => {
    // An apostrophe ("Let's Encrypt") fails the first apply, long after the plan looked fine.
    const network = read("terraform/network.tf");
    const blocks = [...network.matchAll(/^resource "aws_(?:security_group|vpc_security_group_(?:ingress|egress)_rule)" "\w+" \{([\s\S]*?)^\}/gm)].map(
      (m) => m[1],
    );
    const descriptions = blocks.flatMap((b) => [...b.matchAll(/^\s*description\s*=\s*"([^"]*)"/gm)].map((m) => m[1]));
    assert.ok(descriptions.length >= 5, "found the descriptions");
    assert.deepEqual(
      descriptions.filter((d) => !/^[A-Za-z0-9 ._\-:/()#,@[\]+=&;{}!$*]*$/.test(d)),
      [],
    );
  });

  test("names in the README's table of other settings are Terraform's variables", () => {
    const section = /## Settings the script doesn't ask about([\s\S]*?)\n## /.exec(read("README.md"))?.[1] ?? "";
    const names = [...section.matchAll(/^\| `(\w+)`(?:, `(\w+)`)?/gm)].flatMap((m) => m.slice(1).filter(Boolean));
    assert.ok(names.length >= 4, "found the table");
    assert.deepEqual(
      names.filter((n) => !variables.has(n)),
      [],
    );
  });
});

test("every script and Terraform file in deploy/ starts with a comment saying what it is", () => {
  // The repository's files, new ones included, as git sees them: a deployment run from this clone leaves its answers and
  // Terraform's state here, which git ignores.
  const files = execFileSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard", "deploy"], { cwd: root, encoding: "utf8" })
    .split("\0")
    .filter((f) => f && !basename(f).startsWith("."))
    .map((f) => join(root, f))
    .filter((f) => existsSync(f));
  const code = files.filter((f) => !/\.(md|json)$/.test(f));
  assert.ok(code.length >= 8, "found the files");
  const bare = code.filter((f) => {
    const lines = readFileSync(f, "utf8").split("\n");
    const first = lines[0].startsWith("#!") ? lines[1] : lines[0];
    return !/^(#|\/\/)/.test(first ?? "");
  });
  assert.deepEqual(bare, []);
});
