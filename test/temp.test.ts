// Where Keelson's temporary files go (src/core/temp.ts): the data folder's tmp/,
// or KEELSON_TEMP_DIR, rather than a container's /tmp, which is often a small
// tmpfs; what a stopped run left is cleared at start; and a full disk is reported
// with the folder that filled.

import { afterEach, test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { diskFullMessage, forgetTempRoot, tempFolder, tempRoot, chooseTempRoot } from "../src/core/temp.ts";
import { runChild } from "../src/core/anchore.ts";
import { trivyFailure } from "../src/core/trivy.ts";

const SRC = resolve(import.meta.dirname, "..", "src");
const scratch = () => mkdtempSync(join(tmpdir(), "keelson-temp-test-"));

afterEach(() => forgetTempRoot());

test("the app keeps temporary files in the data folder's tmp/ and clears what a stopped run left there", async () => {
  const data = scratch();
  try {
    // A run stopped mid-scan leaves its folders behind; anything else in the folder isn't Keelson's to remove.
    mkdirSync(join(data, "tmp", "keelson-trivy-abc", "layer"), { recursive: true });
    writeFileSync(join(data, "tmp", "keelson-trivy-abc", "layer", "file"), "x");
    mkdirSync(join(data, "tmp", "keelson-sbom-def"));
    writeFileSync(join(data, "tmp", "notes.txt"), "someone else's");
    const { root, removed } = chooseTempRoot(data, {});
    assert.equal(root, join(data, "tmp"));
    assert.equal(removed, 2);
    assert.deepEqual(readdirSync(root), ["notes.txt"]);

    const folder = await tempFolder("trivy");
    assert.ok(folder.startsWith(join(root, "keelson-trivy-")), folder);
    assert.equal(statSync(folder).mode & 0o777, 0o700, "only Keelson's user reads what a scanner unpacks");
    // Someone removed the folder while Keelson ran: the next run makes it again.
    rmSync(root, { recursive: true, force: true });
    assert.ok((await tempFolder("sbom")).startsWith(join(root, "keelson-sbom-")));
  } finally {
    rmSync(data, { recursive: true, force: true });
  }
});

test("KEELSON_TEMP_DIR puts temporary files elsewhere and leaves what is in that folder alone", async () => {
  const data = scratch();
  const elsewhere = scratch();
  try {
    mkdirSync(join(elsewhere, "keelson-amass-other"));
    const { root, removed } = chooseTempRoot(data, { KEELSON_TEMP_DIR: elsewhere });
    assert.equal(root, elsewhere);
    assert.equal(removed, 0, "a folder someone named may be shared: nothing in it is removed");
    assert.ok(existsSync(join(elsewhere, "keelson-amass-other")));
    assert.ok(!existsSync(join(data, "tmp")), "the data folder isn't used");
    assert.ok((await tempFolder("syft")).startsWith(join(elsewhere, "keelson-syft-")));
  } finally {
    rmSync(data, { recursive: true, force: true });
    rmSync(elsewhere, { recursive: true, force: true });
  }
});

test("without a data folder (everything in memory), and before start-up chooses, it is the system's temporary folder", () => {
  assert.equal(chooseTempRoot(null, {}).root, tmpdir());
  forgetTempRoot();
  assert.equal(tempRoot(), tmpdir());
});

test("a scanner's home, and so its own TMPDIR, is in the folder chosen at start-up", async () => {
  const data = scratch();
  const dir = scratch();
  try {
    const bin = join(dir, "fake-scanner");
    writeFileSync(bin, '#!/bin/sh\necho "$TMPDIR"\n');
    chmodSync(bin, 0o755);
    const { root } = chooseTempRoot(data, {});
    const out = (await runChild("Fake", bin, [], { seconds: 10 })).trim();
    assert.ok(out.startsWith(join(root, "keelson-fake-")), `Trivy unpacks images under TMPDIR, which was ${out}`);
    assert.ok(!existsSync(out), "the scanner's folder is deleted after it ends");
  } finally {
    rmSync(data, { recursive: true, force: true });
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a full disk names the folder that filled and the size of its disk, not a guess about Docker", () => {
  const data = scratch();
  try {
    const { root } = chooseTempRoot(data, {});
    const inTemp = diskFullMessage(
      "Trivy",
      `Trivy failed: failed to analyze layer (sha256:ab): write ${root}/keelson-trivy-x/usr/lib/libfoo.so: no space left on device`,
    )!;
    assert.match(inTemp, new RegExp(`^Trivy ran out of disk space in ${root}, where Keelson keeps temporary files \\([\\d.]+ [GM]B in all`));
    assert.match(inTemp, /KEELSON_TEMP_DIR/);
    assert.doesNotMatch(inTemp, /Docker host/);

    const elsewhere = diskFullMessage("Grype", `Grype failed: write ${data}/tools/grype/6/vulnerability.db: no space left on device`)!;
    assert.match(elsewhere, new RegExp(`^Grype ran out of disk space writing ${data}/tools/grype/6/vulnerability.db \\([\\d.]+ [GM]B in all\\)`));
    assert.doesNotMatch(elsewhere, /KEELSON_TEMP_DIR/, "moving temporary files wouldn't help a full data folder");

    assert.equal(diskFullMessage("Trivy", "Trivy failed: unexpected EOF"), null);

    // Trivy's own failure keeps the folder: a full disk stops every image, so it stays Trivy's gap.
    const failure = trivyFailure(`Trivy failed: write ${root}/keelson-trivy-y/x: no space left on device`);
    assert.ok(failure.diskFull && !failure.image);
    assert.match(failure.message, new RegExp(`in ${root}, where Keelson keeps temporary files`));
  } finally {
    rmSync(data, { recursive: true, force: true });
  }
});

test("nothing in src asks the system for its temporary folder but src/core/temp.ts", () => {
  const files = (dir: string): string[] => readdirSync(dir).flatMap((f) => (statSync(join(dir, f)).isDirectory() ? files(join(dir, f)) : [join(dir, f)]));
  for (const file of files(SRC).filter((f) => f.endsWith(".ts"))) {
    const name = file.slice(SRC.length + 1);
    if (name === "core/temp.ts") continue;
    const code = readFileSync(file, "utf8").replace(/\/\/.*|\/\*[\s\S]*?\*\//g, "");
    assert.doesNotMatch(
      code,
      /\btmpdir\b|\bmkdtemp(?:Sync)?\(/,
      `${name} makes a temporary folder of its own: use tempFolder() or tempRoot() from src/core/temp.ts, so an image isn't unpacked in a small /tmp`,
    );
  }
});
