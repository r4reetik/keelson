// docs/deployment.md sends operators building an egress allowlist to the README's Security and
// privacy section for everything Keelson may contact. This fails when a host Keelson asks
// for itself (a token endpoint, a public list, a scanner's database) isn't named there, or
// when the code stops asking it, so the list can be kept to what is true.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { TOKEN_URL } from "../src/core/google-auth.ts";
import { TRIVY_DB_REPOSITORIES } from "../src/core/trivy.ts";

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");

/** Each host, and the file whose requests go to it. */
const HOSTS: { host: string; from: string }[] = [
  { host: new URL(TOKEN_URL).host, from: "src/core/google-auth.ts" },
  { host: "www.cisa.gov", from: "src/core/kev.ts" },
  { host: "endoflife.date", from: "src/core/eol.ts" },
  { host: "grype.anchore.io", from: "src/shared/tools.ts" },
  ...TRIVY_DB_REPOSITORIES.map((r) => ({ host: r.split("/")[0], from: "src/core/trivy.ts" })),
];

test("the README's Security and privacy section names every host Keelson asks for itself", () => {
  const readme = read("README.md");
  const at = readme.indexOf("## Security and privacy");
  assert.ok(at >= 0, "the README has a Security and privacy section");
  const section = readme.slice(at, readme.indexOf("\n## ", at + 1));
  for (const { host, from } of HOSTS) {
    assert.ok(read(from).includes(host), `${from} no longer names ${host}: update this list and the README`);
    assert.ok(section.includes(`\`${host}\``), `the README's Security and privacy section doesn't name ${host}`);
  }
  assert.match(section, /`\*\.googleapis\.com`/, "Google Cloud's and Google Workspace's APIs are named");
  assert.match(read("docs/deployment.md"), /\.\.\/README\.md#security-and-privacy/);
});
