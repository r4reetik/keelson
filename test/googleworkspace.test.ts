// A Google Workspace scan against the mock organization: it only reads, every token
// it asks for has one read-only scope and acts as the administrator the credential
// names, a scope the Admin console didn't grant leaves only its own sources unread,
// and settings are judged for the organization and for each unit that changes them.

import { test, afterEach } from "node:test";
import assert from "node:assert/strict";
import { installMockWorkspace, MOCK_WORKSPACE_ACCOUNT, MOCK_WORKSPACE_TOKEN, type MockWorkspaceOptions } from "../dev/mock/googleworkspace.ts";
import { googleworkspace } from "../src/providers/googleworkspace/index.ts";
import { parseCredential } from "../src/providers/googleworkspace/client.ts";
import { TOKEN_URL } from "../src/core/google-auth.ts";
import { WORKSPACE_SCOPES } from "../src/shared/googleworkspace.ts";
import { providerForId } from "../src/shared/providers.ts";
import { Store } from "../src/store/db.ts";
import { Repo } from "../src/store/repo.ts";

let restore = () => {};
afterEach(() => restore());
const requests: { method: string; url: string; body?: string }[] = [];
const mock = (o: MockWorkspaceOptions = {}) => {
  requests.length = 0;
  restore = installMockWorkspace({
    ...o,
    onRequest: (url, init) => requests.push({ method: init?.method || "GET", url: url.toString(), body: init?.body ? String(init.body) : undefined }),
  });
};

async function scan() {
  const repo = new Repo(new Store(":memory:"));
  const entity = repo.entities.create("Mock Shop");
  repo.accounts.add({ id: MOCK_WORKSPACE_ACCOUNT, provider: "googleworkspace", name: null, entityId: entity.id, tokenId: "t", tokenKind: "user" });
  const account = repo.accounts.get(MOCK_WORKSPACE_ACCOUNT)!;
  return googleworkspace.scan({
    token: MOCK_WORKSPACE_TOKEN,
    account,
    engine: { orgDomains: [], disabledChecks: new Set(), severityOverrides: {} },
    probeTakeovers: false,
    previous: null,
    cache: repo.cache.for(account.id),
    toolDir: null,
    onProgress: () => {},
  });
}
const failed = (out: Awaited<ReturnType<typeof scan>>) => out.evaluation.findings.filter((f) => !f.pass).map((f) => `${f.checkId} ${f.zone} ${f.resource}`);

test("the credential is the administrator's email and the key, and the account is gws_ and the customer ID", () => {
  const c = parseCredential(MOCK_WORKSPACE_TOKEN)!;
  assert.equal(c.subject, "ana@mock-shop.example");
  assert.equal(c.key.clientEmail, "workspace-reader@mock-admin-tools.iam.gserviceaccount.com");
  assert.equal(providerForId(MOCK_WORKSPACE_ACCOUNT), "googleworkspace");
});

test("a scan only reads, with one read-only scope per token, acting as the administrator", async () => {
  mock();
  await scan();
  const tokens = requests.filter((r) => r.url === TOKEN_URL);
  assert.ok(tokens.length >= 5);
  for (const t of tokens) {
    const assertion = new URLSearchParams(t.body).get("assertion")!;
    const claims = JSON.parse(Buffer.from(assertion.split(".")[1], "base64url").toString("utf8"));
    assert.equal(claims.sub, "ana@mock-shop.example");
    assert.ok((Object.values(WORKSPACE_SCOPES) as string[]).includes(claims.scope), claims.scope);
    assert.ok(!claims.scope.includes(" "), "one scope per token");
  }
  assert.deepEqual(
    requests.filter((r) => r.method !== "GET" && r.url !== TOKEN_URL),
    [],
  );
});

test("the mock organization's problems are found, with an exception for one unit reported on its own", async () => {
  mock();
  const out = await scan();
  const f = failed(out);
  for (const expected of [
    "GWU-001 /IT ana@mock-shop.example",
    "GWU-003 /Sales users in /Sales",
    "GWU-005 /IT lee@mock-shop.example",
    "GWU-006 / users in /",
    "GWA-001 /Sales 2-Step Verification enforcement",
    "GWA-003 /IT 2-Step Verification methods",
    "GWA-004 / Password policy",
    "GWA-006 / Super administrator account recovery",
    "GWA-009 / Access to Google services",
    "GWG-002 / External members",
    "GWG-005 / contractors@mock-shop.example",
    "GWM-001 / Automatic forwarding",
    "GWM-003 / Spoofing and authentication",
    "GWM-006 / IMAP access",
    "GWF-001 / Sharing outside the organization",
    "GWF-002 / Publishing on the web",
    "GWO-001 / Marketplace apps",
    "GWO-002 / Mock Mail Merge",
    "GWR-001 / system alert rules",
  ])
    assert.ok(f.includes(expected), `missing finding: ${expected}`);
  // The organization itself enforces 2-Step Verification: only Sales' exception fails.
  assert.ok(!f.includes("GWA-001 / 2-Step Verification enforcement"));
  // A suspended account can't sign in and isn't judged.
  assert.ok(!f.some((x) => x.includes("gone@")));
  // A calendar app with a read-only scope isn't a risky grant.
  assert.ok(!f.some((x) => x.includes("Mock Scheduler")));
  const links = out.snapshot.links!;
  assert.deepEqual(links.workspaceDomains, ["mock-shop-mail.example", "mock-shop.example"]);
  assert.deepEqual(links.workspaceGroups, [
    { email: "contractors@mock-shop.example", outsiders: 2, members: 3 },
    { email: "developers@mock-shop.example", outsiders: 0, members: 2 },
  ]);
  assert.deepEqual(out.snapshot.ownedDomains, ["mock-shop-mail.example", "mock-shop.example"]);
});

test("a scope the Admin console didn't grant is a coverage gap for its sources alone", async () => {
  mock({ notGranted: [WORKSPACE_SCOPES.tokens] });
  const out = await scan();
  const gap = out.coverage.find((c) => c.key === "tokens")!;
  assert.equal(gap.ok, false);
  assert.match(gap.message!, /Domain-wide delegation/);
  assert.ok(gap.skippedChecks?.includes("GWO-002"));
  assert.ok(
    out.coverage.filter((c) => c.key !== "tokens").every((c) => c.ok),
    "every other source was read",
  );
});

test("acting as someone who isn't an administrator is refused with what to change", async () => {
  mock();
  const notAdmin = MOCK_WORKSPACE_TOKEN.replace(/^ana@/, "kim@");
  const info = await googleworkspace.verify(notAdmin, []);
  assert.equal(info.valid, false);
  assert.match(info.message!, /super administrator/);
  const accounts = await googleworkspace.listAccounts(MOCK_WORKSPACE_TOKEN);
  assert.deepEqual(accounts, [{ id: MOCK_WORKSPACE_ACCOUNT, name: "Mock Shop (mock-shop.example)" }]);
});
