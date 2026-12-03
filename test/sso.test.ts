// Single sign-on through an OpenID Connect provider, against the mock provider
// in dev/mock/oidc.ts: adding a provider (its secret in the vault), the sign-in
// itself (state bound to the browser and used once, PKCE, the ID token's checks),
// who a person is (linked by email the first time, by subject after), who may
// come in (people added, anyone, or groups with their roles), the password policy,
// sessions that end, and trying a provider without signing anyone in.

import { test, describe, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { makeApp, PASSWORD } from "./helpers/app.ts";
import {
  approve,
  deny,
  installMockIdp,
  MOCK_CLIENT_ID,
  MOCK_CLIENT_SECRET,
  MOCK_ISSUER,
  MOCK_PEOPLE,
  mockIdp,
  type MockPerson,
  type Tamper,
} from "../dev/mock/oidc.ts";
import { forgetProviders } from "../src/server/oidc.ts";
import { pruneVault } from "../src/networks.ts";
import { accessFromGroups, type SsoProviderRow, type SsoTryResult } from "../src/shared/sso.ts";
import { ROLES } from "../src/shared/roles.ts";

let restore: () => void;
before(() => {
  restore = installMockIdp();
});
after(() => restore());
beforeEach(() => {
  mockIdp.tamper = null;
  mockIdp.authMethods = ["client_secret_basic", "client_secret_post"];
  mockIdp.groupsInUserInfo = false;
  mockIdp.issParam = true;
  mockIdp.requests = [];
  forgetProviders();
});

const HOST = "127.0.0.1:4317";
const PROVIDER = {
  name: "Mock SSO",
  kind: "okta",
  issuer: MOCK_ISSUER,
  clientId: MOCK_CLIENT_ID,
  clientSecret: MOCK_CLIENT_SECRET,
  scopes: "openid email profile groups",
  enabled: true,
  domains: [] as string[],
  access: "invited",
  role: "viewer",
  entities: null as number[] | null,
  groupsClaim: "groups",
  rules: [] as unknown[],
};

type T = ReturnType<typeof makeApp>;

async function addProvider(t: T, over: Partial<typeof PROVIDER> = {}): Promise<SsoProviderRow> {
  const res = await t.call("/api/sso/providers", { method: "POST", body: JSON.stringify({ ...PROVIDER, ...over }) });
  assert.equal(res.status, 200, await res.clone().text());
  return ((await res.json()) as { providers: SsoProviderRow[] }).providers.find((p) => p.name === (over.name ?? PROVIDER.name))!;
}

/** The `name=value` pairs a response set, for the next request's Cookie header. */
const cookies = (res: Response) =>
  res.headers
    .getSetCookie()
    .map((c) => c.split(";")[0])
    .filter((c) => !c.endsWith("="))
    .join("; ");
const sessionCookie = (res: Response) => res.headers.getSetCookie().find((c) => /^keelson_session=[^;]+/.test(c)) ?? null;

/**
 * Signs in through a provider as `who`, in a browser with nothing but `cookie`: the start, the provider's answer
 * (`approve` unless `answer` gives another), and the callback.
 */
async function signIn(
  t: T,
  id: number,
  who: keyof typeof MOCK_PEOPLE | MockPerson,
  o: { returnTo?: string; cookie?: string; answer?: (location: string) => string; try?: boolean } = {},
) {
  const query = new URLSearchParams({ ...(o.returnTo ? { return: o.returnTo } : {}), ...(o.try ? { try: "1" } : {}) });
  const start = await t.app.request(`/api/sso/${id}/start?${query}`, { headers: { host: HOST, ...(o.cookie ? { cookie: o.cookie } : {}) } });
  assert.equal(start.status, 302, await start.clone().text());
  const location = start.headers.get("location")!;
  const back = new URL((o.answer ?? ((l) => approve(l, who)))(location));
  const callbackUrl = back.pathname + back.search;
  const bound = cookies(start);
  const done = await t.app.request(callbackUrl, { headers: { host: HOST, cookie: [o.cookie, bound].filter(Boolean).join("; ") } });
  assert.equal(done.status, 302);
  return { location, start, done, to: done.headers.get("location")!, session: sessionCookie(done), callbackUrl, bound };
}

/** The signed-in user a session cookie belongs to, or null. */
async function whoIs(t: T, cookie: string | null) {
  if (!cookie) return null;
  const s = (await (await t.app.request("/api/session", { headers: { host: HOST, cookie: cookie.split(";")[0] } })).json()) as any;
  return s.user ?? null;
}

/** The message a failed sign-in left for the sign-in page. */
async function notice(t: T, to: string, cookie?: string): Promise<any> {
  const id = new URL(to, "http://x").searchParams.get("sso") ?? new URL(to, "http://x").searchParams.get("sso_try");
  assert.ok(id, `a notice in ${to}`);
  const res = await t.app.request(`/api/sso/notices/${id}`, { headers: { host: HOST, ...(cookie ? { cookie } : {}) } });
  return res.status === 200 ? res.json() : null;
}

describe("adding a provider", () => {
  test("its secret goes into the vault and never comes back, and it keeps through pruning", async () => {
    const t = makeApp();
    assert.equal((await t.json("/api/sso")).redirectUri, `http://${HOST}/api/sso/callback`, "known before a provider is saved");
    const p = await addProvider(t);
    assert.equal(p.hasSecret, true);
    for (const path of ["/api/sso", "/api/session", "/api/users"]) assert.doesNotMatch(await (await t.call(path)).text(), new RegExp(MOCK_CLIENT_SECRET));
    const stored = t.repo.sso.get(p.id)!;
    assert.equal(t.vault.get(stored.secretId!)?.token, MOCK_CLIENT_SECRET);
    pruneVault(t.repo, t.vault);
    assert.equal(t.vault.get(stored.secretId!)?.token, MOCK_CLIENT_SECRET, "removing an account's credential doesn't take the client secret");
    // Saving without a secret keeps it; an empty one removes it.
    await t.call(`/api/sso/providers/${p.id}`, { method: "PUT", body: JSON.stringify({ ...PROVIDER, clientSecret: undefined, name: "Okta" }) });
    assert.equal(t.repo.sso.get(p.id)!.secretId, stored.secretId);
    await t.call(`/api/sso/providers/${p.id}`, { method: "PUT", body: JSON.stringify({ ...PROVIDER, clientSecret: "" }) });
    assert.equal(t.repo.sso.get(p.id)!.secretId, null);
    pruneVault(t.repo, t.vault);
    assert.equal(t.vault.get(stored.secretId!), null);
    t.cleanup();
  });

  test("a provider that can't be read, and settings that would let in the wrong people, are refused", async () => {
    const t = makeApp();
    const post = async (over: Record<string, unknown>) => {
      const res = await t.call("/api/sso/providers", { method: "POST", body: JSON.stringify({ ...PROVIDER, ...over }) });
      return { status: res.status, error: ((await res.json()) as any).error as string };
    };
    assert.match((await post({ issuer: "http://idp.mock.example" })).error, /https/);
    assert.match((await post({ issuer: `${MOCK_ISSUER}/tenant` })).error, /calls itself https:\/\/idp\.mock\.example/);
    assert.match((await post({ kind: "google", access: "anyone" })).error, /domains/, "Google lets anyone with an account in");
    assert.match(
      (await post({ kind: "google", domains: ["mock.example"], access: "groups", rules: [{ group: "x", role: "viewer" }] })).error,
      /doesn't send groups/,
    );
    assert.match((await post({ access: "groups" })).error, /Add a group/);
    assert.match(
      (
        await post({
          access: "groups",
          rules: [
            { group: "a", role: "viewer" },
            { group: "a", role: "admin" },
          ],
        })
      ).error,
      /twice/,
    );
    assert.match((await post({ domains: ["not a domain"] })).error, /isn't a domain/);
    assert.equal((await post({})).status, 200);
    assert.equal((await post({})).status, 409, "names are unique");
    t.cleanup();
  });

  test("an entity removed since a provider named it is left out, so the provider can be saved again as it shows", async () => {
    const t = makeApp({ configured: true });
    const kept = t.repo.entities.list()[0].id;
    const gone = (await t.json("/api/entities", "POST", { name: "Gone Co" })).id ?? t.repo.entities.list().find((e) => e.name === "Gone Co")!.id;
    const p = await addProvider(t, { access: "groups", rules: [{ group: "g", role: "viewer", entities: [kept, gone] }] });
    assert.deepEqual(p.rules[0].entities, [kept, gone]);
    await t.call(`/api/entities/${gone}`, { method: "DELETE", body: "{}" });
    const shown = ((await t.json("/api/sso")).providers as SsoProviderRow[])[0];
    assert.deepEqual(shown.rules[0].entities, [kept]);
    const { id: _id, hasSecret: _s, people: _p, ...again } = shown;
    assert.equal((await t.call(`/api/sso/providers/${p.id}`, { method: "PUT", body: JSON.stringify(again) })).status, 200);
    t.cleanup();
  });

  test("only admins see or change providers", async () => {
    const t = makeApp();
    for (const role of ["viewer", "analyst", "manager"] as const) {
      const as = t.as(role);
      assert.equal((await as.call("/api/sso")).status, 403);
      assert.equal((await as.call("/api/sso/providers", { method: "POST", body: JSON.stringify(PROVIDER) })).status, 403);
      assert.equal((await as.call("/api/sso/passwords", { method: "PUT", body: JSON.stringify({ passwords: "admins" }) })).status, 403);
    }
    t.cleanup();
  });
});

describe("signing in", () => {
  test("the sign-in page offers the providers shown on it, and the start sends the browser on with a state, a nonce and PKCE", async () => {
    const t = makeApp();
    const p = await addProvider(t);
    await addProvider(t, { name: "Hidden", enabled: false });
    const session = (await (await t.app.request("/api/session", { headers: { host: HOST } })).json()) as any;
    assert.deepEqual(session.signIn, { providers: [{ id: p.id, name: "Mock SSO", kind: "okta" }], passwords: "everyone" });

    const start = await t.app.request(`/api/sso/${p.id}/start`, { headers: { host: HOST } });
    assert.equal(start.status, 302);
    const to = new URL(start.headers.get("location")!);
    assert.equal(`${to.origin}${to.pathname}`, `${MOCK_ISSUER}/authorize`);
    const q = to.searchParams;
    assert.equal(q.get("response_type"), "code");
    assert.equal(q.get("client_id"), MOCK_CLIENT_ID);
    assert.equal(q.get("redirect_uri"), `http://${HOST}/api/sso/callback`);
    assert.equal(q.get("scope"), "openid email profile groups");
    assert.equal(q.get("code_challenge_method"), "S256");
    assert.match(q.get("state")!, /^[\w-]{43}$/);
    assert.match(q.get("nonce")!, /^[\w-]{43}$/);
    assert.notEqual(q.get("state"), q.get("nonce"));
    const bound = start.headers.getSetCookie()[0];
    assert.match(bound, /^keelson_sso_[\w-]{12}=[\w-]{43}; /);
    assert.match(bound, /HttpOnly/);
    assert.match(bound, /SameSite=Lax/, "the provider sends the browser back from another site");
    assert.match(bound, /Path=\/api\/sso/);
    t.cleanup();
  });

  test("someone an admin added signs in, linked by email the first time and by subject after", async () => {
    const t = makeApp();
    const p = await addProvider(t);
    const added = await t.json("/api/users", "POST", { username: "alice@mock.example", role: "analyst", signIn: "sso" });
    assert.equal(added.password, null, "no one-time password for someone who signs in with the provider");
    assert.equal(added.user.hasPassword, false);

    const first = await signIn(t, p.id, "alice", { returnTo: "/findings?severity=high" });
    assert.equal(first.to, "/findings?severity=high", "back where they started");
    assert.match(first.session!, /HttpOnly/);
    assert.match(first.session!, /SameSite=Strict/);
    const me = await whoIs(t, first.session);
    assert.equal(me.username, "alice@mock.example");
    assert.equal(me.role, "analyst");
    assert.equal(me.hasPassword, false);

    // The token request: one POST, to the token endpoint, with the client's secret in Basic and the PKCE verifier.
    const posts = mockIdp.requests.filter((r) => r.method !== "GET");
    assert.deepEqual(
      posts.map((r) => [r.method, r.path, r.grant]),
      [["POST", "/token", "authorization_code"]],
    );
    assert.match(posts[0].auth!, /^Basic /);

    // A new email address at the provider is still the same person.
    const again = await signIn(t, p.id, { ...MOCK_PEOPLE.alice, email: "alice.smith@mock.example" });
    assert.equal((await whoIs(t, again.session)).username, "alice@mock.example");
    const row = ((await t.json("/api/users")).users as any[]).find((u) => u.username === "alice@mock.example");
    assert.deepEqual(
      row.identities.map((i: any) => [i.provider, i.email]),
      [["Mock SSO", "alice.smith@mock.example"]],
    );
    assert.ok(row.lastLoginAt);
    t.cleanup();
  });

  test("someone nobody added is told so once, and isn't signed in", async () => {
    const t = makeApp();
    const p = await addProvider(t);
    const r = await signIn(t, p.id, "dave", { returnTo: "/checks" });
    assert.equal(r.session, null);
    assert.match(r.to, /^\/checks\?sso=[\w-]+$/);
    assert.doesNotMatch(r.to, /dave/, "the address holds only the notice's ID");
    assert.match((await notice(t, r.to)).error, /no account for dave@mock\.example.*Users page/);
    assert.equal(await notice(t, r.to), null, "once");
    t.cleanup();
  });

  test("with anyone let in, a new person joins with the role and entities chosen", async () => {
    const t = makeApp({ configured: true });
    const entity = t.repo.entities.list()[0].id;
    const p = await addProvider(t, { access: "anyone", role: "analyst", entities: [entity] });
    const r = await signIn(t, p.id, "dave");
    const me = await whoIs(t, r.session);
    assert.equal(me.username, "dave@mock.example");
    assert.equal(me.role, "analyst");
    assert.deepEqual(me.entities, [entity]);
    const user = t.repo.users.byUsername("dave@mock.example")!;
    assert.equal(user.name, "Dave Nogroup");
    assert.equal(user.createdBy, "Mock SSO");
    assert.equal(user.hasPassword, false);
    t.cleanup();
  });

  test("domains limit who gets in, and Google only lets in accounts its Workspace manages", async () => {
    const t = makeApp();
    const p = await addProvider(t, { access: "anyone", domains: ["mock.example"] });
    const carol = await signIn(t, p.id, "carol");
    assert.equal(carol.session, null);
    assert.match((await notice(t, carol.to)).error, /carol@other\.example isn't in mock\.example/);
    assert.ok((await signIn(t, p.id, "bob")).session);

    const g = await addProvider(t, { name: "Google", kind: "google", access: "anyone", domains: ["mock.example"], scopes: "openid email profile" });
    // A personal Google account can carry a work address: only `hd` says the Workspace manages it.
    const personal = await signIn(t, g.id, { subject: "g-1", email: "frank@mock.example", name: "Frank" });
    assert.equal(personal.session, null);
    assert.match((await notice(t, personal.to)).error, /isn't managed by mock\.example/);
    assert.ok((await signIn(t, g.id, { subject: "g-2", email: "grace@mock.example", hd: "mock.example" })).session);
    t.cleanup();
  });

  test("an email address the provider says is unverified links nobody and joins nobody", async () => {
    const t = makeApp();
    const p = await addProvider(t, { access: "anyone" });
    await t.json("/api/users", "POST", { username: "eve@mock.example", role: "admin", signIn: "sso" });
    const r = await signIn(t, p.id, "eve");
    assert.equal(r.session, null);
    assert.match((await notice(t, r.to)).error, /isn't verified/);
    assert.equal(t.repo.users.list().filter((u) => u.username.startsWith("eve")).length, 1);
    t.cleanup();
  });

  test("an account already linked to someone at the provider isn't taken by another person with its email address", async () => {
    const t = makeApp();
    const p = await addProvider(t);
    await t.json("/api/users", "POST", { username: "alice@mock.example", role: "viewer", signIn: "sso" });
    assert.ok((await signIn(t, p.id, "alice")).session);
    // The address was given to someone new at the provider.
    const r = await signIn(t, p.id, { subject: "00u9newhire", email: "alice@mock.example", name: "New Alice" });
    assert.equal(r.session, null);
    assert.match((await notice(t, r.to)).error, /already signs in as someone else/);
    // An admin forgets the old sign-in; the next one links again.
    const alice = t.repo.users.byUsername("alice@mock.example")!;
    assert.equal((await t.call(`/api/users/${alice.id}/identities/${p.id}`, { method: "DELETE", body: "{}" })).status, 200);
    assert.ok((await signIn(t, p.id, { subject: "00u9newhire", email: "alice@mock.example" })).session);
    t.cleanup();
  });

  test("a one-time password nobody used is dropped once they sign in through the provider", async () => {
    const t = makeApp();
    const p = await addProvider(t);
    const added = await t.json("/api/users", "POST", { username: "bob@mock.example", role: "viewer" });
    assert.ok(added.password);
    const r = await signIn(t, p.id, "bob");
    const me = await whoIs(t, r.session);
    assert.equal(me.mustChangePassword, false, "nothing to replace in a session made through the provider");
    assert.equal(t.repo.users.byUsername("bob@mock.example")!.hasPassword, false);
    const login = await t.app.request("/api/login", {
      method: "POST",
      headers: { host: HOST, "content-type": "application/json" },
      body: JSON.stringify({ username: "bob@mock.example", password: added.password }),
    });
    assert.equal(login.status, 401);
    // With no password, there's none to change.
    const change = await t.app.request("/api/me/password", {
      method: "PUT",
      headers: { host: HOST, "content-type": "application/json", cookie: r.session!.split(";")[0] },
      body: JSON.stringify({ current: "x", password: "a brand new passphrase" }),
    });
    assert.equal(change.status, 400);
    assert.match(((await change.json()) as any).error, /single sign-on/);
    t.cleanup();
  });
});

describe("groups", () => {
  const rulesFor = (entity: number) => [
    { group: "keelson-admins", role: "admin", entities: null },
    { group: "keelson-analysts", role: "analyst", entities: null },
    { group: "other-ltd", role: "manager", entities: [entity] },
  ];

  test("a person's groups decide their role at every sign-in, and someone in none is refused and signed out", async () => {
    const t = makeApp({ configured: true });
    const entity = t.repo.entities.list()[0].id;
    const p = await addProvider(t, { access: "groups", rules: rulesFor(entity) });

    const bob = await signIn(t, p.id, "bob");
    assert.equal((await whoIs(t, bob.session)).role, "analyst");
    const carol = await signIn(t, p.id, "carol");
    const c = await whoIs(t, carol.session);
    assert.equal(c.role, "manager");
    assert.deepEqual(c.entities, [entity]);
    const dave = await signIn(t, p.id, "dave");
    assert.equal(dave.session, null);
    assert.match((await notice(t, dave.to)).error, /None of your groups/);

    // The role can't be changed here: it comes from the groups.
    const bobId = t.repo.users.byUsername("bob@mock.example")!.id;
    const patch = await t.call(`/api/users/${bobId}`, { method: "PATCH", body: JSON.stringify({ role: "admin" }) });
    assert.equal(patch.status, 409);
    assert.match(((await patch.json()) as any).error, /groups in Mock SSO/);
    assert.equal(((await t.json("/api/users")).users as any[]).find((u) => u.id === bobId).managedBy, "Mock SSO");

    // Bob is promoted at the provider, then leaves every group: the next sign-ins follow, and the last signs him out.
    assert.equal((await whoIs(t, (await signIn(t, p.id, { ...MOCK_PEOPLE.bob, groups: ["keelson-admins"] })).session)).role, "admin");
    const out = await signIn(t, p.id, { ...MOCK_PEOPLE.bob, groups: ["everyone"] });
    assert.equal(out.session, null);
    assert.equal(await whoIs(t, bob.session), null, "his earlier session ended");
    t.cleanup();
  });

  test("groups sent only in the user info are read there", async () => {
    const t = makeApp();
    mockIdp.groupsInUserInfo = true;
    const p = await addProvider(t, { access: "groups", rules: [{ group: "keelson-analysts", role: "analyst", entities: null }] });
    assert.equal((await whoIs(t, (await signIn(t, p.id, "bob")).session)).role, "analyst");
    assert.ok(mockIdp.requests.some((r) => r.path === "/userinfo" && r.auth?.startsWith("Bearer ")));
    t.cleanup();
  });

  test("the last admin stays an admin, whatever their groups say", async () => {
    const t = makeApp({ user: null });
    t.repo.users.create({ username: "alice@mock.example", name: null, role: "admin", passwordHash: "", mustChangePassword: false, createdBy: null });
    const p = t.repo.sso.create({
      name: "Mock SSO",
      kind: "okta",
      issuer: MOCK_ISSUER,
      clientId: MOCK_CLIENT_ID,
      secretId: t.vault.put(MOCK_CLIENT_SECRET, null),
      enabled: true,
      scopes: "openid",
      domains: [],
      access: "groups",
      role: "viewer",
      entities: null,
      groupsClaim: "groups",
      rules: [{ group: "everyone", role: "viewer", entities: null }],
    });
    assert.equal((await whoIs(t, (await signIn(t, p.id, "alice")).session)).role, "admin");
    t.cleanup();
  });

  test("the highest role of a person's groups applies, with the entities of the rules that give it", () => {
    const rules = [
      { group: "a", role: "viewer" as const, entities: null },
      { group: "b", role: "manager" as const, entities: [1] },
      { group: "c", role: "manager" as const, entities: [2] },
    ];
    assert.deepEqual(accessFromGroups(["a", "b"], rules, ROLES), { role: "manager", entities: [1] }, "not the viewer's every entity");
    assert.deepEqual(accessFromGroups(["a", "b", "c"], rules, ROLES), { role: "manager", entities: [1, 2] });
    assert.deepEqual(accessFromGroups(["a"], rules, ROLES), { role: "viewer", entities: null });
    assert.equal(accessFromGroups(["z"], rules, ROLES), null);
  });
});

describe("what the provider sends back is checked", () => {
  for (const [tamper, why] of [
    ["nonce", /wasn't issued for this sign-in/],
    ["audience", /another application/],
    ["issuer", /another provider/],
    ["expired", /expired/],
    ["signature", /signature/],
    ["unknown-key", /key it doesn't publish/],
    ["alg-none", /doesn't accept/],
    ["hs256", /doesn't accept/],
    ["mix-up", /didn't come from Mock SSO/],
  ] as [Tamper, RegExp][])
    test(`a token or answer with ${tamper} is refused`, async () => {
      const t = makeApp();
      const p = await addProvider(t, { access: "anyone" });
      mockIdp.tamper = tamper;
      const r = await signIn(t, p.id, "bob");
      assert.equal(r.session, null);
      assert.match((await notice(t, r.to)).error, why);
      assert.equal(t.repo.users.byUsername("bob@mock.example"), null);
      t.cleanup();
    });

  test("the state belongs to the browser that started the sign-in, and is used once", async () => {
    const t = makeApp();
    const p = await addProvider(t, { access: "anyone" });
    const start = await t.app.request(`/api/sso/${p.id}/start`, { headers: { host: HOST } });
    const back = new URL(approve(start.headers.get("location")!, "bob"));
    const path = back.pathname + back.search;
    // Someone else's browser (a login CSRF: the attacker's own answer, sent to the victim) is refused...
    const elsewhere = await t.app.request(path, { headers: { host: HOST } });
    assert.equal(sessionCookie(elsewhere), null);
    // ...without spoiling the sign-in for the browser that started it.
    const mine = await t.app.request(path, { headers: { host: HOST, cookie: cookies(start) } });
    assert.ok(sessionCookie(mine));
    const replay = await t.app.request(path, { headers: { host: HOST, cookie: cookies(start) } });
    assert.equal(sessionCookie(replay), null);
    t.cleanup();
  });

  test("the code goes to the provider the sign-in started at, and the link URL names the way back", async () => {
    const t = makeApp();
    await t.json("/api/settings", "PUT", { baseUrl: "https://keelson.mock.example/" });
    const p = await addProvider(t, { access: "anyone" });
    const r = await signIn(t, p.id, "bob");
    assert.equal(new URL(r.location).searchParams.get("redirect_uri"), "https://keelson.mock.example/api/sso/callback");
    assert.ok(r.session);
    // A provider removed while someone is signing in there doesn't take the sign-in somewhere else.
    const start = await t.app.request(`/api/sso/${p.id}/start`, { headers: { host: HOST } });
    await addProvider(t, { name: "Second", access: "anyone" });
    t.repo.sso.remove(p.id);
    const back = new URL(approve(start.headers.get("location")!, "bob"));
    mockIdp.requests = [];
    const done = await t.app.request(back.pathname + back.search, { headers: { host: HOST, cookie: cookies(start) } });
    assert.equal(sessionCookie(done), null);
    assert.deepEqual(mockIdp.requests, [], "the code was sent nowhere");
    t.cleanup();
  });

  test("a sign-in the provider refused says so", async () => {
    const t = makeApp();
    const p = await addProvider(t);
    const r = await signIn(t, p.id, "bob", { answer: (l) => deny(l) });
    assert.equal(r.session, null);
    assert.match((await notice(t, r.to)).error, /didn't let you in/);
    assert.ok(!mockIdp.requests.some((x) => x.path === "/token"), "no code, no token request");
    t.cleanup();
  });

  test("the secret goes in the body when that's all the provider accepts", async () => {
    const t = makeApp();
    mockIdp.authMethods = ["client_secret_post"];
    const p = await addProvider(t, { access: "anyone" });
    assert.ok((await signIn(t, p.id, "bob")).session);
    assert.equal(mockIdp.requests.find((r) => r.path === "/token")!.auth, null);
    t.cleanup();
  });

  test("the way back is a page of Keelson's, never another site or the API", async () => {
    const t = makeApp();
    const p = await addProvider(t, { access: "anyone" });
    for (const [asked, to] of [
      ["/findings?a=1#x", "/findings?a=1#x"],
      ["//evil.example/x", "/"],
      ["https://evil.example", "/"],
      ["/\\evil.example", "/"],
      ["/api/logout", "/"],
    ])
      assert.equal((await signIn(t, p.id, "bob", { returnTo: asked })).to, to, asked);
    t.cleanup();
  });
});

describe("sessions and passwords", () => {
  test("a session made through a provider ends 12 hours after sign-in, however active", async (ctx) => {
    ctx.mock.timers.enable({ apis: ["Date"], now: Date.now() });
    const t = makeApp();
    const p = await addProvider(t, { access: "anyone" });
    const r = await signIn(t, p.id, "bob");
    assert.match(r.session!, /Max-Age=43200/);
    for (let h = 0; h < 11; h++) {
      ctx.mock.timers.tick(3600_000);
      assert.ok(await whoIs(t, r.session), `still in after ${h + 1} hours`);
    }
    ctx.mock.timers.tick(3600_000 + 1000);
    assert.equal(await whoIs(t, r.session), null);
    t.cleanup();
  });

  test("removing a provider signs out the people who came through it, and forgets who they were there", async () => {
    const t = makeApp();
    const p = await addProvider(t, { access: "anyone" });
    const r = await signIn(t, p.id, "bob");
    assert.ok(await whoIs(t, r.session));
    assert.equal((await t.call(`/api/sso/providers/${p.id}`, { method: "DELETE", body: "{}" })).status, 200);
    assert.equal(await whoIs(t, r.session), null);
    const bob = t.repo.users.byUsername("bob@mock.example")!;
    assert.equal(t.repo.sso.linked(bob.id, p.id), false);
    t.cleanup();
  });

  test("a new issuer forgets who everyone was: a subject means someone only at the issuer that gave it", async () => {
    const t = makeApp();
    const p = await addProvider(t, { access: "anyone" });
    await signIn(t, p.id, "bob");
    const bob = t.repo.users.byUsername("bob@mock.example")!;
    assert.ok(t.repo.sso.linked(bob.id, p.id));
    await t.call(`/api/sso/providers/${p.id}`, { method: "PUT", body: JSON.stringify({ ...PROVIDER, access: "anyone", issuer: `${MOCK_ISSUER}/` }) });
    assert.equal(t.repo.sso.linked(bob.id, p.id), false);
    t.cleanup();
  });

  test("an admin can keep passwords for admins only, once a provider is offered", async () => {
    const t = makeApp();
    const put = (passwords: string) => t.call("/api/sso/passwords", { method: "PUT", body: JSON.stringify({ passwords }) });
    assert.equal((await put("admins")).status, 409, "nobody else could sign in");
    const p = await addProvider(t);
    assert.equal((await put("admins")).status, 200);
    t.as("viewer"); // makes the user "viewer", with PASSWORD
    const login = (username: string) =>
      t.app.request("/api/login", {
        method: "POST",
        headers: { host: HOST, "content-type": "application/json" },
        body: JSON.stringify({ username, password: PASSWORD }),
      });
    const refused = await login("viewer");
    assert.equal(refused.status, 401);
    assert.match(((await refused.json()) as any).error, /Sign in with Mock SSO instead/);
    const wrong = await t.app.request("/api/login", {
      method: "POST",
      headers: { host: HOST, "content-type": "application/json" },
      body: JSON.stringify({ username: "viewer", password: "not the password at all" }),
    });
    assert.match(((await wrong.json()) as any).error, /Incorrect username or password/, "a wrong password says nothing more");
    assert.equal((await login("admin")).status, 200);
    // The only way in for everyone else stays on the sign-in page.
    assert.equal((await t.call(`/api/sso/providers/${p.id}`, { method: "DELETE", body: "{}" })).status, 409);
    assert.equal((await t.call(`/api/sso/providers/${p.id}`, { method: "PUT", body: JSON.stringify({ ...PROVIDER, enabled: false }) })).status, 409);
    assert.equal((await put("everyone")).status, 200);
    assert.equal((await login("viewer")).status, 200);
    t.cleanup();
  });
});

describe("trying a provider", () => {
  test("an admin sees what the provider sends and what would happen, and nobody is signed in", async () => {
    const t = makeApp({ configured: true });
    const entity = t.repo.entities.list()[0].id;
    const p = await addProvider(t, { enabled: false, access: "groups", rules: [{ group: "other-ltd", role: "manager", entities: [entity] }] });
    const cookie = `keelson_session=${t.auth.startSession(t.repo.users.byUsername("admin")!.id)}`;
    const r = await signIn(t, p.id, "carol", { try: true, cookie });
    assert.equal(r.session, null);
    assert.match(r.to, /^\/users\?sso_try=/);
    // Only the admin who tried it reads it.
    const viewer = `keelson_session=${t.auth.startSession(t.repo.users.create({ username: "v", name: null, role: "viewer", passwordHash: "", mustChangePassword: false, createdBy: null }).id)}`;
    assert.equal(await notice(t, r.to, viewer), null);
    const found = (await notice(t, r.to, cookie)) as SsoTryResult;
    assert.equal(found.email, "carol@other.example");
    assert.deepEqual(found.groups, ["other-ltd"]);
    assert.ok(found.claims.includes("groups"));
    assert.deepEqual(found.outcome, { ok: true, username: "carol@other.example", role: "manager", entities: [entity], joins: true });
    assert.equal(t.repo.users.byUsername("carol@other.example"), null, "nobody was added");

    // Trying is an admin's.
    const start = await t.app.request(`/api/sso/${p.id}/start?try=1`, { headers: { host: HOST, cookie: viewer } });
    assert.equal(start.status, 403);
    // A hidden provider can't be used to sign in.
    const hidden = await t.app.request(`/api/sso/${p.id}/start`, { headers: { host: HOST } });
    assert.match(hidden.headers.get("location")!, /^\/\?sso=/);
    t.cleanup();
  });
});

describe("sign-in turned off behind a proxy", () => {
  test("there is nothing to sign in to", async () => {
    const t = makeApp({ insecureNoAuth: true });
    t.repo.sso.create({
      name: "Mock SSO",
      kind: "okta",
      issuer: MOCK_ISSUER,
      clientId: MOCK_CLIENT_ID,
      secretId: null,
      enabled: true,
      scopes: "openid",
      domains: [],
      access: "anyone",
      role: "viewer",
      entities: null,
      groupsClaim: "groups",
      rules: [],
    });
    const session = (await (await t.app.request("/api/session", { headers: { host: HOST } })).json()) as any;
    assert.deepEqual(session.signIn.providers, []);
    assert.equal((await t.app.request("/api/sso/1/start", { headers: { host: HOST } })).status, 409);
    t.cleanup();
  });
});
