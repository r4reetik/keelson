// Keelson against mocked provider APIs (Cloudflare, Vercel, AWS, Alibaba Cloud, Google Cloud, Google Workspace, GitHub, a GitLab instance and a Gitea instance) and Sonar's sources (crt.sh, Shodan):
// Mock Group holds a mock account on every platform (two Cloudflare accounts among them) and Sonar; Other Ltd holds a
// Cloudflare account and is kept out of All accounts; Side Projects holds a personal Vercel account. Everything is
// scanned twice, so trends, "new since last scan" and the checks that span providers have data.
// The accounts and their scans come from seedFullMock in dev/mock/seed.ts, which the tests share. With the
// SQL data layer on (the default), the SQL data and the control store its writer reads are kept in a temporary folder
// that goes when the process exits; nothing else is written to disk.
// One mock user per role signs in with MOCK_PASSWORD, plus "client", a manager
// limited to Other Ltd; with --signup there are none, so Keelson starts at creating the admin.
// The sign-in page also offers a mock single sign-on provider whose groups decide
// each person's role (dev/mock/oidc.ts), with its own sign-in page on this machine.
// Run with `npm run dev -- --mock` (or `node dev/mock/server.ts`).

import "../../src/warnings.ts";
import { rmSync } from "node:fs";
import { isLoopback, start } from "../../src/main.ts";
import { env } from "../../src/env.ts";
import { mockAws } from "./aws.ts";
import { mockMachine } from "./aws-identity.ts";
import { machineEnv } from "../../src/providers/aws/credentials.ts";
import { installMockIdp, MOCK_CLIENT_ID, MOCK_CLIENT_SECRET, MOCK_ISSUER, serveMockIdp } from "./oidc.ts";
import { MOCK_DIGEST, mockTrivy } from "./trivy.ts";
import { mockDatabases, mockPublishNewer } from "./anchore.ts";
import { trivyLimits } from "../../src/core/trivy.ts";
import { installMocks, seedFullMock } from "./seed.ts";
import { providerList } from "../../src/shared/providers.ts";
import { ROLES, ROLE_INFO } from "../../src/shared/roles.ts";
import { hashPasswordSync } from "../../src/server/passwords.ts";

/** Every mock user's password. Mock users exist only in this in-memory server. */
export const MOCK_PASSWORD = "mock-password";

// Every platform the mock seeds, Sonar's sources and the mock networks (dev/mock/seed.ts).
installMocks();
// The mock Keelson runs as an ECS task, so "This machine's role" signs in as its task role and can assume the mock
// accounts' KeelsonAudit role (dev/mock/aws-identity.ts).
mockMachine.kind = "ecs";
machineEnv.vars = () => ({ AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: "/v2/credentials/mock" });
installMockIdp();
const port = Number(process.env.KEELSON_PORT || 4317);
// This machine only, unless `npm run dev -- --host` shares it with the network.
const host = env("HOST") || "127.0.0.1";
const running = await start({
  host,
  port,
  dataDir: null,
  insecureNoAuth: false,
  trustProxy: false,
  allowedHosts: [],
  schedule: false,
  updateCheck: false,
});
const { repo, vault, scanner } = running;
// The vendors' address lists at once, rather than after the usual pause, so the mock labels with them from the start.
await running.ranges?.refresh();
// Ctrl+C, or --watch restarting it: Keelson stops (the SQL data layer's processes with it) before the process exits,
// and the temporary folder that holds the mock's files goes on exit, however it comes.
let stopping = false;
for (const sig of ["SIGINT", "SIGTERM"] as const) {
  process.on(sig, () => {
    if (stopping) process.exit(1);
    stopping = true;
    void running.close().then(() => process.exit(0));
    setTimeout(() => process.exit(0), 10_000).unref();
  });
}
process.on("exit", () => {
  if (running.tempDir) rmSync(running.tempDir, { recursive: true, force: true });
});
const signup = process.argv.includes("--signup");
if (!signup) {
  const passwordHash = hashPasswordSync(MOCK_PASSWORD);
  for (const role of ROLES)
    repo.users.create({ username: role, name: `Mock ${ROLE_INFO[role].label}`, role, passwordHash, mustChangePassword: false, createdBy: null });
}
// The accounts of every platform in three entities, scanned (dev/mock/seed.ts).
await seedFullMock(repo, vault, scanner);
// Mock Co's past is written straight to the tables, which tells the SQL data layer nothing, and its writer may have
// projected those scans already. Once it has caught up, it builds its data again from the seeded store, so SQL and
// Dashboards show the same past as the pages; asked sooner, a build still under way would ignore the request.
void running.data
  ?.idle(5 * 60_000)
  .catch(() => {})
  .then(() => running.data?.rebuild());
const other = repo.entities.list().find((e) => e.name === "Other Ltd")!;
// A client's manager, who sees only their own company.
if (!signup)
  repo.users.create({
    username: "client",
    name: "Mock Client",
    role: "manager",
    passwordHash: hashPasswordSync(MOCK_PASSWORD),
    mustChangePassword: false,
    createdBy: null,
    entities: [other.id],
  });
// Single sign-on: the mock provider's groups give alice admin, bob analyst, and carol Other Ltd as a manager.
const idpPort = port + 2;
if (!signup) {
  await serveMockIdp(idpPort);
  repo.sso.create({
    name: "Mock SSO",
    kind: "okta",
    issuer: MOCK_ISSUER,
    clientId: MOCK_CLIENT_ID,
    secretId: vault.put(MOCK_CLIENT_SECRET, null),
    enabled: true,
    scopes: "openid email profile groups",
    domains: ["mock.example", "other.example"],
    access: "groups",
    role: "viewer",
    entities: null,
    groupsClaim: "groups",
    rules: [
      { group: "keelson-admins", role: "admin", entities: null },
      { group: "keelson-analysts", role: "analyst", entities: null },
      { group: "other-ltd", role: "manager", entities: [other.id] },
    ],
  });
}
// From here on, the first scan of the AWS account shows the background reader: an older build turns out to have been
// pulled lately, the scan has no time for it or the untagged build before it, and reading it takes long enough to
// watch in the top bar.
mockAws.oldBuildPulled = true;
trivyLimits.totalSeconds = -1;
mockTrivy.beforeImage = (ref) => (ref.includes(MOCK_DIGEST.webOld) ? new Promise((done) => setTimeout(done, 25_000)) : undefined);
// Updating a scanner's database takes long enough to watch it say "Updating", and Anchore and Aqua have each published
// a newer one than the mock's: the first check, a minute after start (or Update now in Settings), downloads it.
mockDatabases.updateMs = 4000;
mockPublishNewer();
console.log(`\n  Keelson (mock ${providerList()} data)\n\n  Open:  ${running.url}`);
if (signup && running.auth.setupCode && !isLoopback(host)) console.log(`  Setup code, for creating the admin from another machine: ${running.auth.setupCode}`);
console.log(
  signup
    ? "  Users: none yet, so it starts at creating the admin.\n"
    : `  Users: ${ROLES.join(", ")} (one per role) and client (a manager who sees only Other Ltd), password ${MOCK_PASSWORD}\n` +
        `  Single sign-on: Mock SSO, whose sign-in page (http://127.0.0.1:${idpPort}) signs in as alice (admin), bob (analyst) or carol (Other Ltd)\n`,
);
