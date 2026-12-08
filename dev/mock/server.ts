// Keelson against mocked provider APIs (Cloudflare, Vercel, AWS, Alibaba Cloud, Google Cloud, Google Workspace, GitHub, a GitLab instance and a Gitea instance) and Sonar's sources (crt.sh, Shodan), in memory:
// three Cloudflare accounts, a Vercel team, an AWS account, an Alibaba Cloud account and a GitHub organization in two entities,
// plus a Vercel-only entity with a personal account. Everything is scanned twice,
// so trends, "new since last scan" and the checks that span providers have data.
// One mock user per role signs in with MOCK_PASSWORD, plus "client", a manager
// limited to Other Ltd; with --signup there are none, so Keelson starts at creating the admin.
// The sign-in page also offers a mock single sign-on provider whose groups decide
// each person's role (dev/mock/oidc.ts), with its own sign-in page on this machine.
// Run with `npm run dev -- --mock` (or `node dev/mock/server.ts`).

import "../../src/warnings.ts";
import { isLoopback, start } from "../../src/main.ts";
import { env } from "../../src/env.ts";
import { installMockCloudflare, MOCK_ACCOUNT, MOCK_ACCOUNT_2, MOCK_ACCOUNT_3, MOCK_TOKEN_2 } from "./cloudflare.ts";
import { installMockVercel } from "./vercel.ts";
import { installMockAws, mockAws } from "./aws.ts";
import { mockKube } from "./kubernetes.ts";
import { mockMachine } from "./aws-identity.ts";
import { machineEnv } from "../../src/providers/aws/credentials.ts";
import { installMockAlibaba, mockAlibaba } from "./alibaba.ts";
import { installMockGithub } from "./github.ts";
import { installMockGitea } from "./gitea.ts";
import { installMockGcp } from "./gcp.ts";
import { installMockWorkspace } from "./googleworkspace.ts";
import { installMockGitlab } from "./gitlab.ts";
import { installMockInternet } from "./internet.ts";
import { installMockNetworks, seedNetworks } from "./networks.ts";
import { installMockRanges } from "./ranges.ts";
import { installMockIdp, MOCK_CLIENT_ID, MOCK_CLIENT_SECRET, MOCK_ISSUER, serveMockIdp } from "./oidc.ts";
import { seedKnownAddresses } from "./addresses.ts";
import { MOCK_DIGEST, mockTrivy } from "./trivy.ts";
import { mockDatabases, mockPublishNewer } from "./anchore.ts";
import { trivyLimits } from "../../src/core/trivy.ts";
import {
  seedAccount,
  seedAlibaba,
  seedAws,
  seedGcp,
  seedGitea,
  seedGithub,
  seedGitlab,
  seedInternet,
  seedTriageHistory,
  seedVercel,
  seedWorkspace,
} from "./accounts.ts";
import { providerList } from "../../src/shared/providers.ts";
import { ROLES, ROLE_INFO } from "../../src/shared/roles.ts";
import { hashPasswordSync } from "../../src/server/passwords.ts";

/** Every mock user's password. Mock users exist only in this in-memory server. */
export const MOCK_PASSWORD = "mock-password";

installMockCloudflare();
installMockVercel();
installMockAws();
// The account's second EKS cluster has a private endpoint, so Data coverage shows what a cluster Keelson can't reach looks like.
mockKube.privateCluster = true;
// The mock Keelson runs as an ECS task, so "This machine's role" signs in as its task role and can assume the mock
// accounts' KeelsonAudit role (dev/mock/aws-identity.ts).
mockMachine.kind = "ecs";
machineEnv.vars = () => ({ AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: "/v2/credentials/mock" });
installMockAlibaba();
installMockGcp();
installMockWorkspace();
installMockGithub();
installMockGitea();
installMockGitlab();
// After Cloudflare's, so Sonar's public DNS answers come first.
installMockInternet();
// After GitHub's and AWS's, so the vendors' address lists (GitHub's meta, AWS's ip-ranges) answer first.
installMockRanges();
installMockNetworks();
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
const signup = process.argv.includes("--signup");
if (!signup) {
  const passwordHash = hashPasswordSync(MOCK_PASSWORD);
  for (const role of ROLES)
    repo.users.create({ username: role, name: `Mock ${ROLE_INFO[role].label}`, role, passwordHash, mustChangePassword: false, createdBy: null });
}
repo.settings.save({ ...repo.settings.get(), probes: { takeover: false } });
seedAccount(repo, vault, { entity: "Mock Group" });
seedAccount(repo, vault, { id: MOCK_ACCOUNT_3, name: "Mock Co Staging", entity: "Mock Group" });
const other = seedAccount(repo, vault, { id: MOCK_ACCOUNT_2, token: MOCK_TOKEN_2, name: "Other Ltd", entity: "Other Ltd" });
repo.entities.update(other.entityId, { ...repo.entities.get(other.entityId)!, orgDomains: ["other.example"], includeInAll: false });
// A client's manager, who sees only their own company.
if (!signup)
  repo.users.create({
    username: "client",
    name: "Mock Client",
    role: "manager",
    passwordHash: hashPasswordSync(MOCK_PASSWORD),
    mustChangePassword: false,
    createdBy: null,
    entities: [other.entityId],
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
      { group: "other-ltd", role: "manager", entities: [other.entityId] },
    ],
  });
}
seedVercel(repo, vault, { entity: "Mock Group", personal: { entity: "Side Projects" } });
seedAws(repo, vault, { entity: "Mock Group" });
seedAlibaba(repo, vault, { entity: "Mock Group" });
seedGcp(repo, vault, { entity: "Mock Group" });
seedWorkspace(repo, vault, { entity: "Mock Group" });
seedGithub(repo, vault, { entity: "Mock Group" });
seedGitea(repo, vault, { entity: "Mock Group" });
seedGitlab(repo, vault, { entity: "Mock Group" });
seedInternet(repo, vault, { entity: "Mock Group" });
// Three networks: AWS and the self-hosted Gitea are scanned through the office's, GitHub through another.
seedNetworks(repo, vault);
// Ranges the mock clouds' rules let in, named for every entity and for one.
seedKnownAddresses(repo);
await scanner.start("setup").done;
// Between the scans the AWS account gives up an Elastic IP and the Alibaba Cloud account an EIP, so the second one finds the DNS records still pointing at them.
mockAws.released = true;
mockAlibaba.released = true;
await scanner.start("manual").done;
// Once more for Cloudflare, which was scanned before AWS noticed the address was gone.
await scanner.start("manual", [MOCK_ACCOUNT]).done;
seedTriageHistory(repo, MOCK_ACCOUNT);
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
