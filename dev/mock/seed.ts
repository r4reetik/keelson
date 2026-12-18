// The mock's accounts, added and scanned: the mock dev server's world (seedFullMock), and a
// smaller one of two entities (seedTwoEntities) for tests that need to tell one entity's
// data from another's. Shared by dev/mock/server.ts and the tests, so the data the SQL
// pages show on the mock is the data the tests check. Each puts back the mocks' state that
// scans read, their clock included, before it scans, so two apps seeded in one process get
// the same rows.

import type { Repo } from "../../src/store/repo.ts";
import type { TokenVault } from "../../src/config.ts";
import type { Scanner } from "../../src/scanner.ts";
import { installMockCloudflare, MOCK_ACCOUNT, MOCK_ACCOUNT_2, MOCK_ACCOUNT_3, MOCK_TOKEN_2 } from "./cloudflare.ts";
import { installMockVercel } from "./vercel.ts";
import { installMockAws, mockAws } from "./aws.ts";
import { mockKube } from "./kubernetes.ts";
import { mockIdentity } from "./aws-identity.ts";
import { installMockAlibaba, mockAlibaba } from "./alibaba.ts";
import { installMockGithub, mockGithub } from "./github.ts";
import { installMockGitea } from "./gitea.ts";
import { installMockGcp } from "./gcp.ts";
import { installMockWorkspace } from "./googleworkspace.ts";
import { installMockGitlab } from "./gitlab.ts";
import { installMockInternet } from "./internet.ts";
import { installMockNetworks, seedNetworks } from "./networks.ts";
import { installMockRanges } from "./ranges.ts";
import { MOCK_KNOWN, seedKnownAddresses } from "./addresses.ts";
import { mockTrivy } from "./trivy.ts";
import { mockDatabases } from "./anchore.ts";
import { MOCK_INSTANT, mockClock } from "./clock.ts";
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

/** What only Other Ltd holds in seedTwoEntities' world, so a test can search a result for any of it. Fictional, like all mock data. */
export const OTHER_LTD_MARKERS = {
  entity: "Other Ltd",
  alias: "Other Ltd Alias",
  tag: "other-ltd-only-tag",
  owner: "owner@other-ltd.example",
  note: "other-ltd-note",
} as const;

/**
 * Answers every platform the mock seeds (and Sonar's sources, and the mock networks the full world sends AWS, Gitea and
 * GitHub through) until the returned function is called. The mock server installs them for good; a test installs them
 * around its seeding. Installed in the server's order: Sonar's after Cloudflare's, so its public DNS answers come first.
 * Only the mocks: Sonar still waits between requests as it does with the real services, which on the mock server is
 * most of a seeding's time. Tests turn that off around their seeding (unpaced() in test/helpers/mock-repo.ts).
 */
export function installMocks(): () => void {
  const restores = [
    installMockCloudflare(),
    installMockVercel(),
    installMockAws(),
    installMockAlibaba(),
    installMockGcp(),
    installMockWorkspace(),
    installMockGithub(),
    installMockGitea(),
    installMockGitlab(),
    // After Cloudflare's, so Sonar's public DNS answers come first.
    installMockInternet(),
    // After GitHub's and AWS's, so the vendors' address lists (GitHub's meta, AWS's ip-ranges) answer first.
    installMockRanges(),
    installMockNetworks(),
  ];
  let restored = false;
  return () => {
    if (restored) return;
    restored = true;
    // Each mock puts back what was there when it was installed, so the last one installed goes first.
    for (const restore of restores.reverse()) restore();
  };
}

/**
 * Puts the mocks' state that scans read back to the world being seeded: nothing released yet, every flag a test may
 * have set at its default, the lists the mocks keep of what they were asked emptied, and no pull held. `privateCluster`
 * is the full world's: the AWS account's second EKS cluster has a private endpoint, so Data coverage shows what a
 * cluster Keelson can't reach looks like.
 *
 * The mocks' clock is fixed at the process's one instant, and stays there: a date the mocks serve is then the same
 * whole number of days before every scan, whenever its answer comes, so the day counts and dates in findings are the
 * same in every seeding of the process and in the scans a test runs after it (./clock.ts).
 */
function resetMocks(o: { privateCluster: boolean }): void {
  mockClock.at = MOCK_INSTANT;
  Object.assign(mockAws, { released: false, cloudflareOnly: false, natGone: false, oldBuildPulled: false, registry: null });
  Object.assign(mockAlibaba, { released: false, registry: null });
  mockGithub.registry = null;
  Object.assign(mockKube, { privateCluster: o.privateCluster, workloads: true, letIn: () => true });
  mockKube.requests.length = 0;
  mockKube.forbid.clear();
  mockIdentity.lenient.clear();
  mockIdentity.assumed.length = 0;
  mockTrivy.beforeImage = null;
  mockDatabases.reset();
}

/**
 * The mock dev server's world: Mock Group with every platform, Other Ltd (a Cloudflare account, kept out of All
 * accounts) and Side Projects (a personal Vercel account), the mock networks and known addresses, all scanned twice,
 * plus a past for Mock Co's triage. The mocks must be installed (installMocks). Adds no users.
 *
 * The past is written straight to the tables (seedTriageHistory), which tells the SQL data layer nothing, and the
 * writer never reads a scan again once it has projected it. So a data plane must not project while this runs, or its
 * SQL data keeps Mock Co's first scan dated today (and with it the trend), its findings first seen today, and,
 * depending on timing, a finding the past removes. A test waits for the plane's first build (idle()), holds its changes
 * (test.pause(true)) while this runs, then releases them and waits for idle() again. The mock server, which has no test
 * hooks, asks the plane for a rebuild() once it has caught up with this.
 */
export async function seedFullMock(repo: Repo, vault: TokenVault, scanner: Scanner): Promise<void> {
  resetMocks({ privateCluster: true });
  repo.settings.save({ ...repo.settings.get(), probes: { takeover: false } });
  seedAccount(repo, vault, { entity: "Mock Group" });
  seedAccount(repo, vault, { id: MOCK_ACCOUNT_3, name: "Mock Co Staging", entity: "Mock Group" });
  const other = seedAccount(repo, vault, { id: MOCK_ACCOUNT_2, token: MOCK_TOKEN_2, name: "Other Ltd", entity: "Other Ltd" });
  repo.entities.update(other.entityId, { ...repo.entities.get(other.entityId)!, orgDomains: ["other.example"], includeInAll: false });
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
}

/**
 * Two entities, for tests that check one entity never sees another's data. Mock Group (Cloudflare, Vercel, AWS, GitHub
 * and Sonar) is made first, so its entity ID, account IDs and fingerprints are the same whether or not Other Ltd (a
 * second Cloudflare account and a Gitea instance) follows. Other Ltd carries OTHER_LTD_MARKERS: the alias on its
 * Cloudflare account, a known address only it has, and triage on one of its findings. Everything is scanned twice, so
 * the second scan's checks that span platforms read every account's lists. The mocks must be installed (installMocks).
 */
export async function seedTwoEntities(repo: Repo, vault: TokenVault, scanner: Scanner, o: { withOther: boolean }): Promise<void> {
  resetMocks({ privateCluster: false });
  repo.settings.save({ ...repo.settings.get(), probes: { takeover: false } });
  seedAccount(repo, vault, { entity: "Mock Group" });
  seedVercel(repo, vault, { entity: "Mock Group" });
  seedAws(repo, vault, { entity: "Mock Group" });
  seedGithub(repo, vault, { entity: "Mock Group" });
  seedInternet(repo, vault, { entity: "Mock Group" });
  if (o.withOther) {
    const other = seedAccount(repo, vault, { id: MOCK_ACCOUNT_2, token: MOCK_TOKEN_2, name: "Other Ltd", entity: OTHER_LTD_MARKERS.entity });
    repo.entities.update(other.entityId, { ...repo.entities.get(other.entityId)!, orgDomains: ["other.example"] });
    repo.accounts.update(MOCK_ACCOUNT_2, { alias: OTHER_LTD_MARKERS.alias });
    seedGitea(repo, vault, { entity: other.entityId });
    // Mock Group's database security group admits this range, where it must read as Unknown, never as Other Ltd's tag.
    repo.addresses.put({ cidr: MOCK_KNOWN.otherOffice, entityId: other.entityId, tags: [OTHER_LTD_MARKERS.tag], note: null }, "admin");
  }
  await scanner.start("setup").done;
  await scanner.start("manual").done;
  if (!o.withOther) return;
  const latest = repo.scans.latest(MOCK_ACCOUNT_2);
  // The first by fingerprint, so the same finding is triaged in every run.
  const [fingerprint] = latest
    ? repo.findings
        .forScan(latest.id, repo.settings.get().slaDays)
        .map((f) => f.fingerprint)
        .sort()
    : [];
  if (!fingerprint) throw new Error("The mock's Other Ltd account has no finding to triage: its scan failed or found nothing.");
  repo.findings.setTriage([fingerprint], { owner: OTHER_LTD_MARKERS.owner, note: OTHER_LTD_MARKERS.note }, "admin");
}
