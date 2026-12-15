// The image and workload columns the SQL data gained for what the Images page and the Map read since: how likely each
// vulnerability is to be exploited, what an image's build attestation says built it, which database its vulnerabilities
// are from, the target groups a workload registers in, and the resource row that lists a workload. Run in process on the
// full mock's scanned accounts, through the projectors as the writer runs them.

import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { upgradeScan } from "../src/core/images.ts";
import { iso } from "../src/data/project/code.ts";
import { imageKeyOf, imageStatuses, imageUnitRows, projectors as imageProjectors, workloadKeyOf } from "../src/data/project/images.ts";
import { projectors as inventory } from "../src/data/project/inventory.ts";
import { resourceKeys } from "../src/data/project/keys.ts";
import { projectors as network } from "../src/data/project/network.ts";
import type { AccountInput, AccountProjector, Row, TableOutput } from "../src/data/project/types.ts";
import type { ScanSnapshot } from "../src/shared/api.ts";
import { TABLE_BY_NAME } from "../src/shared/data/catalog.ts";
import { EXPLOIT_SOURCE_IDS, likelyExploited, type MaybeExploitation } from "../src/shared/exploitation.ts";
import { workloadRowFinder } from "../src/shared/finder.ts";
import type { ImageScan, ImageVuln, WorkloadLink } from "../src/shared/images.ts";
import type { ProviderId } from "../src/shared/providers.ts";
import type { Account, Repo } from "../src/store/repo.ts";
import type { DoneScan } from "../src/store/scans.ts";
import { MOCK_AWS_PROVENANCE } from "../dev/mock/aws.ts";
import { MOCK_GHCR_PROVENANCE } from "../dev/mock/github.ts";
import { scannedMock } from "./helpers/mock-repo.ts";

const NOW = Date.parse("2026-12-06T12:00:00.000Z");
const PROJECTORS: readonly AccountProjector[] = [...(imageProjectors.account ?? []), ...(inventory.account ?? []), ...(network.account ?? [])];

let mock: Awaited<ReturnType<typeof scannedMock>>;
let repo: Repo;

before(async () => {
  mock = await scannedMock({ entities: "full" });
  repo = mock.repo;
});
after(() => mock?.cleanup());

const accountOn = (provider: ProviderId): Account => repo.accounts.list().find((a) => a.provider === provider)!;
const sorted = (list: Iterable<string>): string[] => [...list].sort();

/** What the writer gives an account projector, with the account's latest done scan unless `scan` says otherwise. */
function inputFor(account: Account, scan: DoneScan | null = repo.scans.latest(account.id)): AccountInput {
  const settings = repo.settings.get();
  return {
    repo,
    account,
    entity: repo.entities.list().find((e) => e.id === account.entityId)!,
    entityAccounts: repo.accounts.list().filter((a) => a.entityId === account.entityId),
    scan,
    findings: scan ? repo.findings.forScan(scan.id, settings.slaDays) : [],
    previous: null,
    previousUse: new Map(),
    book: repo.addresses.book(account.entityId),
    settings,
    today: "2026-12-06",
    now: NOW,
  };
}

/** Every account table's output for one account, by table. */
function project(account: Account, scan?: DoneScan): Map<string, TableOutput & { rows: Row[] }> {
  const out = new Map<string, TableOutput & { rows: Row[] }>();
  for (const p of PROJECTORS) for (const o of p.project(inputFor(account, scan))) out.set(o.table, { ...o, rows: [...o.rows] });
  return out;
}

/** A copy of an account's latest scan, changed by `edit`. The original is shared by every reader, so only the copy changes. */
function changed(accountId: string, edit: (snap: Partial<ScanSnapshot>) => void): DoneScan {
  const scan = repo.scans.latest(accountId)!;
  const copy: DoneScan = { ...scan, snap: structuredClone(scan.snap) };
  edit(copy.snap);
  return copy;
}

/** One image's stored result, as the image unit reads it. */
const storedScan = (accountId: string, key: string): ImageScan | null => upgradeScan(repo.cache.get<ImageScan>(accountId, key));

/** A vulnerability of a made-up image, with nothing but what the merge reads. */
const vuln = (o: Partial<ImageVuln>): ImageVuln => ({
  id: "CVE-2026-0001",
  pkg: "openssl",
  version: "3.0.0",
  type: "debian",
  layer: "os",
  path: null,
  fixedIn: null,
  status: "affected",
  severity: "high",
  cvss: null,
  kev: false,
  title: "A fictional vulnerability",
  url: null,
  ...o,
});
const scanOf = (vulns: ImageVuln[]): ImageScan =>
  ({ format: 0, packages: [], vulns, secrets: [], runtimes: [], baseLayers: null, os: null }) as unknown as ImageScan;

describe("image vulnerabilities say how likely each is to be exploited", () => {
  test("the columns are the stored result's, its copies merged: the highest score and percentile, every collection", () => {
    let scored = 0;
    let exploited = 0;
    let likely = 0;
    for (const account of repo.accounts.list()) {
      for (const e of repo.scans.latest(account.id)?.snap.images?.images ?? []) {
        if (!e.summary) continue;
        const stored = storedScan(account.id, e.key);
        assert.ok(stored, `${e.key} has a stored result`);
        const expected = new Map<string, MaybeExploitation>();
        for (const v of stored.vulns) {
          const k = JSON.stringify([v.id, v.type, v.pkg, v.version]);
          const prev = expected.get(k);
          const max = (a: number | null | undefined, b: number | null | undefined) => (a == null ? (b ?? null) : b == null ? a : Math.max(a, b));
          expected.set(k, {
            epss: max(prev?.epss, v.epss),
            percentile: max(prev?.percentile, v.percentile),
            exploits: [...new Set([...(prev?.exploits ?? []), ...(v.exploits ?? [])])],
          });
        }
        const rows = imageUnitRows(imageKeyOf(e.key), stored).image_vulnerabilities;
        assert.equal(rows.length, expected.size);
        for (const r of rows) {
          const x = expected.get(JSON.stringify([r.vuln_id, r.package_type, r.package_name, r.package_version]))!;
          const exploits = EXPLOIT_SOURCE_IDS.filter((s) => x.exploits?.includes(s));
          assert.deepEqual(
            { epss: r.epss, epss_percentile: r.epss_percentile, public_exploits: r.public_exploits, likely_exploited: r.likely_exploited },
            { epss: x.epss, epss_percentile: x.percentile, public_exploits: exploits.length ? exploits : null, likely_exploited: likelyExploited(x) },
            `${e.key} ${r.vuln_id}`,
          );
          if (r.epss !== null) scored++;
          if (r.public_exploits !== null) exploited++;
          if (r.likely_exploited) likely++;
        }
      }
    }
    assert.ok(scored > 0 && exploited > 0 && likely > 0, "the mock's vulnerabilities carry scores and public exploits");
  });

  test("copies of one vulnerability in one package are one row with the most known of each", () => {
    const rows = imageUnitRows(
      "0123456789abcdef",
      scanOf([
        vuln({ epss: 0.05, percentile: 0.9 }),
        vuln({ epss: 0.2, percentile: 0.8, exploits: ["nuclei"] }),
        vuln({ exploits: ["metasploit"] }),
        vuln({ id: "CVE-2026-0002" }),
        vuln({ id: "CVE-2026-0003", epss: 0.1 }),
      ]),
    ).image_vulnerabilities;
    const of = (id: string) => rows.find((r) => r.vuln_id === id)!;
    assert.equal(rows.length, 3);
    assert.deepEqual(
      [of("CVE-2026-0001").epss, of("CVE-2026-0001").epss_percentile, of("CVE-2026-0001").public_exploits, of("CVE-2026-0001").likely_exploited],
      [0.2, 0.9, ["metasploit", "nuclei"], true],
    );
    assert.deepEqual([of("CVE-2026-0002").epss, of("CVE-2026-0002").public_exploits, of("CVE-2026-0002").likely_exploited], [null, null, false]);
    assert.equal(of("CVE-2026-0003").likely_exploited, true, "EPSS of 10% is likely, as the Images page's filter has it");
  });

  test("the descriptions credit FIRST for EPSS", () => {
    for (const t of ["image_vulnerabilities", "dependency_vulnerabilities"])
      assert.match(TABLE_BY_NAME.get(t)!.description, /EPSS scores are FIRST's \(first\.org\/epss\)\./, t);
  });
});

describe("images say what their build attestation says built them", () => {
  const ATTESTED: Partial<Record<ProviderId, typeof MOCK_AWS_PROVENANCE>> = { aws: MOCK_AWS_PROVENANCE, github: MOCK_GHCR_PROVENANCE };

  test("the source, the commit and the images the build pulled are the mock's attestations, and nothing for other images", () => {
    for (const [provider, build] of Object.entries(ATTESTED) as [ProviderId, typeof MOCK_AWS_PROVENANCE][]) {
      const account = accountOn(provider);
      const out = project(account);
      const images = out.get("images")!.rows;
      const attested = images.filter((r) => r.attested_revision !== null || r.attested_source_url !== null);
      assert.equal(attested.length, 1, `${provider}: one image carries an attestation`);
      const [image] = attested;
      assert.equal(image.attested_source_url, `https://github.com/${build.repo}`);
      assert.equal(image.attested_revision, build.revision);
      const inputs = out.get("image_build_inputs")!.rows;
      assert.deepEqual(
        sorted(inputs.map((r) => `${r.image_key}|${r.input_image}|${r.input_digest}`)),
        sorted(build.images.map((i) => `${image.image_key}|docker.io/library/${i.purl.replace("@", ":")}|${i.digest}`)),
        `${provider}: every image the build pulled, and no other image's`,
      );
      // Every other image has neither, and its entry in the snapshot has no attestation either.
      const entries = new Map((repo.scans.latest(account.id)!.snap.images?.images ?? []).map((e) => [imageKeyOf(e.key), e]));
      for (const r of images)
        if (r !== image) {
          assert.equal(entries.get(String(r.image_key))?.provenance, undefined);
          assert.deepEqual([r.attested_source_url, r.attested_revision], [null, null]);
        }
    }
  });

  test("an image's commit is the attestation's first, then its label's, as the image's page takes it", () => {
    const account = accountOn("aws");
    const entries = new Map((repo.scans.latest(account.id)!.snap.images?.images ?? []).map((e) => [imageKeyOf(e.key), e]));
    for (const r of project(account).get("images")!.rows) {
      const e = entries.get(String(r.image_key))!;
      assert.equal(r.attested_revision ?? r.revision, e.provenance?.revision ?? e.summary?.revision ?? null);
    }
  });

  test("registries where Keelson reads no attestation give no build inputs, and the catalog says only ECR and ghcr.io fill them", () => {
    assert.deepEqual(TABLE_BY_NAME.get("image_build_inputs")!.filledBy, ["aws", "github"]);
    for (const provider of ["alibaba", "gcp", "gitlab"] as const) {
      const out = project(accountOn(provider)).get("image_build_inputs");
      assert.ok(out, `${provider} has the table`);
      assert.deepEqual(out.rows, [], provider);
      assert.ok(project(accountOn(provider)).get("images")!.rows.length > 0, `${provider} has images`);
    }
  });

  test("images.digest is indexed, so input_digest joins quickly", () => {
    assert.ok(TABLE_BY_NAME.get("images")!.indexes.some((i) => i.length === 1 && i[0] === "digest"));
    assert.ok(TABLE_BY_NAME.get("image_build_inputs")!.indexes.some((i) => i[0] === "input_digest"));
  });
});

describe("images say which database their vulnerabilities are from", () => {
  test("vulns_as_of is when the database the stored result was matched against was updated", () => {
    let dated = 0;
    for (const account of repo.accounts.list()) {
      const out = project(account).get("images");
      if (!out) continue;
      const entries = new Map((repo.scans.latest(account.id)!.snap.images?.images ?? []).map((e) => [imageKeyOf(e.key), e]));
      for (const r of out.rows) {
        const e = entries.get(String(r.image_key))!;
        if (!e.summary) {
          assert.equal(r.vulns_as_of, null, "not scanned");
          continue;
        }
        assert.equal(r.vulns_as_of, iso(storedScan(account.id, e.key)?.dbUpdated ?? null), e.key);
        if (r.vulns_as_of) dated++;
      }
    }
    assert.ok(dated > 0);
  });

  test("a scan before Keelson kept it gives NULL", () => {
    const account = accountOn("alibaba");
    const scan = changed(account.id, (snap) => {
      for (const e of snap.images?.images ?? []) if (e.summary) delete e.summary.dbUpdated;
    });
    for (const r of project(account, scan).get("images")!.rows) assert.equal(r.vulns_as_of, null);
  });

  test("old builds an older database answered for leave images and image_vulnerabilities partial, and the other tables as they were", () => {
    const behind = "3 older builds' vulnerabilities are an older database's until the background checks them";
    const alibaba = accountOn("alibaba");
    const before = imageStatuses(repo.scans.latest(alibaba.id)!);
    assert.equal(before.get("images"), null, "the mock's scan read every image");
    const statuses = imageStatuses(
      changed(alibaba.id, (snap) => {
        snap.images!.behind = 3;
      }),
    );
    for (const t of ["images", "image_vulnerabilities"]) assert.deepEqual(statuses.get(t), { state: "partial", reason: behind }, t);
    for (const t of ["image_tags", "image_components", "image_secrets", "image_runtimes", "image_builders", "image_build_inputs"])
      assert.equal(statuses.get(t), before.get(t), t);

    // With images not read too, both are said.
    const aws = accountOn("aws");
    const was = imageStatuses(repo.scans.latest(aws.id)!).get("images");
    assert.equal(was?.state, "partial");
    const both = imageStatuses(changed(aws.id, (snap) => void (snap.images!.behind = 3))).get("image_vulnerabilities");
    assert.deepEqual(both, { state: "partial", reason: `${was?.reason}; ${behind}` });
  });
});

describe("workloads name their target groups and the resource row that lists them", () => {
  test("target groups are the ECS service's, and each joins a load balancer's targets in the same account", () => {
    const aws = accountOn("aws");
    const out = project(aws);
    const links = repo.scans.latest(aws.id)!.snap.links?.awsWorkloads ?? [];
    const expected = links.flatMap((w) => (w.targetGroups ?? []).map((g) => `${workloadKeyOf(w)}|${g}`));
    assert.ok(expected.length > 0, "the mock's ECS service registers in a target group");
    const rows = out.get("workload_target_groups")!;
    assert.equal(rows.status, undefined, "read");
    assert.deepEqual(sorted(rows.rows.map((r) => `${r.workload_key}|${r.target_group}`)), sorted(expected));
    const targets = new Set(out.get("lb_targets")!.rows.map((r) => String(r.target_group)));
    for (const r of rows.rows) assert.ok(targets.has(String(r.target_group)), `${r.target_group} is a load balancer's target group`);
  });

  test("a scan from before target groups were kept says so; other platforms give no rows", () => {
    const aws = accountOn("aws");
    const scan = changed(aws.id, (snap) => {
      for (const w of snap.links?.awsWorkloads ?? []) delete w.targetGroups;
    });
    const out = project(aws, scan).get("workload_target_groups")!;
    assert.deepEqual(out.rows, []);
    assert.deepEqual(out.status, { state: "partial", reason: "Scanned before target groups were kept" });
    assert.deepEqual(TABLE_BY_NAME.get("workload_target_groups")!.filledBy, ["aws"]);
    for (const provider of ["alibaba", "gcp"] as const) assert.deepEqual(project(accountOn(provider)).get("workload_target_groups")!.rows, [], provider);
  });

  test("the documented join follows a group through the workload's own load balancers, never to another region's group of its name", () => {
    const aws = accountOn("aws");
    let copied = "";
    const scan = changed(aws.id, (snap) => {
      const links = snap.links!;
      const groups = new Set((links.awsWorkloads ?? []).flatMap((w) => w.targetGroups ?? []));
      const lb = (links.awsLoadBalancers ?? []).find((b) =>
        b.listeners.some((l) => (l.routes ?? []).some((r) => (r.targets ?? []).some((t) => t.group && groups.has(t.group)))),
      );
      assert.ok(lb, "the mock has a load balancer that forwards to a workload's group");
      // The same load balancer and group names in another region: a different load balancer, nothing the workload names.
      const other = { ...structuredClone(lb), region: "eu-central-1", dnsName: lb.dnsName.replace(lb.region, "eu-central-1") };
      assert.notEqual(other.dnsName, lb.dnsName);
      copied = `${other.region}|${other.name}`;
      links.awsLoadBalancers = [...(links.awsLoadBalancers ?? []), other];
    });
    const out = project(aws, scan);
    const key = (...parts: unknown[]) => parts.map(String).join("|");
    const lbs = out.get("load_balancers")!.rows;
    assert.ok(
      lbs.some((b) => b.lb_key === copied),
      "the copy is a load balancer of its own",
    );
    const targets = out.get("lb_targets")!.rows;
    const groups = out.get("workload_target_groups")!.rows;
    assert.ok(groups.length > 0);
    // By the name alone, as the join the catalog declares reads: the copy's targets come along.
    const byName = new Set(groups.flatMap((g) => targets.filter((t) => t.target_group === g.target_group).map((t) => String(t.lb_key))));
    assert.ok(byName.has(copied), "the name alone reaches the other region's group");
    // As the description says: workload_load_balancers on workload_key, load_balancers on dns_name, lb_targets on lb_key and target_group.
    const fronts = out.get("workload_load_balancers")!.rows;
    const lbKeyOf = new Map(lbs.map((b) => [String(b.dns_name), String(b.lb_key)]));
    const documented = new Set(
      groups.flatMap((g) =>
        fronts
          .filter((f) => f.workload_key === g.workload_key)
          .flatMap((f) => targets.filter((t) => t.lb_key === lbKeyOf.get(String(f.dns_name)) && t.target_group === g.target_group))
          .map((t) => key(t.lb_key)),
      ),
    );
    assert.ok(documented.size > 0, "the documented join reaches the workload's own load balancer");
    assert.ok(!documented.has(copied), "and never the other region's");
    const description = TABLE_BY_NAME.get("workload_target_groups")!.description;
    for (const words of ["workload_load_balancers", "dns_name", "lb_key", "unique only in its region"]) assert.ok(description.includes(words), words);
  });

  test("resource_key follows the Resource finder's rule, and names the row the resources table writes", () => {
    let listed = 0;
    let own = 0;
    for (const provider of ["aws", "alibaba", "gcp"] as const) {
      const account = accountOn(provider);
      const snap = repo.scans.latest(account.id)!.snap;
      const out = project(account);
      const resources = new Map(out.get("resources")!.rows.map((r) => [String(r.resource_key), r]));
      const rows = snap.resources?.rows ?? [];
      const keys = resourceKeys(rows);
      const rowOf = workloadRowFinder(rows);
      const links: WorkloadLink[] = (snap.links?.[`${provider}Workloads` as "awsWorkloads"] ?? []) as WorkloadLink[];
      const byKey = new Map(out.get("workloads")!.rows.map((r) => [String(r.workload_key), r]));
      for (const w of links) {
        const r = byKey.get(workloadKeyOf(w))!;
        const at = rowOf(w);
        assert.equal(r.resource_key, at >= 0 ? keys[at] : null, `${provider} ${w.name}`);
        if (r.resource_key === null) {
          own++;
          continue;
        }
        listed++;
        const resource = resources.get(String(r.resource_key));
        assert.ok(resource, `${r.resource_key} is a resources row`);
        assert.equal(resource.resource_group, "Compute");
        assert.equal(resource.location, w.region);
        const id = (w.group ? `${w.group}/${w.name}` : w.name).toLowerCase();
        assert.ok(
          [resource.resource_id, resource.name].some((v) => String(v).toLowerCase() === id),
          `${r.resource_key} is ${id}`,
        );
      }
    }
    assert.ok(listed > 0 && own > 0, "the mock has workloads a row lists (ECS, Cloud Run) and workloads none does (EKS, ECI)");
  });

  test("a scan that kept no resource rows leaves resource_key NULL and workloads partial, since NULL then means nothing", () => {
    const aws = accountOn("aws");
    assert.equal(project(aws).get("workloads")!.status, undefined, "read when the scan kept rows");
    const scan = changed(aws.id, (snap) => {
      delete snap.resources;
    });
    const out = project(aws, scan).get("workloads")!;
    assert.ok(out.rows.length > 0, "the workloads are still listed");
    for (const r of out.rows) assert.equal(r.resource_key, null, String(r.name));
    assert.deepEqual(out.status, { state: "partial", reason: "Scanned before Keelson kept resource rows" });
  });

  test("the rule compares in lowercase, takes the first row of several, and needs the group when the workload has one", () => {
    const rowOf = workloadRowFinder([
      { group: "Storage", region: "eu-west-1", id: "main/web", name: "main/web" },
      { group: "Compute", region: "eu-west-1", id: "x-1", name: "Main/Web" },
      { group: "Compute", region: "eu-west-1", id: "Main/Web", name: "web" },
      { group: "Compute", region: "us-east-1", id: "solo", name: "solo" },
    ]);
    assert.equal(rowOf({ region: "eu-west-1", group: "main", name: "web" }), 1);
    assert.equal(rowOf({ region: "EU-WEST-1", group: null, name: "WEB" }), 2);
    assert.equal(rowOf({ region: "eu-west-1", group: "other", name: "web" }), -1);
    assert.equal(rowOf({ region: "eu-west-1", group: null, name: "solo" }), -1, "only in its own location");
    assert.equal(rowOf({ region: "us-east-1", group: null, name: "solo" }), 3);
  });
});
