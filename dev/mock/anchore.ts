// Stand-ins for Anchore's Syft, Grype and Grant, so GitHub's dependency scan, and
// the matching of AWS instances' installed packages, run end to end in tests and
// `npm run dev -- --mock` without the real tools or their 3 GB vulnerability
// database. Syft here reads the few kinds of files the mock repositories hold (npm
// lock files, requirements files, go.mod and workflows) and writes a document
// shaped like Syft's; Grype answers from a fictional table of vulnerabilities;
// Grant sorts licenses by their family. The packages and advisories are fictional.

import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { anchore } from "../../src/core/anchore.ts";
import { env } from "../../src/env.ts";

interface MockOptions {
  /** Pretend none of the tools is installed. */
  missing?: ("syft" | "grype" | "grant")[];
  /** Called with the files Syft was given (paths relative to its folder), to check what Keelson fetched. */
  onSyft?: (files: string[]) => void;
  /** A tool that prints something other than its report (Grant 0.7 with -q prints only a count). */
  garbled?: ("syft" | "grype" | "grant")[];
  /** Called with the packages Grype was given. */
  onGrype?: (packages: string[]) => void;
}

/** Fictional advisories, by "name@version". */
const VULNS: Record<
  string,
  { id: string; related?: string[]; severity: string; fix: string | null; kev?: boolean; epss?: number; malicious?: boolean; summary: string }[]
> = {
  "mock-xml-parser@0.9.1": [
    {
      id: "GHSA-mock-0001-0001",
      related: ["CVE-2026-90001"],
      severity: "Critical",
      fix: "0.9.4",
      kev: true,
      epss: 0.91,
      summary: "External entities let a request read files on the server.",
    },
    {
      id: "GHSA-mock-0001-0002",
      related: ["CVE-2026-90002"],
      severity: "Medium",
      fix: "0.9.3",
      epss: 0.004,
      summary: "Deeply nested documents exhaust memory.",
    },
  ],
  "mock-router@1.4.0": [
    { id: "GHSA-mock-0002-0002", related: ["CVE-2026-90003"], severity: "High", fix: "1.4.2", epss: 0.03, summary: "Encoded slashes bypass route guards." },
    { id: "GHSA-mock-0002-0003", related: ["CVE-2026-90004"], severity: "Medium", fix: "1.4.1", epss: 0.002, summary: "Open redirect through a crafted path." },
  ],
  "mock-path-match@0.2.0": [
    {
      id: "GHSA-mock-0003-0001",
      related: ["CVE-2026-90005"],
      severity: "Medium",
      fix: "0.2.5",
      epss: 0.34,
      summary: "A crafted path takes exponential time to match.",
    },
  ],
  "mock-test-runner@2.0.0": [
    {
      id: "GHSA-mock-0004-0001",
      related: ["CVE-2026-90006"],
      severity: "High",
      fix: "2.1.0",
      epss: 0.01,
      summary: "Test reports can run scripts in the viewer.",
    },
  ],
  "mock.example/httpkit@v1.2.0": [
    {
      id: "GO-2026-9001",
      related: ["CVE-2026-90007", "GHSA-mock-0005-0001"],
      severity: "Critical",
      fix: "1.2.3",
      epss: 0.05,
      summary: "Request smuggling through duplicate headers.",
    },
    // Grype also reports the CVE on its own; Keelson merges the two.
    { id: "CVE-2026-90007", severity: "High", fix: "1.2.3", epss: 0.05, summary: "Request smuggling through duplicate headers." },
  ],
  "mock-celery@4.0.0": [
    { id: "GHSA-mock-0006-0001", related: ["CVE-2026-90008"], severity: "Medium", fix: null, epss: 0.01, summary: "Task names aren't checked." },
  ],
  "mock-colorz@1.0.0": [
    {
      id: "MAL-2026-0001",
      severity: "Critical",
      fix: null,
      malicious: true,
      summary: "Malicious code in mock-colorz: steals environment variables when installed.",
    },
  ],
  // Packages Systems Manager lists on the mock AWS account's worker-1 (Amazon Linux 2023), which Inspector doesn't scan.
  "openssh-server@8.7p1-38.amzn2023.0.4": [
    {
      id: "ALAS2023-2026-9301",
      related: ["CVE-2026-93101"],
      severity: "Critical",
      fix: "8.7p1-38.amzn2023.0.9",
      kev: true,
      epss: 0.6,
      summary: "A race in the server's signal handler runs code before anyone signs in.",
    },
  ],
  "curl@8.3.0-1.amzn2023.0.1": [
    {
      id: "ALAS2023-2026-9302",
      related: ["CVE-2026-93102"],
      severity: "High",
      fix: "8.3.0-1.amzn2023.0.5",
      epss: 0.02,
      summary: "A crafted redirect overflows a buffer.",
    },
  ],
  "mock-actions/deploy@v2": [
    { id: "GHSA-mock-0007-0001", related: ["CVE-2026-90009"], severity: "High", fix: "2.0.4", epss: 0.12, summary: "The action prints secrets to the log." },
  ],
};

const LICENSE_RISK: [RegExp, string][] = [
  [/^(A?GPL|SSPL|EUPL|OSL)/i, "Strong Copyleft (High Risk)"],
  [/^(LGPL|MPL|EPL|CDDL)/i, "Weak Copyleft (Medium Risk)"],
  [/^(MIT|ISC|BSD|Apache|0BSD|Unlicense|CC0)/i, "Permissive (Low Risk)"],
];

const files = (dir: string): string[] =>
  readdirSync(dir, { recursive: true, encoding: "utf8" })
    .map((p) => join(dir, p))
    .filter((p) => statSync(p).isFile());

/** A Syft-shaped document from the files the mock repositories hold. */
function mockSyft(dir: string): string {
  const artifacts: Record<string, unknown>[] = [];
  const relationships: Record<string, unknown>[] = [];
  const add = (type: string, name: string, version: string, path: string, extra: Record<string, unknown> = {}) => {
    const id = `${type}-${name}-${version}-${artifacts.length}`;
    const purlType = { npm: "npm", python: "pypi", "go-module": "golang", "github-action": "github" }[type] ?? type;
    artifacts.push({
      id,
      name,
      version,
      type,
      foundBy: "mock-cataloger",
      locations: [{ path: `/${path}`, annotations: { evidence: "primary" } }],
      licenses: [],
      language: "",
      cpes: [],
      purl: `pkg:${purlType}/${name}@${version}`,
      metadataType: "",
      metadata: {},
      ...extra,
    });
    return id;
  };
  for (const file of files(dir)) {
    const path = relative(dir, file).split("\\").join("/");
    const text = readFileSync(file, "utf8");
    if (path.endsWith("package-lock.json")) {
      const lock = JSON.parse(text);
      const ids = new Map<string, string>();
      const deps = new Map<string, string[]>();
      for (const [key, e] of Object.entries<Record<string, any>>(lock.packages ?? {})) {
        if (!key || e.link) continue;
        const name = e.name ?? key.slice(key.lastIndexOf("node_modules/") + 13);
        const local = !key.includes("node_modules/");
        const id = add("npm", name, e.version ?? "UNKNOWN", path, {
          licenses: e.license ? [{ value: e.license, spdxExpression: e.license, type: "declared" }] : [],
          metadata: { resolved: local ? key : `https://registry.example/${name}`, integrity: local ? "" : "sha512-mock", dependencies: e.dependencies ?? null },
        });
        ids.set(name, id);
        deps.set(id, Object.keys(e.dependencies ?? {}));
      }
      for (const [id, names] of deps) for (const n of names) if (ids.has(n)) relationships.push({ parent: ids.get(n), child: id, type: "dependency-of" });
    } else if (/requirements[^/]*\.txt$/.test(path)) {
      for (const line of text.split("\n")) {
        const m = /^([\w.-]+)==([\w.]+)/.exec(line.trim());
        if (m) add("python", m[1], m[2], path);
      }
    } else if (path.endsWith("go.mod")) {
      for (const m of text.matchAll(/^\s*(?:require\s+)?([\w.-]+\.[\w./-]+)\s+(v[\w.-]+)/gm)) add("go-module", m[1], m[2], path);
    } else if (/^\.github\/workflows\//.test(path)) {
      for (const m of text.matchAll(/uses:\s*([^\s@]+)@(\S+)/g)) add("github-action", m[1], m[2], path);
    }
  }
  return JSON.stringify({
    artifacts,
    artifactRelationships: relationships,
    files: [],
    source: { id: "mock", name: "mock", type: "directory", metadata: { path: dir } },
    distro: {},
    descriptor: { name: "syft", version: "1.0.0-mock" },
    schema: { version: "16.1.0", url: "https://raw.githubusercontent.com/anchore/syft/main/schema/json/schema-16.1.0.json" },
  });
}

function mockGrype(sbomFile: string, o: MockOptions): string {
  const doc = JSON.parse(readFileSync(sbomFile, "utf8"));
  o.onGrype?.(doc.artifacts.map((a: { name: string; version: string }) => `${a.name}@${a.version}`));
  const matches = doc.artifacts.flatMap((a: Record<string, any>) =>
    (VULNS[`${a.name}@${a.version}`] ?? []).map((v) => ({
      vulnerability: {
        id: v.id,
        dataSource: v.id.startsWith("GHSA") ? `https://github.com/advisories/${v.id}` : `https://osv.dev/vulnerability/${v.id}`,
        severity: v.severity,
        description: v.summary,
        cvss: [{ version: "3.1", metrics: { baseScore: v.severity === "Critical" ? 9.8 : v.severity === "High" ? 7.5 : 5.3 } }],
        knownExploited: v.kev ? [{ cve: v.related?.[0] ?? v.id, knownRansomwareCampaignUse: "Unknown" }] : [],
        epss: v.epss ? [{ cve: v.related?.[0] ?? v.id, epss: v.epss, percentile: Math.min(0.999, v.epss * 3) }] : [],
        fix: { versions: v.fix ? [v.fix] : [], state: v.fix ? "fixed" : "not-fixed" },
        risk: (v.epss ?? 0) * 100,
      },
      relatedVulnerabilities: (v.related ?? []).map((id) => ({ id, severity: v.severity })),
      matchDetails: [{ type: "exact-direct-match", fix: v.fix ? { suggestedVersion: v.fix } : undefined }],
      artifact: { id: a.id, name: a.name, version: a.version, type: a.type },
    })),
  );
  return JSON.stringify({
    matches,
    descriptor: { name: "grype", version: "0.0.0-mock", db: { status: { built: new Date(Date.now() - 6 * 3600_000).toISOString() } } },
  });
}

function mockGrant(sbomFile: string): string {
  const doc = JSON.parse(readFileSync(sbomFile, "utf8"));
  const packages = doc.artifacts.map((a: Record<string, any>) => ({
    id: `${a.type}:${a.name}@${a.version}`,
    name: a.name,
    licenses: (a.licenses ?? []).map((l: { value: string }) => ({ id: l.value, riskCategory: LICENSE_RISK.find(([re]) => re.test(l.value))?.[1] })),
  }));
  // Shaped like Grant 0.7's: the report sits under run.targets.
  return JSON.stringify({ tool: "grant", version: "0.0.0-mock", run: { argv: ["grant", "list"], targets: [{ evaluation: { findings: { packages } } }] } });
}

/**
 * The mock's databases: how long an update takes (the mock dev server makes it long enough to watch), whether checking
 * or updating fails, how many updates were made, and when the newest one its publisher has out was built (null: the
 * copy in place is the newest). Grype's database is built daily, Trivy's every six hours. `reset` puts it all back.
 */
export const mockDatabases = {
  updateMs: 0,
  fail: false,
  checkFail: false,
  updates: 0,
  published: null as string | null,
  /** No database was downloaded yet. */
  none: false,
  reset(): void {
    Object.assign(mockDatabases, { updateMs: 0, fail: false, checkFail: false, updates: 0, published: null, none: false });
    mockBuilt.grype = null;
    mockBuilt.trivy = null;
  },
};
const dailyBuild = () => new Date(Math.floor(Date.now() / 86_400_000) * 86_400_000).toISOString();
/** What an update put in place, per database; null until one did. */
export const mockBuilt: { grype: string | null; trivy: string | null } = { grype: null, trivy: null };

/**
 * Anchore and Aqua each publish a database newer than the copy in place, now; returns when. The copies are dated 12
 * hours back, because a copy dated by the clock can be minutes old (Trivy's, just after a six-hourly build), and
 * Keelson only takes a Trivy database as newer when it is more than an hour newer than the copy, as a real one is.
 */
export function mockPublishNewer(): string {
  const now = Date.now();
  mockBuilt.grype = mockBuilt.trivy = new Date(now - 12 * 3600_000).toISOString();
  return (mockDatabases.published = new Date(now).toISOString());
}

/** Asking whether a newer mock database is out: fails when mockDatabases says so. */
export function mockDatabaseCheck(): void {
  if (mockDatabases.checkFail) throw new Error("Grype failed: unable to check for database update: connection refused");
}

/** One update of a mock database: waits, then fails or succeeds as mockDatabases says. */
export async function mockDatabaseUpdate(): Promise<void> {
  mockDatabases.updates++;
  if (mockDatabases.updateMs) await new Promise((r) => setTimeout(r, mockDatabases.updateMs));
  if (mockDatabases.fail) throw new Error("Grype failed: unable to download database: connection refused");
}

let installed = 0;
let restoreReal: (() => void) | null = null;
let current: MockOptions = {};

/**
 * Replaces the tools until the returned function is called. Several provider mocks install it (GitHub's, Gitea's,
 * GitLab's, AWS's): the tools are restored when the last of them is, and options given win over a later install without any.
 */
export function installMockAnchore(o?: MockOptions): () => void {
  if (o !== undefined || !installed) current = o ?? {};
  if (!installed++) {
    const real = { ...anchore };
    // KEELSON_<TOOL>=off turns one off as it does for the real tool, so the mock can show a missing scanner's coverage gap.
    anchore.path = (tool) => (current.missing?.includes(tool) || env(tool.toUpperCase()) === "off" ? null : `/mock/${tool}`);
    anchore.version = async (tool) => `0.0.0-mock-${tool}`;
    const local = () => mockBuilt.grype ?? (mockDatabases.none ? null : dailyBuild());
    anchore.grypeDbBuilt = async () => local();
    // As Grype answers: Anchore's newest is compared with the copy in place, and any is newer than none.
    anchore.grypeDbCheck = async () => {
      mockDatabaseCheck();
      const built = local();
      const published = mockDatabases.published ?? built ?? dailyBuild();
      return { built, published, newer: !built || published > built };
    };
    anchore.updateGrypeDb = async () => {
      await mockDatabaseUpdate();
      mockBuilt.grype = mockDatabases.published ?? new Date().toISOString();
    };
    anchore.syft = async (_bin, dir) => {
      current.onSyft?.(files(dir).map((f) => relative(dir, f).split("\\").join("/")));
      return mockSyft(dir);
    };
    anchore.grype = async (_bin, file) => (current.garbled?.includes("grype") ? "4\n" : mockGrype(file, current));
    anchore.grant = async (_bin, file) => (current.garbled?.includes("grant") ? "4\n" : mockGrant(file));
    // A real conversion needs Syft; the mock wraps the packages in the format's outline.
    anchore.convert = async (_bin, file, format) => {
      const doc = JSON.parse(readFileSync(file, "utf8"));
      const names = doc.artifacts.map((a: { name: string; version: string; purl?: string }) => ({ name: a.name, version: a.version, purl: a.purl }));
      return JSON.stringify(
        format.startsWith("cyclonedx") ? { bomFormat: "CycloneDX", specVersion: "1.6", components: names } : { spdxVersion: "SPDX-2.3", packages: names },
      );
    };
    restoreReal = () => {
      Object.assign(anchore, real);
    };
  }
  let done = false;
  return () => {
    if (done) return;
    done = true;
    if (!--installed) {
      restoreReal?.();
      restoreReal = null;
      current = {};
    }
  };
}
