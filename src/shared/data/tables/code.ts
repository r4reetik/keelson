// The catalog's code tables: what each repository depends on, from the code host
// accounts' dependency views (`deps:<repo>`, the Dependencies page's source): packages and
// where they are used, their vulnerabilities and aliases, licenses, the projects in each
// repository, the actions its workflows use, the images they build, and Pages sites.
// Keys Keelson makes here (a repository's name, package_key) are unique only within an
// account: join on account_id too.

import { REGISTRY_LABEL, type RegistryKind, VULN_SEVERITIES } from "../../images.ts";
import type { TableDef } from "../types.ts";
import { anyAccount, col, opt, sameAccount } from "./core.ts";
import { CODE_PLATFORMS } from "./inventory.ts";

const DEPENDENCY_COVERAGE = ["manifests", "syft", "grype", "grant"];

/** The kinds of registry Keelson tells apart (registryKind), in REGISTRY_LABEL's order. */
export const REGISTRY_KINDS = Object.keys(REGISTRY_LABEL) as RegistryKind[];

const repository = (description = "The repository, as repositories.name names it.", source = "cache: the deps:<repo> key") =>
  col("repository", "text", description, source, { role: "repository", joins: [sameAccount("repositories", "name")] });

const packageKey = () =>
  col("package_key", "text", "The package, as dependencies.package_key in the same repository.", "computed: <package_type>|<name>|<version>", {
    joins: [sameAccount("dependencies", "package_key")],
  });

export const CODE_TABLES: readonly TableDef[] = [
  {
    name: "dependencies",
    group: "code",
    scope: "account",
    description:
      "Every package each repository depends on, one row per package and version, with its vulnerabilities summed up. Packages that share a key in one repository are one row, their lists joined.",
    columns: [
      col("repository", "text", "The repository, as repositories.name names it.", "cache: the deps:<repo> key", {
        role: "repository",
        joins: [sameAccount("repositories", "name"), sameAccount("findings", "location")],
      }),
      col("package_key", "text", "<package_type>|<name>|<version>, unique in the repository.", "computed: <package_type>|<name>|<version>"),
      col("name", "text", "The package's name.", "cache:deps:<repo> DepPackage.name", { joins: [anyAccount("image_components", "name")] }),
      col("version", "text", "Its version.", "cache:deps:<repo> DepPackage.version"),
      col("package_type", "text", "Syft's type: npm, python, go-module…", "cache:deps:<repo> DepPackage.type"),
      col("ecosystem", "text", "Keelson's word for its ecosystem: npm, PyPI, Go…", "cache:deps:<repo> DepPackage.ecosystem", {
        joins: [anyAccount("image_components", "ecosystem")],
      }),
      opt(
        "language",
        "text",
        'What the ecosystem is for ("JavaScript and TypeScript"). NULL: an ecosystem Keelson doesn\'t map to a language.',
        "computed: languageOf(ecosystem)",
      ),
      opt("purl", "text", "Its package URL. NULL: Syft gave none.", "cache:deps:<repo> DepPackage.purl"),
      col("locations", "json", "Files that record it.", "cache:deps:<repo> DepPackage.locations"),
      col("licenses", "json", "Its license expressions, as the lock file states them; [] when it states none.", "cache:deps:<repo> DepPackage.licenses"),
      opt(
        "license_risk",
        "text",
        "permissive, weak, strong or other, as Grant classes its license. NULL: Grant didn't run, or it states no license.",
        "cache:deps:<repo> DepPackage.licenseRisk",
        {
          values: ["permissive", "weak", "strong", "other"],
        },
      ),
      col("direct", "boolean", "A manifest names it in some part.", "computed: any usedBy[].direct"),
      col("dev_only", "boolean", "Used only for development: a development dependency, or only by examples and tests.", "cache:deps:<repo> DepPackage.devOnly"),
      col("vulns", "integer", "Its known vulnerabilities.", "computed: count of DepPackage.vulns"),
      opt("worst_severity", "text", "The worst severity of its vulnerabilities. NULL without vulnerabilities.", "computed: from DepPackage.vulns", {
        values: VULN_SEVERITIES,
        role: "severity",
        nullMeans: "none",
      }),
      col("kev", "boolean", "One of its vulnerabilities is in CISA's catalog of known exploited vulnerabilities.", "computed: any DepPackage.vulns[].kev"),
      col(
        "finding_resource",
        "text",
        "How this package's dependency findings name it (<name> (<ecosystem>)): join findings.resource with findings.location = repository.",
        "computed: as src/core/dependency-checks.ts names it",
        { joins: [sameAccount("findings", "resource")] },
      ),
    ],
    key: ["repository", "package_key"],
    indexes: [["name"], ["ecosystem", "name"], ["finding_resource"]],
    platforms: CODE_PLATFORMS,
    coverage: DEPENDENCY_COVERAGE,
    unit: "repository",
  },
  {
    name: "dependency_usages",
    group: "code",
    scope: "account",
    description: "Where each package is used: which part of the repository, and how.",
    columns: [
      repository(),
      packageKey(),
      col("part", "text", 'The part\'s folder, "" for the root.', "cache:deps:<repo> DepPackage.usedBy[].part"),
      col("direct", "boolean", "Named in the part's own manifest, rather than pulled in by another package.", "cache:deps:<repo> DepPackage.usedBy[].direct"),
      col("dev", "boolean", "A development dependency there.", "cache:deps:<repo> DepPackage.usedBy[].dev"),
    ],
    key: ["repository", "package_key", "part"],
    indexes: [],
    narrow: true,
    platforms: CODE_PLATFORMS,
    coverage: DEPENDENCY_COVERAGE,
    unit: "repository",
  },
  {
    name: "dependency_vulnerabilities",
    group: "code",
    scope: "account",
    description:
      "Every known vulnerability of each package, as Grype matched it, with an advisory and its CVE merged into one. EPSS scores are FIRST's (first.org/epss).",
    columns: [
      repository(),
      packageKey(),
      col("vuln_id", "text", "The advisory or CVE, with its aliases merged (mergeAliases).", "cache:deps:<repo> DepVuln.id"),
      opt("cve", "text", "The CVE among the ID and its aliases. NULL: none is a CVE.", "computed: the first CVE- of id and aliases", {
        nullMeans: "none",
        joins: [anyAccount("image_vulnerabilities", "cve")],
      }),
      col("severity", "text", "critical, high, medium, low or unknown.", "cache:deps:<repo> DepVuln.severity", { values: VULN_SEVERITIES, role: "severity" }),
      opt("cvss", "real", "The highest CVSS base score given, from 0 to 10. NULL: none given.", "cache:deps:<repo> DepVuln.cvss"),
      opt("epss", "real", "Probability of exploitation in the next 30 days, from 0 to 1 (FIRST's EPSS). NULL: no score.", "cache:deps:<repo> DepVuln.epss"),
      opt("epss_percentile", "real", "Its EPSS percentile, from 0 to 1. NULL: no score.", "cache:deps:<repo> DepVuln.percentile"),
      col("kev", "boolean", "In CISA's catalog of known exploited vulnerabilities.", "cache:deps:<repo> DepVuln.kev"),
      col("ransomware", "boolean", "Known to be used in ransomware.", "cache:deps:<repo> DepVuln.ransomware"),
      opt("fixed_in", "text", "The smallest fixing version. NULL: no fix yet.", "cache:deps:<repo> DepVuln.fixedIn", { nullMeans: "none" }),
      col("state", "text", "Grype's fix state: fixed, not-fixed, wont-fix or unknown.", "cache:deps:<repo> DepVuln.state"),
      col("summary", "text", "What it is, in a line.", "cache:deps:<repo> DepVuln.summary"),
      opt("url", "text", "Where it is described. NULL: none given.", "cache:deps:<repo> DepVuln.url", { nullMeans: "none" }),
      col("risk", "real", "Grype's risk score: severity weighed by how likely and known exploitation is.", "cache:deps:<repo> DepVuln.risk"),
      col("cpe_only", "boolean", 'Matched by CPE alone, a guess from the product\'s name: "likely".', "cache:deps:<repo> DepVuln.cpeOnly"),
    ],
    key: ["repository", "package_key", "vuln_id"],
    indexes: [["vuln_id"], ["cve"]],
    platforms: CODE_PLATFORMS,
    coverage: DEPENDENCY_COVERAGE,
    unit: "repository",
  },
  {
    name: "dependency_vulnerability_aliases",
    group: "code",
    scope: "account",
    description: "Every other ID of each vulnerability (GHSA-…, CVE-…, PYSEC-…), so a lookup by any of them finds it.",
    columns: [
      repository(),
      packageKey(),
      col("vuln_id", "text", "The vulnerability, as dependency_vulnerabilities.vuln_id.", "cache:deps:<repo> DepVuln.id", {
        joins: [sameAccount("dependency_vulnerabilities", "vuln_id")],
      }),
      col("alias", "text", "Another ID of it.", "cache:deps:<repo> DepVuln.aliases[]"),
    ],
    key: ["repository", "package_key", "vuln_id", "alias"],
    indexes: [["alias"]],
    narrow: true,
    platforms: CODE_PLATFORMS,
    coverage: DEPENDENCY_COVERAGE,
    unit: "repository",
  },
  {
    name: "dependency_licenses",
    group: "code",
    scope: "account",
    description: "One row per license ID a package states.",
    columns: [repository(), packageKey(), col("license", "text", "A license ID or expression it states.", "cache:deps:<repo> DepPackage.licenses[]")],
    key: ["repository", "package_key", "license"],
    indexes: [],
    narrow: true,
    platforms: CODE_PLATFORMS,
    coverage: DEPENDENCY_COVERAGE,
    unit: "repository",
  },
  {
    name: "repository_parts",
    group: "code",
    scope: "account",
    description: "The projects in each repository: a monorepo has several, each with its manifests, lock file and the base images its Dockerfiles name.",
    columns: [
      repository(),
      col("path", "text", 'The folder, "" for the root.', "cache:deps:<repo> Part.path"),
      opt("name", "text", 'The project\'s own name, from its manifest ("@acme/web"). NULL: its manifest names none.', "cache:deps:<repo> Part.name", {
        nullMeans: "none",
      }),
      col("ecosystems", "json", "Package ecosystems its manifests use.", "cache:deps:<repo> Part.ecosystems"),
      col("files", "json", "Its manifest, lock and Docker files.", "cache:deps:<repo> Part.files"),
      opt(
        "lockfile",
        "text",
        "The lock file that pins its dependencies: its own, or a workspace root's above it. NULL: none.",
        "cache:deps:<repo> Part.lockfile",
        {
          nullMeans: "none",
        },
      ),
      col("unpinned", "json", "Dependencies with versions that aren't pinned, in a project without a lock file.", "cache:deps:<repo> Part.unpinned"),
      col("images", "json", "Base images its Dockerfiles name.", "cache:deps:<repo> Part.images"),
      col("dev_only", "boolean", "Examples, tests and the like.", "cache:deps:<repo> Part.devOnly"),
      col("workflows", "boolean", "The part is the repository's CI workflows.", "cache:deps:<repo> Part.workflows"),
    ],
    key: ["repository", "path"],
    indexes: [],
    platforms: CODE_PLATFORMS,
    coverage: ["manifests", "syft"],
    unit: "repository",
  },
  {
    name: "repository_actions",
    group: "code",
    scope: "account",
    description: "The actions each repository's workflows run, by the reference they use.",
    columns: [
      repository(),
      col("action", "text", 'The action: "actions/checkout", or "owner/repo/path".', "cache:deps:<repo> RepoDependencies.actions[].action"),
      col("ref", "text", "The tag, branch or commit SHA it runs.", "cache:deps:<repo> RepoDependencies.actions[].ref"),
      col("workflow", "text", "The workflow file.", "cache:deps:<repo> RepoDependencies.actions[].workflow"),
    ],
    key: ["repository", "workflow", "action", "ref"],
    indexes: [],
    platforms: CODE_PLATFORMS,
    coverage: ["manifests"],
    unit: "repository",
  },
  {
    name: "image_builds",
    group: "code",
    scope: "account",
    description: "The images a repository's workflows build and push.",
    columns: [
      repository(),
      opt(
        "registry",
        "text",
        "The registry's host. NULL: the workflow takes it from a secret, a variable or a login step.",
        "cache:deps:<repo> RepoDependencies.builds[].registry",
      ),
      opt("registry_kind", "text", "The kind of registry. NULL: unknown.", "cache:deps:<repo> RepoDependencies.builds[].kind", { values: REGISTRY_KINDS }),
      col("image_repository", "text", "The image repository it pushes to.", "cache:deps:<repo> RepoDependencies.builds[].repository"),
      col("workflow", "text", "The workflow file that pushes it.", "cache:deps:<repo> RepoDependencies.builds[].workflow"),
    ],
    key: ["repository", "workflow", "image_repository"],
    indexes: [],
    platforms: CODE_PLATFORMS,
    coverage: ["manifests"],
    unit: "repository",
  },
  {
    name: "pages_sites",
    group: "code",
    scope: "account",
    description: "GitHub and GitLab Pages sites and the repositories they come from. The standard platform column says which.",
    columns: [
      col("hostname", "text", "The site's hostname, lowercase.", "links:githubPages, gitlabPages [].host"),
      repository("The repository that publishes it, as repositories.name names it.", "links:githubPages, gitlabPages [].repo"),
    ],
    key: ["hostname"],
    indexes: [],
    platforms: ["github", "gitlab"],
    coverage: ["pages"],
  },
];
