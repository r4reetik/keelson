// Trivy's package types in the words the dependency tables use for ecosystems (npm,
// PyPI, Maven…), so an image's packages and a repository's dependencies join in SQL on
// ecosystem and name. The Images page keeps the same table for where a vulnerability is
// fixed (ECOSYSTEM in src/server/images.ts); test/data-project-code.test.ts checks the
// two agree.

/** Trivy's package types by the ecosystem Keelson's dependency views name. */
const ECOSYSTEM: Readonly<Record<string, string>> = {
  npm: "npm",
  "node-pkg": "npm",
  yarn: "npm",
  pnpm: "npm",
  bun: "npm",
  pip: "PyPI",
  pipenv: "PyPI",
  poetry: "PyPI",
  uv: "PyPI",
  "python-pkg": "PyPI",
  gomod: "Go",
  gobinary: "Go",
  jar: "Maven",
  pom: "Maven",
  gradle: "Maven",
  sbt: "Maven",
  bundler: "RubyGems",
  gemspec: "RubyGems",
  cargo: "crates.io",
  rustbinary: "crates.io",
  composer: "Packagist",
  "composer-vendor": "Packagist",
  nuget: "NuGet",
  "dotnet-core": "NuGet",
  "packages-props": "NuGet",
  hex: "Hex",
  pub: "pub",
  swift: "Swift",
  cocoapods: "CocoaPods",
  conan: "Conan",
};

/** The Trivy package types Keelson maps, for tests and the schema's documentation. */
export const TRIVY_TYPES: readonly string[] = Object.keys(ECOSYSTEM);

/**
 * The ecosystem `dependencies.ecosystem` uses for a Trivy package type ("node-pkg" is npm, "jar" is Maven). Null for
 * operating system packages ("debian", "alpine") and types Keelson doesn't map.
 */
export function ecosystemOfTrivyType(type: string): string | null {
  return Object.hasOwn(ECOSYSTEM, type) ? ECOSYSTEM[type] : null;
}
