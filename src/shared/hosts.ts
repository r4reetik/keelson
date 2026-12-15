// What a cloud knows about the software inside its servers, published per public
// address for Sonar: the packages the cloud's own scanner (Amazon Inspector) or its
// package inventory (Systems Manager, matched by Keelson with Grype) found, and the
// vulnerabilities in them. Sonar's NSV-003 reads it to confirm or set aside what
// Shodan guessed from a version banner, since a distribution's backported fix
// keeps the old version number. One shape for every cloud: AWS publishes
// `awsHostVulns`; Google Cloud's OS Config inventory and Alibaba Cloud's Security
// Center can publish theirs in it. Only conclusions: package names, versions and
// vulnerability IDs, never anything else read from the server.

import type { LinkKey, ProviderLinks } from "./api.ts";
import type { ProviderId } from "./providers.ts";
import type { MaybeExploitation } from "./exploitation.ts";

export type HostVulnSeverity = "critical" | "high" | "medium" | "low" | "unknown";

/** How likely it is to be exploited (FIRST's EPSS, public exploits) is joined by the scan, as `kev` is, and absent when not known. */
export interface HostVuln extends MaybeExploitation {
  /** The CVE when there is one, else the advisory's own ID. */
  id: string;
  /** The same vulnerability's other IDs (the distribution's advisory, a GitHub advisory). */
  aliases: string[];
  /** The installed package it is in, and its version. */
  pkg: string;
  version: string;
  /** The version that fixes it, when one exists. */
  fixedIn: string | null;
  severity: HostVulnSeverity;
  /** On CISA's list of known exploited vulnerabilities. */
  kev: boolean;
}

export interface HostPackage {
  name: string;
  version: string;
}

export interface HostVulnLink {
  /** The public address the server answers on. */
  ip: string;
  provider: ProviderId;
  account: string;
  region: string;
  /** The server's ID in its cloud (an EC2 instance ID). */
  resource: string;
  /** What read the inside: the cloud's own vulnerability scanner, or its package inventory matched by Keelson. */
  via: "scanner" | "inventory";
  /** Who said so, in words: "Amazon Inspector", "Systems Manager inventory, matched with Grype". */
  source: string;
  /** When the inside was last read by the cloud: the scanner's last scan, or the inventory's capture. */
  scannedAt: string | null;
  /** The operating system the cloud reports ("Ubuntu 22.04"). */
  os: string | null;
  /**
   * The installed packages of the network software in SERVICE_PACKAGES, with their versions: what Shodan's banners can be
   * about. Null when the cloud lists no packages for the server (Inspector without an inventory), so nothing can be set aside.
   */
  software: HostPackage[] | null;
  /** The vulnerabilities in network software, then the worst of the rest, at most MAX_HOST_VULNS. */
  vulns: HostVuln[];
  /** Every vulnerability found on the server, by each of its IDs: what tells a CVE Shodan lists reported or not. */
  ids: string[];
  /** The inside view is incomplete (a limit, or a list that failed part way): a CVE not in `ids` may still be there. */
  truncated: boolean;
}

/** The link keys whose lists are in the HostVulnLink shape. */
export type HostVulnLinkKey = { [K in LinkKey]-?: NonNullable<ProviderLinks[K]> extends HostVulnLink[] ? K : never }[LinkKey];

/**
 * Every list of what clouds read inside their servers, by link key: what reads them (the SQL data's servers tables,
 * attack paths) takes every list named here, so another cloud joins by publishing its own and adding it.
 */
export const HOST_VULN_LINKS: readonly HostVulnLinkKey[] = ["awsHostVulns"];

/** At most this many vulnerabilities are published in full per server; `ids` names every one. */
export const MAX_HOST_VULNS = 200;

/** A server's vulnerabilities as published: network software's first, then the rest as they are ordered, and every ID. */
export function publishedVulns(vulns: HostVuln[]): Pick<HostVulnLink, "vulns" | "ids"> {
  const service = vulns.filter((v) => servicePackageOf(v.pkg));
  const rest = vulns.filter((v) => !servicePackageOf(v.pkg));
  return {
    vulns: [...service, ...rest].slice(0, MAX_HOST_VULNS),
    ids: [...new Set(vulns.flatMap((v) => [v.id, ...v.aliases]))].sort(),
  };
}

export interface ServicePackage {
  /** The software's name, as findings say it. */
  name: string;
  /** Shodan's product names and CPE "vendor:product" pairs that name it. */
  product: RegExp;
  /** The package names it is installed as on Linux distributions (Debian and Ubuntu, and RPM-based ones). */
  packages: RegExp;
  /** The source package a binary package is built from, by package family: what distributions' security data is keyed by. */
  source: (pkg: string, family: "deb" | "rpm") => string;
}

const same = (pkg: string) => pkg;

/**
 * Network software Shodan names from a banner or a CPE, and the packages it is installed as. A CVE Shodan lists for one of
 * these can be set aside when the server's inventory holds the package and the inside view doesn't report the CVE. Tomcat
 * comes before Apache httpd, whose CPE vendor it shares.
 */
export const SERVICE_PACKAGES: ServicePackage[] = [
  { name: "OpenSSH", product: /openssh/i, packages: /^openssh(-server|-clients|-client)?$/, source: () => "openssh" },
  { name: "nginx", product: /nginx/i, packages: /^nginx(-(core|full|light|extras|common|mainline))?$/, source: () => "nginx" },
  { name: "Apache Tomcat", product: /tomcat/i, packages: /^tomcat\d*$/, source: same },
  {
    name: "Apache httpd",
    product: /^apache(\s+httpd)?$|apache httpd|http_server/i,
    packages: /^(apache2(-bin)?|httpd)$/,
    source: (_p, family) => (family === "deb" ? "apache2" : "httpd"),
  },
  { name: "OpenSSL", product: /openssl/i, packages: /^(openssl|openssl-libs|libssl\d[\w.]*)$/, source: () => "openssl" },
  { name: "Exim", product: /exim/i, packages: /^exim4?(-daemon-[a-z]+|-base)?$/, source: (_p, family) => (family === "deb" ? "exim4" : "exim") },
  { name: "Postfix", product: /postfix/i, packages: /^postfix$/, source: () => "postfix" },
  { name: "Dovecot", product: /dovecot/i, packages: /^dovecot(-core)?$/, source: () => "dovecot" },
  { name: "ProFTPD", product: /proftpd/i, packages: /^proftpd(-basic|-core)?$/, source: (_p, family) => (family === "deb" ? "proftpd-dfsg" : "proftpd") },
  { name: "vsftpd", product: /vsftpd/i, packages: /^vsftpd$/, source: () => "vsftpd" },
  {
    name: "MariaDB",
    product: /mariadb/i,
    packages: /^mariadb(-server)?(-core)?(-[\d.]+)?$/,
    source: (p) => {
      const v = /-(\d[\d.]*)$/.exec(p)?.[1];
      return v ? `mariadb-${v}` : "mariadb";
    },
  },
  {
    name: "MySQL",
    product: /mysql/i,
    packages: /^(mysql(-community)?-server(-core)?(-[\d.]+)?|mysql\d*-server)$/,
    source: (p, family) => (family === "deb" ? `mysql-${/(\d+\.\d+)/.exec(p)?.[1] ?? "8.0"}` : "mysql"),
  },
  {
    name: "PostgreSQL",
    product: /postgresql/i,
    packages: /^postgresql(\d+)?(-\d+)?(-server)?$/,
    source: (p) => p.replace(/-server$/, ""),
  },
  { name: "Redis", product: /redis/i, packages: /^redis(\d+)?(-server)?$/, source: (p) => p.replace(/-server$/, "") },
  { name: "BIND", product: /\bbind\b|isc:bind/i, packages: /^(bind9|bind)$/, source: same },
  { name: "Squid", product: /squid/i, packages: /^squid$/, source: () => "squid" },
  { name: "lighttpd", product: /lighttpd/i, packages: /^lighttpd$/, source: () => "lighttpd" },
  {
    name: "PHP",
    product: /\bphp\b/i,
    packages: /^(php[\d.]*(-cli|-fpm|-common)?|libapache2-mod-php[\d.]*)$/,
    source: (p) => /^(php[\d.]*)/.exec(p)?.[1] ?? "php",
  },
  { name: "Memcached", product: /memcached/i, packages: /^memcached$/, source: () => "memcached" },
  { name: "Samba", product: /samba/i, packages: /^samba(-common)?$/, source: () => "samba" },
];

/** The network software a Shodan product name ("OpenSSH", "Redis key-value store") or a CPE pair ("openbsd:openssh") names. */
export const serviceOf = (product: string): ServicePackage | null => SERVICE_PACKAGES.find((s) => s.product.test(product)) ?? null;

/** The network software a package is, by its name: the packages a server's `software` keeps. */
export const servicePackageOf = (pkg: string): ServicePackage | null => SERVICE_PACKAGES.find((s) => s.packages.test(pkg)) ?? null;

/** "cpe:/a:openbsd:openssh:8.9p1" or "cpe:2.3:a:openbsd:openssh:8.9p1:…" → "openbsd:openssh"; null for an operating system or hardware CPE. */
export function cpeProduct(cpe: string): string | null {
  const parts = cpe.startsWith("cpe:2.3:") ? cpe.split(":").slice(2) : cpe.replace(/^cpe:\//, "").split(":");
  if (parts[0] !== "a" || !parts[1] || !parts[2]) return null;
  return `${parts[1]}:${parts[2]}`;
}
