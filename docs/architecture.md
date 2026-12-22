# How it works

```mermaid
flowchart LR
  subgraph Cloudflare
    REST[REST API<br/>GET only]
    GQL[GraphQL analytics<br/>queries only]
  end
  subgraph Vercel
    VREST[REST API<br/>GET only]
  end
  subgraph AWS
    AREST[Query and REST APIs<br/>signed GET, plus named read actions over POST]
  end
  subgraph Alibaba Cloud
    LREST[RPC, ROA and OSS APIs<br/>signed GET, named read actions only]
  end
  subgraph GitHub
    GREST[REST API<br/>read-only App token, GET only]
  end
  DOH[Public DNS<br/>cloudflare-dns.com]
  HOSTS[Your hostnames<br/>takeover probe, optional]

  SCH[Scheduler<br/>daily or Run scan] --> SC[Scanner<br/>one account at a time]
  SC --> PROV[Provider<br/>src/providers]
  PROV --> INV[Cloudflare inventory<br/>inventory.ts, analytics.ts]
  PROV --> VINV[Vercel inventory<br/>providers/vercel]
  PROV --> AINV[AWS inventory<br/>providers/aws]
  PROV --> LINV[Alibaba Cloud inventory<br/>providers/alibaba]
  PROV --> GINV[GitHub inventory<br/>providers/github]
  INV --> REST & GQL & DOH & HOSTS
  VINV --> VREST
  AINV --> AREST
  LINV --> LREST
  GINV --> GREST
  INV & VINV & AINV & LINV & GINV --> ENG[Engine<br/>check modules]
  ENG --> DB[(SQLite<br/>scans, findings,<br/>history, triage)]
  DB --> API[HTTP API<br/>Hono]
  API --> WEB[Web app<br/>React + Kumo]
  SC --> NOTIFY[Alerts<br/>Slack, webhooks]
```

## Providers

Every account belongs to one provider (Cloudflare, Vercel, AWS, Alibaba Cloud or GitHub), recorded on the account. The scanner, the account
routes and the Add accounts flow only talk to a provider through the `Provider` interface in `src/providers/types.ts`:
verify a credential, list the accounts it reaches, probe what it can read, and scan an account. `src/providers/index.ts`
lists them. Cloudflare's code predates providers and lives in `src/core`, wrapped by `src/providers/cloudflare.ts`;
Vercel's lives in `src/providers/vercel/`, AWS's in `src/providers/aws/`, Alibaba Cloud's in `src/providers/alibaba/` and GitHub's in `src/providers/github/`, and new providers get their own folder
the same way.

What the app says about a provider (its label, what it calls an account and a credential, the credential's fields,
its API host) comes from `PROVIDER_INFO` in `src/shared/providers.ts`, so screens and messages are worded for any
provider without comparing names.

What every provider shares: the check-module format and evaluator (`src/core/checks/define.ts`), the categories,
fingerprints and scoring (`src/core/engine.ts`), storage, triage, alerts and the whole web app. The app's scope
is a set of accounts: all of them, an entity, one account, or any accounts ticked in the pickers (`s:<id>,<id>`),
optionally narrowed to one provider (`e:3@vercel`). Every scoped page follows it.

## A scan

The steps below are Cloudflare's; a Vercel scan reads teams, members, tokens, projects with their domains,
environment variable names and firewall, and the team's domains, certificates, drains and webhooks (about
four requests per project), then runs the same check, store and alert steps. An AWS scan reads IAM (the root
user, users with their keys and MFA, roles and policies), S3, CloudFront and Route 53 once, and security groups,
instances, EBS settings, VPCs, databases, load balancers, functions and GuardDuty in every enabled region
(about twelve requests per region, plus a few per user, bucket, load balancer and function). A region that
refuses Keelson is skipped and recorded, rather than failing the scan. AWS has no client library here:
`src/providers/aws/sigv4.ts` signs each GET, and `src/core/xml.ts` reads the XML answers. Keelson signs in with an access
key, the machine's role, a certificate (`src/providers/aws/rolesanywhere.ts`) or an OIDC token, and may assume a role in
each account with the entity's external ID (`src/providers/aws/credentials.ts`); sessions are renewed before they end
(`src/providers/aws/session.ts`), so a scan that reads images for hours keeps going. An Alibaba Cloud scan reads RAM
(through IMS for users, their AccessKeys and last sign-ins), the main account's security practice report, OSS, CDN,
ActionTrail, Security Center and Alibaba Cloud DNS once, and security groups (one request each for their rules),
instances, interfaces and EIPs, disks, images, launch templates, VPCs, RDS, ALB, NLB and CLB load balancers, Function
Compute, KMS and ACK clusters in every region ECS lists. `src/providers/alibaba/sign.ts` signs each GET (Alibaba Cloud's
V3 signature for the RPC and ROA APIs, and OSS's V4), tested against Alibaba Cloud's published examples. A GitHub scan signs a JWT with the
App's private key (`node:crypto`), finds the App's installation on the organization, and asks for an installation
token limited to read permissions; with it, it reads the organization's settings, owners, Actions policy, webhooks
and installed Apps, then each repository's default branch protection and rulesets, deploy keys, webhooks and Pages
site (about six requests per repository), and the organization's open Dependabot, code scanning and secret scanning
alerts, and keeps each repository's SBOM ([below](#dependencies-a-software-bill-of-materials-per-repository)).

1. **Inventory.** For one account, Keelson reads everything the checks need into one typed `Inventory`:
   zones and their settings, DNS records, rulesets, certificates, members, tokens, Access, Gateway, Workers,
   R2, email routing and more, about 60 REST reads per account plus a few per zone. Every read is declared
   in `src/core/sources.ts` with the permission it needs; a read the token can't do is recorded as a coverage
   gap instead of failing the scan.
2. **Analytics.** GraphQL queries summarise the last 7 days of traffic: security actions, status codes,
   TLS versions, paths, leaked-credential checks, attack scores and more. Zones are batched by plan, since
   Free, Pro, Business and Enterprise expose different fields, and a field the plan can't read is dropped
   rather than failing the query.
3. **Checks.** Each module in `src/core/checks/` reads the inventory and reports pass or fail for every
   resource a check applies to. A check whose source couldn't be read is skipped, never passed.
4. **Store.** Findings get a stable fingerprint (check, account, zone, resource), so the same problem is
   the same finding from scan to scan. That's what carries triage, "first seen", "resolved" and "reopened"
   across scans.
5. **Alert.** New findings at or above the chosen severity, and findings that came back after being fixed,
   go to each entity's Slack channel or webhook.

The scanner never changes anything: REST calls are GET, GraphQL is POST but only ever queries, GitHub's
installation token request is the one other POST (it creates a token that can only read), and
`test/integration.test.ts` (Cloudflare), `test/vercel.test.ts` (Vercel), `test/aws.test.ts` (AWS) and
`test/github.test.ts` (GitHub) fail on any other request, and `test/alibaba.test.ts` (Alibaba Cloud) on any request that isn't a signed GET for a read action its policy names. AWS services whose APIs only accept POST (CloudTrail, KMS, Config, ECS and others) are read with POST, but only for the read actions named in `READ_ACTIONS` (`src/providers/aws/client.ts`): `rpc()` refuses any other before sending it, and `test/aws.test.ts` fails on a POST for any action that isn't on the list.

## Dependencies: a software bill of materials per repository

GitHub, GitLab and Gitea scans also keep an SBOM of each repository (`src/core/sbom/`, shared: each platform gives it a `CodeHost` that lists a branch's files and fetches one by its SHA), with Anchore's open-source
tools, which the Docker image includes and a clone needs installed (`src/core/anchore.ts`: `KEELSON_SYFT`,
`KEELSON_GRYPE` and `KEELSON_GRANT`, or each on the PATH):

1. **File list.** One request per repository reads the default branch's file list (`git/trees`, recursive; folder
   by folder when GitHub cuts it short). `manifests.ts` picks the files that describe dependencies: package
   manifests and lock files, GitHub Actions workflows and Dockerfiles, outside installed packages, build output and
   test fixtures. Source code is never fetched. This needs the App's **Contents** permission; without it the
   `manifests` source is a coverage gap and nothing is listed.
2. **SBOM.** The cache key is every picked file's path and blob SHA, and Syft's version. When it matches the
   repository's cached SBOM (`provider_cache`, `sbom:<repo>`), nothing more is fetched. Otherwise the files are
   fetched by blob SHA, written to a temporary folder, read by Syft (`syft scan dir:… -o syft-json`, with no
   network lookups and no file listing) and deleted. Only Syft's packages and their relationships are kept, with
   what Keelson read from the files itself: the repository's parts (each project of a monorepo, with its name,
   ecosystems, lock file, the dependencies its own manifest names, packages it installs without a pinned version,
   and its Dockerfiles' base images), the actions its workflows use, and npm's development-only packages.
3. **Vulnerabilities and licenses.** Every repository's packages are combined, one per identity (type and purl),
   into one Syft document, and Grype matches it once per scan, so a vulnerability published today is found in
   code that didn't change. Grype's own database (about 3 GB) lives under `<data-dir>/tools/grype` and is
   refreshed from Anchore as soon as a newer one is published (see
   [Keeping the databases current](#keeping-the-databases-current)). An advisory and its CVE are merged into one
   vulnerability, keeping the smallest fixing version, CISA's known-exploited flag and FIRST's EPSS. Grant sorts each
   license into permissive, weak or strong copyleft; an `OR` expression takes its least restrictive choice.
4. **Where each package is used.** A package is attributed to the parts whose manifest names it (direct), the
   parts that reach it through Syft's dependency graph (through another package), or the part holding its lock
   file. A package used only by development dependencies, or only in examples and tests, is development only.
5. **Checks and views.** `checks/dependencies.ts` reports one finding per package and repository, whatever its
   version, so triage survives an upgrade that's still vulnerable. Each repository's view for the Repositories
   page is cached as `deps:<repo>`, and `GET /api/dependencies` and `GET /api/dependencies/sbom` (CycloneDX, SPDX
   through `syft convert`, or Syft JSON) read it. The Dependencies page reads every repository in view through `src/server/sbom.ts`, which
   indexes those views once per account and scan and filters them per request (`/api/sbom/*`).

The tools never get Keelson's environment: each runs with the PATH, a temporary home (in the data folder's `tmp/`, `src/core/temp.ts`), proxy settings and its own
settings only. The mock (`dev/mock/anchore.ts`) replaces them in tests and the mock dev server.

### Workflows: Keelson's own reading, and zizmor's

The workflow files fetched in step 2 are judged twice, from the same temporary folder and without another request.

Keelson's own reader (`src/core/workflows.ts`) reduces each file to facts (its events, permissions, jobs, the names of
the secrets it uses, where it takes in a pull request's code or an outsider's text), and the workflow checks
(`src/core/workflow-checks.ts`) report a job someone outside the organization can start that runs their code or puts
their text in a script, rated by what the job holds.

[zizmor](https://github.com/zizmorcore/zizmor) (`src/core/zizmor.ts`: `KEELSON_ZIZMOR`, or `zizmor` on the PATH; in
the Docker image) reads the same workflow files and the repository's composite actions (`action.yml`). It runs with
`--offline` and `--no-config`, so it asks GitHub nothing, is never given a token, and a `zizmor.yml` in the
repository can't turn its audits off; an ignore comment in a workflow is honoured. Its JSON holds the lines of the
file each finding is about, so it is reduced as it is read (`reduceZizmor`) to the audit, zizmor's severity and
confidence, the file and the line, for the audits Keelson uses (`src/shared/zizmor.ts`). The reduced audit is kept
with the repository's SBOM (`sbom:<repo>`) and made again only when a picked file changes or zizmor's version does.
When zizmor can't read one file (a workflow that isn't valid), each file is audited on its own, and the one it
couldn't read is left out: nothing passes on a file that wasn't audited. zizmor also refuses YAML that GitHub accepts,
most often quoted text over several lines that closes at its key's own indent: such a file is audited again with those
lines indented further (`indentWrapped` in `src/core/yaml.ts`), which changes nothing it says. A file zizmor still
fails on is named in the `zizmorFiles` coverage gap, which skips no check.

`src/core/zizmor-checks.ts` turns the audits that find a way in or a leak into checks, one finding per file and
check, each judged with what Keelson knows and zizmor doesn't: whether the repository is public, and for the audits
that only matter when an outsider can start the job, what Keelson's own reader says about that job. What zizmor
rates informational or reports with low confidence is no finding, with the exceptions that file's header names.
Three audits (`dangerous-triggers`, `unsafe-checkout`, `template-injection`) say what Keelson's own workflow checks
say: they are shown on those findings ("zizmor reports this too") and are never findings of their own. Gitea Actions
runs the same workflow format, so Gitea's repositories get the same checks under their own IDs, for the folder Gitea
runs. A missing zizmor, or one that fails on everything, is the `zizmor` coverage gap: its checks are skipped, and Keelson's own workflow checks still
run. The mock (`dev/mock/zizmor.ts`) replaces it in tests and the mock dev server.

## Container images: from the repository to what runs

AWS, Alibaba Cloud, Google Cloud and GitLab scans also look at container images (`src/core/images.ts`, shared by all four),
with Aqua's Trivy, which the Docker image includes and a clone needs installed (`src/core/trivy.ts`:
`KEELSON_TRIVY`, or `trivy` on the PATH):

1. **What exists.** Each platform lists its whole registry, every page of every list: every ECR repository and every
   image in it, tagged or not, with their tags, push and last pull dates (`ecr:DescribeImages`), every repository and
   tag of Container Registry Enterprise Edition instances, every registry repository and tag of the GitLab group's
   projects, and every Artifact Registry repository and image. A list that fails is a coverage gap, never a smaller
   registry. An image pushed as an index (several platforms, or with build attestations) appears in ECR
   as the index and each of its parts; the index's manifest is read (`ecr:BatchGetImage`) and its parts folded into
   it, with the platforms it has.
   Where an index has a build attestation, its provenance statement is read too (`src/core/provenance.ts`): the
   attestation's manifest, then the one layer that holds SLSA provenance, through the link ECR signs for it
   (`ecr:GetDownloadUrlForLayer`, fetched without the access key). It is reduced as it is read to the
   source repository (host and path), the commit and the images the build pulled, and kept by the index's digest
   (`imgprov:` in `provider_cache`), so each is read once. Nothing else of the statement is kept: no build argument,
   no environment, no Dockerfile. It also lists the workloads that run images and publishes them to
   the entity (`awsWorkloads`, `alibabaWorkloads`): ECS services with their task definitions' images, Elastic
   Container Instance groups, Function Compute functions built from an image. Each workload says how the internet
   reaches it: an internet-facing load balancer whose rules forward to it, or a public address with a port its
   security groups open to anyone. A GitHub scan reads its workflows for the images they push
   (`sbom/builds.ts`, published as `githubImageBuilds`).
2. **What is scanned.** Every image a registry lists, none sampled. `pickImages` ranks them: every image a workload
   in the entity runs, most exposed first, then images pulled in the last 30 days, then the newest image of each
   repository, then every other build, old tags and untagged images included. Those other builds, and images pulled
   lately beyond each repository's newest three, are marked `background`: only the background reads them, never a
   scan. An image is scanned by the
   account whose registry holds it; one a workload runs from a public registry (Docker Hub, ECR Public, GitHub
   Container Registry) by the account that runs it, without a login. GitHub gives an App neither the list of an
   organization's packages nor a private one, so its registry isn't listed, and a private image a workload runs from
   it says that it needs a login.
3. **The scan.** Trivy's database is updated first, on its own. Then each image is pulled by digest with
   `trivy image --image-src remote --scanners vuln,secret`, one at a time (two processes can't share Trivy's
   cache). The images workloads run and each repository's latest image are always read, however long that takes;
   a repository's newest images pulled lately get what is left of 30 minutes. Every `background` image, and what the
   30 minutes didn't reach, is read in the background once no
   scan is running or queued (the top bar shows its progress), and the account is then scanned again, which pulls
   nothing and reports what those images hold. A scan that is asked for goes first: the background gives way after
   the image it is on, and goes on when the queue is empty. After a restart, unread images wait for the account's
   next scan. Trivy runs at the lowest priority, on
   at most half the cores (`GOMAXPROCS`, `--parallel`) and with a soft memory ceiling (`GOMEMLIMIT`). An image
   with no linux/amd64 build is asked for by a platform it has, and what turns out not to be an image (an
   attestation) is dropped and not asked for again. The registry login (ECR's 12-hour token,
   Container Registry's one-hour temporary user, or for a private GitLab project the registry
   token, which can only pull) goes to Trivy in a Docker configuration file written for that run
   and that registry host, never through `TRIVY_USERNAME` and `TRIVY_PASSWORD`, which Trivy would offer to the
   registries its database comes from too.
   An image is pulled once: one named by its digest never changes. After the pull Trivy writes its own bill of
   materials for the packages it read (`trivy convert`), which Keelson keeps beside the result (`imgsbom:…`), and
   after a newer database that is given to `trivy sbom` to match against it. That contacts nothing and takes a
   fraction of a second. The scan does it for every image in use and each repository's latest, whatever is left of
   the 30 minutes; an old build nothing uses keeps the last database's answer until the background has matched it,
   after which the account is scanned once more. Only an image named by a tag alone is asked for again, after 20
   hours, since the tag may have moved.
4. **What is kept.** `reduceReport` keeps each package, each vulnerability (with whether it is on CISA's list of
   known exploited vulnerabilities, read by `src/core/kev.ts` once a day, and how likely it is to be exploited: FIRST's
   EPSS score and percentile, and whether Metasploit has a module or nuclei-templates a template for it, read by
   `src/core/exploit-data.ts` once a day from each project's own file, checked before use, and joined again on every
   scan, so a stored image follows the next publication without a pull), the operating system and whether it is
   past its end of life, the user, the build date and the source repository, revision and base image labels. From
   the build history it tells the layers the base image brought from the ones the image's own build added, and
   marks each package and vulnerability with which it is in. The runtime an official image is built around is
   read from the variable it records its version in, and `src/core/eol.ts` says whether that release line still
   gets fixes (endoflife.date, once a day). A credential
   Trivy finds in a file keeps its kind and the file's path; the image's environment variables and build history
   are scanned in memory with the shared patterns and only the kind is kept. The result is cached per image
   (`img:<registry>/<repository>@<digest>` in `provider_cache`); the snapshot holds a summary of each, and one
   compact index per account (`imgindex`, `src/core/image-index.ts`) says which package and which vulnerability is
   in which image, as flat arrays of numbers, stored packed. The server reads it once per scan of the account and
   answers every list across images, and what an attack path says of an image, from it.
5. **Checks.** `src/core/image-checks.ts` defines four checks once, instantiated per platform (`AIM-`, `LIM-`,
   `GCM-`, `GLM-`): a known exploited vulnerability, critical or high vulnerabilities with a fix, an operating system or
   runtime past its end of life, and a stored credential. A finding is one per image repository, whatever the tag. Vulnerability findings
   are only for images in use, rated by exposure: internet-facing, running inside the network, or pulled lately.
6. **The page.** `src/server/images.ts` joins, inside one entity, each image with the workloads that run it, the
   hostnames that point at their load balancers, the repository that builds it and its findings. The builder is the
   repository the image's build attestation names, then its source label, the GitLab project whose registry holds it or a
   workflow that pushes an image of its name, and only when none says, the one repository with the image
   repository's own name. The view is built
   once per set of scans and kept until one changes; every list (`/api/images/list`, `/workloads`,
   `/vulnerabilities`, `/components`) is filtered and paged on the server, and the lists across images read the
   compact indexes rather than each image's full result. An image's page (`/api/images/detail`) says what the image
   is built on and where each vulnerability is fixed, by its layer and by comparing its application packages with
   the dependencies of the repository that builds it (`fixPlaces`). `/api/images/sbom` writes its software bill of
   materials (CycloneDX 1.6 or SPDX 2.3, `src/server/image-sbom.ts`) from the stored result.

The mock (`dev/mock/trivy.ts`) replaces Trivy, CISA's list and the support dates in tests and the mock dev server;
the mock registries hold an image with a build attestation each (`dev/mock/provenance.ts`).

## Keeping the databases current

`src/scanner-tools.ts` asks every 15 minutes (and a minute after start) whether a newer copy of each database a scan
has downloaded is out, and downloads it as soon as it is. Nothing large moves unless there is something newer:

- **Grype's**: `grype db check`, which reads one small file from Anchore (`latest.json`) and answers 100 when a newer
  database is listed; then `grype db update`, in turn with Grype's other commands on the database.
- **Trivy's vulnerability database**: the manifest it is published under, from the registries Trivy downloads from,
  in its order (`mirror.gcr.io/aquasec/trivy-db`, then `ghcr.io/aquasecurity/trivy-db`, tagged with the copy's schema),
  two small GETs at most and never the database. Its `org.opencontainers.image.created` is compared with when this
  copy was built (`trivy version`): Aqua builds one every six hours and pushes it minutes later, so a manifest made
  more than an hour after the copy holds a newer one. Trivy itself looks only a day after its copy was built
  (`NextUpdate`), so Keelson has it download into a folder beside its cache (`tools/trivy.next`) and swaps the `db`
  folder in, in turn with every other Trivy command; a failed download leaves the copy in place. The layer digest it
  downloaded for is remembered, so a registry date that is off never makes it download the same database every round.
- **CISA's list of known exploited vulnerabilities**: a conditional request (`If-None-Match`, `If-Modified-Since`),
  which CISA answers with 304 until the catalog changes.
- **FIRST's EPSS scores, Metasploit's module metadata and nuclei-templates' list of CVE templates**: a conditional
  request each, for the files a scan has read. A file that changed is read and checked like the first time (every row
  parses, and it holds at least what a whole copy does); one that fails the check, or can't be had, leaves the last
  good copy in use and is asked for again an hour later. `KEELSON_EXPLOIT_DATA=off` turns all three off.

A database no scan has downloaded yet is left to the first scan that needs it, so a Keelson that scans no code or
images downloads nothing. Trivy's Java index (about 1 GB, an index of JAR files rather than vulnerabilities) and
endoflife.date's support dates keep their own pace: Trivy refreshes the index three days after it was built, when an
image scan needs it, and support dates are read once a day. Every check and download is Keelson's own request, on the
default network. Settings → Scanners shows what the last check found, and Update now runs it at once (downloading a
database that isn't there yet). Scans still update on their own as before, for when Keelson was off.

## Sonar: the view from outside

Sonar (`src/providers/internet/`) is a provider without an API of its own. Its provider is `internet`, and
`PROVIDER_INFO.internet.perEntity` makes the account routes offer one account per entity (`ext_<entity ID>`) instead
of listing accounts from a credential; that account can't move to another entity. Its only credential is an optional
Shodan API key, and it is scanned after every other queued account, since it starts from their latest scans. Adding it
also queues the entity's accounts whose latest scan predates the lists it reads (`Provider.reads`).

1. **Starting point.** From `related` (below): the entity's Cloudflare and Route 53 zones and host records
   (`cloudflareZones`, `cloudflareDns`, `route53Zones`, `route53Dns`), Vercel and GitHub Pages domains, the addresses
   AWS holds and the ones it released, plus the entity's own domains. Names under a platform's shared domains
   (`*.vercel.app`, `*.github.io`…) are never the entity's.
2. **Discovery.** For each domain: CAA and nameservers from public DNS, valid certificates from crt.sh (one domain at
   a time, with retries), and with a key, Shodan's subdomains. Hostnames that AWS load balancer rules route by name
   join them. Then, when Amass is installed (`amass.ts`: `KEELSON_AMASS`, or `amass` on the PATH), Keelson starts an
   Amass engine with a home directory of its own, runs a passive enumeration of the domains limited to them
   (`-rigid`; no `-active`, brute forcing or alterations), reads the names back and stops the engine; the directory
   is deleted. The engine listens on port 4000 while it runs, and an engine that stops mid-run stops the scan's use of
   Amass with its own error. Names no
   connected DNS lists are looked up in public DNS.
3. **Into the cloud.** Each hostname's CNAME, alias or proxied origin is matched with the entity's AWS and Alibaba Cloud load balancers (a CLB, which has no DNS name, by its address)
   (`awsLoadBalancers`: each listener's rules in the order the load balancer tries them, the target groups they forward
   to and the targets registered there, with each target's public address and whether its security groups let anyone
   reach its port), and an A record with the addresses AWS holds (`awsExposure`: what has each address and the inbound
   rules that admit anyone), following CNAMEs through the entity's own hostnames. `routesFor` in `checks/routing.ts`
   gives the rules a request for a hostname can take. A
   header condition keeps the header's name only: its value can be a shared secret.
4. **Addresses.** Shodan is asked about addresses the entity's AWS accounts hold and addresses its DNS points at
   directly (or through a CNAME under its own domains). Private addresses, Cloudflare's, Vercel's and GitHub Pages'
   shared ones, released AWS addresses and AWS addresses no AWS account in the entity holds are left out. With a key,
   Shodan's API answers (at most once a second); without one, InternetDB. Only ports, products, versions, CVE IDs and
   the entity's own hostnames are kept.
5. **Checks and view.** The checks in `src/providers/internet/checks/` judge the result; `views.ts` stores the
   domains, hostnames (with their path into AWS), load balancers and addresses for the Attack surface page
   (`/api/surface`).

Nothing is sent to the entity's hosts, and every request is a GET (`test/internet.test.ts` fails otherwise). A
source it couldn't read is a coverage gap like any other: an account in the entity that hasn't been scanned since
Sonar was added makes `related` one, and the checks that need it are skipped; an AWS account not scanned since load
balancer routing was added makes `routing` one. Amass not being installed makes `amass` one, and nothing else.

## Checks that span providers

Some problems only show when a company's accounts on different providers are compared, for example a Cloudflare
DNS record that points at Vercel when no Vercel project in the company serves that hostname, or at a CloudFront
distribution none of its AWS accounts has. Each scan stores a few `links` in its snapshot (`ProviderLinks` in
`src/shared/api.ts`): Cloudflare, its DNS records that point at Vercel and at AWS, and the address of every A
record; Vercel, the domains its projects serve; AWS, its CloudFront domain names, load balancer names, buckets,
public addresses, account ID, and who its web origins' security groups let in on ports 80 and 443 (`awsOrigins`:
anyone, only Cloudflare's ranges, or other public ranges; never the ranges themselves); GitHub, the custom domains of
its Pages sites; Alibaba Cloud, the same kinds of list as AWS under `alibaba…` names (its OSS buckets, ALB and NLB names
and CDN domains, its addresses and released ones, its origins, load balancers and exposure, in AWS's shapes), and
Cloudflare also its records that point at Alibaba Cloud (`toAlibaba`). Cloudflare, AWS and Alibaba Cloud also share their zones and host records (`cloudflareDns`, `route53Dns`, `alidnsDns`), and AWS
its load balancers' routing and what its public addresses let anyone reach (`awsLoadBalancers`, `awsExposure`), for Sonar.
A list is left out when its scan couldn't read all of it. When an account is
scanned, the scanner merges every list from the latest scans of the other accounts in the same entity and passes
them to the checks as `related`. A list is only used when every account of the provider that publishes it
(`LINK_PROVIDER`) supplied it: if one hasn't been scanned yet, or left it out, the merged list is incomplete, it is
set aside (`related.unknown` names it), and the checks that need it are skipped. An incomplete list is never
taken for "nothing there". These checks (IDs `XP-…`) never look outside the
entity, and are skipped when the entity has no scanned account on the other provider. One Cloudflare check that
isn't an `XP-` check also reads them: ATS-001 (an exposed origin address) rates an origin that is one of the
entity's AWS or Alibaba Cloud endpoints by its security groups, and rates every other origin as it would without them.

The same lists answer "where is this?" for any finding (`src/server/locate.ts`, `GET /api/finding/:fp/located`). The
public addresses and known hostnames a finding names (in its resource, detail or evidence) are followed through the
DNS records of the entity's Cloudflare, Route 53 and Alibaba Cloud DNS zones, CNAMEs and load balancers to what holds
them: an instance, a load balancer, a Vercel project, a Pages site. An address no account holds is "not in your
accounts" when every cloud account in the entity lists its addresses, and "released" when one was seen to let it go.
When the finding is about a port (RDP, SSH, a database), the holder's open inbound rules or listeners say whether it
really is reachable. The finding view shows this as "In your infrastructure". It reads the finding's own entity only.

## Scoring

Every evaluation is pass or fail, weighted by severity (critical 10, high 6, medium 3, low 1). A category's
score is the weighted share of passing evaluations, and the posture score is the average of the categories,
so a category with thousands of DNS records can't drown out one with three notification checks. With several
accounts in view, the score is the average of the accounts' scores. Accepted risks and false positives don't
count against it.

## Triage and history

Triage (status, owner, due date, note, accepted-until) belongs to the fingerprint, not to a scan, so it
survives rescans. Every change is recorded in `triage_events`; together with which scans reported the
finding, that gives each finding its timeline and draws the lanes on the **Triaged** page. Accepted risk
reads as open again after its expiry date. Each change is recorded with the username of whoever made it.

## Users and roles

People sign in with a username and password (`src/store/users.ts`; scrypt hashes from
`src/server/passwords.ts`). Sessions are kept in memory and resolved to the user on every request
(`Auth.user` in `src/server/security.ts`), so a role change or a removed user applies at once. Until the first
admin exists, `/api/setup` creates it; off loopback, that needs the setup code printed at startup.

A role is one of `ROLES` in `src/shared/roles.ts`, each including everything the one before it can do. Reading
only needs a signed-in user. Every change carries `requirePermission(<permission>)` (`src/server/middleware.ts`),
and `PERMISSION_ROLE` says which role a permission starts at. `routes()` in `src/server/router.ts` throws when a
route that isn't GET has no such guard (or `anyone`, for signing in), so no change can be registered open to every
role. The web reads the same table through `useShell().can` to hide what a role can't do; the server's check is the
one that counts.

An admin can limit a user to some entities (`user_entities`, with a `limited` flag on the user so losing the last
entity leaves them seeing nothing rather than everything). `Repo.view(limit)` gives the entities and accounts such a
user may see, and everything they reach goes through it: `/api/session`, `resolveScope` in `withScope` (so another
entity's scope key is a 404), the accounts list, permalinks, owners, `every: true` scans and triage. Accounts and
entities a route changes are looked up with `ownAccount` and `ownEntity` (`src/server/access.ts`). Changes that reach
every entity (`INSTANCE_WIDE` in `src/shared/roles.ts`: checks, settings, networks, users) and creating, removing or arranging
entities are refused to a limited user whatever their role. Admins are never limited.

## Networks: how a request leaves

Every request goes through `src/core/net.ts`. `request()` is `fetch` until a network is chosen: a scan runs inside
`through(route, …)` (`AsyncLocalStorage`), so every request below it, however deep, takes the route of the account's
platform, and so do the scanners Keelson runs (`runChild` gives them the route's proxy and certificates in their
environment). Outside a scan, and for what Keelson reads for itself (`ownRequest`, `own()`: vulnerability catalogs,
scanners' databases, update checks, alerts), the default route applies. `test/networks.test.ts` fails when a file in
`src/` calls `fetch` or opens a connection itself.

A route is a proxy, certificates to trust, or both (`src/shared/networks.ts`). The transport is `node:https` with an
agent whose connections are tunnels: an HTTP `CONNECT` or a SOCKS5 handshake over `node:net`, then TLS with the
public authorities plus the route's own. Connections are kept per route and dropped when its network changes. A
network's certificates are trusted only on its own route. `src/networks.ts` resolves a platform to its route from
the `networks` and `network_use` tables, with the proxy's password read from the vault, and `checkRoute` asks the
platform one thing before a scan, so a network that is down fails the scan at once with its own error.
See [Networks](networks.md) for what people set up.

## Known addresses: whose addresses a rule lets in

People name address ranges on the Known addresses page (`known_addresses`, `src/store/addresses.ts`): an address or
CIDR range with tags, for every entity or for one. A check that judges who a rule or allowlist lets in (security
groups and their prefix lists on AWS and Alibaba Cloud, Google Cloud firewall rules, Cloud SQL and GKE authorized
networks, EKS public access ranges, ApsaraDB whitelists, Cloudflare IP access and WAF skip rules, Vercel's firewall
bypass, the web origins ATS-001, XP-006, XP-018, XP-037 and XP-012 judge) records every range it admits on the ports
in question, 0.0.0.0/0 included, in its finding's `evidence.admits` (`withAdmits` in `src/core/admits.ts`); web
origins carry theirs in `AwsOrigin.others` and `cloudflare`. Scans store ranges, never labels.

Labels are joined when findings are read (`admitsOf` in `src/server/scope.ts`), like triage: an `AddressBook`
(`src/shared/known-addresses.ts`) is built from the entries for every entity plus the finding's entity's own, and
kept until the list changes. A range takes the tags of every entry that holds it or that it holds, plus the built-in
labels: Internet for 0.0.0.0/0 and ::/0, Cloudflare and Private for those ranges, and Unknown for any part no entry
or built-in range covers. Two CIDR ranges never overlap partly, but a range can be covered by several smaller ones,
so coverage is computed over their union (`coveredBy` in `src/shared/cidr.ts`). A range wholly inside entries people
named reads as theirs alone ("VPN pool", not "VPN pool and private addresses"). IPv4 and IPv6 are compared as
numbers; the two families never match each other.

The entity's own public addresses are labels as well, and nobody keeps them by hand. Every scan stores what its
platform says of where the entity's traffic comes from (`addressHolders` in its snapshot, from each provider's
`holders.ts` or `runners.ts`): a cloud's NAT gateways, instances, load balancers and reserved addresses, GitHub's larger
runners, GitLab's runners, Cloudflare Gateway's dedicated egress, tunnel connectors and offices, Vercel Secure Compute
networks. A range that names one, in a rule of any account of the same entity, is labelled with what it is ("Own NAT
gateway", "Own CI runner", "Own egress address", "Own address", "Own network"), and says which and in which account. A
self-hosted runner GitHub or Gitea only names is looked for by that name among the entity's cloud machines (`machines`),
and takes the address the machine it finds goes out through. An address held for the entity alone isn't outside, on the
map or on an attack path; one a runner, tunnel or office was only seen at may be shared, so it is named and still counts.
They are read from each account's latest scan (`src/store/own-addresses.ts`), so when a gateway is gone from the next
scan, the label goes from every account's ranges with it. An internet gateway has no address of its own: it translates
those of the instances behind it.

Vendors' own lists are built-in labels too (`src/shared/public-ranges.ts` lists them, with where each is read from).
`PublicRanges` (`src/core/public-ranges.ts`, started by `src/main.ts`) reads each vendor's file (for Netskope, which
publishes no file, the first table of its documentation page) a little after start
and then once a day through `ownRequest`, with no credential and a conditional request where the vendor answers one,
and keeps the copies in `tools/public-ranges.json`. Each file is checked before use: every range must parse, none may
be wider than a /8 or a /16 or hold a private address, and each list must hold at least as many ranges as a whole copy
does; a file that fails any of it, or doesn't answer, keeps its last good copy and is tried again an hour later. The
lists reach every entity's book through `AddressRepo.setPublished`. Among built-in labels the narrowest list that
holds a range names it, so a GitHub webhooks address isn't also GitHub's, and of a list and the one it sits inside
(CloudFront in AWS) only one is said: the narrower when it holds the whole range, the wider when the range only holds
parts of both. People's tags still come first, and the Attack surface page and "In your infrastructure" read only the
tags of people's entries that hold an address (`ownTagsOf`), which say whose it is in the entity.

A label never changes a finding's severity: a tag says whose addresses they are, not that they are safe (a zero
trust service's egress ranges are shared by all its customers, as Cloudflare's are), and a list anyone with the
permission edits shouldn't lower findings. The finding view's "Who it lets in" groups the ranges under their labels,
the Findings page filters by label (`admits` in `src/shared/filters.ts`), the findings CSV has an `admits` column,
and "In your infrastructure" says when an address a finding names is in an entry.

Inventory works the same way. A Resources row stores the ranges it lets in (`ResourceRow.ranges`), and each cloud's
exposure and load balancer links carry theirs (`ranges`, any port, at most 50), which Sonar copies onto its address
and load balancer rows. `resources()` and `surface()` in `src/server/scope.ts` replace `ranges` with `admits` for each
row's entity when a page asks, and Sonar's address rows get `known`, the tags of the entries that hold the address.

## The map: one entity as a picture

The Map page asks `GET /api/map` for the scope on screen and draws one entity: entities are different companies,
nothing links them, and `?entity=<id>` picks which of the entities in view. No request is sent for it and it stores
nothing of its own: it reads what the latest scans kept. AWS's, Alibaba Cloud's and Google Cloud's scans keep a row
per resource, which the Resources page lists and the map draws. What a scan also publishes for other platforms'
checks (a load balancer's routing, a public address and what is open on it, a workload and its images) is joined to
the row it is about, so each thing is drawn once.

It is made in two steps (`src/server/map.ts`). **The structure** is what a scan decides: the things (a cloud's
resource rows, load balancers with their routing, public addresses and what is open on them, the endpoints DNS can
name, hosted projects, Pages sites, container workloads from the Images view, repositories something is built from,
and every hostname the entity's DNS, projects or Sonar know), the lines between them (a name leads to what serves
it, followed through other names for up to five hops; a load balancer forwards to its targets; what runs is built
from a repository), and the address ranges each thing's own rules name. It is made once per entity and set of scans
and kept in memory. **The reading** is joined on every request: who those ranges are, by the entity's known addresses
(the internet, Cloudflare, a tag, the entity's own addresses, or Unknown; private ranges aren't a way in from outside,
and neither is a range that holds only the entity's own addresses, which is drawn but doesn't count as outside), and the open findings on
each thing, matched by its ID or name in its account and location (by its ID alone where its platform's findings
carry it, as AWS's do), by its name for a hostname, or by its location for a project or a repository. So an edit to the known addresses or to triage shows on the map at once.

A thing lets a source in only when the outside reaches it at all: a rule open to anyone on a server without a public
address reaches nobody. A view narrower than the entity (one account, one platform) draws what those accounts hold,
with what leads to it and what it leads to in the entity's other accounts.

Where every box and line goes is plain geometry in `src/shared/map-layout.ts`, with no DOM, so the same map always
draws the same picture and a test can check it: columns for names, entry points, compute, data and code; inside a
column a box per account and region (or DNS zone); more than six things of one kind in one place folded into one
box until it is opened; and for who can reach what, one line per source across the top, a line dropping from it
beside each column, and a short arrow from that line into each thing it reaches, instead of one arrow per pair. The
page (`web/src/pages/Map.tsx`) draws that layout, pans and zooms it by a CSS transform, and lights a path by
setting attributes on the elements already drawn, so pointing at a box redraws nothing.

## Paths: how a thing is reached

Every page that shows a thing (an image, a finding, a resource, a zone's names, a project, a repository, an address
on the Attack surface page) can say how it is reached, and they all ask `GET /api/reach`. The answer is a walk over
the entity's map, not a model of its own (`src/shared/reach.ts`): back from the thing over the lines a load balancer
forwards along, to every step whose own rules let someone in or that a name in public DNS leads to. Each path is
who can send the request (by the known addresses), the names that resolve to its first step, and each step after it
with the listener and port, the rule's conditions and the target group that send requests on. An ECS service keeps
its target groups' names, so a load balancer's line into the service says which group it is. The other way, what a
thing leads to, is a tree. The Map's side panel works the same out from the map it already holds.

Every route is listed, not only the shortest (`routesOf`): each source, through each name or straight to the first
step's own address, through each target group a load balancer forwards to the thing along, and on to what the thing
forwards to. A line on the map keeps each listener, rule and target group it stands for (`MapEdge.legs`), which is
how one line becomes a route per target group. The routes are drawn as one diagram (`src/shared/route-layout.ts`,
plain geometry a test checks, drawn by `web/src/components/routes.tsx`): sources in the first column, names next,
then each step, with a target group as a box of its own between a load balancer and what it forwards to. Columns
are ordered to cross as few lines as they can, a line that skips a column passes through a gap of its own, and a
line that goes past Cloudflare's proxy or a load balancer is red. The list under it has every route in words, open
ones first.

The Resource finder (`GET /api/finder`) lists everything the accounts in view hold, on every platform, from the same
snapshots: resource rows, zones, hostnames, projects, repositories, workloads and images, one row each, counted by
kind and paged on the server. An address, a range or a hostname typed into it is looked up in each entity apart:
what holds it, which load balancer forwards to it, which names point at it, which rules let it in, whose it is by
the known addresses, and whether an account released it.

## Search across the app

The palette in the top bar (Ctrl+K, ⌘K or "/") asks `GET /api/search?q=…&part=quick|deep` for the scope on screen,
both parts at once, and shows each as it arrives. Pages, accounts and a few actions are matched in the browser,
and so are the saved queries and dashboards the person may see, for anyone who may run SQL: the palette asks
`GET /api/queries` and `GET /api/dashboards` when it opens and matches them with the SQL and Dashboards pages' own
text. A saved item belongs to no account or scan, so it is never in the server's index.

`quick` is answered from memory. The first search after a scan turns each account's latest scan into an index
(`src/server/search.ts`): for every finding and every row of its inventory (zones, projects, regions, resources,
repositories, and Sonar's hostnames, addresses, load balancers and domains), the row's text in lowercase and the
little a result shows. The index is kept until the account is scanned again or renamed. A search walks those
strings: a few milliseconds for a hundred thousand rows, in slices that step aside for other requests, and dropped
when the browser has already asked for the next search. Checks come from the catalog, known addresses from their
table (an address typed finds the entries that hold it). Triage is read when the search is made, so a finding is
found by an owner or a note set a moment ago and shows where it stands now.

`deep` is what scanners found inside repositories and images: packages by name and vulnerabilities by ID from each
account's dependency index (`dependencyNames` in `src/server/sbom.ts`), and images and their vulnerabilities through
the Images page's own lists. These are read from each account's cache on disk the first time after a scan, which
can take a second on a large registry; the palette shows a spinner for that part and lists the rest meanwhile.

One rule decides a match everywhere (`src/shared/search.ts`): what is typed is split into words, and a row matches
when its text holds every word. The text of each kind of row is defined once (`SEARCH_TEXT`) and used by the page
that lists it and by the index, so a group's count in the palette is the number of rows its page shows for the same
words, and "See all" lands on exactly those. Groups are ordered by how well their best row answers: the name typed
in full, then a name that starts with it, then a word of a name, then a mention.

A search never leaves its scope. The route is registered with the same guards as every scoped route, so the accounts
searched are the scope's, resolved among the entities the user may see; known addresses are those for every entity
and for the entities in view.

## SQL and dashboards: the data store

The SQL and Dashboards pages don't read `keelson.db`. They read the **data store**: a copy of Keelson's data in the
tables [data.md](data.md) describes, kept in SQLite under `datastore/` in the data folder, or in a PostgreSQL the
operator runs ([postgres.md](postgres.md)). It is a projection of the control store (`keelson.db`, through `Repo`):
made from it, rebuilt from it at will, and never written back. The catalog in `src/shared/data` (`catalog.ts` and
the table files in `tables/`) is the one description of its tables and columns: the writer's tables, both backends'
DDL, the schema beside the editor and docs/data.md all come from it.

```mermaid
flowchart LR
  subgraph Main process
    API[Routes<br/>/api/data, /api/queries,<br/>/api/dashboards]
    REPO[Repo<br/>keelson.db, read-write]
    PLANE[DataPlane<br/>scope, gate, status]
    HOST[WriterHost]
  end
  REPO -- "repo.changes,<br/>after each commit" --> PLANE
  PLANE --> HOST
  HOST -- IPC --> WRITER[Writer process<br/>keelson.db read-only,<br/>projectors]
  WRITER --> DS[(Data store<br/>SQLite datastore/<br/>or PostgreSQL)]
  API --> PLANE
  PLANE -- "SQLite: one job each" --> QP[Query processes<br/>read-only, authorizer,<br/>limits]
  QP --> DS
  PLANE -- "PostgreSQL: a query role<br/>per connection" --> DS
```

`src/data/plane.ts` (`DataPlane`) is all the rest of Keelson calls. It holds the writer's host
(`src/data/writer/host.ts`), the gate (`src/data/gate.ts`) and one engine: SQLite's query processes
(`src/data/sqlite/pool.ts`) or PostgreSQL's query roles (`src/data/postgres/runner.ts`). Status, schema and coverage
are answered from memory, without SQL. The writer and the query processes are child processes, not worker threads:
SQLite can't be interrupted from outside, and only a process can always be killed. They run at a lower priority than
the server, with memory worked out from the machine (`src/data/budget.ts`, sized in
[deployment.md](deployment.md#the-sql-data)). `KEELSON_DATA_BACKEND=off` starts none of it.

### How a change reaches the data store

1. The repositories say what they changed (`src/store/changes.ts`): a scan finished or was pruned, triage changed,
   an entity or account changed, known addresses, check overrides or settings changed. Each `Change` is emitted
   after its write commits, so no route can forget one, and a write that rolls back says nothing.
2. `DataPlane.notify` passes it to `WriterHost`, which sends it to the writer over IPC, in order, and restarts the
   writer with a backoff when it dies. Work that stopped it twice in a row is left out until something it is made
   from changes: an account's own work (its tables, an image or repository, a day of history) at that account's next
   scan, an entity's pass at a scan of any of the entity's accounts or a change to its accounts, and the global
   tables at the next change of accounts, settings, checks or addresses (never at triage, which they aren't made
   from). A rebuild an admin asks for tries everything without an account of its own again (build steps, entity
   passes, the global tables), and the list is kept in memory, so restarting Keelson clears it (`#retry` in
   `src/data/writer/host.ts`).
3. The writer (`src/data/writer/writer.ts`) queues work by class, so triage, account and address changes overtake
   scan work, and reads what it needs from `keelson.db` on its own read-only connection
   (`src/data/writer/control.ts`), one short read at a time, so scans can always write. The vendors' address lists
   are the one thing it doesn't read there: the main process holds them, and sends them in the writer's init message
   at every start and as a `published` change whenever a list changes. The writer applies them to every batch before
   anything reads it, so ranges are labelled as the pages label them, and it never fetches a list itself.
4. Projectors (`src/data/project/`, registered in `PROJECTORS`) turn an account's latest scan, its findings and
   triage, an image's or repository's cached result, or an entity's accounts together into rows. They are pure:
   they read no clock but the one given, and write nothing. An entity pass computes what joins across the entity's
   accounts (who a range lets in, where an image runs and who builds it, what Sonar saw on a finding's addresses,
   how each thing is reached and the attack paths into it) a minute after a projection, and never across entities.
   Each entity projector says what it reads besides the scans (`alsoReads`: the triage of some or every check, the
   known addresses and vendors' lists, the writer's day, the settings), and the writer keeps a hash of those per
   projector and entity: a triage change, an edited known address or a new day queues the entity's pass, and the pass
   runs only the projectors whose hash changed. Reach and attack paths are made with the pages' own functions
   (`entityMapOf`, `entityView`, `entityAttackPaths`), whose map is kept per store so the writer's batches share it.
5. The sink (`src/data/writer/sqlite-sink.ts` or `pg-sink.ts`) replaces the account's rows table by table, in short
   transactions, and records each table's state for the account (`table_status`: read, partial or unknown, with a
   reason such as "Not scanned yet"). Until it is done, the account counts as behind, and results say so. A table
   Keelson doesn't fill on the account's platform yet (one whose `filledBy` leaves the platform out) is unknown, "Keelson
   doesn't read this on <platform> yet". An entity table's state comes from its pass: when an entity projector throws,
   its tables keep their rows, marked partial ("Keelson couldn't join this entity's accounts"), as long as the entity's
   accounts are the ones the rows were joined over and none left or joined since its last run; otherwise (and always
   in a rebuild, whose tables are new) they are emptied and marked unknown, so no row joined with an account that left
   stays behind and partial never stands for no rows.

Every ten minutes and at start the writer compares the control store with the data store and queues what differs,
so a change missed while it was restarting is caught up; once a day it refreshes what depends on the date (overdue
findings, expired accepted risks, images no longer pulled lately, history from before its window: 90 days, or the
retention period when shorter).

**Builds.** With no data store, or a damaged one, the writer builds it whole; until then the pages say they are
preparing. On SQLite each build is a generation file (`store-<n>.db`), written beside the current one and named in
`current.json` once it is done; on PostgreSQL it is a schema swapped in at the end. Each table's shape and each group's
projector version (`PROJECTOR_VERSIONS`) are stored with it, so a release that changes a group's tables rebuilds that
group alone, while queries keep reading the previous tables ([upgrading.md](upgrading.md#what-happens-on-upgrade)).
Names that shipped are kept: a renamed table or column answers to its old name for one release line.

### The path of a query

1. `POST /api/data/query` (`src/server/routes/data.ts`) needs the `query` permission (Viewer). The view's scope key
   is resolved for this user on this request, as on every scoped route; one they may not see is a 404.
2. The plane refuses at once while the data store is being prepared, has failed or is stopping, when its disk is
   nearly full, or while an account of the scope is moving between entities.
3. `checkText` (`src/shared/data/sql-text.ts`) checks the text before any database sees it: one statement, starting
   with `SELECT`, `WITH` or `VALUES`, named parameters only, and nothing naming Keelson's internal tables.
4. `queryScope` (`src/data/scope.ts`) turns the view into what the query may read: the entities it covers, each with
   all its accounts, and the view's own accounts when it narrows an entity.
5. The gate runs a fixed number of queries at once and queues the rest, each user's share limited and the user running
   fewest served first; a full queue is "busy" (429).
6. The engine runs it:
   - **SQLite.** A query process takes the job, on a read-only connection to the current generation. Inside one read
     transaction it makes a view for each table the query names, over exactly the physical tables of the scope's
     entities (each entity's rows are in tables of their own, under random names) and narrowed to the scope's
     accounts. An authorizer (`src/data/sqlite/authorizer.ts`) then lets the statement do nothing but read those views,
     with allowlisted functions. The views are dropped when the transaction ends, which is committed rather than rolled
     back: SQLite forgets a connection's schema when it rolls back a schema change, and reading a generation with
     a thousand entities' tables again took half a second a query. The process is killed, never interrupted, when the query runs out of time, memory or
     temporary space, or the browser leaves; rows pass through the server as bytes, under the row and size caps.
   - **PostgreSQL.** Each connection of the query pool signs in as its own query role, which can read Keelson's tables
     and nothing else. A grant made on the owner's connection lets that connection's row-level security see the scope's
     accounts for this query only; the policies fold the grant's lists into the plan when the query is planned, and a
     guard makes a plan run under any other grant see nothing. The statement runs in a read-only transaction under
     `statement_timeout`, and the connection is rolled back and reset before its next job.
7. The plane adds which tables the query read, a note for each account whose data in them is partial, unknown or not
   scanned yet, and how fresh the data is, and logs one line about the query: never its SQL, a value or an account ID.

Saved queries and dashboards (`src/store/saved.ts`, the `saved_queries` and `dashboards` tables of `keelson.db`) hold
definitions only, never results or a scope. A dashboard's widgets each run as a query with the viewer's own access
and view, so sharing one never shows anyone what they couldn't query themselves; one shared with an entity runs only on
that entity's accounts in the view (`dashboardScope`). Sharing with an entity or with every
entity needs the `share` permission (Analyst). The built-in dashboards are `STARTERS` in `src/shared/data/starters.ts`.

## Code layout

```
src/
  bin.ts, cli.ts        the keelson command: Node.js version check, then the command line
  main.ts               start(), which wires everything up
  networks.ts           which network a platform's requests use, and the test of one
  core/                 Cloudflare's client, inventory and checks, and the engine every provider shares
    sources.ts          every Cloudflare data source: label, token permission, setup-screen probe
    cloudflare.ts       read-only API client: retries, rate limits, pagination, coverage
    inventory.ts        one scan's REST reads; analytics.ts holds the GraphQL reads
    checks/             check modules, one file per area, registered in checks/index.ts
    engine.ts           runs the modules, de-duplicates, fingerprints, scores
    net.ts              every outbound request: through the network chosen for the platform, or plain fetch
  providers/            the Provider interface, the registry, Cloudflare's adapter and the full check catalog
    vercel/             Vercel: read-only client, sources, inventory, checks, views, token checks
    aws/                AWS: signed read-only client, ways to sign in and roles, sources, inventory, checks, views
    alibaba/            Alibaba Cloud: signed GET-only client, sources, inventory, policy reduction, checks, views, AccessKey checks
    github/             GitHub: App client (JWT, read-only installation token), sources, inventory, checks, views, App checks
    gitlab/             GitLab: GET-only client for gitlab.com or an instance the user hosts, sources, inventory, checks, images, views, token checks
    gitea/              Gitea: GET-only client for an instance the user hosts, sources, inventory, checks, views, token checks
    internet/           Sonar: crt.sh and Shodan client, discovery from the entity's accounts, checks, views
  store/                SQLite: migrations (db.ts) and one repository per concern
  data/                 the data store behind SQL and dashboards: the plane, the writer and its projectors, SQLite's query
                        processes, and Keelson's own PostgreSQL client and engine
  server/               Hono app: routes/, guards, validation, presentation
  shared/               API types and logic shared with the web app (no Node, no DOM)
web/src/                React app: routes.tsx lists every page
dev/mock/               mocked Cloudflare, Vercel, AWS, Alibaba Cloud, GitHub, GitLab and Gitea APIs, and crt.sh and Shodan, for tests and `npm run dev -- --mock`
scripts/                dev runner, and the generators of docs/checks.md, docs/permissions.md and docs/data.md
test/                   node:test suites
```

See [CONTRIBUTING.md](../CONTRIBUTING.md) for how to add a check.
