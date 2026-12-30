<p align="center">
  <img src="docs/images/logo.svg" width="72" height="72" alt="">
</p>

<h1 align="center">Keelson</h1>

<p align="center">
  <strong>One place for the security of your whole infrastructure.</strong><br>
  Self-hosted and read-only. Connect the cloud, edge and hosting platforms you run on: Keelson checks how everything is set up, finds the risks between them, and tracks every finding until it's fixed. Code, cloud activity and runtime are next.
</p>

<p align="center">
  <a href="https://github.com/r4reetik/keelson/actions/workflows/ci.yml"><img src="https://github.com/r4reetik/keelson/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/r4reetik/keelson/actions/workflows/codeql.yml"><img src="https://github.com/r4reetik/keelson/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
  <a href="https://github.com/r4reetik/keelson/releases"><img src="https://img.shields.io/github/v/release/r4reetik/keelson" alt="Latest release"></a>
  <a href="https://github.com/r4reetik/keelson/pkgs/container/keelson"><img src="https://img.shields.io/badge/docker-ghcr.io-2496ED?logo=docker&logoColor=white" alt="Docker"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/r4reetik/keelson" alt="MIT license"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="docs/checks.md">All checks</a> ·
  <a href="docs/permissions.md">Permissions</a> ·
  <a href="docs/deployment.md">Deployment</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/overview-dark.png">
  <img src="docs/images/overview.png" alt="The Keelson overview: posture score, open findings, overdue and unowned findings, and what to fix first">
</picture>

Point Keelson at your Cloudflare accounts, your Vercel teams, your AWS, Alibaba Cloud and Google Cloud accounts, your Google Workspace, your GitHub organizations, your GitLab groups, the Gitea you host yourself, or any mix of them, and it
scans them (one, or dozens across several companies), scores them, and tracks every finding until it's fixed:
who owns it, when it's due, and which risks were accepted and until when. It runs on your machine or your
server, and only ever reads. Use it for one platform or several: a company's accounts on every platform sit
together in one entity, and checks that span platforms catch what no single dashboard shows. Sonar, its
external attack surface module, then looks at each entity from the internet: the hostnames under its domains,
the addresses they point at, and what is open there.

Keelson is growing into one place for the security of everything you run: it already reads your GitHub
organizations' settings and security alerts; next come the code itself, where that code is deployed and who can
reach it, cloud activity such as CloudTrail and VPC flow logs, runtime security, and an AI penetration tester that
works from all of it. See the [roadmap](#roadmap).

> Keelson is an independent open-source project, not affiliated with or endorsed by Cloudflare, Vercel, AWS, Alibaba Cloud, Google, GitHub, GitLab or Gitea.
> Its interface is built with [Kumo](https://github.com/cloudflare/kumo), Cloudflare's open-source design system.

## Quick start

```bash
docker run -d --name keelson -p 127.0.0.1:4317:4317 \
  -v keelson-data:/data \
  ghcr.io/r4reetik/keelson:0.27
docker logs keelson
```

That's the whole install: Keelson ships as this one image, for Intel and Arm, and needs nothing but Docker. Open
http://localhost:4317 and create the admin account with the setup code that `docker logs keelson` shows. Then
choose a platform (Cloudflare, Vercel, AWS, Alibaba Cloud, Google Cloud, Google Workspace, GitHub, GitLab or Gitea), add its token, access key or role, AccessKey, service account key or GitHub App, pick the accounts,
teams or organizations it should scan, and the first scans run. `127.0.0.1:` keeps it reachable from this machine only; to run it for a team, see
[below](#run-it-for-a-team-docker).

## What it checks

### Cloudflare

Its own checks, plus every insight from Cloudflare Security Center, imported and
de-duplicated against those checks. Many of them correlate data that no single Cloudflare
screen shows together, so they find problems a settings review or Security Center won't. Some go
further and check configuration against the last week of traffic from Cloudflare's analytics:
managed rules that log attacks without blocking them, `.env` files being served, plain-HTTP APIs.

| Area | Examples |
|---|---|
| Attack surface | Proxied origins whose IP is published by another record, SPF or MX; origins reachable without Cloudflare; admin tools (Grafana, n8n, Jenkins…) with no Access in front; tunnels or Spectrum publishing SSH or RDP; subdomain takeovers confirmed with a live check; lame NS delegations |
| Traffic | From the last 7 days of analytics: managed rules overridden to log while matching attacks, attack-scored requests answered, leaked-password logins not stopped, `.env` or `/.git/` served, plain HTTP, TLS 1.0 clients, rules that never match, bots on login pages |
| Identity & access | Members without 2FA, too many Super Administrators, external members, 2FA not enforced; account API tokens with no IP restriction, no expiry, unused, or write access to every zone |
| Zero Trust | Access groups or policies open to everyone or a webmail domain, leaked service tokens, CORS with credentials, one-time PIN beside SSO, Gateway without TLS inspection or logging, WARP that users can switch off, broad private routes, outdated cloudflared, idle seats |
| TLS & HTTPS | SSL mode below Full (strict), TLS 1.0/1.1 (zone or per hostname), no HSTS, legacy ciphers, proxied hostnames no certificate covers, expiring edge, Origin CA, custom, client and mTLS certificates |
| WAF & bots | Managed rules not deployed or switched to log-only, exceptions keyed on a header anyone can send, IP Access allowlists for whole countries or networks, weakened DDoS protection, mTLS that nothing enforces, URL normalization off, malicious scripts found by Page Shield, secrets hard-coded in transform rules |
| DNS | Hostnames pointing at deleted tunnels, dangling CNAMEs to cloud resources (takeover risk), private IPs, stale records, DNS-only load balancers handing out origin IPs, DNSSEC off, no CAA |
| Email | Missing or permissive SPF, DMARC not enforcing, SPF over 10 lookups, weak DKIM keys, DMARC reports silently dropped, no MTA-STS, catch-all forwarding, failing senders in DMARC reports |
| Platform | Workers reachable on workers.dev, public R2 buckets, R2 CORS open to any site, credentials in plain-text Worker or Pages variables, public Pages previews |
| Monitoring | Missing notifications, failing Logpush jobs, insecure or failing alert webhooks, Access apps rejecting thousands of logins |
| Change risk | In the last 7 days: security rules turned off, Access policies widened, zone security settings lowered (who and when, from the audit log) |
| Cost & usage | Paid plans on zones with almost no traffic |

### Vercel

Teams on any plan, and personal (Hobby) accounts. Keelson reads environment variable names and types,
never their values.

| Area | Examples |
|---|---|
| Deployments | Preview deployments open to anyone, *.vercel.app production URLs that skip the custom domain, pull requests from forks deploying with your secrets, protection bypass secrets, deploy hooks, cron jobs anyone can trigger, previews that never expire |
| Secrets | Secrets Vercel itself flags as readable, keys and tokens stored as plain text, secrets with a `NEXT_PUBLIC_`/`VITE_` prefix shipped to browsers, production secrets shared with previews or downloaded to laptops by `vercel env pull`, credentials written into build commands, team-wide shared variables, no Sensitive policy on the team |
| Identity & access | SAML SSO or two-factor authentication not required, too many Owners, members outside company domains who can deploy, open invitations and requests to join, integrations that can change every project, access tokens that leaked, never expire or sit unused, the global OIDC issuer |
| WAF & bots | Firewall off, bot protection off on public sites, OWASP rules left in log mode, wide IP ranges that bypass the firewall, no rate limiting |
| DNS, TLS & monitoring | Domains about to lapse with auto-renew off, unverified project domains, expiring custom certificates, log drains writing public S3 objects or sending over HTTP, failing drains |
| Platform | Node.js versions past end of life, production builds over a year old, directory listing, public source maps, projects deployed outside Git |

### AWS

One account per access key, or many through a role Keelson assumes in each, read in every enabled region. Keelson reads configuration only: never the
objects in a bucket, the rows in a database, a secret's value or a policy document's text. Environment
variables of Lambda functions, ECS tasks and CodeBuild projects, and start-up scripts, are scanned for
credentials in memory, and only the variable's name and the kind found are kept.

| Area | Examples |
|---|---|
| Identity & access | Root user without MFA or with access keys, console users without MFA (critical when they are administrators), access keys that are old or unused, a missing or weak password policy, administrators holding long-lived keys, users, groups and roles whose own policies let them make themselves administrators, roles any AWS account or any GitHub repository can assume, roles and bucket policies that let in an AWS account outside the entity, customer managed policies that allow everything, internet-facing instances that run with administrator access, Cognito identity pools that hand AWS credentials to anyone, user pools without MFA |
| Attack surface | Public S3 buckets (policy or ACL, after the bucket's and the account's Block Public Access, and whether CloudFront serves them), security groups open to the internet on SSH, RDP, database ports or everything, rated by what they are attached to (something with a public address, something private, or nothing), publicly accessible databases, Redshift clusters, MQ brokers and OpenSearch domains, public database snapshots, EBS snapshots and machine images, resource policies that let anyone in (Lambda functions, ECR repositories, SNS topics, SQS queues, EventBridge buses, KMS keys, secrets), Systems Manager documents and CodeBuild builds shared with everyone, EKS API endpoints open to the internet, Kafka clusters that accept unauthenticated clients, Lambda function URLs without authentication, transit gateways that join shared VPCs on their own |
| Secrets | Credentials written into start-up scripts (instances and launch templates), Lambda, ECS task, CodeBuild, Elastic Beanstalk, Batch, Glue, Amplify and App Runner environment variables and arguments, CodeBuild source URLs, CloudFormation stacks' parameters, outputs and templates, and Step Functions definitions, and Parameter Store parameters named like secrets but not kept as SecureStrings. Only the kind is reported. Secrets Manager secrets that haven't changed in a year or aren't used, KMS keys without rotation or scheduled for deletion |
| TLS, HTTPS & WAF | CloudFront distributions and load balancers that serve plain HTTP or accept TLS 1.0 and 1.1, CloudFront reaching its origin over HTTP, distributions and internet-facing application load balancers without a web ACL, web ACLs with no rules, databases, caches and OpenSearch domains that accept connections without TLS, SNS deliveries over plain HTTP, certificates in use that won't renew before they expire, expired IAM server certificates |
| DNS & origins | Route 53 records that still point at a CloudFront distribution or S3 bucket the entity no longer has (anyone can claim those), at a deleted load balancer (dead, but not claimable), at an address Keelson saw leave the entity's accounts (AWS gives it to another customer), or at an AWS address nobody in the entity holds; CloudFront origins whose S3 bucket no longer exists |
| Platform & monitoring | Instances and launch templates that still allow IMDSv1, unencrypted EBS volumes and volumes not encrypted by default, unencrypted databases, caches, warehouses, OpenSearch domains and file systems, databases without backups, DynamoDB tables without point-in-time recovery, deprecated Lambda runtimes, EKS versions past standard support, privileged ECS containers, ECR images that aren't scanned or whose tags can be overwritten, CloudTrail not recording every region, log files without validation, GuardDuty and AWS Config off and VPCs without flow logs where workloads run, internet-facing load balancers without access logs, EKS clusters and web ACLs that keep no logs |

Per-region settings are only judged where something runs, so an empty region doesn't fill the list.

**Inside EKS clusters**, once a cluster lets Keelson in (an access entry and a read-only ClusterRole, see
[docs/eks.md](docs/eks.md)), Keelson reads the cluster's own Kubernetes API with the identity it already uses for the account. It finds:
- role bindings that give anonymous or every signed-in user access, or cluster-admin to users, groups and service accounts;
- workloads whose service account can take over the cluster or read every Secret;
- workloads that can take over their node (privileged, the host's network or processes, the container runtime's socket);
- credentials in environment variables;
- databases put on an internet-facing load balancer.

Each workload is rated by whether the internet reaches it. From AWS alone, Keelson also finds:
- nodes whose IAM role any pod can take;
- accounts outside the entity that can administer a cluster;
- pods that act as an administrator role.

### Alibaba Cloud

One account per AccessKey, read in every region ECS lists. Keelson asks for a custom RAM policy
that names only the reads it makes, because Alibaba Cloud's ReadOnlyAccess policy also reads the files in your
OSS buckets and the values of your secrets. Function Compute environment variables, instance start-up scripts and
launch templates are scanned for credentials in memory, and only the variable's name and the kind found are kept.

| Area | Examples |
|---|---|
| Identity & access | The main account with an AccessKey or without MFA, RAM users who sign in without MFA (rated with whether the account requires MFA at sign-in, and critical when they are administrators), RAM users allowed to create their own AccessKeys, one RAM user used both by a person and by programs, AccessKeys that are old or unused, a weak password policy, administrators holding AccessKeys, users, groups and roles whose policies let them make themselves administrators, roles any Alibaba Cloud account or any GitHub repository can assume, roles and bucket policies that let in an account outside the entity, custom policies that allow everything, internet-facing instances that run with administrator access |
| Attack surface | Public OSS buckets (ACL or policy, after the bucket's and the account's Block Public Access; critical when anyone can write or ActionTrail delivers the audit log there, and pointing to private origins when Alibaba Cloud CDN serves one), security groups open to the internet on SSH, RDP, database ports or everything (rated by what they are attached to, with drop rules taken into account), CLBs and NLBs that pass SSH, RDP or a database port from anyone (which security groups don't show, since backends must admit the load balancer), internet-facing Linux instances that take SSH passwords, RDS, Tair (Redis) and MongoDB whitelists that admit every address (critical with a public endpoint), Tair and MongoDB that let clients in the VPC connect without a password, ACK clusters with a public API server, Function Compute HTTP triggers that need no authentication, custom images shared outside the entity, instances still in the classic network |
| Secrets | Credentials in start-up scripts (instances and launch templates) and Function Compute environment variables, KMS keys without rotation or scheduled for deletion, KMS secrets that haven't changed in a year |
| TLS & HTTPS | ALBs and CLBs that serve plain HTTP or accept TLS 1.0 and 1.1, CDN domains without HTTPS, databases that accept connections without TLS |
| DNS & origins | Alibaba Cloud DNS records that point at an OSS bucket, load balancer or CDN domain the entity no longer has, or at an address Keelson saw leave the entity's accounts |
| Platform & monitoring | Instances and launch templates whose metadata service answers without a token, disks not encrypted by default (one finding per region, with how many disks in use aren't), databases without TDE, ActionTrail not recording every region and event, VPCs without flow logs where workloads run, running instances without Security Center's agent |

Compared with Prowler's Alibaba Cloud checks, Keelson leaves out the ones that test compliance wording or a
purchase rather than exposure: Log Service alert rules for the CIS benchmark, Security Center's paid editions,
PostgreSQL logging parameters, SQL audit retention, and versioning, logging and HTTPS-only policies on every
OSS bucket.

### Google Cloud

Every project a service account can see, with the IAM it inherits from its folders and organization. Keelson asks
for a custom role that lists only the reads it makes (Add accounts shows the gcloud commands), because most Google
Cloud APIs only accept a full-access OAuth scope, even to read, and Google's Viewer role reads data in some services.
Metadata, start-up scripts and environment variables are scanned for credentials in memory, and only the key's name
and the kind found are kept. An API a project hasn't enabled reads as empty, not as a gap.

| Area | Examples |
|---|---|
| Identity & access | Grants to allUsers or allAuthenticatedUsers on the project or above it, service accounts with Owner, Editor or another administrator role, the default service accounts' automatic Editor, keys someone downloaded (old, unused, or allowed by organization policy), people who can act as every service account in the project or as one that can take it over, custom roles that let their holders give themselves more, accounts outside the organization's domains (personal Gmail accounts rated higher), service accounts of projects outside the entity, API keys without restrictions or able to call Gemini, old HMAC keys, domain restricted sharing off, no security contact |
| Workload identity | Providers for GitHub, GitLab.com and other shared issuers without an attribute condition, and grants that let CI in any repository act as a service account or use the project's roles (critical) |
| Attack surface | Firewall rules open to the internet on SSH, RDP, databases, admin ports or everything, judged by the instances they reach (with deny rules of higher precedence taken into account); public buckets (critical when anyone can write), BigQuery datasets, Pub/Sub topics, KMS keys, secrets and Artifact Registry repositories anyone can use; Cloud SQL open to 0.0.0.0/0; GKE control planes anyone can reach; disk images shared with everyone; serial console access; functions and Cloud Run services anyone can call, and ones that run as an account that can take over the project |
| Compute & GKE | Instances on the default service account with access to every API, internet-facing instances whose account can take over the project, project-wide SSH keys, OS Login off or without 2-Step Verification, Secure Boot off; GKE legacy ABAC, static credentials, pods that can use the node's credentials, nodes on the default service account, versions GKE no longer offers, the Kubernetes Dashboard, no network policy |
| Secrets | Credentials in instance, template and project metadata and in Cloud Run and function environment variables, KMS keys and secrets that don't rotate, credentials stored in container images |
| TLS & data | Load balancers that accept TLS 1.0 or 1.1, HTTP front ends that don't redirect, public web backends without Cloud Armor, Cloud SQL that accepts unencrypted connections, has no backups or flags that widen logins, Memorystore without AUTH or TLS, BigQuery datasets shared outside the entity |
| DNS | Cloud DNS zones without DNSSEC or signed with RSASHA1, and records that point at a bucket or address the entity no longer has, or at another platform's resource it doesn't have |

Compared with Prowler's Google Cloud checks, Keelson leaves out the ones that judge availability or a CIS benchmark's
wording rather than exposure: log metric filters and alerts, Access Approval, VPC Service Controls, customer-managed
encryption keys where Google's encryption is on, deletion protection, automatic restart, instance group autohealing,
bucket versioning, lifecycle and logging, and PostgreSQL logging flags.

### Google Workspace

One organization, read as one of its super administrators through a service account with domain-wide delegation,
limited to read-only scopes (Add accounts shows them, ready to paste into the Admin console). Settings come from
Google's Cloud Identity Policy API and are judged for the whole organization and for every organizational unit or
group that sets them differently, so an exception made for one team is a finding of its own.

| Area | Examples |
|---|---|
| Identity & access | 2-Step Verification not enforced (or turned off for a unit), super administrators and other administrators without it (critical for super administrators), people without it per unit, super administrators who can sign in without a security key, fewer than two or more than four super administrators, administrator and other accounts nobody has used for 90 days, a weak password policy, less secure apps, self-service recovery for super administrators, long sessions, Advanced Protection unavailable |
| Apps | Third-party apps that can reach any Google service, internal apps trusted wholesale, anyone installing Marketplace apps, and apps people gave access to their mail, Drive, calendars or the directory in the last 30 days |
| Sharing | Drive files shareable with anyone outside without a warning, publishing to the web, shared drives open beyond their members, calendars shared outside with their details, Chat with any outside account, external spaces, files and incoming webhooks; groups reachable from outside, owners adding outside members, groups that already have them |
| Email | Automatic forwarding outside the organization, outside SMTP servers, spoofing, attachment and link protections off or set to take no action, POP and IMAP, mail delegation |
| Monitoring | Google's alerts for leaked passwords, suspicious sign-ins, government-backed attacks and new administrators turned off or sent to nobody |

Across platforms: a Google Cloud administrator who signs in to Workspace without 2-Step Verification, or whose account
is suspended or unused, and a Google Cloud role granted to a Workspace group with members outside the organization.

### GitHub

Every organization a GitHub App you register is installed on, and every repository it can read. Keelson reads
settings and the alerts GitHub's own code security raises, and each repository's manifest and lock files to keep
a software bill of materials (SBOM) with Anchore's [Syft](https://github.com/anchore/syft),
[Grype](https://github.com/anchore/grype) and [Grant](https://github.com/anchore/grant), when they are installed.
Its GitHub Actions workflows are judged for what they let someone outside the organization do, by Keelson's own
checks and by [zizmor](https://github.com/zizmorcore/zizmor), which runs offline on the same files.
It doesn't read or run your code, and never reads a leaked secret's value. It also reads its workflows for the images
they push, so each image can be followed back to the repository that builds it.

| Area | Examples |
|---|---|
| Identity & access | Two-factor authentication not required, a base permission that lets every member write to every repository, members who can create public repositories, fork private ones, make private repositories public, or delete and transfer repositories, too many owners, deploy keys that can push, other GitHub Apps that can change every repository |
| Change risk | Default branches that take changes without a pull request, that keep an approval after new commits are pushed, that allow force pushes or deletion, or whose review rule administrators can skip. Classic branch protection and rulesets, the repository's and the organization's, count alike. Public repositories whose published releases and tags can still be changed |
| Secrets | Leaked secrets GitHub found and nobody resolved (critical while GitHub says the secret still works), public repositories without secret scanning, push protection off. In workflows (found by zizmor): a container registry password written in the file, an uploaded artifact that can hold the checkout's token, one field of a JSON secret that logs don't mask |
| Platform | Open critical and high code scanning alerts, Dependabot alerts off, public repositories code scanning has never analysed, Dependabot security updates off where Dependabot has found something |
| Deployments | Public repositories that can run jobs on your self-hosted runners (critical when a runner keeps state between jobs and outside contributors' pull requests run without approval), pull requests from forks of private repositories that get secrets or a write token, workflows whose GITHUB_TOKEN can write by default, workflows that can approve pull requests, any third-party action allowed to run. Workflows that someone outside can start and that run their pull request's code or put their text in a script, rated by what the job holds; and what zizmor finds in workflows and composite actions: a write to GITHUB_ENV in a job outsiders can start, the retired set-env and add-path commands turned back on, a condition that trusts a bot by `github.actor` or that is always true, a cache an outsider can fill |
| TLS & HTTPS | Webhooks that skip certificate checks or send over plain HTTP, Pages sites that don't enforce HTTPS |
| Supply chain | Open critical and high Dependabot alerts, dependencies with a vulnerability attackers are exploiting (CISA's catalog), with a critical or high vulnerability or one likely to be exploited soon (FIRST's EPSS), or known to be malicious; third-party actions used by a tag that can be moved; projects that install dependencies without a lock file; dependencies under a strong copyleft license. A monorepo's findings name the project in it that uses each package, directly or through another package, and the smallest upgrade that fixes it. In workflows (found by zizmor): an action named almost like a well-known one, or from an archived repository |

### GitLab

Every top-level group an access token reaches, on gitlab.com or on an instance you host, with the projects in it
and its subgroups. An instance that only answers inside your VPN is reached through the network you choose for
GitLab (see [docs/networks.md](docs/networks.md)).

| Category | Examples |
|---|---|
| Identity & access | A group that doesn't require two-factor authentication, many owners, projects that can be shared with outside groups, deploy keys that can push |
| Change risk | Default branches developers can push to without a merge request (rated lower when the project has been idle for a year), force pushes allowed, approvals that survive new commits or that the author can give, maintainers pushing past merge requests |
| Secrets | Webhooks that deliver over plain HTTP, deploy tokens that can write and never expire |
| TLS & HTTPS | Webhooks that don't verify the receiver's certificate |
| Supply chain | The same dependency findings as GitHub's, from each project's SBOM, and pipelines that include configuration from outside the group by a ref that can be moved; vulnerabilities, end-of-life systems and stored credentials in container images that are in use |

Across platforms: a DNS record on Cloudflare, Route 53 or Alibaba Cloud DNS that points at GitLab Pages when no
Pages site in the entity uses it, and AWS and Alibaba Cloud roles that GitLab CI can assume from any project, from
groups outside the entity, or from a branch anyone with access can push to. CI/CD variables are never read (GitLab's API returns their values). Images in private
and internal projects need [a registry token](#gitlab-1) beside the access token; without one they are listed but not scanned.

### Gitea

Every organization the token's user belongs to on a Gitea instance you host, and every repository in it. Gitea
runs on your own servers, so Keelson asks for the instance's address with the token, and reaches it through the
network you choose for Gitea when it only answers inside your VPN or presents your own authority's certificate
(see [docs/networks.md](docs/networks.md)). Forgejo serves the same API.

| Category | Examples |
|---|---|
| Identity & access | Members who sign in without two-factor authentication (rated higher for owners; Gitea tells only a site administrator), many owners, a team other than the owners that administers every repository, people outside the organization who can push to or administer a repository, deploy keys that can push |
| Change risk | Default branches that take pushes without a pull request (rated lower when nobody has changed the repository for a year), rules that allow force pushes, approvals that survive new commits, administrators who can merge past the rule |
| Attack surface | Public repositories the instance hands to a request with no sign-in (confirmed with one request without the token), private repositories pushed to another server by a push mirror |
| Secrets | Organization and repository webhooks that deliver over plain HTTP |

With Syft, Grype and Grant installed, each repository's dependencies are read as GitHub's are (an SBOM from its manifest and lock files, never the code), with the same findings: exploited, vulnerable and malicious packages, actions used by a tag, missing lock files and strong copyleft licenses. Gitea Actions workflows are judged as GitHub's are, by Keelson's own workflow checks and by zizmor, in the folder Gitea runs (`.gitea/workflows` when it holds a workflow). Container packages and Gitea Actions' own settings aren't read yet.

### Container images

Images in Amazon ECR, Alibaba Cloud Container Registry (Enterprise Edition), Google Artifact Registry and GitLab's container registry, and the
images your workloads run from public registries such as Docker Hub, scanned with Aqua's
[Trivy](https://github.com/aquasecurity/trivy), which the Docker image includes. Every image these registries hold
is scanned, none sampled: every repository and every tag, and the untagged builds ECR and Artifact Registry keep. What matters most is read
first: every image a workload runs, images pulled in the last 30 days (something runs them that Keelson can't
see, such as a Kubernetes cluster), and the newest image of each repository. Older builds nothing runs or pulls are
read only in the background once the scan is over, so a large registry doesn't make a scan longer, and each image is
pulled only once. Each image is followed from the repository that builds it (its own source label, the GitLab
project whose registry holds it, or a workflow that pushes an image of its name) to the workloads that run it (ECS
services, Elastic Container Instance groups, Function Compute functions built from an image, Cloud Run services) and to how the
internet reaches them: an internet-facing load balancer with the hostnames that point at it, or a public address
with an open port.

| Area | Examples |
|---|---|
| Supply chain | An image in use with a vulnerability attackers are exploiting (CISA's catalog), with critical or high vulnerabilities that have a fix, or built on an operating system release or a runtime (Node.js, Python, nginx…) past its end of life. The same vulnerability is rated higher in a service the internet reaches than in one inside the network, and images nothing runs are listed without findings. Each vulnerability also says how likely it is to be exploited (FIRST's EPSS score, and whether Metasploit has a module or nuclei-templates a template for it), which orders and filters the lists without changing a finding's severity |
| Secrets | A credential stored in an image: in a file, in an environment variable of the image, or in its build history. Critical when anyone can pull the image |

Every scanned image has a software bill of materials, to download as CycloneDX (with its vulnerabilities) or SPDX,
and the same inventory across all of them: each package, runtime and operating system the images are made of, at
each version, with how many images hold it and whether it is vulnerable or past its end of life. Keelson tells the
base image's layers from the image's own, so a component says whether the base image brought it. A runtime an
official image installs from a tarball (Node.js in `node`, Python in `python`) is in no package list and no scanner
matches vulnerabilities to it; Keelson reads its version from the image and checks its release line against
[endoflife.date](https://endoflife.date).

Each vulnerability says where it is fixed: in the base image (it came with a layer the base brought), in the
repository's code (it still depends on a vulnerable version), by a rebuild (the code already moved on and the
image is behind it), or in the image's own build. Keelson keeps the packages, the vulnerabilities and the kind and
place of each credential, never an image's files or a credential's value. Scanners run at the lowest priority on
at most half the machine's cores, so a scan doesn't take over a laptop. The workloads of EKS clusters that let Keelson in are read
with how the internet reaches them. ACK and GKE workloads and Lambda functions built from an image aren't read yet. GitHub
doesn't let a GitHub App list an organization's packages or pull a private one, so images in GitHub Container Registry are
scanned only when a workload in a connected cloud account runs them and they are public.

### Sonar: external attack surface

Sonar looks at an entity from outside, starting from what its connected accounts know: their domains, DNS records,
the addresses AWS and Alibaba Cloud hold and the hostnames their load balancers route. It finds more hostnames under those domains in
certificate transparency logs (crt.sh), Shodan and [OWASP Amass](https://owasp.org/www-project-amass/) (the Docker image
includes it; on the domains of every connected account), looks them up in public DNS, and asks Shodan
what it has seen open on the entity's addresses. Each hostname is then followed into AWS or Alibaba Cloud: the load balancer its DNS
names, internal or internet-facing, the listener rules that match it, and the targets behind them, down to whether a
target's own public address and security groups let anyone skip the load balancer. It is passive: nothing is sent to
your hosts. Turn it on with **Watch from the internet**, on the Attack surface page or an entity's card under
Accounts; a Shodan API key is optional, and can be added later from the Internet account's menu. The **Attack
surface** page lists every hostname with what serves it and its path into the cloud, every load balancer with its rules and
targets, every address with its open ports, known vulnerabilities and what its security groups let anyone reach, and
every domain with where its DNS lives and who issues its certificates.

**Copy asset scope**, on the same page, copies an entity's own domains and public addresses, one per line, to paste into
a tool that takes a list of assets to test or discover, such as ARTEX's "Asset scope" box. It reads the entity's
accounts, so it works without Sonar. Such tools test every line, and take a hostname as its whole domain, so the list
holds only domains whose DNS an account hosts or Google Workspace verified, and addresses a cloud account holds. What
was left out, and why, is shown on request: a domain a Vercel project or Pages site serves (it may be a customer's), a
zone that isn't active, a subdomain's zone without its parent, an account whose last scan was incomplete. A DNS zone in
your account counts as yours, so delete zones of domains you no longer own. Addresses are the ones held at the last
scan: copy the list again before each test, and check that you are allowed to test what is in it.

| Area | Examples |
|---|---|
| Attack surface | Databases and caches Shodan has seen open (Redis, MongoDB, Elasticsearch and others that need no password by default are critical), remote administration open to the internet (SSH, Remote Desktop, VNC, SMB, the Docker API, Kubelet), software with known vulnerabilities on the entity's addresses, the origin of a Cloudflare-proxied hostname that anyone can find by searching Shodan for the hostname, a load balancer's target that anyone can reach without the load balancer (critical when the rule signs visitors in first), a load balancer that still routes a hostname no DNS record points at it |
| TLS & HTTPS | A recent certificate for the entity's names from an authority its CAA records don't allow |
| DNS | Domains whose DNS no connected account serves, so their records go unchecked, and public hostnames that point at an internal load balancer |

Shodan's data is from its own scans, so these findings are marked **Likely**. When an AWS or Alibaba Cloud account in the entity holds
the address, its security groups are read alongside: a port Shodan saw that no group lets anyone reach any more is
rated one step lower, and says so. Addresses are only asked about when
an AWS or Alibaba Cloud account in the entity holds them or the entity's DNS points straight at them: not a platform's shared
addresses, and not an address a cloud was seen to release, which belongs to someone else now.

### Across providers

Checks that compare a company's accounts on different platforms in the same entity:

- **Origins that skip Cloudflare.** A hostname proxied through Cloudflare whose AWS or Alibaba Cloud load balancer or instance, or Compute Engine instance, also
  accepts web traffic from the whole internet, so an attacker who finds the origin skips your WAF, rate limits and
  bot rules. The same for a Vercel site behind Cloudflare whose *.vercel.app URLs are public.
- **Dangling records.** A Cloudflare DNS record that points at a CloudFront distribution or S3 bucket that none of
  the entity's AWS accounts has, a Cloudflare, Route 53 or Alibaba Cloud DNS record that points at Vercel when no
  Vercel project serves it, a Cloudflare or Alibaba Cloud DNS record that points at GitHub Pages when no Pages site in
  the entity's GitHub organizations uses it, and records on one cloud's DNS (or Cloudflare's) that point at an OSS
  bucket, load balancer or CloudFront distribution the entity's accounts on the other cloud no longer have. Cloud DNS
  records are compared with all of these, and with GitLab Pages, and every DNS platform's records with the entity's
  Cloud Storage buckets.
  Whoever claims the missing resource serves your hostname.
- **Released addresses.** Keelson remembers the public addresses each AWS, Alibaba Cloud and Google Cloud account holds. When one
  disappears between scans (a deleted instance, a released Elastic IP, EIP or static address) and a Cloudflare, Route 53, Alibaba
  Cloud DNS or Cloud DNS record still points at it, that record is reported: the cloud hands the address to another customer. An AWS address nobody in the entity ever
  held is only noted, at low severity, since it is usually a vendor's server or an account that isn't connected.
- **Who is inside the entity.** With several AWS or Alibaba Cloud accounts in an entity, a role one of them trusts
  from another is internal; a role, bucket policy or shared image that trusts an account outside the entity is reported.
  On Google Cloud, a service account of another project in the entity is internal, and the domains of the entity's
  Google Workspace decide which people and groups are.
- **Who signs in to the cloud.** A Google Cloud administrator whose Workspace account has no 2-Step Verification, or
  is suspended or unused, and a Google Cloud role granted to a Workspace group with members outside the organization.
- **Where a finding is.** Any finding that names an address or a hostname shows where it is in the entity: the DNS
  record, the CNAME or load balancer it goes through, and the instance, load balancer, Vercel project or Pages site that
  holds or serves it, with a link to it. A Cloudflare Security Center report of an exposed RDP server, for example, says
  which instance holds the address and whether its security groups really let anyone reach port 3389, or that none of
  the entity's AWS and Alibaba Cloud accounts holds it, or that one released it.
- **From a GitHub push to the cloud.** An AWS or Alibaba Cloud role, or a Google Cloud service account reached through workload identity federation, that GitHub Actions (or GitLab CI) can use is compared with the entity's GitHub
  organizations: a role that trusts an organization outside the entity is reported, and so is one that anyone who
  can push to the repository can assume, from any branch or from a default branch that takes changes without review.

A comparison only runs when every account it depends on has been scanned and could read what it needs; otherwise
the check is skipped, not passed.

Every check, with why it matters and how to fix it, is listed in [docs/checks.md](docs/checks.md).

Each finding explains why it matters, how to fix it, and the evidence behind it, step by step. It links
to the right page in the provider's dashboard or console. Findings from heuristics (name patterns, sampled analytics)
and traffic are marked **Likely**, and ones a live check confirmed are marked **Confirmed**. A finding that
was fixed and came back is marked **Reopened**. Every check links to the provider's documentation, and every
finding has its own page with a history of each scan and triage change, to share by link.

## What you get

<table>
  <tr>
    <td width="50%"><img src="docs/images/findings.png" alt="Findings grouped by check, with status tabs, filters and owners"></td>
    <td width="50%"><img src="docs/images/finding.png" alt="A finding with its evidence, fix steps and triage panel"></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/images/triaged.png" alt="The Triaged page: each finding's current state and a lane showing how it moved over time"></td>
    <td width="50%"><img src="docs/images/accounts.png" alt="Accounts grouped into entities, with scores and daily scan switches"></td>
  </tr>
</table>

- **Search.** Ctrl+K (⌘K) from anywhere: type a hostname, an address, a CVE, a package, a resource, a repository, a check ID or a finding's owner, and go to it. Results are grouped by what they are, with how many there are and a link to the page that lists them all. It searches the accounts in view, stays inside the entities you may see, and doesn't hold up typing on any laptop.
- **Overview.** Whether things got better or worse over the last scan, 7, 30 or 90 days, in one line, then the numbers with their change: score, critical and high findings, failing checks, attack paths, and what is new, resolved, overdue and unowned. Next come the checks that got worse and improved, and the score of each area and platform. The details are further down: the failing checks to fix first (one row per check, however many places it appears), the worst attack paths, each new and resolved finding, and with several accounts, how they compare. Accepting a risk, or a check that couldn't run, never counts as an improvement.
- **Findings.** Tabs for open, overdue, unowned and new findings; filter, search, sort, and group by check, zone or account. Triage one at a time (J and K move through the list) or in bulk, changing only the fields you pick: status, owner (suggested from the owners already in the entity), due date, note. Accepted risk takes an expiry date and reopens when it lapses. Each severity has an SLA, and findings past it are flagged overdue. Exports contain exactly what the list shows.
- **Map.** One entity's infrastructure as a picture: names, load balancers, what runs, data and code in columns a request crosses from left to right, with a line wherever one leads to the next. The internet, Cloudflare, each tag of your known addresses and public ranges nobody named each have a line across the top, with an arrow into everything their addresses are let into, so "what can the internet reach, and what can only the office reach" is one look. Point at anything to light up its path and see its open findings and the vulnerabilities in what it runs; click it for the rest. Search, show only what one source reaches or only what has findings, and fold or open large groups.
- **Attack paths.** Where a way into something the internet or a known address reaches (a vulnerability attackers are exploiting, an open admin port or database, an API anyone can call, a stored credential) meets the role it runs as: each path from who can send the request, through the names and load balancers it passes, to what that role can read or do. Rated from how open it is, how sure the way in is and what the role reaches, worst first, with filters, a search, Copy and CSV. A vulnerability the scan confirmed is a sure way in when attackers are exploiting it, when it is critical, or when a public exploit exists for it (a Metasploit module or a nuclei template). A way in that is a vulnerability names it: point at it for the CVEs, the package and the version that fixes each, in the image or server they are in, and click it for the list. A finding that is a way in says which paths it is part of, an image's page does the same, and triaging a finding takes it off them.
- **Compliance.** How the accounts in view stand against ISO/IEC 27001:2022, PCI DSS v4.0.1, SOC 2 (the criteria a Type 2 report is about), ISO/IEC 42001:2023, NIST CSF 2.0, CIS Controls v8.1 and the HIPAA Security Rule, from Keelson's checks on every connected platform. Each requirement is compliant, partially compliant, not compliant or can't be determined, with the reason: critical findings open, only smaller ones left, a risk you accepted, a permission Keelson lacks, or evidence to show yourself, such as a policy or a review. A requirement that is mainly about configuration reads compliant when its checks hold, with any evidence an assessor will still ask for listed beside it. The page starts with what to decide: which check to fix first and how many requirements it holds back, which permission would settle more, and which section or account is furthest behind. Pick the accounts in scope (your cardholder data environment, for PCI DSS) with the view picker, and export the checklist as CSV. It's an indication, not an assessment or a certificate.
- **SQL and dashboards.** Ask your own questions in SQL about your findings, triage, inventory, dependencies, images and DNS, and build dashboards from them. The **SQL** page runs a query over the accounts in view, with every table and column described beside the editor, and shows the result to copy or download as CSV. A query only reads, and sees only the entities you may see. Save your queries, put them on dashboards of numbers, tables and bar, line and donut charts, with parameters people pick when they open one, or start from a built-in dashboard (posture, internet exposure, supply chain, triage, coverage, entities side by side) and make it your own. Share a query or dashboard with an entity or with every entity, and export or import a dashboard as a file; it runs with the access of whoever opens it. Keelson keeps a copy of its data for these pages, in SQLite in its data folder or in a PostgreSQL you run. [docs/data.md](docs/data.md) describes every table and column, and [docs/postgres.md](docs/postgres.md) covers PostgreSQL.
- **Triaged.** Everything you've triaged in one place: where each finding stands now, a lane showing how its status moved over time (including when a scan stopped finding it), and a feed of every change.
- **Zones** (Cloudflare). A settings grid for every zone: TLS, HSTS, DNSSEC, WAF, rate limits, bots and more.
- **Projects** (Vercel). Every project: who can open its previews and *.vercel.app URLs, fork protection, the firewall and its managed rules, how many secrets are Sensitive.
- **Regions** (AWS). Every enabled region: what runs there, whether GuardDuty is on, and its open findings, plus each account's global resources.
- **Resources** (AWS, Alibaba Cloud, Google Cloud, Google Workspace). Every instance, load balancer, bucket, database, function, cluster, security group or firewall rule, user, role and service account, in the platform's words: where it is, how the internet reaches it, and its open findings. Regions are a filter, named, and only the ones in use; for Google Workspace, organizational units stand in for them, with every user, group and domain.
- **Repositories** (GitHub, GitLab, Gitea). Every repository, filtered by language or visibility, with picked ones copied as `owner/repo` or downloaded: how its default branch is protected, secret scanning and push protection, open security alerts, what it depends on, its Pages site and its open findings. Each repository's page lists its projects (every part of a monorepo, with its ecosystems, lock file and base images), every package with where it's used, its known vulnerabilities and license, and downloads the SBOM as CycloneDX, SPDX or Syft JSON.
- **Dependencies** (GitHub, GitLab, Gitea). Every package across your repositories' SBOMs, filtered by vulnerability status (exploited, has a fix, no fix yet, malicious), severity, package manager, repository, license risk, direct or not, runtime or development, and the triage of its findings, with each package's repositories and findings a click away. A Vulnerabilities tab lists each CVE with the packages it affects, and a Licenses tab is Grant's report: every license with its risk class. Filter by language as well as package manager. Tick packages, vulnerabilities or licenses (or every one that matches) to copy the repositories they affect as `owner/repo` or links, the IDs or the upgrades to make, or download them as CSV. Packages export as CSV.
- **Images** (AWS, Alibaba Cloud, GitHub, GitLab). Every container image Keelson scanned, most exposed first: its registry, whether a workload runs it and whether the internet reaches that workload, its vulnerabilities, the operating system and runtime it is built on, the repository that builds it and its findings. A **Running** tab lists each workload with its images and how it is reached; **Vulnerabilities** works across every image (which images have this CVE, which of them face the internet, which a newer base image would fix); **Components** is the inventory: every package, runtime and operating system at each version, with where it is and whether it is vulnerable or unsupported. An image's own page shows the chain from repository to registry to workloads, what it is built on, the credentials stored in it, each vulnerability with where to fix it, and downloads its SBOM. Every list loads a page at a time. Tick rows to copy images, digests, repositories, workloads, hostnames, components or upgrades, or download them as CSV; a repository's page lists the images it builds.
- **Activity** (Cloudflare). Seven days of audit log, filtered down to changes, with destructive actions highlighted.
- **Value** (Cloudflare). What you pay for, the traffic and threats it handled, and features your plans include but that are switched off.
- **Audit report.** A print-ready report for auditors and management (use the browser's Save as PDF). Findings also export as CSV and JSON.
- **Daily scans and alerts.** Posts new findings at or above a chosen severity to Slack or any webhook.
- **Check tuning.** Disable checks that don't apply, or override their severity.

## Several accounts and companies

Keelson watches as many accounts, teams, projects, organizations and groups as you add, on every platform, from one credential or
many. Accounts are grouped into **entities**: a company, legal entity or team that owns them. An entity can hold
accounts on every platform. You decide how they're shown, and can
change it at any time on the **Accounts** page:

- **Pick the view.** The picker in the top bar has a tick box for every entity and every account: tick an entity
  for all of its accounts, or any accounts you want to see together, or **All accounts**. Beside it, the platform
  picker does the same by platform, with each platform's accounts beneath it. Every page, the score, the
  audit report and the exports follow them. Links in alerts open the right account.
- **Keep companies apart.** Turn off **Show in All accounts** for an entity and its accounts never appear in the
  combined view or its report; they're only shown when that entity or account is chosen. Entities that belong
  together stay combined.
- **Per-entity settings.** Each entity has its own company email domains (so a member from a sister company
  isn't "external", but one from an unrelated company is) and its own Slack channel or webhook, so alerts
  never cross between companies.
- **Arrange.** Rename accounts, move them between entities, reorder entities and accounts, and leave an
  account out of the daily scan.

Accounts are scanned one after another, each with its own token or access key. When several accounts are in view, the
posture score is the average of the accounts' scores, so a small account counts as much as a large one.

## Create the tokens and access keys

### Cloudflare

In the Cloudflare dashboard, go to **My Profile → API Tokens → Create Token** and use the
**Read all resources** template, which grants read access only. Before you create the token, choose
**Add more** under Permissions and add **Account · Account API Tokens · Read**: the template leaves it
out, and the checks on the account's own API tokens need it. Include the accounts you want to scan: one token can cover several accounts. Accounts that belong to
another company usually need their own token, created by someone with access to them.

If you'd rather grant the minimum, Add accounts has a pre-filled link with the read
permissions Cloudflare lets a link include (Account API Tokens among them), and lists the rest to add yourself. It checks the
token against every permission before you connect. Anything it can't read is listed with the
permission it needs, and the checks that depend on it are **skipped, never passed**
([full list](docs/permissions.md)). Logpush job listings are the one thing no read permission
covers: Cloudflare only exposes them with a write permission, so Keelson reads Logpush health from
analytics instead.

### Vercel

In Vercel, go to **Account Settings → Tokens** and create a token. Set its scope to the team to scan, or
**Full Account** for every team you belong to and your personal projects, and give it an expiration date.
Vercel tokens can't be limited to reading: a token can do what its user's role allows. Keelson only ever
sends GET requests to Vercel (a test fails on anything else) and never asks for environment variable values.
What each team role can read is in [docs/permissions.md](docs/permissions.md#vercel).

### AWS

Keelson signs in to AWS in one of four ways, chosen in Add accounts:

- **An access key.** In each AWS account, go to **IAM → Users → Create user**, name it keelson, leave console access off, and
  attach AWS's managed **SecurityAudit** policy. Then open the user's **Security credentials** and create an
  access key ("Application running outside AWS"). Paste the key ID and the secret into Keelson.
- **This machine's role**, when Keelson runs on AWS: an ECS task role, EKS Pod Identity or an EKS service account role (IRSA),
  or an EC2 instance profile. Nothing is pasted or stored, and nothing expires. On EC2 with Keelson in Docker, set the
  instance's metadata hop limit to 2. See [docs/deployment.md](docs/deployment.md#on-aws-with-its-role).
- **A certificate**, through IAM Roles Anywhere, when Keelson runs outside AWS: a trust anchor for your certificate authority,
  a role and a profile, and a certificate for Keelson.
- **An OIDC token** the platform Keelson runs on gives it: a Kubernetes service account token file, or Google Cloud's or Azure's
  metadata service, traded for a role through an OpenID Connect provider in IAM.

**EKS clusters**, to be read from inside, take two more steps each: an access entry that puts the identity
Keelson signs in as into the Kubernetes group `keelson-readers`, and Keelson's read-only ClusterRole. Add accounts
shows both, and [docs/eks.md](docs/eks.md) explains them. Keelson uses no other credential for this, and never
reads Secrets.

SecurityAudit reads configuration only: it can't change anything and can't read what is stored in your
buckets or databases. Temporary keys pasted by hand (the ones starting with ASIA) aren't accepted because they expire
within hours; the other ways give Keelson sessions it renews itself. The IAM actions each source
needs are in [docs/permissions.md](docs/permissions.md#aws).

**Many accounts through a role.** Whichever way Keelson signs in, it can assume a read-only role in each account to scan,
typed in or listed from an AWS organization. Add accounts shows the role's trust policy and a CloudFormation template that
creates it: deploy it as a stack in one account, or as a StackSet to every account of an organization. The role trusts Keelson
only with the entity's external ID, which Keelson makes, so a role set up for one entity can't be reached from another; a role
that lets Keelson in without it isn't added. Each session is limited to SecurityAudit and the ECR and Amplify reads below, whatever
else the role allows, and the identity Keelson signs in as then needs only `sts:AssumeRole`.

To have the images in ECR scanned, add an inline policy to the user or role that allows `ecr:GetAuthorizationToken`,
`ecr:BatchGetImage` and `ecr:GetDownloadUrlForLayer` on every resource (Trivy, which scans them, is in the Docker
image; run from a clone, install it on the same machine). All three only read: Keelson asks ECR for a registry login that lasts twelve
hours, and Trivy pulls each image with it to look inside. Trivy never gets Keelson's own credentials. Keelson itself uses the
other two to read which platforms an image was built for and, where an image was pushed with a build attestation, which
repository and commit built it. Without the policy, images are listed with where they run, and not scanned. To have Amplify apps' environment variables checked for credentials,
allow `amplify:ListApps` and `amplify:ListBranches` in the same way: SecurityAudit leaves them out, and both only read.

### Alibaba Cloud

In Add accounts, choose Alibaba Cloud and copy the policy it shows. In each account's RAM console, create a custom
policy with it (**Permissions → Policies → Create Policy**, JSON editor), then a RAM user named keelson with
**Using permanent AccessKey to access** and no console access, give it that policy, and paste its AccessKey ID and
secret into Keelson. The policy names only the reads Keelson makes; Alibaba Cloud's ReadOnlyAccess policy would also
let it read the files in your OSS buckets and the values of your KMS secrets. An AccessKey belongs to one account, so
each account needs its own; STS tokens aren't accepted because they expire within hours, and the main account's own
AccessKey is reported as a finding. The RAM actions each source needs are in
[docs/permissions.md](docs/permissions.md#alibaba-cloud).

One action in the policy reads data rather than configuration: `cr:PullRepository`, which lets Trivy pull images
from Container Registry to scan them, with a registry login that lasts an hour. Remove it (and
`cr:GetAuthorizationToken`) from the policy if you don't want images pulled: they are then listed, not scanned.

### GitHub

Keelson reads GitHub as a GitHub App that you register and own, so it isn't tied to anyone's account and each
organization's owners can see and remove it. In Add accounts, type the organization's name and follow the link:
GitHub's App registration opens with read-only permissions and no webhook already chosen. Create the App, copy its
**App ID**, generate a **private key**, then **Install App** on the organization. Paste the App ID and the whole key
file into Keelson. One App covers every organization it's installed on; to install a private App on more than one,
make it public under its **Advanced** settings (the key stays yours, so nobody else can use it).

On every scan Keelson asks GitHub for a token limited to reading what it checks, even if the App was given more.
That request is the one POST Keelson sends to GitHub; everything else is GET. The permissions each source needs
are in [docs/permissions.md](docs/permissions.md#github).

To keep an SBOM of each repository, give the App **Contents: Read-only**. The Docker image includes Anchore's
Syft, Grype and Grant, which do the work, and zizmor, which reads the workflows; run from a clone, install them on the same machine. Keelson fetches only manifest and lock files, workflows and
Dockerfiles, never the code, and makes a repository's SBOM again only when one of them changes. zizmor runs offline, is never given a token, and of what it
prints only the audit, its severity and confidence, the file and the line are kept, never a line of the workflow. Grype keeps its
vulnerability database, about 3 GB, in the data folder and downloads it from Anchore on the first scan. From then on
Keelson asks every 15 minutes whether Anchore has published a newer one, and downloads it as soon as it is out, as it
does for Trivy's database and CISA's list of known exploited vulnerabilities.

### GitLab

In the top-level group you want to scan, open **Settings → Access tokens** and add a token with the role **Owner**,
an expiry date, and only the **read_api** scope: it reads through the API and can change nothing. A group access
token belongs to the group, not to a person; on a plan without them, a personal access token of one of the group's
Owners works the same. With a lower role, the group's security settings, webhooks, deploy keys and deploy tokens
aren't shown, and their checks are skipped. In Keelson, enter the address you open GitLab at (`https://gitlab.com`,
or your own instance's) and the token. Keelson only sends GET requests to that address's `/api/v4`, never follows a
redirect, and never asks for CI/CD variables. The Accounts page shows when the token expires.

To have the images in private and internal projects scanned, add a second access token with the role **Reporter** and
only the **read_registry** scope, and paste it as the **registry token**. Keelson refuses one with any other scope, and
uses it only to pull those images from your instance's container registry. A deploy token doesn't work here: GitLab
won't say what it can do. To add a registry token to a group you already connected, replace its credential on the Accounts page.

### Gitea

Sign in to your Gitea as an owner of the organizations to scan (a service account in each organization's Owners
team works well: Gitea shows branch rules, webhooks, deploy keys and collaborators only to someone who administers
the repository). Under **Settings → Applications**, generate a token with access to all repositories and **Read**
for **organization**, **repository** and **user**, and nothing else: a token with read scopes can change nothing.
To learn which members sign in without two-factor authentication the account must be a site administrator and the
token also needs **admin: Read**; without it that one check is skipped. In Keelson, enter the address you open
Gitea at (`https://git.example.com`) and the token. Keelson only sends GET requests to that address's `/api/v1`
and never follows a redirect. If the instance only answers inside your VPN, or its certificate is from your own
authority, an admin first adds that network on the **Networks** page and chooses it for Gitea.

### Sonar (Shodan, optional)

Sonar needs no credential. A Shodan API key adds the product and version on each open port and the subdomains
Shodan knows; without one, Keelson asks Shodan's free InternetDB, which gives open ports and known vulnerabilities.
Copy the key from your [Shodan account](https://account.shodan.io/) when you turn Sonar on, or later under
**Accounts → the entity's Internet account → ⋯ → Add a Shodan API key**.

## Run it for a team (Docker)

```bash
docker run -d --name keelson -p 4317:4317 --stop-timeout 30 \
  -v keelson-data:/data \
  ghcr.io/r4reetik/keelson:0.27
```

Open it and create the admin account with the setup code from `docker logs keelson`. Until the admin exists,
nobody without that code can do anything, so create it before you tell anyone the address. Then add accounts in
the browser, and add your team on the **Users** page. Tokens are stored in the volume.

If an authenticating proxy such as Cloudflare Access already decides who gets in, you can turn Keelson's own
sign-in off with `KEELSON_AUTH=none`; everyone the proxy lets through is then an admin. Behind a TLS-terminating
proxy, also set `KEELSON_TRUST_PROXY=1` so session cookies are marked Secure. Data lives in `/data`; back up that
volume (its `datastore/` folder can be left out). `--stop-timeout 30` gives Keelson time to stop the processes behind
the SQL page cleanly. [docs/deployment.md](docs/deployment.md) covers Compose, Cloudflare Access, reverse proxies,
backups and sizing.

To run it on AWS with HTTPS, backups and updates set up for you, `cd deploy/aws && ./deploy.sh` asks a few questions
and creates the rest: see [deploy/aws](deploy/aws/README.md).

## Users and roles

Everyone signs in with their own account: a username and password, or single sign-on through your identity
provider (Okta, Microsoft Entra ID, Google, Keycloak, Authentik or any other that speaks OpenID Connect). The first
person to open Keelson creates the admin account; the admin adds everyone else on the **Users** page, with a
one-time password to hand over (each person then chooses their own), or lets them sign in through a provider:
only the people added, anyone the provider lets in with one role, or the people in groups you name, each group
with its role. [docs/sso.md](docs/sso.md) covers setting it up. Every role sees every page:

| Role | Can |
|---|---|
| Viewer | Read everything, export findings and reports, run SQL, and keep their own saved queries and dashboards. Changes nothing else |
| Analyst | Also triage findings (status, owner, due date, notes), run scans, and share queries and dashboards with an entity or with every entity |
| Manager | Also connect and remove accounts, replace credentials, edit entities and their alerts, keep the known addresses, and turn checks off or change their severity |
| Admin | Also add and remove users, change their roles, change Keelson's settings and the networks its requests go through, and rebuild the SQL data under **Settings** |

A role applies to every entity, unless the admin limits the person to some entities: an agency can give a client's
people their own entity and nothing else. Someone limited to some entities sees only those entities' accounts,
findings, scans, exports and reports ("All accounts" is their entities), and their role applies there. They can't
create, remove or reorder entities, or change what applies to every entity (turning checks off, settings, networks, users,
known addresses for every entity); a limited manager keeps their own entities' known addresses. Their queries see
only their entities, and they share queries and dashboards only with those entities, never with every entity. When the
SQL data is in a PostgreSQL that hasn't been hardened as [docs/postgres.md](docs/postgres.md) describes, they can't run
SQL at all, since PostgreSQL's statistics and activity views would tell them about other entities' data.
Admins always see every entity. Private queries and dashboards are their owner's alone, admins included.

Each finding's timeline records who triaged it. Locked out? An admin can
reset anyone's password from the Users page; if nobody can sign in as an admin (the identity provider is down, say),
run `docker exec keelson node dist/bin.js --reset-password <username>` for a one-time password.

## Updating

Keelson tells you when a new version is out (in the sidebar and under **Settings → Updates**), with the
exact upgrade command and a warning when it has breaking changes. Releases follow semantic versioning in
**release lines** (`0.4`, `0.5`…; `1`, `2`… from 1.0): updates within a line never break anything, so it's
safe to take them automatically. The Docker tag `:0.27` above does exactly that. The database is backed up
before every upgrade that changes it.
[docs/upgrading.md](docs/upgrading.md) has automatic updates, release candidates and rolling back.

## Configuration

Set these on the container:

| Environment | Default | |
|---|---|---|
| `KEELSON_PORT` | `4317` | Port to listen on inside the container |
| `KEELSON_HOST` | `0.0.0.0` | Address to bind inside the container |
| `KEELSON_DATA_DIR` | `/data` | Database and stored tokens; mount a volume here |
| `KEELSON_TRUST_PROXY=1` | off | Trust `X-Forwarded-*` from your reverse proxy |
| `KEELSON_AUTH=none` | | No sign-in: an authenticating proxy decides who gets in, and everyone it lets through is an admin |
| `KEELSON_ALLOWED_HOSTS` | | Extra names for this machine when Keelson listens on loopback, comma-separated: creating the admin from them needs no setup code, and with `KEELSON_AUTH=none` they're the only other names accepted |
| `KEELSON_LOG=json` | text | Log one JSON object per line |
| `KEELSON_UPDATE_CHECK=off` | on | Never check GitHub for new releases |
| `KEELSON_UPDATE_COMMAND` | | The command that updates this installation, shown under Settings → Updates in place of the usual steps |
| `KEELSON_ADDRESS_LISTS=off` | on | Never read the address ranges vendors publish, so known addresses label only with your own entries, Cloudflare's ranges and private addresses |
| `KEELSON_EXPLOIT_DATA=off` | on | Never read FIRST's EPSS scores, Metasploit's module list or nuclei-templates' list of CVE templates, so image and server vulnerabilities say nothing of how likely they are to be exploited and attack paths count no public exploit (CISA's list of known exploited ones is still read) |
| `KEELSON_DATA_BACKEND` | `sqlite` | Where the SQL data that the SQL and Dashboards pages read is kept: `sqlite`, `postgres`, or `off` to turn SQL and dashboards off |
| `KEELSON_DATA_STORE_DIR` | `/data` | Folder that holds the SQLite SQL data, in a `datastore` folder of its own inside it. Put it on a local disk when `/data` is network storage |
| `KEELSON_DATA_WRITER_MEMORY` | a quarter of the memory, 512 to 2048 | MB of memory for the process that copies Keelson's data into the SQL data, from 256 to 16384 |
| `KEELSON_POSTGRES_URL` | | With `postgres`: the connection URL of the role that owns Keelson's schemas. [docs/postgres.md](docs/postgres.md) covers the URL and its TLS options |
| `KEELSON_POSTGRES_PASSWORD_FILE` | | A file holding that role's password, such as a mounted secret, instead of a password in the URL |
| `KEELSON_POSTGRES_ROLE_PREFIX` | `keelson_<database>` | The start of the names of the roles Keelson makes in PostgreSQL to run queries |
| `KEELSON_POSTGRES_UNLOGGED` | `true` | `false` makes Keelson's PostgreSQL tables logged, so they are replicated and survive a crash; unlogged ones are faster to write, and Keelson rebuilds them after a crash |
| `KEELSON_QUERY_TIMEOUT` | `30` | Seconds a query may run, from 1 to 300. A CSV download gets twice this, at most 300 |
| `KEELSON_QUERY_ROWS` | `10000` | Most rows a query shows, from 100 to 50,000 |
| `KEELSON_QUERY_RESULT_MB` | `16` | Most MB of one result, from 1 to 64 |
| `KEELSON_QUERY_EXPORT_ROWS` | `200000` | Most rows in a query's CSV download, from 1,000 to 2,000,000. A download is also limited to 256 MB |
| `KEELSON_QUERY_PROCESSES` | from the machine, 1 to 4 | With SQLite: how many queries run at once, each in its own process, from 1 to 16 |
| `KEELSON_QUERY_MEMORY` | `512`, or `256` under 4 GB | With SQLite: MB of memory one query's process may use before its query is stopped, from 128 to 8192 |
| `KEELSON_QUERY_CONNECTIONS` | `4` | With PostgreSQL: how many queries run at once, each on its own connection and role, from 1 to 32 |
| `KEELSON_QUERY_TEMP_MB` | `2048` | MB of temporary disk space one query may use for sorts and joins that don't fit in memory, from 256 to 65,536. On PostgreSQL it applies once the hardening script in [docs/postgres.md](docs/postgres.md) has set it |

[docs/deployment.md](docs/deployment.md#configuration) also covers the command-line flags (`--reset-password`, for
someone locked out) and the defaults when running from a clone.

Schedule, retention, SLAs and the takeover probe are set in **Settings**. Accounts, entities, company
email domains and alert destinations are set on the **Accounts** page, and who can sign in on the **Users** page.

When a platform only answers from inside your VPN or zero trust network (an IP allow list on a GitHub
organization, an AWS policy tied to a source address), or that network inspects TLS, add it on the **Networks**
page: a proxy into Netskope, Cloudflare WARP, Zscaler, an OpenVPN or WireGuard tunnel or Tailscale, and the
certificate to trust. Each platform is then scanned through the network you choose for it, and everything else
leaves as before. [docs/networks.md](docs/networks.md) has the steps for each.

Name the address ranges your rules let in on the **Known addresses** page: a zero trust service's egress ranges, a
bank or partner you allowlist, your offices, each with one or more tags, for every entity or for one. Paste a
vendor's list or import a CSV; the export reads back in. Wherever Keelson reads who a security group, firewall rule,
database whitelist, authorized network, WAF or IP access rule lets in, the finding says whose those addresses are
("open to Netskope, ICICI and the internet"), and the Findings, Resources and Attack surface pages filter by them. The internet, Cloudflare's
ranges and private addresses are always known, and so are the ranges vendors publish about themselves (AWS, Google Cloud, Oracle
Cloud, DigitalOcean, Linode, Fastly, Zscaler, Netskope, GitHub and its webhooks, Atlassian, Okta, Microsoft 365, Datadog, Stripe's webhooks,
UptimeRobot, Pingdom, and search engines' and AI companies' crawlers), read daily from each vendor's own file and checked before use;
any other public range is Unknown. A label never changes a finding's severity.

Your own addresses need no entry either. Keelson reads which public addresses your traffic comes from on every platform that says:
NAT gateways and servers on AWS, Alibaba Cloud and Google Cloud, CI runners on GitHub, GitLab and Gitea, Cloudflare Gateway's dedicated
egress, tunnel connectors and offices, and Vercel Secure Compute networks. A rule that lets one in says "Own NAT gateway" or "Own CI runner",
and which one, and what only addresses held for you can reach doesn't count as reachable from outside.

The SQL and Dashboards pages need nothing set up: Keelson keeps a copy of its data for them in SQLite, in
`datastore/` in the data folder, and keeps it up to date as scans finish and findings are triaged. To keep that copy
in a PostgreSQL you run and back up instead, set `KEELSON_DATA_BACKEND=postgres` and `KEELSON_POSTGRES_URL`:
[docs/postgres.md](docs/postgres.md) has the SQL to run first and when it's worth it. Either way, every table and
column is described in [docs/data.md](docs/data.md).

## Security and privacy

- **Read-only.** The scanner only sends GET requests to every provider, GraphQL analytics queries to Cloudflare (GraphQL is POST by design, and query-only), to GitHub one request for an installation token limited to read permissions, and to AWS services whose APIs only accept POST (CloudTrail, KMS, ECS and others) the read actions Keelson names: Describe, List and Get calls, refused by the client before they're sent if they aren't on its list. Alibaba Cloud's APIs accept GET for changes too, so there the client sends only the Describe, List and Get actions its RAM policy names, and refuses any other. An EKS cluster that lets Keelson in is sent GET requests only, for the lists Keelson's ClusterRole allows and the aws-auth ConfigMap: never a Secret. Tests run full scans of each provider and fail if any request is anything else. GitHub secret scanning alerts are read without the secret's value, and GitHub webhook URLs are stored without their paths. Vercel environment variables are listed without their values, drain and webhook URLs are stored without their paths or secrets, and AWS and Alibaba Cloud policy documents, secrets' values, environment variables and start-up scripts are never stored (Keelson never asks for a secret's value; environment variables and start-up scripts are scanned for credentials in memory, and only the kind found is kept).
- **Local.** Findings and tokens stay in the data directory, and the SQL data's copy of findings, inventory and triage in `datastore/` inside the folder `KEELSON_DATA_STORE_DIR` names if you set it, unless you keep the SQL data in your own PostgreSQL: that copy is made there instead; credentials never leave the data directory. The database, tokens and backups are readable by your user only, and so is the directory when Keelson creates it.
  Tokens live in `credentials.json`, apart from the database, which only holds a reference to each one.
- **Contained.**
  - Tokens are never sent to the browser or written to logs. Each account is only ever scanned with its own token.
  - Webhook URLs are write-only in the UI.
  - Outbound traffic goes to the single sign-on provider you add (its discovery document, keys and token endpoint, when someone signs in), to `api.cloudflare.com`, `api.vercel.com`, `*.amazonaws.com`, `*.aliyuncs.com`, `*.googleapis.com` (with `oauth2.googleapis.com` for Google Cloud's and Google Workspace's access tokens), `api.github.com`, and the GitLab and Gitea instances whose addresses you enter (for the platforms you connect; with AWS connected that includes AWS's public address-range file at `ip-ranges.amazonaws.com`, read without a credential), to `cloudflare-dns.com` (public DNS lookups), to the files vendors publish their address ranges in, once a day and with no credential or identifying data (the hosts are listed on the Known addresses page; turn it off with `KEELSON_ADDRESS_LISTS=off`), once images or servers are scanned, to `epss.empiricalsecurity.com` for FIRST's EPSS scores and `raw.githubusercontent.com` for the CVEs Metasploit and nuclei-templates have an exploit or a template for, once a day and the same way (each is listed under Settings; turn them off with `KEELSON_EXPLOIT_DATA=off`), once images are scanned, to `www.cisa.gov` for CISA's list of known exploited vulnerabilities and `endoflife.date` for runtimes' support dates, once a day, and to the registries images are pulled from (your accounts' own registries, and public registries such as Docker Hub for the images your workloads run from them), when a scan needs them, to the scanners' databases: Grype's from Anchore (`grype.anchore.io`) and Trivy's from `mirror.gcr.io` or `ghcr.io`, downloaded as a scan needs them and checked every 15 minutes for a newer one (a small file from Anchore, the manifest Trivy's database is published under, and a conditional request to CISA), to `crt.sh` and Shodan for entities you add Sonar to (below), to any webhook you configure, to the PostgreSQL in `KEELSON_POSTGRES_URL` when you keep the SQL data there, and to `api.github.com` shortly after start and then daily, to see if there's a newer release (no identifying data; turn it off in Settings or with `KEELSON_UPDATE_CHECK=off`).
  - **Sonar (when you add it to an entity):** the entity's domain names go to `crt.sh` (certificate transparency logs) and Shodan (`api.shodan.io` with a key, `internetdb.shodan.io` without), and its public addresses to Shodan, all with GET requests. Nothing is sent to your hosts. Shodan only accepts a key in the request's address; Keelson never logs it or puts it in an error. Of what Shodan returns, only ports, products, versions, vulnerability IDs and the entity's own hostnames are kept: banners, page content and other companies' hostnames on a shared address are dropped.
  - **Takeover check (on by default):** a `GET /` to each of your own hostnames that points at a cloud provider known for takeovers (S3, GitHub Pages, Heroku, Vercel, Azure…), over HTTPS and then HTTP if that fails, following at most two redirects on the same host. At most 100 hosts per scan, no cookies, the first 64 KB of the answer, and a User-Agent of `Keelson takeover check (+https://github.com/r4reetik/keelson)`. Turn it off under **Settings → Scans → Confirm subdomain takeovers** to keep every request inside Cloudflare's API.
  - **Networks (when you add one):** a platform's requests go through the proxy of the network you chose for it, which sees which hosts Keelson connects to but not what is said, since each request is still TLS to the platform. When you add a network's certificate, that network can read what goes through it, as it does for any machine it inspects; the certificate is trusted only for requests through that network. A proxy's password is stored with the tokens and never shown. **Test** on the Networks page sends one request to each platform without a credential, and one to `www.cloudflare.com/cdn-cgi/trace` to read the address requests come out at.
  - There is no telemetry.
- **Hardened web app.**
  - Every user has their own password, stored as an scrypt hash, or signs in through an OpenID Connect provider (authorization code flow with PKCE, the ID token's signature and claims checked; the client secret is stored with the tokens). Sign-in is rate-limited, and sessions are HttpOnly SameSite=Strict cookies; one made through a provider ends 12 hours after sign-in.
  - The server checks the user's role on every change, and the entities they may see on every request; a changed role or limit, or a removed user, applies at once.
  - Creating the first admin from anywhere but the machine Keelson runs on needs the setup code from its log.
  - With sign-in off on loopback, Host-header checks block DNS rebinding.
  - State-changing requests must be same-origin JSON, which blocks CSRF.
  - Strict CSP, framing blocked, and CSV exports are protected against formula injection.

See [SECURITY.md](SECURITY.md) to report a vulnerability.

## How scoring works

Every check evaluates each resource it applies to as pass or fail. A category's score is the
severity-weighted share of passing evaluations (critical 10, high 6, medium 3, low 1). The posture
score is the average of the categories, so one category with thousands of DNS records can't drown
out another with three notification checks. With several accounts in view, the score is the average of the
accounts' scores. Accepted risks and false positives stop counting against the score. Security Center insights are listed alongside, since Security Center only reports failures.

DNS lookup counts come from Cloudflare's sampled analytics, so "no lookups in 30 days" means fewer
than roughly 20–30. Confirm with the record's owner before deleting anything.

## FAQ

**Can Keelson change anything in my account?** No. The scanner only sends GET requests (and, to Cloudflare,
GraphQL queries; to GitHub, one request for a read-only token; to AWS services that only accept POST, their
named read actions, and to AWS's STS or IAM Roles Anywhere, requests for a session capped at SecurityAudit; to Alibaba Cloud, only the read actions its policy names), and tests that run full scans fail the build if it ever sends anything else. Scanning container images pulls them from your registries, which also only reads. Give Cloudflare a read-only token, AWS a user or role with only the SecurityAudit policy, Alibaba Cloud a RAM user with
Keelson's read-only policy and GitHub an App with read-only permissions; Vercel has no read-only tokens, so its token can do what its user's role
allows, and Keelson still only reads.

**Does any data leave my machine?** Only requests to the APIs of the platforms you connect and public DNS, the scanners' own downloads (Trivy's and Grype's vulnerability databases, CISA's list of known exploited vulnerabilities, FIRST's EPSS scores and the lists of CVEs Metasploit and nuclei-templates cover, each one public file from its own project, runtimes' support dates from endoflife.date, and public images your workloads run) and the check every 15 minutes for newer databases (a small file from Anchore, the manifest Trivy's database is published under, and a conditional request to CISA), the address ranges vendors publish about themselves (once a day, from each vendor's own file), the optional takeover
check (one GET to your own hostnames that point at cloud providers), alerts to webhooks you configure, and the
update check.
The daily update check only reads GitHub's public list of releases. There's no telemetry, no account, and
no hosted service.

**How is this different from Cloudflare Security Center?** Security Center flags individual settings.
Keelson imports its insights, and adds checks that correlate sources Security Center doesn't combine (DNS
with tunnels with Access policies, rules with traffic analytics, the audit log with settings), plus a
workflow to track each finding to a fix across many accounts.

**Which plans does it support?** All of them, on every platform. Checks for features a plan doesn't include are
skipped, and Cloudflare analytics queries adapt to what each zone's plan exposes.

**Which platforms are next?** Keelson is built so each platform is a provider behind one interface
(`src/providers`). Microsoft Azure, Microsoft 365 and Okta are the likely next ones.

**A finding is wrong. What do I do?** Mark it **False positive** in its triage panel so it stops counting,
and please [report it](https://github.com/r4reetik/keelson/issues/new?template=false_positive.yml).
Wrong findings are the most useful bug reports we get.

## Roadmap

Next, in the tracker you use today: alerts before accepted risks expire, comments on findings, ticketing
integrations (Jira, Linear, GitHub Issues), saved views, and more platforms (Microsoft Azure, Microsoft 365, Okta).
On Google Cloud, next: GKE workloads from the Kubernetes API, what is inside Compute Engine instances, and following
a hostname through a load balancer's URL map to the instances behind it.
For compliance: CIS Benchmarks, more frameworks, and how a framework stood over time.
On Alibaba Cloud, next: WAF, Cloud Firewall's VPC and NAT borders, who last changed a failing resource (ActionTrail),
and Resource Directory for many accounts at once.

Further out, Keelson grows beyond configuration, keeping the same rules: self-hosted, and read-only unless you
explicitly allow more:

- **Code:** scan the source in your repositories itself, for secrets and vulnerable code beyond what the platform's
  own alerts report, without running any of it. (Organization settings, branch rules, GitHub's alerts, and each
  repository's dependencies and workflows are read today.)
- **Deployments and exposure:** the map of which code runs where and what can reach it, attack paths, and Sonar's
  passive view (certificate logs, public DNS and Shodan) are here today; next, opt-in checks Keelson runs itself:
  which ports answer on the addresses the entity holds, what its hostnames serve, their certificates, and
  known-vulnerability templates, run from where Keelson runs.
- **Cloud activity:** read CloudTrail, VPC flow logs and similar records to see what actually happened. (Today,
  CloudTrail is read only for who last changed a failing AWS resource.)
- **Runtime:** watch running workloads.
- **AI penetration testing:** an AI tester that uses everything above to test your systems from the inside
  (white box) or, with your permission and scope, from outside (black box).

Nothing listed as next exists yet. Ideas and votes are welcome in
[Discussions](https://github.com/r4reetik/keelson/discussions).

## Contributing

Contributions are welcome, and new checks especially. A check is one small module with its metadata,
and the test suite tells you what's missing.

```bash
npm install
npm run dev -- --mock   # mocked data for every platform, in three entities
npm run dev             # your real accounts, kept in ./.keelson
npm run check           # typecheck, lint, tests
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the layout of the code and how to add a check,
[docs/architecture.md](docs/architecture.md) for how a scan works, and [SUPPORT.md](SUPPORT.md) for where
to ask questions. Everyone taking part is expected to follow the [code of conduct](CODE_OF_CONDUCT.md).

## Sponsoring

Keelson is free and MIT-licensed. If it's useful to you or your company, you can support its development
through [GitHub Sponsors](https://github.com/sponsors/r4reetik).

## License

[MIT](LICENSE). The Docker image also carries the scanners Keelson runs, each under its own license:
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
