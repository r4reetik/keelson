# Deployment

Keelson ships as one container image, `ghcr.io/r4reetik/keelson`, for `linux/amd64` and `linux/arm64`. Inside is a
Node.js server with an embedded SQLite database, on Alpine Linux, which starts a few processes of its own for the SQL
and Dashboards pages ([below](#the-sql-data)). It needs Docker (or any OCI runtime:
Podman, containerd, ECS, Kubernetes), outbound HTTPS to the platforms you connect and to `cloudflare-dns.com` (public
DNS lookups), and, when you keep the SQL data in your own PostgreSQL, a connection to the server in
`KEELSON_POSTGRES_URL`. Everything else it may contact, and how to turn off what can be turned off, is listed
under [Security and privacy](../README.md#security-and-privacy) in the README.

## On your own machine

```bash
docker run -d --name keelson -p 127.0.0.1:4317:4317 --stop-timeout 30 \
  -v keelson-data:/data \
  ghcr.io/r4reetik/keelson:0.27
docker logs keelson
```

Open http://localhost:4317 and create the admin account. It asks for the setup code that `docker logs keelson`
shows: inside the container Keelson listens on every interface and can't tell that your browser is on the same
machine. Publishing the port on `127.0.0.1` keeps Keelson reachable from this machine only.

To keep your data in a folder rather than a Docker volume, mount the folder and run as your own user, so the files
stay yours: `--user "$(id -u):$(id -g)" -v ~/.keelson:/data`.

## For a team, with Docker

```yaml
# compose.yaml
services:
  keelson:
    # The release line: compatible updates only. See upgrading.md.
    image: ghcr.io/r4reetik/keelson:0.27
    restart: unless-stopped
    # Time to stop the SQL data's processes cleanly (see "Stopping" below).
    stop_grace_period: 30s
    ports:
      - "4317:4317"
    volumes:
      - keelson-data:/data

volumes:
  keelson-data:
```

```bash
docker compose up -d
docker compose logs keelson
```

The image runs as an unprivileged user, stores everything in `/data`, and has a health check on `/api/health`.

### The first admin, and everyone else

Until someone has an account, Keelson shows a page to create the admin. From any machine but the one Keelson runs
on, that page asks for the setup code Keelson prints when it starts (`docker compose logs keelson`), so whoever
reaches the address first can't take it over. The code works once; a restart before the admin exists prints a new
one. Create the admin before you share the address.

## On AWS, with one script

[deploy/aws](../deploy/aws/README.md) sets Keelson up on one EC2 instance in your AWS account from a few questions:
Docker, Caddy in front of Keelson with a Let's Encrypt certificate at your own hostname (every request is HTTPS, and
Keelson's port is never published), a data disk with daily snapshots, and the instance role Keelson can scan AWS with.
Ubuntu and Docker update themselves, Keelson takes compatible updates every night with a way back, and `keelsonctl` on
the instance diagnoses and fixes what it knows goes wrong, such as a disk filling as Docker sees it while the system
has room.

```bash
cd deploy/aws && ./deploy.sh
```

The admin then adds people on the **Users** page, choosing a role for each (viewer, analyst, manager or admin; the
[README](../README.md#users-and-roles) says what each can do). Keelson gives each new person a one-time password,
shown once, for the admin to hand over; the person chooses their own password when they first sign in. Resetting a
password works the same way and signs that person out everywhere. Keelson always keeps at least one admin.

To let people sign in with your identity provider instead (Okta, Microsoft Entra ID, Google, Keycloak, Authentik or
any other OpenID Connect provider), add it under **Single sign-on** on the same page: [Single sign-on](sso.md)
covers the steps, who may sign in, and roles from the provider's groups.

To give someone only some entities, for example a client's team when you run Keelson for several companies, untick
**All entities** when adding them (or choose **Choose entities** in their row later) and tick theirs. They see and
change only those entities; everything else answers as if it didn't exist. Admins always see every entity.

## Behind Cloudflare Access

If you already use Cloudflare Zero Trust, put Keelson behind a Cloudflare Tunnel and an Access application,
and let Access do the sign-in:

You can keep Keelson's own sign-in on behind Access, so each person still has a role (Access can also be Keelson's
[single sign-on](sso.md) provider, as an OIDC SaaS application). Or let Access be the only sign-in:

1. Run Keelson with `KEELSON_AUTH=none` and `KEELSON_TRUST_PROXY=1`, reachable only from the tunnel
   (for example `ports: ["127.0.0.1:4317:4317"]`, or no published port and `cloudflared` on the same network).
2. Create a public hostname on the tunnel pointing at `http://keelson:4317`.
3. Create an Access application for that hostname, with a policy that allows only the people who should see
   your security findings.

`KEELSON_AUTH=none` turns off Keelson's own sign-in: there are no users, everyone Access lets through is an admin,
and triage changes aren't recorded under anyone's name. Never expose the port anywhere else.

If Keelson itself listens on `127.0.0.1` (`KEELSON_HOST=127.0.0.1` with host networking, or running from a clone)
with sign-in off, it only answers requests addressed to `localhost`, which blocks DNS-rebinding attacks. Add the
public hostname with `KEELSON_ALLOWED_HOSTS=keelson.example.com`.

## Behind another reverse proxy

Terminate TLS at the proxy and set `KEELSON_TRUST_PROXY=1` so session cookies are marked `Secure` and sign-in rate
limits apply to the client's address. Keelson takes that address from the last
`X-Forwarded-For` entry, the one your proxy adds, so the proxy must append to the header (Caddy, nginx's
`$proxy_add_x_forwarded_for` and most others do). With Caddy:

```
keelson.example.com {
  reverse_proxy 127.0.0.1:4317
}
```

## Configuration

| Flag | Environment | Default | |
|---|---|---|---|
| `--port` | `KEELSON_PORT` | `4317` | Port to listen on |
| `--host` | `KEELSON_HOST` | `0.0.0.0` (`127.0.0.1` from a clone) | Address to bind. Off loopback, creating the first admin needs the setup code. From a clone, `0.0.0.0` shares Keelson with everyone on your network, and it prints the addresses they open |
| `--data-dir` | `KEELSON_DATA_DIR` | `/data` (`~/.keelson` from a clone) | Database, stored tokens, scanners' databases and their temporary files |
| `--trust-proxy` | `KEELSON_TRUST_PROXY=1` | off | Trust `X-Forwarded-*` from your reverse proxy |
| `--no-open` | | | Don't open a browser (the image always passes it) |
| `--reset-password <user>` | | | Give a user a one-time password and exit, without starting the server |
| | `KEELSON_AUTH=none` | | No sign-in: an authenticating proxy decides who gets in, and everyone is an admin |
| | `KEELSON_ALLOWED_HOSTS` | | Extra names for this machine when Keelson listens on loopback, comma-separated |
| | `KEELSON_LOG=json` | text | Log one JSON object per line, for log collectors |
| | `KEELSON_UPDATE_CHECK=off` | on | Never check GitHub for new releases, whatever Settings say |
| | `KEELSON_UPDATE_COMMAND` | | The command that updates this installation, which Settings → Updates shows in place of the usual steps. The AWS deployment sets it to `sudo keelsonctl update` |
| | `KEELSON_EXPLOIT_DATA=off` | on | Never read the three public files that say how likely a vulnerability in an image or on a server is to be exploited: FIRST's EPSS scores (`epss.empiricalsecurity.com`) and the CVEs Metasploit and nuclei-templates cover (`raw.githubusercontent.com`). They are read once a day once images or servers are scanned, kept under `tools` in the data folder, and listed with where each comes from under Settings. Without them attack paths count no public exploit. CISA's list of known exploited vulnerabilities is still read |
| | `KEELSON_ADDRESS_LISTS=off` | on | Never read the address ranges vendors publish (AWS, Google, GitHub, Zscaler, Netskope, Datadog and others) for known addresses' labels. They are read once a day from each vendor's own file, kept under `tools` in the data folder, and listed with where each comes from on the Known addresses page |
| | `KEELSON_AMASS` | `amass` on the `PATH` | Path to the [OWASP Amass](https://owasp.org/www-project-amass/) 5 binary Sonar runs, or `off` to never run it. The Docker image includes it, on its `PATH` |
| | `KEELSON_SYFT`, `KEELSON_GRYPE`, `KEELSON_GRANT` | the tool on the `PATH` | Paths to Anchore's [Syft](https://github.com/anchore/syft), [Grype](https://github.com/anchore/grype) and [Grant](https://github.com/anchore/grant), which keep GitHub repositories' SBOMs and match their packages with vulnerabilities and licenses, or `off` to never run one. Grype stores its database (about 3 GB) under `tools/grype` in the data folder. The Docker image includes all three, on its `PATH` |
| | `KEELSON_ZIZMOR` | `zizmor` on the `PATH` | Path to [zizmor](https://github.com/zizmorcore/zizmor), which reads GitHub Actions and Gitea Actions workflows for ways into them, or `off` to never run it. It runs offline and is never given a token, and has no database to download. The Docker image includes it, on its `PATH` |
| | `KEELSON_TRIVY` | `trivy` on the `PATH` | Path to Aqua's [Trivy](https://github.com/aquasecurity/trivy), which scans container images from your registries, or `off` to never run it. Trivy stores its vulnerability database (about 1.6 GB, and a Java index of about 1 GB the first time an image holds JAR files) and what it found in each image layer under `tools/trivy` in the data folder. Trivy, like the other scanners, runs at the lowest priority on at most half the machine's cores (four at most), so a scan doesn't slow down the machine Keelson runs on. The Docker image includes it, on its `PATH` |
| | `KEELSON_DATA_BACKEND` | `sqlite` | Where the SQL data that the SQL and Dashboards pages read is kept: `sqlite`, `postgres` (with `KEELSON_POSTGRES_URL`, see [postgres.md](postgres.md)), or `off` to turn both pages off |
| | `KEELSON_DATA_STORE_DIR` | the data folder | Folder that holds the SQLite SQL data. Keelson keeps it in a `datastore` folder of its own inside the folder named, and touches nothing else there. When the data folder is on network storage, name a folder on a local disk ([below](#the-sql-data)) |
| | `KEELSON_TEMP_DIR` | `tmp` in the data folder | Where scanners unpack what they read. Trivy unpacks each image's files while it reads it, which can take several GB for a large image, so keep that much room free beside the scanners' databases. Keelson removes what a stopped run left in the data folder's `tmp` when it starts; a folder named here is left as it is. When the data folder is on network storage (EFS, NFS), name a folder on a local disk |

The SQL data's other settings (its memory, how many queries run at once and their limits, and PostgreSQL's
connection) are in the [README's configuration table](../README.md#configuration).

Flags are for the command, so in a container they mean running it there: `docker exec keelson node dist/bin.js
--reset-password <username>`.

Everything else (users and their roles, scan schedule, retention, SLAs, the takeover probe, accounts, entities,
alert destinations and networks) is set in the web app and stored in the database.

A platform that only answers from inside your VPN or zero trust network, or a network that inspects TLS, is set up
on the **Networks** page, per platform: see [Networks](networks.md).

## On AWS, with its role

When Keelson runs on AWS it can sign in with the role the platform gives it, so no access key is created or stored: in
Add accounts, choose AWS and **This machine's role**. Keelson asks for an hour-long session each time it scans, the way
AWS's own SDKs do, in this order:

- **EKS with a service account role (IRSA):** the pod's `AWS_ROLE_ARN` and `AWS_WEB_IDENTITY_TOKEN_FILE`, traded with STS.
- **ECS or Fargate:** the task role, from ECS's credentials endpoint (`AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`). Give the
  task definition a task role; the execution role isn't it.
- **EKS Pod Identity:** the pod's credentials endpoint (`AWS_CONTAINER_CREDENTIALS_FULL_URI`) and its token file.
- **EC2:** the instance profile, through IMDSv2. Keelson in Docker on the default bridge network is one more hop away
  from the metadata service, so set the instance's hop limit to 2:
  `aws ec2 modify-instance-metadata-options --instance-id <id> --http-put-response-hop-limit 2 --http-tokens required`.
  Set `AWS_EC2_METADATA_DISABLED=true` to keep Keelson from asking.

Give the role AWS's managed SecurityAudit policy to scan its own account, or only `sts:AssumeRole` to scan other accounts
through a role in each (Add accounts shows the trust policy and a CloudFormation template for it). Keelson asks STS in the
region `AWS_REGION` names, else us-east-1, so a VPC with only an STS endpoint works when the platform sets it. Requests to
the metadata services never go through a network chosen on the Networks page: they are answered on the machine itself.

Only someone who isn't limited to some entities can scan the machine's own account. Anyone who can add accounts may use
the machine's role to assume the roles their entity's accounts trust, with their entity's external ID.

Outside AWS, Keelson signs in with a certificate (IAM Roles Anywhere) or with the OIDC token its platform gives it
(a Kubernetes projected service account token, or Google Cloud's or Azure's metadata service), each traded for a role.

## Data, backups and upgrades

The data directory holds:

- `keelson.db`, with `keelson.db-wal` and `keelson.db-shm` next to it while it runs: users (with scrypt hashes of
  their passwords, never the passwords), accounts, scans, findings, triage and settings (SQLite).
- `credentials.json`: the tokens and access keys. The database only holds a reference to each.
- `backups/`: copies of the database from before each upgrade that changed it, the newest three.
- `datastore/`: the SQL data the SQL and Dashboards pages read, when it is kept in SQLite. Keelson makes it from
  `keelson.db` and rebuilds it when it is missing, so backups can leave it out ([below](#the-sql-data)).

All of them are readable by the owning user only. Back up the whole directory but `datastore/`; a copy taken while Keelson
is stopped is complete. Treat it like the tokens themselves. Scans older than the retention period (Settings →
Scans → History) are pruned automatically, along with the triage of findings no scan reports any more. Each account's
latest scan is always kept, and so is the last one that completed before the most recent 90 days (or before the
retention period, when it is shorter), because the finding history in the SQL data starts from it. With a period of 90
days or fewer, a scan that finished on the period's first day can stay a day longer. This is the same whether the SQL
data is on or off.

`tools/` holds the scanners' own data: Grype's vulnerability database (`tools/grype`), Trivy's (`tools/trivy`,
with what it found in each image layer), CISA's list of known exploited vulnerabilities (`kev.json`) and the files
that say how likely a vulnerability is to be exploited (`epss.csv.gz`, FIRST's EPSS scores, about 2 MB, and
`exploit-data.json`, the CVEs Metasploit and nuclei-templates cover; **Settings → Exploitation data** lists them). Every 15
minutes Keelson asks whether Anchore, Aqua, CISA or one of those projects has published a newer one than it has, without downloading it, and
downloads it as soon as it is out: Trivy's is about 150 MB compressed, published every six hours, and Grype's is
published daily. Only what a scan already downloaded is kept current. **Settings → Scanners** shows when each was
built and when Keelson last checked, and has an **Update now** button for admins, which checks at once. Deleting
`tools/` is safe: the next scan downloads them again.

Upgrading is pulling the new image and recreating the container; Keelson copies the database to `backups/` before
migrating it. Release lines, automatic updates and rolling back are covered in [upgrading.md](upgrading.md).

## The SQL data

The SQL and Dashboards pages read a copy of Keelson's data made for queries: findings with their triage, inventory,
dependencies, images, DNS and history, in the tables [data.md](data.md) describes. Keelson makes it from `keelson.db`
and never writes it back, so it can always be thrown away: when it is missing or damaged, Keelson builds it again on
start, and the two pages say they are preparing until it is ready. It never holds a credential, a user or a network's
settings ([data.md](data.md#what-is-never-in-the-data-store)).

It is kept in SQLite, in `datastore/` in the data folder (or in `datastore/` inside the folder `KEELSON_DATA_STORE_DIR` names), unless you keep it
in a PostgreSQL you run ([postgres.md](postgres.md)). `KEELSON_DATA_BACKEND=off` turns the two pages off and
starts none of what is below.

### Processes and memory

Besides the server, Keelson runs a **writer**, a process that copies each change into the SQL data, and with SQLite
one or more **query processes**, each running one query at a time. Both run at a lower priority than the server, and
on Linux the kernel's out-of-memory killer is told to take them before it. A query that goes past its memory is
stopped on its own; the server and scans aren't touched. With PostgreSQL, queries run on PostgreSQL's server
instead, and there are no query processes.

Keelson works out their memory from what the machine has, or the container's memory limit when it has one:

| Memory | Writer | One query process | Query processes |
|---|---|---|---|
| Under 2 GB | 512 MB | 256 MB | 1 |
| 2 GB to 4 GB | a quarter of the memory | 256 MB | 1 |
| 4 GB to 8 GB | a quarter of the memory | 512 MB | 1 |
| 8 GB to 16 GB | 2 GB | 512 MB | a quarter of the CPUs, as many as 30% of the memory holds beside the writer; from 1 to 4 |
| 16 GB and more | 2 GB | 512 MB | a quarter of the CPUs, from 1 to 4 |

Below 16 GB, query processes start with the first query and leave after 10 minutes without one; from 16 GB they
start with Keelson and stay. The writer's figure is a limit on its heap, not what it holds all the time.
`KEELSON_DATA_WRITER_MEMORY`, `KEELSON_QUERY_MEMORY` and `KEELSON_QUERY_PROCESSES` set them yourself. On a machine of
1 GB, set `KEELSON_DATA_WRITER_MEMORY=256`, or turn SQL off with `KEELSON_DATA_BACKEND=off`.

### Disk

| What | Where | How much |
|---|---|---|
| The SQL data | `datastore/` | **Settings → SQL data → Size** shows it. A build, after an upgrade that changes tables or when an admin asks, writes the new copy beside the old one, and the old one goes when it is done. Keelson won't start a build without enough free space on the disk that holds `datastore/`: 5 GB for the first build, and for a rebuild 1.2 times the current size (or the rebuilt tables' share of it) plus 2 GB. With less, **Settings → SQL data** says how much it needs, and it tries again every 5 minutes |
| Its write-ahead log | `datastore/`, beside the data | Cut back to 64 MB after each checkpoint. A long query can keep it from being cut back: past 256 MB Keelson holds new queries for a few seconds (at most about 7) while running ones finish and the log is cut back, and past 2 GB it stops the longest query. Allow 2 GB |
| Queries' temporary space | the data folder's `tmp/`, or `KEELSON_TEMP_DIR` | Sorts and joins that don't fit in memory. At most `KEELSON_QUERY_TEMP_MB` (2 GB) per query, so allow that for each query process |

Below 512 MB free on the disk that holds `datastore/`, queries and updates to the SQL data stop until there is room
again, and **Settings → SQL data** says so. Scans carry on. With PostgreSQL, the SQL data and queries' temporary
space are on PostgreSQL's server instead: [postgres.md](postgres.md) covers its sizing.

**On network storage** (EFS, NFS, SMB), SQLite's write-ahead log can't be relied on: put the SQL data on a local
disk with `KEELSON_DATA_STORE_DIR`. On Linux, **Settings → SQL data** warns until you do. A disk that is lost when
the container stops (an ECS task's ephemeral storage, a Kubernetes `emptyDir`) is fine: after a restart Keelson builds
the SQL data again from `keelson.db`, which takes a while on a large installation, and the two pages wait for it
meanwhile.

**Backups can leave `datastore/` out.** Keelson makes it readable by its own user only, deletes its old files
there, and puts a `CACHEDIR.TAG` in it, which `restic backup --exclude-caches`, `borg create --exclude-caches` and
`tar --exclude-caches` skip. A copy restored with it is still used, and one
restored without it is built again.

### Stopping

Give Keelson 30 seconds to stop. It stops running queries at once and lets the writer finish or roll back what it
is writing, which takes about 7 seconds at worst; a writer stopped harder loses nothing, but its work is done again
at the next start. Docker's default of 10 seconds leaves no room, so set:

- Docker: `--stop-timeout 30` on `docker run` (as above); with Compose, `stop_grace_period: 30s` on the service.
- Amazon ECS: `"stopTimeout": 30` in the container definition.
- Kubernetes: `terminationGracePeriodSeconds: 30` in the pod spec, which is its default.

## Operating it

- **Logs** go to standard output (warnings and errors to standard error): `docker logs keelson`. `KEELSON_LOG=json` writes one JSON object per line.
- **Passwords:** each person changes their own from the menu under their name; an admin resets anyone else's from
  the Users page. If nobody can sign in as an admin (for example, the single sign-on provider is down and only admins
  may use a password), `docker exec keelson node dist/bin.js --reset-password <username>` prints a one-time password.
  Sessions are kept in memory, so a restart signs everyone out.
- **Removing an account** (Accounts → the account's menu → Remove) deletes its scans, findings and triage.
  Older copies remain in `backups/` until newer upgrades replace them.
- **Uninstalling:** remove the container and its volume (`docker rm -f keelson && docker volume rm
  keelson-data`), or the folder you mounted at `/data`, and the `datastore` folder inside the one `KEELSON_DATA_STORE_DIR` names if you set it:
  it holds a copy of findings, inventory and triage. Nothing is stored anywhere else, unless you keep the SQL data
  in PostgreSQL: drop its database and the roles you made for it ([postgres.md](postgres.md)). Revoke the tokens and access keys at each provider too.
- `PORT` is read when `KEELSON_PORT` isn't set, for platforms that assign one.

## Running from a clone

For working on Keelson itself, see [CONTRIBUTING.md](../CONTRIBUTING.md). `npm ci && npm run build && npm start` runs the
same server on Node.js 26 LTS, listening on `127.0.0.1` with its data in `~/.keelson`; on loopback, creating the
admin needs no setup code. That is for development; the image is the supported way to run Keelson, and the only one released.
