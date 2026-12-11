# Deployment

Keelson ships as one container image, `ghcr.io/r4reetik/keelson`, for `linux/amd64` and `linux/arm64`. Inside is a
single Node.js process with an embedded SQLite database, on Alpine Linux. It needs Docker (or any OCI runtime:
Podman, containerd, ECS, Kubernetes), and outbound HTTPS to `api.cloudflare.com` and `cloudflare-dns.com`. It also contacts, unless turned off in
Settings: your own hostnames that point at cloud providers (the takeover check, over HTTPS then HTTP),
`api.github.com` (the update check), and any Slack or webhook URL you configure for alerts.

## On your own machine

```bash
docker run -d --name keelson -p 127.0.0.1:4317:4317 \
  -v keelson-data:/data \
  ghcr.io/r4reetik/keelson:0.24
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
    image: ghcr.io/r4reetik/keelson:0.24
    restart: unless-stopped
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
| | `KEELSON_EXPLOIT_DATA=off` | on | Never read the three public files that say how likely a vulnerability in an image or on a server is to be exploited: FIRST's EPSS scores (`epss.empiricalsecurity.com`) and the CVEs Metasploit and nuclei-templates cover (`raw.githubusercontent.com`). They are read once a day once images or servers are scanned, kept under `tools` in the data folder, and listed with where each comes from under Settings. Without them attack paths count no public exploit. CISA's list of known exploited vulnerabilities is still read |
| | `KEELSON_ADDRESS_LISTS=off` | on | Never read the address ranges vendors publish (AWS, Google, GitHub, Zscaler, Netskope, Datadog and others) for known addresses' labels. They are read once a day from each vendor's own file, kept under `tools` in the data folder, and listed with where each comes from on the Known addresses page |
| | `KEELSON_AMASS` | `amass` on the `PATH` | Path to the [OWASP Amass](https://owasp.org/www-project-amass/) 5 binary Sonar runs, or `off` to never run it. The Docker image includes it, on its `PATH` |
| | `KEELSON_SYFT`, `KEELSON_GRYPE`, `KEELSON_GRANT` | the tool on the `PATH` | Paths to Anchore's [Syft](https://github.com/anchore/syft), [Grype](https://github.com/anchore/grype) and [Grant](https://github.com/anchore/grant), which keep GitHub repositories' SBOMs and match their packages with vulnerabilities and licenses, or `off` to never run one. Grype stores its database (about 3 GB) under `tools/grype` in the data folder. The Docker image includes all three, on its `PATH` |
| | `KEELSON_ZIZMOR` | `zizmor` on the `PATH` | Path to [zizmor](https://github.com/zizmorcore/zizmor), which reads GitHub Actions and Gitea Actions workflows for ways into them, or `off` to never run it. It runs offline and is never given a token, and has no database to download. The Docker image includes it, on its `PATH` |
| | `KEELSON_TRIVY` | `trivy` on the `PATH` | Path to Aqua's [Trivy](https://github.com/aquasecurity/trivy), which scans container images from your registries, or `off` to never run it. Trivy stores its vulnerability database (about 1.6 GB, and a Java index of about 1 GB the first time an image holds JAR files) and what it found in each image layer under `tools/trivy` in the data folder. Trivy, like the other scanners, runs at the lowest priority on at most half the machine's cores (four at most), so a scan doesn't slow down the machine Keelson runs on. The Docker image includes it, on its `PATH` |
| | `KEELSON_TEMP_DIR` | `tmp` in the data folder | Where scanners unpack what they read. Trivy unpacks each image's files while it reads it, which can take several GB for a large image, so keep that much room free beside the scanners' databases. Keelson removes what a stopped run left in the data folder's `tmp` when it starts; a folder named here is left as it is. When the data folder is on network storage (EFS, NFS), name a folder on a local disk |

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

All of them are readable by the owning user only. Back up the whole directory; a copy taken while Keelson
is stopped is complete. Treat it like the tokens themselves. Scans older than the retention period (Settings →
Scans) are pruned automatically, along with the triage of findings no scan reports any more.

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

## Operating it

- **Logs** go to standard output (warnings and errors to standard error): `docker logs keelson`. `KEELSON_LOG=json` writes one JSON object per line.
- **Passwords:** each person changes their own from the menu under their name; an admin resets anyone else's from
  the Users page. If nobody can sign in as an admin (for example, the single sign-on provider is down and only admins
  may use a password), `docker exec keelson node dist/bin.js --reset-password <username>` prints a one-time password.
  Sessions are kept in memory, so a restart signs everyone out.
- **Removing an account** (Accounts → the account's menu → Remove) deletes its scans, findings and triage.
  Older copies remain in `backups/` until newer upgrades replace them.
- **Uninstalling:** remove the container and its volume (`docker rm -f keelson && docker volume rm
  keelson-data`), or the folder you mounted at `/data`. Nothing is stored anywhere else. Revoke the tokens and access keys at each provider too.
- `PORT` is read when `KEELSON_PORT` isn't set, for platforms that assign one.

## Running from a clone

For working on Keelson itself, see [CONTRIBUTING.md](../CONTRIBUTING.md). `npm ci && npm run build && npm start` runs the
same server on Node.js 26 LTS, listening on `127.0.0.1` with its data in `~/.keelson`; on loopback, creating the
admin needs no setup code. That is for development; the image is the supported way to run Keelson, and the only one released.
