# Keelson on AWS

One script creates everything Keelson needs on one EC2 instance in your AWS account, and the instance looks after
itself from then on:

- **An EC2 instance** on Ubuntu LTS (arm64 by default, `m7g.large`), with Docker Engine from Docker's own repository.
- **HTTPS at your own hostname.** [Caddy](https://caddyserver.com) answers on ports 80 and 443, gets a certificate from
  Let's Encrypt and renews it, sends every plain HTTP request to HTTPS, and passes requests to Keelson. Keelson's own
  port is never published: people open `https://keelson.example.com`, nothing else.
- **An Elastic IP** that a DNS A record (or a CNAME) points at. Route 53 gets the record by itself when it hosts the
  name in the same account.
- **A data disk of its own** (encrypted gp3) for Keelson's data, Caddy's certificates and backups, with daily snapshots
  by Data Lifecycle Manager. The instance can be replaced without losing anything, and deleting the deployment keeps a
  last snapshot.
- **A network of its own** (a VPC with one public subnet and flow logs), or a public subnet you name. Port 80 is open to
  everyone (Let's Encrypt checks the name there, and it only redirects), 443 to the ranges you choose, and nothing else:
  you reach the instance with Session Manager, without SSH.
- **An instance role** with Session Manager, and, if you want, AWS's SecurityAudit for Keelson to scan this account and
  `sts:AssumeRole` to scan your other accounts, so no access key is made or stored.
- **Updates.** Ubuntu and Docker update every day and restart at a time you pick when they must. Keelson takes
  compatible updates every night with a way back; a new release line, which can carry breaking changes, waits for you.
- **`keelsonctl`** on the instance: status, a doctor that finds and fixes what it knows goes wrong (disk space as the
  system and Docker each see it, the data disk, certificates, DNS, memory, the clock), updates, rollback, backups and
  restores.

## Before you start

- **A hostname you can point at the instance**, such as `keelson.example.com`.
- **Terraform 1.6 or later**, or OpenTofu: [install Terraform](https://developer.hashicorp.com/terraform/install).
- **The AWS CLI version 2**, signed in to the account to deploy into in any way it supports: IAM Identity Center
  (`aws sso login`), `aws login`, or an access key. The script asks which profile to use and hands its credentials to
  Terraform.
- **The Session Manager plugin** for the AWS CLI, for `./deploy.sh shell`:
  [install it](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html).
- **Permissions** to create what is listed above. Administrator access works; [deployer-policy.json](deployer-policy.json)
  is the narrower policy this needs (in the `aws` partition: change `arn:aws:` for GovCloud or China). The script checks
  your permissions before it changes anything, where IAM lets it.

## Deploy

```bash
cd deploy/aws
./deploy.sh
```

It asks, in order, then shows a summary and Terraform's plan, and changes nothing until you say yes:

| Question | Default | |
|---|---|---|
| Name of the deployment | `keelson` | Names its resources; one folder can hold several deployments |
| AWS CLI profile | your current one | Then confirms the account it signed in to |
| Region | your profile's | |
| Hostname | | Route 53 in this account gets the record if it hosts the name and public DNS asks it (a zone kept there while the domain is served elsewhere is skipped, with a warning); otherwise it shows you the record to add |
| Email for Let's Encrypt | none | Optional: Let's Encrypt uses it only for account notices |
| Who may open Keelson | `0.0.0.0/0` | IPv4 ranges for HTTPS; it shows your current address. Fewer is safer: Keelson holds your findings |
| SSH | none | Ranges and a key pair, only if you want SSH beside Session Manager. Never the whole internet |
| Instance type | `m7g.large` | 8 GB of memory is what scanning container images needs |
| Data disk | 100 GB | It can grow later, not shrink |
| Subnet | a VPC of its own | Or a public subnet of yours with a route to an internet gateway |
| Scan this account with the instance's role | no | Attaches AWS's SecurityAudit and Keelson's three image pull reads |
| Role to assume in other accounts | none | The role name your other accounts trust (Keelson suggests `KeelsonAudit`) |
| Release line | the newest | Only asked the first time |
| Nightly updates of Keelson and Caddy | yes | A new release line always waits for you |
| Update and restart times | 03:30 and 04:30 UTC | |
| Days of snapshots | 7 | 0 turns them off |

The first boot installs Docker, Caddy and Keelson (a few minutes). The script waits for it, then prints the address
and the **setup code** to create the first admin with. If you point DNS yourself, it shows the record and waits until
public DNS answers with the instance's address: an A record to the Elastic IP, or a CNAME to the instance's public DNS
name for a name that isn't the root of its domain. Remove any AAAA record for the name: Let's Encrypt checks over IPv6
when there is one, and the instance has no IPv6 address. Caddy keeps asking Let's Encrypt until the name points at it.

Your answers are kept in `deployments/<name>.tfvars` and Terraform's state in
`terraform/terraform.tfstate.d/<name>/`. Both stay on your machine, out of git, as does Terraform's lock file
(`terraform/.terraform.lock.hcl`), which keeps the AWS provider your first run installed until you run
`terraform -chdir=terraform init -upgrade`. **Keep the state**: it is how Terraform
knows what it made. To share it with a team, put a `backend "s3"` block in `terraform/backend_override.tf` (git
ignores it) and run `terraform -chdir=terraform init -migrate-state`.

## Every day

```bash
./deploy.sh run status        # sudo keelsonctl status on the instance, from your machine
./deploy.sh run doctor        # what's wrong, and what to do (doctor --fix fixes what it can)
./deploy.sh shell             # a shell on the instance, through Session Manager
./deploy.sh                   # change the deployment: the questions again, with your answers as defaults
./deploy.sh list              # the deployments made from this folder
```

Add `--name <name>` when the folder holds more than one. On the instance, `sudo keelsonctl help` lists everything:

| Command | |
|---|---|
| `status` | Keelson's version and release line, the certificate, free space, and when updates run and last ran |
| `doctor` | Checks Docker, the data disk, space, memory, Keelson, Caddy, DNS, the certificate, outbound connections, the clock and updates, and offers to fix what it can. `--fix` fixes without asking; without a terminal (`./deploy.sh run doctor`) it only reports. For anything else it says where to look |
| `update` | Ubuntu, Docker, Caddy and Keelson now. Offers a newer release line with its notes |
| `update --to 0.27` | Moves to a release line |
| `rollback` | Goes back to the version before the last update |
| `backup`, `backups`, `restore` | Backs up Keelson's data now (while it runs), lists the backups, restores one |
| `logs [keelson\|caddy] [-f]` | Their logs |
| `restart [keelson\|caddy]` | Restarts them |
| `setup-code` | The code for creating the first admin |
| `reset-password <user>` | Gives a user a one-time password, such as a locked-out admin |
| `sync` | Applies the deployment's settings after `deploy.sh` or Terraform changed them (`deploy.sh` runs it for you) |

The message of the day says when a disk is filling, an update failed, or a new release line is waiting.

### Disk space

The doctor looks at each disk as the system sees it and as Docker sees it: Docker keeps its images and containers on
the system disk, so there can be free space in one place and none in the other. It reports each with what uses it
(images, the build cache, logs, Keelson's scanners' databases and temporary files) and frees what is safe to free:
stopped containers, images nothing runs and the build cache, the journal beyond 200 MB, apt's cache and old snap
revisions; on the data disk, backups beyond the two newest and the temporary files a stopped scan left behind. It never touches
Keelson's database or its scanners' databases, and keeps the Keelson and Caddy images before the running ones for
`rollback` unless the disk is nearly full. When that isn't enough, grow the disk: run `./deploy.sh`
and give a larger data disk, or set `root_volume_gb` in `deployments/<name>.override.tfvars` for the system disk.
Terraform grows the volume in place, and `keelsonctl sync`, which `deploy.sh` runs, grows the file system.

### Keelson's own settings

Keelson's settings ([docs/deployment.md](../../docs/deployment.md#configuration)) go in `/etc/keelson/keelson.env` on the
instance, one `KEELSON_NAME=value` per line; then `sudo keelsonctl restart keelson`. Everything else (users, accounts,
scans, alerts, networks) is set in Keelson itself.

## Scanning AWS from the instance

With "scan this account" on, the instance's role has AWS's SecurityAudit and the three reads Keelson needs to pull
images for scanning. In Keelson, choose **Add accounts → AWS → This machine's role**. With a role name to assume, the
instance's role may assume that role in any account; each account's role trusts it with the entity's external ID, and
Add accounts shows the trust policy and a CloudFormation template for it. The instance's metadata hop limit is 2 for
this, since Keelson runs in a container; without either, Keelson isn't allowed to ask the metadata service at all.

## Updates

| What | When | How |
|---|---|---|
| Ubuntu packages, Docker Engine | daily | Ubuntu's unattended-upgrades, from Ubuntu's and Docker's repositories. A restart, when one is needed, happens at the time you chose, and Keelson starts again by itself |
| Keelson within its release line, Caddy | nightly at the time you chose, when nightly updates are on | `keelsonctl update --auto`: pulls the newest image, starts it, checks that it answers, and goes back to the one before if it doesn't. It waits up to three hours for a running scan to finish |
| Keelson's next release line | when you run `sudo keelsonctl update` | Shows the release notes, asks you to type the line when they hold breaking changes, takes a backup with Keelson stopped, moves, and restores the backup if the new version doesn't come up |
| `keelsonctl` | with each Keelson release, and whenever `deploy.sh` runs from a newer clone | It only ever moves to a newer version of itself |

Before 1.0 a release line is a minor version (0.26 to 0.27), so patch releases come nightly; from 1.0 it is the major
version, so minor and patch releases come nightly. Images are kept by digest, so `rollback` goes back exactly. Keelson's
own Settings → Updates page says to run `sudo keelsonctl update` on this instance.

## Backups

- **Snapshots** of the data disk every day at 05:00 UTC, kept for the days you chose, in EC2 > Snapshots (tag
  `KeelsonData = <name>`). To restore one, create a volume from it, and swap it in by its ID in a copy of the
  deployment, or ask for help in an issue.
- **`sudo keelsonctl backup`** copies Keelson's database and stored credentials to `/var/lib/keelson/backups` on the
  data disk while Keelson runs, and keeps the last five; `restore` puts one back. Scanners' databases and the SQL
  data aren't included: they are downloaded or rebuilt by themselves. Backups hold your platforms' credentials
  (encrypted by the disk, readable by root): copy them off the instance with the same care.

## Replacing the instance

Running `./deploy.sh` again never replaces the data disk: it and its subnet stay in the zone they were made in, and a
change that Terraform could only make by replacing the disk is refused unless you type the deployment's name (never
with `--yes`). Nor does it replace the instance: a newer Ubuntu image doesn't, and neither do most changes. To
move to a new Ubuntu LTS (set `ubuntu_release` in `deployments/<name>.override.tfvars`) or to start the instance afresh,
replace it with Terraform; the data disk moves to the new instance, which carries on with the same release line:

```bash
export AWS_PROFILE=<profile>
terraform -chdir=terraform workspace select <name>
terraform -chdir=terraform apply -var-file=../deployments/<name>.tfvars -replace=aws_instance.this
```

(Add `-var-file=../deployments/<name>.override.tfvars` when you have one.) The new instance answers a minute or two after
Terraform finishes, with the same release line, backups and certificate; `./deploy.sh run status` says when.

## Settings the script doesn't ask about

Put them in `deployments/<name>.override.tfvars`, which `deploy.sh` reads after your answers and never rewrites:

| Setting | Default | |
|---|---|---|
| `root_volume_gb` | 30 | The system disk, where Docker keeps images |
| `vpc_cidr` | `10.42.0.0/16` | The VPC's range, when it makes one |
| `flow_logs`, `flow_logs_days` | `true`, 90 | The VPC's flow logs in CloudWatch Logs |
| `ubuntu_release` | `26.04` | Ubuntu LTS for a new instance |
| `tags` | none | Tags for everything it creates |

## Deleting it

```bash
./deploy.sh destroy
```

You type the deployment's name to confirm. It deletes the instance, its address, network, roles, bucket and data disk,
and keeps a last snapshot of the data disk beside the daily ones; they stay until you delete them, and the script
prints the command that does. Remove the DNS record if you added it yourself.

## What it costs

Roughly, at on-demand prices in us-east-1 (check the [AWS pricing calculator](https://calculator.aws/) for your region):
the `m7g.large` instance about US$60 a month, the two disks (30 and 100 GB of gp3) about US$10, the public IPv4 address
about US$4, plus a little for snapshots, flow logs and the bucket. A Savings Plan or a smaller instance lowers it;
under 8 GB of memory, large container image scans may fail.

## When something goes wrong

1. `./deploy.sh run doctor`, or `sudo keelsonctl doctor` in `./deploy.sh shell`: it checks what is known to go wrong
   and fixes what it can.
2. The first boot's log is `/var/log/keelson-bootstrap.log`, and what `keelsonctl` changed is in
   `/var/log/keelsonctl.log`. If the instance never reaches Session Manager, the EC2 console's system log shows its
   first boot.
3. Keelson's and Caddy's logs: `sudo keelsonctl logs keelson`, `sudo keelsonctl logs caddy`. A certificate that won't
   come is nearly always DNS (the name doesn't point here yet, or has an AAAA record) or port 80 closed in front of
   the instance.
4. Still stuck: [open an issue](https://github.com/r4reetik/keelson/issues) with what the doctor printed.

## Not covered

IPv6, more than one instance or a load balancer in front, and keeping Keelson's SQL data in RDS (it can be done by hand:
[docs/postgres.md](../../docs/postgres.md)) aren't part of this deployment.
