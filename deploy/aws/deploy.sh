#!/usr/bin/env bash
# Deploys Keelson to one EC2 instance in your AWS account, and looks after it afterwards (deploy/aws/README.md).
#
# It asks for everything first (how to reach AWS, the region, the hostname, who may open Keelson, what the instance's
# role may do), shows what Terraform will create, and creates it only when you say so. Then it waits for the instance's
# first boot and prints the address and the setup code for the first admin. Run it again to change a deployment in
# place: your answers are kept in deployments/<name>.tfvars. Runs on macOS (its bash 3.2) and Linux, and needs
# Terraform 1.6 or later (or OpenTofu) and the AWS CLI v2. Terraform gets the AWS CLI's credentials, so any way the CLI
# signs in (IAM Identity Center, aws login, an access key) works for both.

set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
TF_DIR="$HERE/terraform"
SAVED="$HERE/deployments"
REPOSITORY="r4reetik/keelson"
KEELSONCTL=/usr/local/bin/keelsonctl
export AWS_PAGER=""
unset TF_WORKSPACE

# --- Output ------------------------------------------------------------------------------------------------------------

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  B=$'\033[1m' D=$'\033[2m' R=$'\033[31m' G=$'\033[32m' Y=$'\033[33m' N=$'\033[0m'
else
  B="" D="" R="" G="" Y="" N=""
fi
say() { printf '%s\n' "$*"; }
step() { printf '\n%s== %s%s\n' "$B" "$*" "$N"; }
note() { printf '%s%s%s\n' "$D" "$*" "$N"; }
warn() { printf '%s%s%s\n' "$Y" "$*" "$N" >&2; }
die() {
  printf '%s%s%s\n' "$R" "$*" "$N" >&2
  exit 1
}

# --- Questions ---------------------------------------------------------------------------------------------------------

YES=0 # --yes: take the saved answers (or the defaults) without asking

trim() { printf '%s' "$1" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//'; }
lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }

# Reads one answer into ANSWER. read -p shows its question only on a terminal, so the question is printed here: answers
# given through a pipe or a file then read like a conversation in the log.
answer() {
  printf '%s ' "$1" >&2
  IFS= read -r ANSWER || return 1
  [ -t 0 ] || printf '%s\n' "$ANSWER" >&2
}

# ask VAR "Question" "default" validator ["what a good answer looks like"]
ask() {
  local var=$1 question=$2 default=$3 check=$4 hint=${5:-} reply
  while true; do
    if [ "$YES" = 1 ]; then
      reply=$default
    else
      if [ -n "$default" ]; then
        answer "$question [$default]" || die "Stopped."
      else
        answer "$question" || die "Stopped."
      fi
      reply=$(trim "$ANSWER")
      [ -n "$reply" ] || reply=$default
    fi
    if "$check" "$reply"; then
      eval "$var=\$reply"
      # With --yes nothing is asked, so the log says what was taken.
      [ "$YES" = 1 ] && note "$question ${reply:-(none)}"
      return 0
    fi
    [ "$YES" = 1 ] && die "No usable answer saved for: $question"
    # Not ${hint:-...}: bash 3.2 reads a quote inside it as code.
    [ -n "$hint" ] || hint="That doesn't look right. Try again."
    warn "$hint"
  done
}

# yesno "Question" y|n: true for yes
yesno() {
  local reply
  if [ "$YES" = 1 ]; then
    note "$1 $([ "$2" = y ] && echo yes || echo no)"
    [ "$2" = y ]
    return
  fi
  while true; do
    answer "$1 [$([ "$2" = y ] && echo Y/n || echo y/N)]" || die "Stopped."
    reply=$(trim "$ANSWER")
    case "$(lower "${reply:-$2}")" in
      y | yes) return 0 ;;
      n | no) return 1 ;;
    esac
  done
}

matches() { [[ $1 =~ $2 ]]; }
words() { printf '%s' "$1" | tr ',' ' '; }
with_mask() { case "$1" in */*) printf '%s' "$1" ;; *) printf '%s/32' "$1" ;; esac }

v_name() { matches "$1" '^[a-z][a-z0-9-]{0,18}[a-z0-9]$'; }
v_profile() { matches "$1" '^[A-Za-z0-9_.@+-]+$'; }
v_region() { matches "$1" '^[a-z]{2}(-[a-z]+)+-[0-9]$'; }
v_hostname() { matches "$(lower "$1")" '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$'; }
v_email() { [ -z "$1" ] || matches "$1" '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$'; }
v_cidr() { matches "$1" '^(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){3}/([0-9]|[12][0-9]|3[0-2])$'; }
v_cidrs() {
  local c
  [ -n "$1" ] || return 1
  for c in $(words "$1"); do v_cidr "$(with_mask "$c")" || return 1; done
}
v_ssh_cidrs() {
  local c
  if [ -z "$1" ] || [ "$1" = none ]; then return 0; fi
  v_cidrs "$1" || return 1
  for c in $(words "$1"); do [ "$(network_of "$c")" != 0.0.0.0/0 ] || return 1; done
}
v_keyname() { matches "$1" '^[A-Za-z0-9._:/@+=-][A-Za-z0-9 ._:/@+=-]{0,254}$'; }
v_time() { matches "$1" '^([01][0-9]|2[0-3]):[0-5][0-9]$'; }
v_gb() { matches "$1" '^[1-9][0-9]{1,4}$' && [ "$1" -ge 30 ]; }
v_days() { matches "$1" '^(0|[1-9][0-9]{0,3})$' && [ "$1" -le 1000 ]; }
v_type() { matches "$1" '^[a-z0-9-]+\.[a-z0-9]+$'; }
v_subnet() { [ -z "$1" ] || matches "$1" '^subnet-[0-9a-f]{8,17}$'; }
v_line() { [ -z "$1" ] || matches "$1" '^(0\.[0-9]+|[1-9][0-9]*)$'; }
# Counts above 255 aren't allowed in macOS's regular expressions, so the length is checked on its own.
v_role() { [ -z "$1" ] || [ "$1" = none ] || { matches "$1" '^[A-Za-z0-9+=,.@_/-]+$' && [ ${#1} -le 512 ]; }; }

# A range in the form AWS keeps it: the network's own address, so 203.0.113.7/24 is 203.0.113.0/24.
network_of() {
  # Plain arithmetic, no shifts: bash 3.2 reads "<<" inside $(( )) as a here-document.
  local cidr ip bits a b c d n size
  cidr=$(with_mask "$1")
  ip=${cidr%/*}
  bits=${cidr#*/}
  IFS=. read -r a b c d <<EOF
$ip
EOF
  n=$((a * 16777216 + b * 65536 + c * 256 + d))
  size=$((2 ** (32 - bits)))
  n=$((n / size * size))
  printf '%d.%d.%d.%d/%s' $((n / 16777216 % 256)) $((n / 65536 % 256)) $((n / 256 % 256)) $((n % 256)) "$bits"
}

hcl_list() {
  local out="" c
  for c in $(words "$1"); do out="$out${out:+, }\"$(network_of "$c")\""; done
  printf '[%s]' "$out"
}

# --- Saved answers -----------------------------------------------------------------------------------------------------

VARS=""

# saved KEY: the value in this deployment's tfvars, unquoted; a list comes back comma-separated.
saved() {
  local line
  [ -n "$VARS" ] && [ -f "$VARS" ] || return 0
  line=$(grep -E "^$1[[:space:]]*=" "$VARS" | tail -n 1) || return 0
  line=$(trim "${line#*=}")
  case "$line" in
    \[*) printf '%s' "$line" | tr -d '[]" ' ;;
    \"*) printf '%s' "$line" | sed -e 's/^"//' -e 's/"$//' ;;
    null) ;;
    *) printf '%s' "$line" ;;
  esac
}

# saved_or KEY DEFAULT
saved_or() {
  local v
  v=$(saved "$1")
  printf '%s' "${v:-$2}"
}

# --- AWS and Terraform -------------------------------------------------------------------------------------------------

PROFILE=""
REGION=""

awscli() {
  local args=()
  [ -n "$PROFILE" ] && args+=(--profile "$PROFILE")
  [ -n "$REGION" ] && args+=(--region "$REGION")
  aws ${args[@]+"${args[@]}"} "$@"
}

need_tools() {
  TF=""
  if command -v terraform >/dev/null; then TF=terraform; elif command -v tofu >/dev/null; then TF=tofu; fi
  [ -n "$TF" ] || die "Terraform isn't installed. Install it (https://developer.hashicorp.com/terraform/install) or OpenTofu (https://opentofu.org/docs/intro/install/), then run this again."
  local v
  v=$("$TF" version -json 2>/dev/null | sed -n 's/.*"terraform_version": *"\([0-9.]*\)".*/\1/p' | sed -n 1p)
  [ -n "$v" ] || v=$("$TF" version | sed -n 1p | sed -n 's/^[^0-9]*\([0-9][0-9.]*\).*/\1/p')
  case "$v" in
    0.* | 1.[0-5].*) die "$TF $v is too old: 1.6 or later is needed." ;;
  esac
  command -v aws >/dev/null || die "The AWS CLI isn't installed. Install version 2 (https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html), then run this again."
  case "$(aws --version 2>&1)" in
    aws-cli/2.*) ;;
    *) die "This needs the AWS CLI version 2; $(aws --version 2>&1 | sed -n 1p) is installed." ;;
  esac
  command -v curl >/dev/null || die "curl isn't installed."
  note "Using $TF $v and $(aws --version 2>&1 | cut -d' ' -f1)."
}

# Terraform runs with the credentials the AWS CLI has now, as environment variables, and in this deployment's workspace.
tf() {
  (
    unset AWS_PROFILE AWS_DEFAULT_PROFILE AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_CREDENTIAL_EXPIRATION
    creds=$(aws configure export-credentials ${PROFILE:+--profile "$PROFILE"} --format env 2>/dev/null) || creds=""
    while IFS= read -r line; do
      line=${line#export }
      key=${line%%=*}
      matches "$key" '^AWS_[A-Z_]+$' || continue
      export "$key=${line#*=}"
    done <<EOF
$creds
EOF
    [ -n "${AWS_ACCESS_KEY_ID:-}" ] ||
      die "The AWS CLI couldn't hand its credentials to Terraform. Sign in again${PROFILE:+ (aws sso login --profile $PROFILE, or aws login --profile $PROFILE)}, then run this again."
    if [ -z "$N" ]; then
      # Where this script prints no colour (not a terminal, or NO_COLOR), Terraform's codes would only clutter a log.
      export TF_CLI_ARGS_plan="${TF_CLI_ARGS_plan:-} -no-color" TF_CLI_ARGS_apply="${TF_CLI_ARGS_apply:-} -no-color"
      export TF_CLI_ARGS_destroy="${TF_CLI_ARGS_destroy:-} -no-color"
    fi
    TF_WORKSPACE=$NAME "$TF" -chdir="$TF_DIR" "$@"
  )
}

tf_init() {
  local out
  out=$("$TF" -chdir="$TF_DIR" init -input=false 2>&1) || {
    printf '%s\n' "$out" >&2
    die "Terraform couldn't get ready. Its message is above."
  }
  "$TF" -chdir="$TF_DIR" workspace select -or-create=true "$NAME" >/dev/null 2>&1 ||
    die "Terraform couldn't make the workspace $NAME."
}

var_files() {
  printf '%s\n' "-var-file=$VARS"
  [ -f "$OVERRIDE" ] && printf '%s\n' "-var-file=$OVERRIDE"
  return 0
}

has_state() { [ -f "$TF_DIR/terraform.tfstate.d/$NAME/terraform.tfstate" ]; }

# Whether this deployment's Terraform state holds a resource matching the pattern. The list is read whole first: under
# pipefail, `tf state list | grep -q` fails whenever grep stops reading before Terraform stops writing (SIGPIPE).
# Whether a saved plan replaces or deletes the data disk, where Keelson's data is. Nothing deploy.sh asks about needs
# that, so it is never applied without someone typing the deployment's name (never with --yes).
plan_drops_data() {
  local text
  text=$(tf show -no-color "$1") || die "Terraform couldn't show its own plan, so deploy.sh can't check that it keeps the data disk."
  grep -E '^ *# aws_ebs_volume\.data (.* )?(must be replaced|will be replaced|will be destroyed)' >/dev/null <<EOF
$text
EOF
}

tf_manages() {
  local list
  has_state || return 1
  list=$(tf state list 2>/dev/null) || return 1
  grep -E "$1" >/dev/null <<EOF
$list
EOF
}

sign_in() {
  local who
  while true; do
    if who=$(awscli sts get-caller-identity --query '[Account,Arn]' --output text 2>&1); then
      ACCOUNT=$(printf '%s' "$who" | cut -f1)
      CALLER=$(printf '%s' "$who" | cut -f2)
      return 0
    fi
    warn "AWS didn't accept these credentials: $(printf '%s' "$who" | tail -n 1)"
    [ "$YES" = 1 ] && die "Sign in to AWS, then run this again."
    if [ -n "$PROFILE" ] && { aws configure get sso_start_url --profile "$PROFILE" >/dev/null 2>&1 || aws configure get sso_session --profile "$PROFILE" >/dev/null 2>&1; }; then
      if yesno "The profile $PROFILE signs in with IAM Identity Center. Sign in now (aws sso login)?" y; then
        aws sso login --profile "$PROFILE" || true
        continue
      fi
    else
      say "Sign in another way, then come back here:"
      say "  aws login${PROFILE:+ --profile $PROFILE}        (your console sign-in, AWS CLI 2.32 or later)"
      say "  aws configure${PROFILE:+ --profile $PROFILE}    (an access key)"
      say "  or set AWS_PROFILE, or AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, in this shell."
    fi
    yesno "Try again?" y || die "Stopped."
  done
}

# What this identity may do, as far as IAM can simulate it (an organization's policies aren't part of the simulation).
check_permissions() {
  local arn="" role denied actions
  case "$CALLER" in
    arn:*:iam::*:user/*) arn=$CALLER ;;
    arn:*:sts::*:assumed-role/*)
      role=$(printf '%s' "$CALLER" | cut -d/ -f2)
      arn=$(awscli iam get-role --role-name "$role" --query Role.Arn --output text 2>/dev/null) || arn=""
      ;;
  esac
  if [ -z "$arn" ]; then
    note "Couldn't check your permissions ahead (that needs iam:GetRole and iam:SimulatePrincipalPolicy). Terraform says if one is missing."
    return 0
  fi
  actions="ec2:RunInstances ec2:CreateVpc ec2:CreateSecurityGroup ec2:AllocateAddress ec2:CreateVolume ec2:AttachVolume ec2:CreateFlowLogs"
  actions="$actions iam:CreateRole iam:PutRolePolicy iam:AttachRolePolicy iam:PassRole iam:CreateInstanceProfile iam:AddRoleToInstanceProfile"
  actions="$actions s3:CreateBucket s3:PutObject dlm:CreateLifecyclePolicy logs:CreateLogGroup"
  actions="$actions ssm:GetParameter ssm:SendCommand ssm:GetCommandInvocation ssm:DescribeInstanceInformation"
  [ -n "${ZONE_ID:-}" ] && actions="$actions route53:ChangeResourceRecordSets"
  # shellcheck disable=SC2086
  if denied=$(awscli iam simulate-principal-policy --policy-source-arn "$arn" --action-names $actions \
    --query 'EvaluationResults[?EvalDecision!=`allowed`].EvalActionName' --output text 2>/dev/null); then
    if [ -n "$denied" ] && [ "$denied" != None ]; then
      warn "Your policies don't allow: $denied"
      warn "deploy/aws/deployer-policy.json lists everything this needs."
      yesno "Go on anyway?" n || die "Stopped."
    else
      say "${G}Your permissions cover what this creates.$N"
    fi
  else
    note "Couldn't check your permissions ahead (that needs iam:SimulatePrincipalPolicy). Terraform says if one is missing."
  fi
}

# The longest public hosted zone in this account that holds the hostname: "<id> <name>", or nothing.
find_zone() {
  local zones best="" best_len=0 id name
  zones=$(awscli route53 list-hosted-zones --query 'HostedZones[?Config.PrivateZone==`false`].[Id,Name]' --output text 2>/dev/null) || return 0
  while read -r id name; do
    [ -n "$name" ] || continue
    name=${name%.}
    case "$1" in
      "$name" | *."$name")
        if [ ${#name} -gt $best_len ]; then
          best="${id##*/} $name"
          best_len=${#name}
        fi
        ;;
    esac
  done <<EOF
$zones
EOF
  printf '%s' "$best"
}

# The nameservers public DNS gives for a domain, lowercase and without the final dot, one per line.
public_ns() {
  if command -v dig >/dev/null; then
    dig +short NS "$1" @1.1.1.1 2>/dev/null || true
  elif command -v nslookup >/dev/null; then
    nslookup -type=NS "$1" 1.1.1.1 2>/dev/null | sed -n 's/.*nameserver = *//p' || true
  fi | tr '[:upper:]' '[:lower:]' | sed 's/\.$//' | grep -E '^[a-z0-9.-]+$' || true
}

# Whether public DNS asks this zone's Route 53 nameservers for its domain. A zone can be made in Route 53 while the
# domain's DNS stays elsewhere (Cloudflare, the registrar): a record there would never be seen, and Let's Encrypt could
# never check the name. True when it can't be told (no dig or nslookup, or no answer). Sets PUBLIC_NS.
zone_is_live() {
  local ours n
  PUBLIC_NS=$(public_ns "$2" | tr '\n' ' ')
  [ -n "$PUBLIC_NS" ] || return 0
  ours=$(awscli route53 get-hosted-zone --id "$1" --query 'DelegationSet.NameServers' --output text 2>/dev/null) || return 0
  ours=" $(lower "$ours" | tr '\t' ' ' | sed 's/\. / /g; s/\.$//') "
  [ "$ours" != "  " ] || return 0
  for n in $PUBLIC_NS; do
    case "$ours" in *" $n "*) return 0 ;; esac
  done
  return 1
}

# The record types Route 53 has for exactly this name, such as "A TXT".
zone_records() {
  awscli route53 list-resource-record-sets --hosted-zone-id "$1" --start-record-name "$2" --max-items 10 \
    --query "ResourceRecordSets[?Name=='$2.'].Type" --output text 2>/dev/null | tr '\t' ' ' || true
}

newest_line() {
  curl -fsS --max-time 10 -H 'Accept: application/vnd.github+json' "https://api.github.com/repos/$REPOSITORY/releases/latest" 2>/dev/null |
    sed -n 's/.*"tag_name": *"v\{0,1\}\(0\)\.\([0-9]*\)\..*/\1.\2/p; s/.*"tag_name": *"v\{0,1\}\([1-9][0-9]*\)\..*/\1/p' | sed -n 1p
}

resolve_a() {
  if command -v dig >/dev/null; then
    dig +short A "$1" @1.1.1.1 2>/dev/null | grep -E '^[0-9.]+$' || true
  elif command -v nslookup >/dev/null; then
    nslookup -type=A "$1" 1.1.1.1 2>/dev/null | sed -n '/^Name:/,$s/^Address: *\([0-9.]*\)$/\1/p' || true
  fi
}

# --- On the instance ---------------------------------------------------------------------------------------------------

load_deployment() {
  [ -f "$VARS" ] || die "There's no deployment called $NAME here. ./deploy.sh list shows them."
  PROFILE=$(saved "# profile")
  [ "$PROFILE" = environment ] && PROFILE=""
  REGION=$(saved region)
  has_state || die "Terraform has no state for $NAME in deploy/aws/terraform/terraform.tfstate.d. Run ./deploy.sh up --name $NAME first."
  # Terraform is usually still set up from the last run, and setting it up again costs seconds on every command.
  INSTANCE_ID=$(tf output -raw instance_id 2>/dev/null) || {
    tf_init
    INSTANCE_ID=$(tf output -raw instance_id 2>/dev/null) || INSTANCE_ID=""
  }
  [ -n "$INSTANCE_ID" ] || die "Terraform has no instance for $NAME. Run ./deploy.sh up --name $NAME."
}

# Runs `keelsonctl <args>` on the instance through Session Manager, as root, and keeps what it printed in RUN_OUTPUT.
remote() {
  local args=$1 wait=${2:-900} cmd id status deadline started
  matches "$args" '^[A-Za-z0-9 ._:/=-]+$' || die "Only plain keelsonctl arguments can be sent: letters, digits and . _ : / = -"
  # The first boot puts keelsonctl in place a minute or two after Session Manager can reach the instance.
  cmd="for i in \$(seq 1 120); do [ -x $KEELSONCTL ] && break; sleep 5; done; $KEELSONCTL $args"
  id=$(awscli ssm send-command --instance-ids "$INSTANCE_ID" --document-name AWS-RunShellScript \
    --comment "keelsonctl from deploy.sh" --timeout-seconds 600 \
    --parameters "{\"commands\":[\"$cmd\"],\"executionTimeout\":[\"$wait\"]}" --query Command.CommandId --output text) ||
    die "Session Manager didn't take the command. Is the instance running, and may you use ssm:SendCommand?"
  started=$(date +%s)
  deadline=$((started + wait + 900))
  status=Pending
  while [ "$(date +%s)" -lt "$deadline" ]; do
    # Most commands end within seconds; the first boot takes minutes.
    if [ $(($(date +%s) - started)) -lt 30 ]; then sleep 2; else sleep 5; fi
    status=$(awscli ssm get-command-invocation --command-id "$id" --instance-id "$INSTANCE_ID" --query Status --output text 2>/dev/null) || status=Pending
    case "$status" in Pending | InProgress | Delayed) continue ;; *) break ;; esac
  done
  RUN_OUTPUT=$(awscli ssm get-command-invocation --command-id "$id" --instance-id "$INSTANCE_ID" --query StandardOutputContent --output text 2>/dev/null) || RUN_OUTPUT=""
  # Session Manager hands back only the first 24,000 characters of what a command printed.
  if [ ${#RUN_OUTPUT} -ge 24000 ]; then
    RUN_OUTPUT="$RUN_OUTPUT
(Session Manager cut this short. The whole of it: ./deploy.sh shell --name $NAME, then sudo keelsonctl $args.)"
  fi
  [ "$status" = Success ]
}

wait_for_ssm() {
  local deadline ping
  deadline=$(($(date +%s) + 900))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    ping=$(awscli ssm describe-instance-information --filters "Key=InstanceIds,Values=$INSTANCE_ID" \
      --query 'InstanceInformationList[0].PingStatus' --output text 2>/dev/null) || ping=""
    [ "$ping" = Online ] && return 0
    sleep 10
  done
  return 1
}

# Waits until public DNS answers the instance's address for the hostname, or until Enter is pressed.
wait_for_dns() {
  local host=$1 ip=$2 tries=0 answers
  if ! command -v dig >/dev/null && ! command -v nslookup >/dev/null; then
    note "Neither dig nor nslookup is installed here, so this can't tell when the record is in place."
    return 0
  fi
  [ "$YES" = 1 ] || note "Waiting until public DNS answers $ip for $host. Press Enter to stop waiting; the instance carries on."
  while [ $tries -lt 90 ]; do
    answers=" $(resolve_a "$host" | tr '\n' ' ') "
    case "$answers" in *" $ip "*)
      say "${G}$host points at $ip.$N"
      return 0
      ;;
    esac
    tries=$((tries + 1))
    if [ "$YES" = 1 ] || [ ! -t 0 ]; then
      sleep 20
    elif read -r -t 20 _; then
      return 0
    fi
  done
  warn "$host still doesn't point at $ip. Keelson answers at https://$host once it does."
}

# --- Commands ----------------------------------------------------------------------------------------------------------

choose_name() {
  local existing="" count=0 default=keelson f
  for f in "$SAVED"/*.tfvars; do
    [ -e "$f" ] || continue
    case "$f" in *.override.tfvars) continue ;; esac
    existing="$existing $(basename "$f" .tfvars)"
    count=$((count + 1))
  done
  if [ -z "$NAME" ] && [ "${1:-}" = existing ]; then
    # run, shell and destroy act on a deployment that exists: the only one, or the one named.
    [ "$count" -gt 0 ] || die "No deployments yet: ./deploy.sh makes one."
    if [ "$count" = 1 ]; then
      NAME=${existing# }
    else
      [ -t 0 ] || die "Say which deployment with --name:$existing"
      note "Deployments here:$existing"
      ask NAME "Which deployment?" "" v_name "Give one of:$existing"
    fi
  elif [ -z "$NAME" ]; then
    [ "$count" = 1 ] && default=${existing# }
    [ "$count" -gt 0 ] && note "Deployments here:$existing"
    ask NAME "Name of this deployment (a new name starts a new one):" "$default" v_name "Use 2 to 20 lowercase letters, digits and dashes, starting with a letter."
  fi
  v_name "$NAME" || die "$NAME isn't a deployment name: use 2 to 20 lowercase letters, digits and dashes."
  VARS="$SAVED/$NAME.tfvars"
  OVERRIDE="$SAVED/$NAME.override.tfvars"
}

cmd_up() {
  say "${B}Keelson on AWS${N}: one EC2 instance with Docker, Keelson behind Caddy and Let's Encrypt, a data disk with"
  say "daily snapshots, and nightly updates. This asks everything first and changes nothing until you confirm."
  say "What it creates and what it costs: deploy/aws/README.md."
  need_tools
  mkdir -p "$SAVED"
  choose_name
  [ -f "$VARS" ] && note "Changing the deployment $NAME: your earlier answers are the defaults."

  step "Signing in to AWS"
  local profiles default_profile
  profiles=$(aws configure list-profiles 2>/dev/null | tr '\n' ' ') || profiles=""
  default_profile=$(saved "# profile")
  [ -n "$default_profile" ] || default_profile=${AWS_PROFILE:-}
  if [ -z "$default_profile" ]; then
    if [ -n "${AWS_ACCESS_KEY_ID:-}" ]; then default_profile=environment; else default_profile=$(printf '%s' "$profiles" | cut -d' ' -f1); fi
  fi
  [ -n "$profiles" ] && note "Profiles in your AWS configuration: $profiles"
  ask PROFILE "AWS CLI profile to use (\"environment\" for credentials already set in this shell):" "${default_profile:-default}" v_profile
  [ "$PROFILE" = environment ] && PROFILE=""
  sign_in
  say "Signed in to account ${B}$ACCOUNT${N} as $CALLER."
  yesno "Deploy into account $ACCOUNT?" y || die "Stopped. Choose another profile next time."
  local region_default
  region_default=$(saved region)
  [ -n "$region_default" ] || region_default=$(aws configure get region ${PROFILE:+--profile "$PROFILE"} 2>/dev/null || true)
  ask REGION "Region:" "${region_default:-us-east-1}" v_region "Give a region code such as us-east-1 or eu-west-2."

  step "The address people open"
  ask HOST "Hostname for Keelson (such as keelson.example.com):" "$(saved hostname)" v_hostname "Give a hostname such as keelson.example.com, without https:// or a path."
  HOST=$(lower "$HOST")
  local zone="" zone_name="" saved_zone records
  ZONE_ID=""
  REPLACE=$(saved route53_replace_record)
  [ "$REPLACE" = true ] || REPLACE=false
  saved_zone=$(saved route53_zone_id)
  zone=$(find_zone "$HOST")
  if [ -n "$zone" ] && ! zone_is_live "${zone%% *}" "${zone#* }"; then
    warn "Route 53 in this account has a zone for ${zone#* }, but public DNS asks other nameservers for it ($(trim "$PUBLIC_NS"))."
    warn "A record made in Route 53 wouldn't be seen, so you'll add it where ${zone#* } is served."
    zone=""
    saved_zone=""
  fi
  if [ -n "$zone" ]; then
    zone_name=${zone#* }
    if [ -n "$saved_zone" ] || yesno "Route 53 in this account hosts $zone_name. Point $HOST at the instance there?" y; then
      ZONE_ID=${zone%% *}
    fi
  elif [ -n "$saved_zone" ]; then
    ZONE_ID=$saved_zone
  fi
  if [ -n "$ZONE_ID" ]; then
    records=" $(zone_records "$ZONE_ID" "$HOST") "
    case "$records" in *" CNAME "*) die "$HOST has a CNAME record in Route 53. Remove it (an A record can't sit beside it), or don't use Route 53 for it." ;; esac
    case "$records" in *" AAAA "*) die "$HOST has an AAAA record in Route 53. Let's Encrypt checks the name over IPv6 when one exists, and the instance has no IPv6 address: remove it first." ;; esac
    case "$records" in *" A "*)
      if [ "$REPLACE" = false ] && ! { tf_init && tf_manages '^aws_route53_record\.'; }; then
        warn "$HOST already has an A record in $zone_name."
        yesno "Replace it with the instance's address?" n || die "Stopped. Choose another hostname, or remove the record."
        REPLACE=true
      fi
      ;;
    esac
  else
    note "You'll point $HOST at the instance yourself once its address is known: this shows the record to add and waits for it."
  fi
  ask EMAIL "Email for Let's Encrypt's notices (optional, Enter for none):" "$(saved acme_email)" v_email "Give an email address, or nothing."

  step "Who may open Keelson"
  local here KEY_NAME=""
  here=$(curl -fsS --max-time 5 https://checkip.amazonaws.com 2>/dev/null | tr -d '[:space:]' || true)
  say "Keelson holds your security findings. Passwords protect it; letting fewer addresses reach it protects it more."
  [ -n "$here" ] && note "Your address right now is $here."
  say "Port 80 stays open to everyone either way: Let's Encrypt checks the name there, and it only redirects to HTTPS."
  ask HTTPS_CIDRS "IPv4 ranges that may open it, comma-separated (0.0.0.0/0 for anyone):" "$(saved_or https_cidrs 0.0.0.0/0)" v_cidrs "Give ranges such as 203.0.113.0/24, 198.51.100.7, or 0.0.0.0/0."
  say "Session Manager reaches the instance with no port open (./deploy.sh shell). SSH is optional."
  ask SSH_CIDRS "IPv4 ranges that may use SSH (Enter for none):" "$(saved ssh_cidrs)" v_ssh_cidrs "Give ranges such as 203.0.113.7, or nothing. SSH is never opened to the whole internet."
  [ "$SSH_CIDRS" = none ] && SSH_CIDRS=""
  if [ -n "$SSH_CIDRS" ]; then
    ask KEY_NAME "Name of your EC2 key pair in $REGION for SSH:" "$(saved ssh_key_name)" v_keyname "Give the key pair's name as the EC2 console lists it."
  fi

  step "The instance"
  local type_default mib
  type_default=$(saved_or instance_type m7g.large)
  while true; do
    ask INSTANCE_TYPE "Instance type (m7g.large has 2 Graviton cores and 8 GB):" "$type_default" v_type "Give an instance type such as m7g.large."
    mib=$(awscli ec2 describe-instance-types --instance-types "$INSTANCE_TYPE" --query 'InstanceTypes[0].MemoryInfo.SizeInMiB' --output text 2>/dev/null) || mib=""
    if [ -z "$mib" ] || [ "$mib" = None ]; then
      [ "$YES" = 1 ] && die "$INSTANCE_TYPE isn't offered in $REGION."
      warn "$INSTANCE_TYPE isn't offered in $REGION."
      type_default=m7g.large
      continue
    fi
    if [ "$mib" -lt 7168 ]; then
      warn "$INSTANCE_TYPE has $((mib / 1024)) GB of memory. Scanning container images needs about 8 GB."
      yesno "Use it anyway?" n || continue
    fi
    break
  done
  ask DATA_GB "Data disk in GB (Keelson's data and its scanners' databases; it can grow later, not shrink):" "$(saved_or data_volume_gb 100)" v_gb "Give a whole number of GB, 30 or more."
  say "Keelson gets a VPC of its own, or runs in a public subnet of yours (one with a route to an internet gateway)."
  ask SUBNET "Existing subnet ID (Enter for a VPC of its own):" "$(saved subnet_id)" v_subnet "Give a subnet ID such as subnet-0123456789abcdef0, or nothing."

  step "What the instance's role may do"
  say "Keelson can scan AWS accounts as the instance's role, so no access key is made or stored."
  local scan_default=n
  SCAN=false
  [ "$(saved scan_this_account)" = true ] && scan_default=y
  if yesno "Let Keelson scan this account ($ACCOUNT) as the instance's role (AWS's SecurityAudit, read-only)?" "$scan_default"; then SCAN=true; fi
  say "To scan other accounts, each gets a role that trusts this instance's role; Add accounts in Keelson shows it."
  ask ROLE "Name of that role in your other accounts (Keelson suggests KeelsonAudit; Enter for none):" "$(saved assume_role_name)" v_role "Give a role name such as KeelsonAudit, or nothing."
  [ "$ROLE" = none ] && ROLE=""

  step "Keelson and updates"
  local newest auto_default=y
  LINE=$(saved release_line)
  if has_state; then
    note "Keelson's version is the instance's own now: sudo keelsonctl update moves it to a new release line."
  else
    newest=$(newest_line || true)
    ask LINE "Release line to install${newest:+ (the newest is $newest)}, Enter for the newest:" "$LINE" v_line "Give a release line such as 0.26, or nothing."
  fi
  AUTO=true
  [ "$(saved auto_update)" = false ] && auto_default=n
  say "Ubuntu and Docker update themselves every day either way."
  if ! yesno "Take Keelson's and Caddy's compatible updates every night (a new release line always waits for you)?" "$auto_default"; then AUTO=false; fi
  ask UPDATE_TIME "Time of the nightly update, in UTC:" "$(saved_or update_time 03:30)" v_time "Give a time as HH:MM."
  ask REBOOT_TIME "Time to restart when an Ubuntu update needs it, in UTC:" "$(saved_or reboot_time 04:30)" v_time "Give a time as HH:MM."
  ask SNAP_DAYS "Days of daily snapshots of the data disk to keep (0 for none):" "$(saved_or snapshot_days 7)" v_days "Give a number from 0 to 1000."

  check_permissions

  step "Summary"
  say "  Deployment   $NAME, in account $ACCOUNT, $REGION"
  say "  Address      https://$HOST $([ -n "$ZONE_ID" ] && echo "(an A record in Route 53)" || echo "(you add the DNS record)")"
  say "  Open to      $HTTPS_CIDRS"
  say "  SSH          ${SSH_CIDRS:-none: Session Manager only}"
  say "  Instance     $INSTANCE_TYPE on Ubuntu LTS, a $DATA_GB GB data disk, $SNAP_DAYS days of snapshots"
  say "  Network      ${SUBNET:-a VPC of its own}"
  say "  Its role     Session Manager$([ "$SCAN" = true ] && echo ", SecurityAudit on this account")$([ -n "$ROLE" ] && echo ", may assume $ROLE in other accounts")"
  say "  Keelson      ${LINE:-the newest release line}; $([ "$AUTO" = true ] && echo "compatible updates nightly at $UPDATE_TIME UTC" || echo "updates when you run sudo keelsonctl update")"
  say "  Restarts     at $REBOOT_TIME UTC, on days an Ubuntu update needs one"

  cat >"$VARS" <<EOF
# This deployment's answers to ./deploy.sh (deploy/aws/README.md), which rewrites this file. Settings it doesn't ask
# about go in $NAME.override.tfvars beside it. The AWS CLI profile deploy.sh signs in with:
# profile = "${PROFILE:-environment}"
name                   = "$NAME"
region                 = "$REGION"
hostname               = "$HOST"
acme_email             = "$EMAIL"
route53_zone_id        = "$ZONE_ID"
route53_replace_record = $REPLACE
https_cidrs            = $(hcl_list "$HTTPS_CIDRS")
ssh_cidrs              = $(hcl_list "$SSH_CIDRS")
ssh_key_name           = "$KEY_NAME"
instance_type          = "$INSTANCE_TYPE"
data_volume_gb         = $DATA_GB
subnet_id              = "$SUBNET"
scan_this_account      = $SCAN
assume_role_name       = "$ROLE"
release_line           = "$LINE"
auto_update            = $AUTO
update_time            = "$UPDATE_TIME"
reboot_time            = "$REBOOT_TIME"
snapshot_days          = $SNAP_DAYS
EOF
  note "Saved to deploy/aws/deployments/$NAME.tfvars."

  step "What Terraform will do"
  tf_init
  local plan="$SAVED/$NAME.tfplan" files rc fresh=1
  if tf_manages '^aws_instance\.this$'; then fresh=0; fi
  files=$(var_files)
  set +e
  # shellcheck disable=SC2086
  tf plan -input=false -detailed-exitcode $files -out="$plan"
  rc=$?
  set -e
  case "$rc" in
    0) say "${G}Nothing to change in AWS.$N" ;;
    2)
      if plan_drops_data "$plan"; then
        warn "These changes would delete the data disk, with Keelson's data on it, and make an empty one (a snapshot of it is kept)."
        warn "Nothing deploy.sh asks about needs that: look in the plan above for what forces it (# forces replacement)."
        if [ "$YES" = 1 ] || [ ! -t 0 ] || ! answer "Type $NAME to replace the data disk anyway, or press Enter to stop:" || [ "$ANSWER" != "$NAME" ]; then
          rm -f "$plan"
          die "Nothing was changed."
        fi
      elif ! yesno "Make these changes?" "$([ "$YES" = 1 ] && echo y || echo n)"; then
        rm -f "$plan"
        die "Nothing was changed. Your answers are saved for next time."
      fi
      step "Making the changes"
      tf apply -input=false "$plan" || {
        rm -f "$plan"
        die "Terraform stopped partway. Fix what it says and run this again: it carries on from where it stopped."
      }
      ;;
    *)
      rm -f "$plan"
      die "Terraform couldn't plan this. Its message is above."
      ;;
  esac
  rm -f "$plan"

  local ip dns url code=""
  INSTANCE_ID=$(tf output -raw instance_id)
  ip=$(tf output -raw public_ip)
  dns=$(tf output -raw public_dns)
  url=$(tf output -raw url)

  if [ -z "$ZONE_ID" ]; then
    step "Point $HOST at the instance"
    say "Add this record where the DNS for $HOST is hosted:"
    say "  ${B}$HOST  A  $ip${N}"
    say "(or a CNAME to $dns, for a name that isn't the root of its domain). Remove any AAAA record for the name:"
    say "Let's Encrypt checks over IPv6 when there is one. Caddy asks for the certificate as soon as the name points here."
    wait_for_dns "$HOST" "$ip"
  fi

  step "Waiting for the instance"
  if wait_for_ssm; then
    [ "$fresh" = 1 ] && note "Its first boot installs Docker, Caddy and Keelson: 5 to 10 minutes."
    remote "wait-ready --sync" 2400 || warn "The instance reported a problem (below)."
    printf '%s\n' "$RUN_OUTPUT" | grep -v -e '^setup-code ' -e '^ready$' || true
    code=$(printf '%s\n' "$RUN_OUTPUT" | sed -n 's/^setup-code //p' | sed -n 1p)
  else
    warn "The instance didn't reach Session Manager in 15 minutes. The EC2 console's system log for $INSTANCE_ID, or ./deploy.sh shell --name $NAME, shows why."
  fi

  step "Done"
  say "  Keelson      $url"
  [ -n "$code" ] && say "  Setup code   ${B}$code${N}   (create the first admin with it; it works once)"
  [ -z "$ZONE_ID" ] && say "  DNS record   $HOST  A  $ip"
  say "  On it        ./deploy.sh shell --name $NAME, then sudo keelsonctl status, doctor or update"
  say "  From here    ./deploy.sh run status --name $NAME"
  say "  Change it    ./deploy.sh --name $NAME"
}

cmd_run() {
  [ $# -gt 0 ] || die "Say which keelsonctl command to run, such as ./deploy.sh run status."
  local args="$*"
  matches "$args" '^[A-Za-z0-9 ._:/=-]+$' || die "Only plain keelsonctl arguments can be sent: letters, digits and . _ : / = -"
  case "$1" in
    update | rollback | restore)
      case " $args " in *" --yes "* | *" --auto "*) ;; *) die "keelsonctl $1 asks before it changes Keelson: run it in ./deploy.sh shell, or add --yes." ;; esac
      ;;
    logs) case " $args " in *" -f "* | *" --follow "*) die "Follow a log in ./deploy.sh shell: a command sent from here has to end." ;; esac ;;
  esac
  need_tools
  choose_name existing
  load_deployment
  remote "$args" 3600 || warn "keelsonctl $1 reported a problem."
  printf '%s\n' "$RUN_OUTPUT"
}

cmd_shell() {
  need_tools
  choose_name existing
  load_deployment
  command -v session-manager-plugin >/dev/null || die "The AWS CLI's Session Manager plugin isn't installed: https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html"
  note "On the instance: sudo keelsonctl status, doctor, update or help. exit leaves."
  awscli ssm start-session --target "$INSTANCE_ID"
}

cmd_destroy() {
  need_tools
  choose_name existing
  load_deployment
  warn "This deletes the deployment $NAME: the instance, its address, network and roles, and its data disk."
  warn "A last snapshot of the data disk is kept, with the daily ones, in EC2 > Snapshots (tag KeelsonData = $NAME)."
  warn "They stay until you delete them."
  local typed files
  answer "Type $NAME to delete it:" || die "Stopped."
  typed=$(trim "$ANSWER")
  [ "$typed" = "$NAME" ] || die "Nothing was deleted."
  tf_init
  files=$(var_files)
  # shellcheck disable=SC2086
  tf destroy -input=false -auto-approve $files
  say "Deleted. Your answers stay in deploy/aws/deployments/$NAME.tfvars: delete it when you no longer need it."
  # What is kept on purpose, so deleting all of it doesn't mean searching the console.
  local snaps s
  snaps=$(awscli ec2 describe-snapshots --owner-ids self --filters "Name=tag:KeelsonData,Values=$NAME" \
    --query 'Snapshots[].SnapshotId' --output text 2>/dev/null | tr '\t' ' ') || snaps=""
  if [ -n "$snaps" ] && [ "$snaps" != None ]; then
    say "Kept: the data disk's snapshots, $snaps. They cost a little each month; to delete them too:"
    for s in $snaps; do say "  aws ec2 delete-snapshot --region $REGION${PROFILE:+ --profile $PROFILE} --snapshot-id $s"; done
  fi
}

cmd_list() {
  local f found=0
  for f in "$SAVED"/*.tfvars; do
    [ -e "$f" ] || continue
    case "$f" in *.override.tfvars) continue ;; esac
    found=1
    VARS=$f
    say "$(basename "$f" .tfvars)   https://$(saved hostname)   $(saved region)"
  done
  [ "$found" = 1 ] || say "No deployments yet: ./deploy.sh makes one."
}

usage() {
  cat <<EOF
Keelson on AWS: one EC2 instance, set up and kept up to date (deploy/aws/README.md).

  ./deploy.sh [up]               Ask everything, then create a deployment or change one
  ./deploy.sh run <command>      Run sudo keelsonctl <command> on the instance, such as status, doctor,
                                 doctor --fix, setup-code, backup, or update --yes
  ./deploy.sh shell              Open a shell on the instance through Session Manager
  ./deploy.sh list               The deployments made from this folder
  ./deploy.sh destroy            Delete a deployment (a last snapshot of its data is kept)

  --name NAME   which deployment (asked when there are several)
  --yes         take the saved answers without asking, and make the changes
EOF
}

# --- Main --------------------------------------------------------------------------------------------------------------

COMMAND=""
NAME=""
REST=()
while [ $# -gt 0 ]; do
  case "$1" in
    --name)
      [ $# -ge 2 ] || die "--name needs a name."
      NAME=$2
      shift 2
      ;;
    --name=*)
      NAME=${1#--name=}
      shift
      ;;
    --yes | -y)
      # After run, --yes is keelsonctl's own (update --yes).
      if [ "$COMMAND" = run ]; then REST+=("$1"); else YES=1; fi
      shift
      ;;
    *)
      if [ "$COMMAND" = run ]; then
        REST+=("$1")
      elif [ -z "$COMMAND" ]; then
        case "$1" in
          up | run | shell | destroy | list) COMMAND=$1 ;;
          -h | --help | help)
            usage
            exit 0
            ;;
          *) die "Unknown: $1. ./deploy.sh --help lists what it does." ;;
        esac
      else
        die "Unknown: $1. ./deploy.sh --help lists what it does."
      fi
      shift
      ;;
  esac
done

case "${COMMAND:-up}" in
  up) cmd_up ;;
  run) cmd_run ${REST[@]+"${REST[@]}"} ;;
  shell) cmd_shell ;;
  destroy) cmd_destroy ;;
  list) cmd_list ;;
esac
