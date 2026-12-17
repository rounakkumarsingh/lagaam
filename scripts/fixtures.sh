#!/usr/bin/env bash
# Records real AWS CLI v2 and boto3 traffic through `lagaam run --record`, so the classifier
# tests can use requests that real clients actually send.
#
# Run it yourself (it makes real, read-only calls as the lagaam-agent role). Claude never
# runs it.
#
#   make build
#   AWS_PROFILE=lagaam-broker scripts/fixtures.sh 123456789012 \
#     --role-arn arn:aws:iam::123456789012:role/lagaam-agent
#
# AWS_PROFILE must be set explicitly. The script calls `aws sts get-caller-identity` first and
# refuses unless the account equals ACCOUNT_ID (and the role ARN is in that account too).
#
# Every command is a list/describe/get/head call. s3, ec2 and iam are not forwarded by this
# version of Lagaam, so those fail with AccessDenied: that is fine, because the request is
# recorded before the proxy refuses it, and the recording is what we want.
#
# Output (one lagaam session, so one role assumption, per client):
#   testdata/fixtures/awscli/   AWS CLI v2
#   testdata/fixtures/boto3/    boto3 (only if boto3 is installed: pip install boto3)
# Review the files before committing them.
set -uo pipefail

SCRIPT="${BASH_SOURCE[0]}"
REPO_ROOT="$(cd "$(dirname "$SCRIPT")/.." && pwd)"
SCRIPT="$REPO_ROOT/scripts/fixtures.sh"
FIXTURE_ROOT="testdata/fixtures"
BUCKET="lagaam-fixture-nonexistent"
TABLE="lagaam-fixture-nonexistent"

die() {
  echo "fixtures: $*" >&2
  exit 1
}

# ---------------------------------------------------------------------------------------
# Inner mode: runs INSIDE `lagaam run`, so the AWS CLI sees only the placeholder credentials.
# ---------------------------------------------------------------------------------------
cli_commands() {
  cat <<EOF
sts get-caller-identity
sts get-access-key-info --access-key-id AKIAIOSFODNN7EXAMPLE
dynamodb list-tables
dynamodb list-tables --limit 5
dynamodb describe-limits
dynamodb describe-endpoints
dynamodb list-backups
dynamodb list-global-tables
dynamodb describe-table --table-name ${TABLE}
dynamodb describe-time-to-live --table-name ${TABLE}
dynamodb describe-continuous-backups --table-name ${TABLE}
dynamodb scan --table-name ${TABLE} --max-items 1
s3 ls
s3 ls s3://${BUCKET}
s3api list-buckets
s3api head-bucket --bucket ${BUCKET}
s3api get-bucket-location --bucket ${BUCKET}
s3api list-objects-v2 --bucket ${BUCKET} --max-items 1
s3api get-bucket-tagging --bucket ${BUCKET}
s3api get-bucket-versioning --bucket ${BUCKET}
s3api get-bucket-policy --bucket ${BUCKET}
s3api list-object-versions --bucket ${BUCKET} --max-items 1
ec2 describe-instances
ec2 describe-regions
ec2 describe-availability-zones
ec2 describe-vpcs
ec2 describe-subnets
ec2 describe-security-groups
ec2 describe-volumes
ec2 describe-key-pairs
ec2 describe-addresses
ec2 describe-images --owners self
iam list-users
iam list-roles
iam list-groups
iam list-policies --scope Local
iam get-account-summary
iam list-account-aliases
iam get-role --role-name lagaam-agent
iam list-attached-role-policies --role-name lagaam-agent
iam list-role-policies --role-name lagaam-agent
EOF
}

inner_cli() {
  export AWS_PAGER=""
  export AWS_MAX_ATTEMPTS=1 # a retry would record the same request twice
  export AWS_RETRY_MODE=standard
  local total ok=0 failed=0 i=0 err rc
  total="$(cli_commands | wc -l | tr -d ' ')"
  err="$(mktemp)"
  trap 'rm -f "$err"' RETURN
  while IFS= read -r line; do
    i=$((i + 1))
    # shellcheck disable=SC2086  # the lines above are simple words, split on purpose
    if timeout 60 aws --no-cli-pager --output json --cli-connect-timeout 10 --cli-read-timeout 30 \
      $line >/dev/null 2>"$err" </dev/null; then
      ok=$((ok + 1))
      printf '[%02d/%s] %-70s ok\n' "$i" "$total" "$line"
    else
      rc=$?
      failed=$((failed + 1))
      printf '[%02d/%s] %-70s exit %s: %s\n' "$i" "$total" "$line" "$rc" "$(head -c 110 "$err" | tr '\n' ' ')"
    fi
  done < <(cli_commands)
  echo
  echo "AWS CLI: $ok succeeded, $failed failed (failures are expected for services not forwarded yet)"
  return 0
}

if [[ "${1:-}" == "--inner-cli" ]]; then
  inner_cli
  exit 0
fi

# ---------------------------------------------------------------------------------------
# Outer mode.
# ---------------------------------------------------------------------------------------
usage() {
  cat <<'EOF'
Usage: AWS_PROFILE=name scripts/fixtures.sh ACCOUNT_ID --role-arn ARN [--region REGION] [--lagaam PATH] [--skip-cli] [--skip-boto3]

  ACCOUNT_ID   12-digit account id; must match the account of AWS_PROFILE and of the role
  --role-arn   role the proxy assumes (arn:aws:iam::<account>:role/lagaam-agent)
  --region     region for the agent (default: ap-south-1)
  --lagaam     path to the lagaam binary (default: bin/lagaam, built by `make build`)
  FORCE=1      record into a directory that already holds fixtures (files are never overwritten,
               but you will get duplicates)
EOF
}

ROLE_ARN=""
ACCOUNT_ID=""
REGION="ap-south-1"
LAGAAM="$REPO_ROOT/bin/lagaam"
DO_CLI=1
DO_BOTO3=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --role-arn) ROLE_ARN="${2:-}"; shift ;;
    --region) REGION="${2:-}"; shift ;;
    --lagaam) LAGAAM="${2:-}"; shift ;;
    --skip-cli) DO_CLI=0 ;;
    --skip-boto3) DO_BOTO3=0 ;;
    -h | --help) usage; exit 0 ;;
    -*) usage >&2; die "unknown argument: $1" ;;
    *)
      [[ -z "$ACCOUNT_ID" ]] || { usage >&2; die "more than one account id given"; }
      ACCOUNT_ID="$1"
      ;;
  esac
  shift
done
[[ -n "$ACCOUNT_ID" ]] || { usage >&2; die "an account id is required"; }
[[ "$ACCOUNT_ID" =~ ^[0-9]{12}$ ]] || die "account id must be exactly 12 digits, got: $ACCOUNT_ID"
[[ -n "$ROLE_ARN" ]] || { usage >&2; die "--role-arn is required"; }
[[ "$ROLE_ARN" == "arn:aws:iam::${ACCOUNT_ID}:role/"* ]] ||
  die "role ARN $ROLE_ARN is not a role in account $ACCOUNT_ID"
[[ -n "${AWS_PROFILE:-}" ]] ||
  die "AWS_PROFILE must be set explicitly, e.g. AWS_PROFILE=lagaam-broker $0 $ACCOUNT_ID ..."
[[ -x "$LAGAAM" ]] || die "$LAGAAM not found or not executable; run 'make build' first"
command -v aws >/dev/null || ((DO_CLI == 0)) || die "the aws CLI is not installed (use --skip-cli to skip it)"

command -v aws >/dev/null || die "the aws CLI is required for the account check"
actual="$(aws sts get-caller-identity --query Account --output text </dev/null)" ||
  die "could not call sts:GetCallerIdentity with profile $AWS_PROFILE"
[[ "$actual" == "$ACCOUNT_ID" ]] ||
  die "profile $AWS_PROFILE is account $actual, but you asked for $ACCOUNT_ID"
echo "Account check passed: profile $AWS_PROFILE is $ACCOUNT_ID"

cd "$REPO_ROOT" || die "cannot cd to $REPO_ROOT"

region_args=()
[[ -z "$REGION" ]] || region_args=(--region "$REGION")

# record_session CLIENT -- COMMAND...: one lagaam session recording into testdata/fixtures/CLIENT.
record_session() {
  local client="$1" dir="$FIXTURE_ROOT/$1"
  shift 2
  if [[ -d "$dir" && -n "$(ls -A "$dir")" && "${FORCE:-0}" != "1" ]]; then
    die "$dir already has fixtures. Move them away or rerun with FORCE=1."
  fi
  mkdir -p "$dir"
  echo "=== $client: recording into $dir"
  "$LAGAAM" run --role-arn "$ROLE_ARN" ${region_args[@]+"${region_args[@]}"} --record "$dir" -- "$@"
  echo "=== $client: $(find "$dir" -name '*.json' | wc -l | tr -d ' ') fixtures"
  echo
}

if ((DO_CLI)); then
  record_session awscli -- bash "$SCRIPT" --inner-cli
fi

if ((DO_BOTO3)); then
  if python3 -c 'import boto3' 2>/dev/null; then
    record_session boto3 -- python3 "$REPO_ROOT/scripts/fixtures_boto3.py"
  else
    echo "=== boto3: skipped, boto3 is not installed (pip install boto3, then rerun with --skip-cli)"
  fi
fi

# A last look for anything that must never be committed.
echo "=== checking recorded files for credential-like content"
if grep -rliE 'AKIA|ASIA|LGMA|Credential=|security-token' "$FIXTURE_ROOT" 2>/dev/null; then
  echo "WARNING: the files above contain credential-like text. Do not commit them." >&2
else
  echo "none found"
fi
echo
echo "Fixtures per service:"
find "$FIXTURE_ROOT" -name '*.json' -print 2>/dev/null |
  sed -E 's#.*/([a-z0-9]+)-.*#\1#' | sort | uniq -c
echo
echo "Review before committing:  git status testdata/fixtures  and read a few files."
