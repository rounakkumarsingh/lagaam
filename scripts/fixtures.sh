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
#
# --set rest records S3 and Lambda traffic, including writes and deletes (PutObject,
# CopyObject, multipart, DeleteObject, DeleteBucket, lambda delete-function, invoke ...) into
# testdata/fixtures/awscli-rest/ and boto3-rest/. That set only ever runs under
# `lagaam run --protect '*'`: every write asks and every delete is a hard deny, so the proxy
# refuses it after recording it. No approval service is configured for any recording session
# (an empty --config), so nothing can be approved and forwarded by a tap. When the
# session ends the script reads the audit log and exits non-zero if any non-read call was
# forwarded.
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
cli_commands_base() {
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

# S3 and Lambda, reads and writes. Names do not exist; writes here are refused (see above).
# FIX_FILE, FIX_ZIP and FIX_DIR are made by inner_cli. Lines are split on spaces, never eval'd.
cli_commands_rest() {
  local b="$BUCKET" k="dir/key.txt" arn="arn:aws:lambda:ap-south-1:123456789012:function:$TABLE"
  cat <<EOF
s3 ls
s3 ls s3://${b}
s3 ls s3://${b}/dir/
s3 cp ${FIX_FILE} s3://${b}/${k}
s3 cp s3://${b}/${k} -
s3 cp s3://${b}/${k} s3://${b}/dir/copy.txt
s3 rm s3://${b}/${k}
s3 rm s3://${b}/dir/ --recursive
s3 sync ${FIX_DIR} s3://${b}/dir/
s3 mb s3://${b}
s3 rb s3://${b}
s3api list-objects --bucket ${b}
s3api list-objects-v2 --bucket ${b} --prefix dir/ --delimiter /
s3api head-object --bucket ${b} --key ${k}
s3api get-object --bucket ${b} --key ${k} /dev/null
s3api put-object --bucket ${b} --key ${k} --body ${FIX_FILE}
s3api copy-object --bucket ${b} --key dir/other.txt --copy-source ${b}/${k}
s3api delete-object --bucket ${b} --key ${k}
s3api delete-objects --bucket ${b} --delete Objects=[{Key=a},{Key=b}]
s3api create-multipart-upload --bucket ${b} --key ${k}
s3api upload-part --bucket ${b} --key ${k} --part-number 1 --upload-id uid --body ${FIX_FILE}
s3api upload-part-copy --bucket ${b} --key ${k} --part-number 1 --upload-id uid --copy-source ${b}/dir/other.txt
s3api list-parts --bucket ${b} --key ${k} --upload-id uid
s3api list-multipart-uploads --bucket ${b}
s3api complete-multipart-upload --bucket ${b} --key ${k} --upload-id uid --multipart-upload Parts=[{ETag=x,PartNumber=1}]
s3api abort-multipart-upload --bucket ${b} --key ${k} --upload-id uid
s3api get-object-tagging --bucket ${b} --key ${k}
s3api put-object-tagging --bucket ${b} --key ${k} --tagging TagSet=[{Key=a,Value=b}]
s3api delete-object-tagging --bucket ${b} --key ${k}
s3api get-object-acl --bucket ${b} --key ${k}
s3api put-bucket-tagging --bucket ${b} --tagging TagSet=[{Key=a,Value=b}]
s3api delete-bucket-tagging --bucket ${b}
s3api get-bucket-acl --bucket ${b}
s3api get-bucket-cors --bucket ${b}
s3api get-bucket-encryption --bucket ${b}
s3api get-bucket-lifecycle-configuration --bucket ${b}
s3api put-bucket-versioning --bucket ${b} --versioning-configuration Status=Enabled
s3api put-bucket-policy --bucket ${b} --policy file://${FIX_FILE}
s3api delete-bucket-policy --bucket ${b}
s3api create-bucket --bucket ${b}-new --create-bucket-configuration LocationConstraint=ap-south-1
s3api delete-bucket --bucket ${b}
lambda list-functions
lambda get-function --function-name ${TABLE}
lambda get-function-configuration --function-name ${TABLE}
lambda invoke --function-name ${TABLE} --cli-binary-format raw-in-base64-out --payload e30= /dev/null
lambda create-function --function-name ${TABLE} --runtime python3.12 --handler a.b --role arn:aws:iam::123456789012:role/lagaam-fixture --zip-file fileb://${FIX_ZIP}
lambda update-function-code --function-name ${TABLE} --zip-file fileb://${FIX_ZIP}
lambda delete-function --function-name ${TABLE}
lambda add-permission --function-name ${TABLE} --statement-id s1 --action lambda:InvokeFunction --principal s3.amazonaws.com
lambda get-policy --function-name ${TABLE}
lambda list-versions-by-function --function-name ${TABLE}
lambda list-aliases --function-name ${TABLE}
lambda list-layers
lambda list-event-source-mappings
lambda get-account-settings
lambda list-tags --resource ${arn}
EOF
}

cli_commands() {
  case "$SET" in
    rest) cli_commands_rest ;;
    *) cli_commands_base ;;
  esac
}

inner_cli() {
  export AWS_PAGER=""
  export AWS_MAX_ATTEMPTS=1 # a retry would record the same request twice
  export AWS_RETRY_MODE=standard
  if [[ "$SET" == rest ]]; then
    # The default checksum makes uploads aws-chunked (STREAMING-*), which the proxy refuses
    # before classifying, so they would never be recorded.
    export AWS_REQUEST_CHECKSUM_CALCULATION=when_required
    export AWS_RESPONSE_CHECKSUM_VALIDATION=when_required
  fi
  FIX_DIR="$(mktemp -d)"
  FIX_FILE="$FIX_DIR/body.txt"
  printf 'lagaam fixture body\n' >"$FIX_FILE"
  # The CLI rejects a --zip-file that is not a real archive before sending anything.
  FIX_ZIP="$FIX_DIR/code.zip"
  python3 -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1], "w").writestr("a.py", "def b(e, c): pass\n")' "$FIX_ZIP"
  set -f # the command lines hold [ ] { } that must not be glob-expanded
  local total ok=0 failed=0 i=0 err rc
  total="$(cli_commands | wc -l | tr -d ' ')"
  err="$(mktemp)"
  trap 'rm -rf "$err" "$FIX_DIR"' RETURN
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
  echo "AWS CLI: $ok succeeded, $failed failed (failures are expected)"
  return 0
}

# Variables the command lists use; the real values are set in inner_cli.
SET="base"
FIX_DIR="/nonexistent"
FIX_FILE="/nonexistent/body.txt"
FIX_ZIP="/nonexistent/code.zip"

if [[ "${1:-}" == "--inner-cli" ]]; then
  SET="${2:-base}"
  inner_cli
  exit 0
fi

# ---------------------------------------------------------------------------------------
# Outer mode.
# ---------------------------------------------------------------------------------------
usage() {
  cat <<'EOF'
Usage: AWS_PROFILE=name scripts/fixtures.sh ACCOUNT_ID --role-arn ARN [--set base|rest] [--region REGION] [--lagaam PATH] [--skip-cli] [--skip-boto3]

  ACCOUNT_ID   12-digit account id; must match the account of AWS_PROFILE and of the role
  --role-arn   role the proxy assumes (arn:aws:iam::<account>:role/lagaam-agent)
  --set        base (default): read-only commands; rest: S3 and Lambda including writes and
               deletes, recorded under --protect '*' so nothing mutating is forwarded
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
    --set) SET="${2:-}"; shift ;;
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
[[ "$SET" == base || "$SET" == rest ]] || { usage >&2; die "--set must be base or rest, got: $SET"; }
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

# Never use the caller's lagaam.yaml here: with approvals configured, a recording session
# would send every write to their phone, and a tap would forward it.
EMPTY_CONFIG="$(mktemp)"
CLEANUP=("$EMPTY_CONFIG")
trap 'rm -f "${CLEANUP[@]}"' EXIT

# The rest set records writes and deletes, so it runs with every resource protected and its
# own audit log, which is checked at the end.
suffix=""
run_args=()
AUDIT=""
if [[ "$SET" == rest ]]; then
  suffix="-rest"
  command -v jq >/dev/null || die "jq is required to check the audit log of the rest set"
  AUDIT="$(mktemp)"
  CLEANUP+=("$AUDIT")
  run_args=(--protect '*' --audit-log "$AUDIT")
fi

# check_audit fails if the recording session forwarded anything but a read to AWS.
check_audit() {
  echo "=== checking that nothing mutating reached AWS"
  "$LAGAAM" verify-log --file "$AUDIT" >/dev/null || die "the audit log of this recording session does not verify"
  local forwarded
  forwarded="$("$LAGAAM" log --file "$AUDIT" --json -n 0 | jq -r 'select(.forwarded == true) | .action')"
  if [[ -n "$forwarded" ]] && grep -vqE ':(Get|List|Describe|Head)' <<<"$forwarded"; then
    echo "FAILED: these non-read calls were forwarded to AWS:" >&2
    grep -vE ':(Get|List|Describe|Head)' <<<"$forwarded" | sort | uniq -c >&2
    exit 1
  fi
  echo "decisions in the audit log:"
  "$LAGAAM" log --file "$AUDIT" --json -n 0 | jq -r '.decision' | sort | uniq -c
  echo "forwarded to AWS: $(grep -c . <<<"$forwarded") (reads only)"
  echo
}

# record_session CLIENT -- COMMAND...: one lagaam session recording into testdata/fixtures/CLIENT.
record_session() {
  local client="$1$suffix" dir="$FIXTURE_ROOT/$1$suffix"
  shift 2
  if [[ -d "$dir" && -n "$(ls -A "$dir")" && "${FORCE:-0}" != "1" ]]; then
    die "$dir already has fixtures. Move them away or rerun with FORCE=1."
  fi
  mkdir -p "$dir"
  echo "=== $client: recording into $dir"
  "$LAGAAM" run --config "$EMPTY_CONFIG" --role-arn "$ROLE_ARN" ${region_args[@]+"${region_args[@]}"} ${run_args[@]+"${run_args[@]}"} --record "$dir" -- "$@"
  local n
  n="$(find "$dir" -name '*.json' | wc -l | tr -d ' ')"
  echo "=== $client: $n fixtures"
  echo
}

if ((DO_CLI)); then
  record_session awscli -- bash "$SCRIPT" --inner-cli "$SET"
  echo "($(cli_commands | wc -l | tr -d ' ') commands were run; a command that fails client-side or is refused before classification leaves no fixture)"
  echo
fi

if ((DO_BOTO3)); then
  if python3 -c 'import boto3' 2>/dev/null; then
    record_session boto3 -- python3 "$REPO_ROOT/scripts/fixtures_boto3.py" --set "$SET"
  else
    echo "=== boto3: skipped, boto3 is not installed (pip install boto3, then rerun with --skip-cli)"
  fi
fi

if [[ "$SET" == rest ]]; then
  check_audit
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
