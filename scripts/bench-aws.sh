#!/usr/bin/env bash
# Times 1,000 sts:GetCallerIdentity and 1,000 dynamodb:ListTables calls direct and through
# Lagaam, and rewrites the "Against AWS" section of docs/BENCHMARKS.md. Read-only calls.
# Usage: AWS_PROFILE=lagaam-admin scripts/bench-aws.sh   (N=50 for a quick trial)
set -euo pipefail

ACCOUNT_ID=283639680777
REGION=ap-south-1
ROLE_ARN="arn:aws:iam::${ACCOUNT_ID}:role/lagaam-agent"
N="${N:-1000}"

die() {
  echo "bench-aws: $*" >&2
  exit 1
}

cd "$(dirname "${BASH_SOURCE[0]}")/.."
[[ -n "${AWS_PROFILE:-}" ]] || die "set AWS_PROFILE to an admin profile of account $ACCOUNT_ID"
account="$(aws sts get-caller-identity --query Account --output text)" || die "is profile $AWS_PROFILE signed in?"
[[ "$account" == "$ACCOUNT_ID" ]] || die "profile $AWS_PROFILE is account $account, not $ACCOUNT_ID"

make build
# The audit log goes on the disk it normally lives on: fsync on a tmpfs /tmp would be free.
state="${XDG_STATE_HOME:-$HOME/.local/state}/lagaam"
mkdir -p "$state"
work="$(mktemp -d "$state/bench.XXXXXX")"
trap 'rm -rf "$work"' EXIT
CGO_ENABLED=0 go build -o "$work/benchaws" ./scripts/benchaws

echo "== direct"
(
  creds="$(aws configure export-credentials --format env)" || exit 1
  eval "$creds"
  unset AWS_PROFILE AWS_ENDPOINT_URL
  AWS_REGION=$REGION "$work/benchaws" -n "$N" -out "$work/direct.json"
)

echo "== through Lagaam"
./bin/lagaam run --role-arn "$ROLE_ARN" --region "$REGION" \
  --audit-log "$work/audit.jsonl" -- "$work/benchaws" -n "$N" -out "$work/through.json"

"$work/benchaws" -direct "$work/direct.json" -through "$work/through.json" \
  -commit "$(git rev-parse --short HEAD)"
