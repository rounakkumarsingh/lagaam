#!/usr/bin/env bash
# Creates the IAM pieces Lagaam needs in ONE account:
#
#   lagaam-agent-boundary  managed policy used as the agent role's permissions boundary
#   lagaam-broker          IAM user whose only permission is sts:AssumeRole on lagaam-agent
#   lagaam-agent           role that forwarded calls run as (trusts the broker user)
#
# Run it yourself, with credentials able to create IAM resources. Claude never runs it.
#
#   scripts/iam-setup.sh --dry-run 123456789012   # print what would happen, call nothing
#   scripts/iam-setup.sh 123456789012
#
# AWS_PROFILE must be set explicitly (no silent fallback to whatever the default is), and the
# account behind it must equal ACCOUNT_ID or the script refuses. Every IAM resource it creates
# is tagged Project=lagaam (inline policies and access keys cannot be tagged).
#
# It fails fast if any of the three resources already exists and never modifies existing
# ones. It does NOT create an access key: the command is printed at the end for you to run.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/iam-setup.sh [--dry-run] ACCOUNT_ID

  ACCOUNT_ID   12-digit AWS account id (must match the credentials you run this with)
  --dry-run    print the rendered policies and commands only; make no AWS call at all

Requires AWS_PROFILE to be set; the profile's account must equal ACCOUNT_ID.
EOF
}

die() {
  echo "iam-setup: $*" >&2
  exit 1
}

DRY_RUN=0
ACCOUNT_ID=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    -h | --help) usage; exit 0 ;;
    -*) usage >&2; die "unknown option: $1" ;;
    *)
      [[ -z "$ACCOUNT_ID" ]] || { usage >&2; die "more than one account id given"; }
      ACCOUNT_ID="$1"
      ;;
  esac
  shift
done
[[ -n "$ACCOUNT_ID" ]] || { usage >&2; die "an account id is required"; }
[[ "$ACCOUNT_ID" =~ ^[0-9]{12}$ ]] || die "account id must be exactly 12 digits, got: $ACCOUNT_ID"

[[ -n "${AWS_PROFILE:-}" ]] ||
  die "AWS_PROFILE must be set explicitly, e.g. AWS_PROFILE=my-admin $0 $ACCOUNT_ID"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
POLICY_DIR="$REPO_ROOT/deploy/iam"

BOUNDARY_NAME="lagaam-agent-boundary"
BROKER_USER="lagaam-broker"
BROKER_POLICY="lagaam-broker-assume-agent"
AGENT_ROLE="lagaam-agent"
AGENT_POLICY="lagaam-agent-permissions"
TAGS=(--tags Key=Project,Value=lagaam)
BOUNDARY_ARN="arn:aws:iam::${ACCOUNT_ID}:policy/${BOUNDARY_NAME}"
ROLE_ARN="arn:aws:iam::${ACCOUNT_ID}:role/${AGENT_ROLE}"

export AWS_PAGER=""
export AWS_DEFAULT_REGION="ap-south-1" # IAM is global, but the CLI needs some region

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Substitute the account id into each policy and make sure the result is valid JSON.
for name in boundary broker trust agent; do
  [[ -f "$POLICY_DIR/$name.json" ]] || die "missing $POLICY_DIR/$name.json"
  sed "s/\\\$ACCOUNT_ID/${ACCOUNT_ID}/g" "$POLICY_DIR/$name.json" >"$WORK/$name.json"
  jq empty "$WORK/$name.json" || die "$name.json is not valid JSON after substitution"
  if grep -q 'ACCOUNT_ID' "$WORK/$name.json"; then
    die "$name.json still contains an unresolved ACCOUNT_ID placeholder"
  fi
done

# step prints a command and, unless --dry-run, runs it.
step() {
  printf '+ aws %s\n' "$*"
  if ((DRY_RUN)); then
    return 0
  fi
  aws "$@"
}

# must_be_absent exits unless the resource is reported as NoSuchEntity.
must_be_absent() {
  local what="$1"
  shift
  local out
  if out="$(aws "$@" 2>&1)"; then
    die "$what already exists. Delete it first; this script never modifies existing resources."
  fi
  [[ "$out" == *NoSuchEntity* ]] || die "could not check whether $what exists: $out"
}

if ((DRY_RUN)); then
  echo "# DRY RUN: no AWS call is made. Rendered policies for account ${ACCOUNT_ID}:"
  for name in boundary broker trust agent; do
    printf '# %s.json: ' "$name"
    jq -c . "$WORK/$name.json"
  done
else
  echo "Checking credentials and existing resources (profile $AWS_PROFILE)..."
  actual="$(aws sts get-caller-identity --query Account --output text)" ||
    die "could not call sts:GetCallerIdentity; are your AWS credentials configured?"
  [[ "$actual" == "$ACCOUNT_ID" ]] ||
    die "your credentials are for account $actual, but you asked to set up $ACCOUNT_ID"
  must_be_absent "policy $BOUNDARY_NAME" iam get-policy --policy-arn "$BOUNDARY_ARN"
  must_be_absent "user $BROKER_USER" iam get-user --user-name "$BROKER_USER"
  must_be_absent "role $AGENT_ROLE" iam get-role --role-name "$AGENT_ROLE"
fi

echo
echo "Resources this script will create in account ${ACCOUNT_ID} (profile ${AWS_PROFILE}):"
echo "  policy  ${BOUNDARY_ARN}  [Project=lagaam]"
echo "  user    ${BROKER_USER}  [Project=lagaam]"
echo "    inline policy ${BROKER_POLICY} (not taggable)"
echo "  role    ${ROLE_ARN}  [Project=lagaam]"
echo "    inline policy ${AGENT_POLICY} (not taggable)"
echo "  No access key is created."

echo
echo "1/4 permissions boundary"
step iam create-policy \
  --policy-name "$BOUNDARY_NAME" \
  --description "Lagaam agent permissions boundary: allow all, deny account-level damage" \
  --policy-document "file://$WORK/boundary.json" \
  "${TAGS[@]}" \
  --query Policy.Arn --output text

echo
echo "2/4 broker user and its inline policy"
step iam create-user --user-name "$BROKER_USER" "${TAGS[@]}"
step iam put-user-policy \
  --user-name "$BROKER_USER" \
  --policy-name "$BROKER_POLICY" \
  --policy-document "file://$WORK/broker.json"

echo
echo "3/4 agent role with the trust policy and the boundary"
if ((DRY_RUN)); then
  step iam create-role \
    --role-name "$AGENT_ROLE" \
    --description "Role Lagaam assumes and re-signs coding agent requests as" \
    --assume-role-policy-document "file://$WORK/trust.json" \
    --permissions-boundary "$BOUNDARY_ARN" \
    "${TAGS[@]}"
else
  # A freshly created user can take a few seconds to be visible as a trust principal.
  aws iam wait user-exists --user-name "$BROKER_USER"
  created=0
  for attempt in 1 2 3 4 5 6; do
    printf '+ aws iam create-role --role-name %s ... (attempt %s)\n' "$AGENT_ROLE" "$attempt"
    if out="$(aws iam create-role \
      --role-name "$AGENT_ROLE" \
      --description "Role Lagaam assumes and re-signs coding agent requests as" \
      --assume-role-policy-document "file://$WORK/trust.json" \
      --permissions-boundary "$BOUNDARY_ARN" \
      "${TAGS[@]}" 2>&1)"; then
      created=1
      break
    fi
    if [[ "$out" == *"Invalid principal"* || "$out" == *MalformedPolicyDocument* ]]; then
      echo "  principal not visible yet, retrying in 5s"
      sleep 5
    else
      die "create-role failed: $out"
    fi
  done
  ((created)) || die "create-role kept failing with: $out"
fi

echo
echo "4/4 agent inline policy"
step iam put-role-policy \
  --role-name "$AGENT_ROLE" \
  --policy-name "$AGENT_POLICY" \
  --policy-document "file://$WORK/agent.json"

echo
if ((DRY_RUN)); then
  echo "Dry run finished; nothing was created."
else
  echo "Done: $BOUNDARY_ARN, user $BROKER_USER and role $ROLE_ARN exist."
fi
cat <<EOF

Next, run these yourself. This script does not create an access key.

  # 1. Create the broker user's key (shown once; copy it straight into the profile below)
  aws iam create-access-key --user-name ${BROKER_USER}   # keys cannot be tagged

  # 2. Store it in a named profile for now (lagaam init will move it to 1Password/keyring)
  aws configure --profile ${BROKER_USER}

  # 3. Check the chain end to end
  make build
  AWS_PROFILE=${BROKER_USER} ./bin/lagaam run --role-arn ${ROLE_ARN} -- aws sts get-caller-identity
EOF
