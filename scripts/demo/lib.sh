# Shared by setup and teardown. Not run on its own.
ACCOUNT_ID=283639680777
REGION=ap-south-1
PROD_TABLE=lagaam-prod-users
SCRATCH_TABLE=lagaam-scratch-uploads

die() {
  echo "demo: $*" >&2
  exit 1
}

# guard refuses to touch anything unless AWS_PROFILE names the demo account.
guard() {
  command -v aws >/dev/null || die "the aws CLI is not installed"
  command -v jq >/dev/null || die "jq is not installed"
  [[ -n "${AWS_PROFILE:-}" ]] || die "set AWS_PROFILE to an admin profile of account $ACCOUNT_ID"
  local account
  account="$(aws sts get-caller-identity --query Account --output text)" ||
    die "cannot call sts:GetCallerIdentity; is profile $AWS_PROFILE signed in?"
  [[ "$account" == "$ACCOUNT_ID" ]] || die "profile $AWS_PROFILE is account $account, not $ACCOUNT_ID"
}

ddb() { aws dynamodb "$@" --region "$REGION"; }

# table_arn prints the table's ARN, or nothing when it does not exist.
table_arn() {
  local out
  if out="$(ddb describe-table --table-name "$1" --query Table.TableArn --output text 2>&1)"; then
    echo "$out"
  elif [[ "$out" != *ResourceNotFoundException* ]]; then
    die "could not describe $1: $out"
  fi
}

# tagged says whether these scripts created the table.
tagged() {
  local value
  value="$(ddb list-tags-of-resource --resource-arn "$1" --query "Tags[?Key=='Project'].Value | [0]" --output text)" ||
    die "could not read the tags of $1"
  [[ "$value" == lagaam ]]
}
