# Deploying the approval stack

Everything here needs real AWS or your accounts, so a human runs it. Region `ap-south-1`
throughout. Replace `ACCOUNT_ID`. Use an admin profile for steps 1, 4 and 5, not the broker.

## 0. Tools

AWS CLI v2, [SAM CLI](https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/install-sam-cli.html)
(for step 5), 1Password CLI `op` signed in (for the secrets), `openssl`, `jq`, Go and `make`.

## 1. Update the IAM pieces

`iam-setup.sh` created them before the forwarding and approval work. It never modifies
existing resources, so update the two policies by hand:

```bash
aws iam create-policy-version --set-as-default \
  --policy-arn arn:aws:iam::ACCOUNT_ID:policy/lagaam-agent-boundary \
  --policy-document file://deploy/iam/boundary.json

aws iam put-role-policy --role-name lagaam-agent \
  --policy-name lagaam-agent-permissions \
  --policy-document file://deploy/iam/agent.json
```

The boundary now denies the agent role any access to the approval stack. **Do this before
deploying the stack.** The agent policy adds read-only actions for Lambda, EC2, RDS, IAM and
CloudFormation.

## 2. Discord

1. [Developer Portal](https://discord.com/developers/applications): new application.
2. **General Information**: copy the **Public Key**.
3. **Bot**: reset and copy the **token** into 1Password (`op://Lagaam/discord/bot-token`).
4. **OAuth2 > URL Generator**: scope `bot`, permission **Send Messages** (and **View
   Channel**). Open the URL and add the bot to a private server.
5. Turn on **Developer Mode** (User Settings > Advanced), then right-click your channel
   (**Copy Channel ID**) and yourself (**Copy User ID**). The bot must see that channel.

## 3. SES (email fallback)

In the SES console in `ap-south-1`, create an **email identity** for your own address and
click the verification link. Sandbox mode is fine: you are the only recipient.

## 4. Secrets

Generate the shared key, keep it in 1Password, and put both secrets in Parameter Store. Read
them from `op` so they never appear in your shell history:

```bash
op item create --category=password --vault=Lagaam --title=approvals "hmac[password]=$(openssl rand -hex 32)"

aws ssm put-parameter --type SecureString --name /lagaam/hmac-key \
  --value "$(op read --no-newline op://Lagaam/approvals/hmac)"
aws ssm put-parameter --type SecureString --name /lagaam/discord-bot-token \
  --value "$(op read --no-newline op://Lagaam/discord/bot-token)"
```

## 5. Deploy

```bash
make lambda
sam deploy --template template.yaml --stack-name lagaam-approvals --region ap-south-1 \
  --resolve-s3 --capabilities CAPABILITY_IAM \
  --parameter-overrides OwnerEmail=you@example.com DiscordPublicKey=HEX \
    DiscordChannelId=ID DiscordOwnerId=ID
```

The stack name must be `lagaam-approvals`. The HTTP API has no API Gateway authorizer on
purpose: each route authenticates itself (HMAC, Ed25519 signature, one-time token).

Then, in the Developer Portal, set **Interactions Endpoint URL** to the stack output
`DiscordInteractionsUrl`. Discord sends a signed ping and refuses to save if it fails.

## 6. Configure Lagaam

`~/.config/lagaam/lagaam.yaml`:

```yaml
protect:
  - "*prod*"
  - "aws-sam-cli-managed*"   # the bucket holding the Lambda code you deploy
approvals:
  url: https://xxxx.execute-api.ap-south-1.amazonaws.com   # stack output ApiUrl
  hmac_key: op://Lagaam/approvals/hmac
  timeout: 90s             # shorter than Claude Code's 120 s command timeout
```

## Optional: move the broker key off disk

```bash
./bin/lagaam init --store op --vault Lagaam   # asks before changing anything
unset AWS_PROFILE
./bin/lagaam doctor
```

This stores the key from the `lagaam-broker` profile in 1Password (or `--store keyring`),
adds a `broker:` section to `lagaam.yaml`, backs up the credentials file and removes the
key's two lines. Delete the backup once `lagaam run` works. After this, step 7 needs no
`AWS_PROFILE`. The `op` path has only been tested against a fake `op`;
check that `op read op://...` works in a plain terminal first. If you plan to rotate the
broker key, do that before `init`. `scripts/fixtures.sh` runs with an empty config, so it
needs a profile that still holds a key.

## 7. Check it

```bash
make build
AWS_PROFILE=lagaam-broker ./bin/lagaam run \
  --role-arn arn:aws:iam::ACCOUNT_ID:role/lagaam-agent -- \
  aws dynamodb delete-table --table-name lagaam-scratch-nonexistent
```

Expected: a Discord message and an email. **Deny** prints `AccessDeniedException ... the
owner denied it`. Run it again and **Approve once**: AWS answers `ResourceNotFoundException`,
which proves the call went through. Then `./bin/lagaam log -n 3` and `./bin/lagaam verify-log`.

The AWS CLI gives up on a request after 60 seconds and retries. Lagaam attaches the retry to
the approval already on your phone, so you are asked once.

## Removing it

`sam delete --stack-name lagaam-approvals --region ap-south-1`, then delete the two
parameters.
