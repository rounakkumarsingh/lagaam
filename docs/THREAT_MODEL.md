# Threat model

Lagaam defends against a **careless or prompt-injected coding agent running as you**. It
fails closed when bypassed. It does not defend against a hostile program running as your
user, and this page says where the edges are.

## What is protected, and how

| Threat | What stops it | What is left |
| --- | --- | --- |
| Agent calls a destructive API | Every call is classified and run through Cedar. Deletes and identity changes are held for you; protected resources are refused. | Approval fatigue. A 30-minute grant covers one action on one resource, for S3 a whole bucket. |
| Agent skips the proxy (unsets the endpoint, raw HTTPS) | It holds placeholder credentials only, so AWS rejects the call. | Nothing for AWS, unless it finds a real key elsewhere (next row). |
| Agent reads a real key from disk | The proxy's credentials live only in its memory and are never in the agent's environment. | `lagaam init` moves the broker key to 1Password or the keyring. Until you run it (and delete its backup) the profile in `~/.aws` is readable. An unlocked keyring is readable by the same user; 1Password asks first. |
| Agent uses another AWS session on the machine | Nothing in Lagaam. Its variables point the agent at placeholders, but the agent can point back at `~/.aws` and use a cached `aws login` or SSO session, bypassing the proxy. | **Sign out of admin sessions before running an agent.** `doctor` looks for access keys, not cached sessions. |
| Another local process uses the proxy | Every request must be signed with this session's random secret; the proxy listens on loopback only. | A process that can read the agent's environment. |
| Agent approves its own request | Decisions come only from your Discord account (Ed25519 signature and user id) or a one-time emailed link. The shared HMAC key can create and read approvals, never decide them. Writes to the approval stack are denied by Cedar and by the role's permissions boundary. `execute-api` is never forwarded. | Someone who controls your email or Discord. An agent that can read your mail. |
| Agent floods you until you tap without reading | Identical retries join one pending question; API throttling; unanswered calls are denied. | A patient agent sending different calls. |
| Misleading resource name on the approval screen | The raw action and resource are shown; control and bidi characters are replaced; protected resources are marked. | You still have to read it. |
| Classifier gets an operation wrong | Unknown or ambiguous means ask. S3 and Lambda routes are generated from AWS's models and tested against every operation and against real CLI and boto3 traffic. | A query key S3 treats as a subresource but the model omits; errors in the hand-written group overrides. |
| Someone edits the audit log | Entries are hash-chained and `lagaam verify-log` names the first broken line. | Cutting lines off the end is not detectable from the file alone. |
| Agent edits the configuration | `lagaam.yaml` is read from your config directory or `--config`, never the working directory, and only at start. | An agent that writes to your home directory can change `protect` or point approvals elsewhere for the **next** session. Lagaam prints both at start; it does not yet diff them. |
| Agent kills the proxy | It is left with useless credentials. | Nothing. |

## Known limitations

- **Only AWS.** Database connections, other clouds and SaaS APIs are not covered.
- **Data-plane reads are allowed.** Reading an S3 object full of secrets passes. Lagaam is
  about destruction, not exfiltration.
- **Writes outside protected names pass**, including overwriting an S3 object. Protection is
  by name pattern; resource tags are not read.
- **Indirect destruction.** A service that acts with its own role (CodePipeline, a Lambda you
  let the agent update and invoke, lifecycle rules, TTL settings) is outside what a
  per-call check can see. CloudFormation updates, change sets, S3 lifecycle rules and
  DynamoDB TTL changes count as destructive.
- **Unnamed resources.** Where Lagaam cannot name the target (EC2 instance ids, many ARNs),
  writes ask and deletes are refused outright.
- **Chunk-signed uploads** (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`) are refused.
- **Terraform** (1.17.3, AWS provider 6.75.0) sends its calls through Lagaam with an empty `provider "aws"` block: checked locally against DynamoDB Local, where `destroy` was held and the table survived. A provider block that sets `endpoints`, keys or a profile bypasses it.
- **Kiro** (CLI 3.13.0) goes through Lagaam: its attempt to delete a protected table from `kiro-cli chat` was
  refused. Only a command it ran itself was checked, not every tool it has.
