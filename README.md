<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/lockup-dark.svg">
    <img src="assets/lockup.svg" alt="Lagaam" width="360">
  </picture>
</h1>

[![ci](https://github.com/rounakkumarsingh/lagaam/actions/workflows/ci.yml/badge.svg)](https://github.com/rounakkumarsingh/lagaam/actions/workflows/ci.yml)
Test coverage: `classify` 92.2%, `policy` 94.3% (`go test -cover`, 2026-12-19).

> Hand your AWS account to a coding agent without handing over the keys.

Coding agents run `aws` commands with whatever credentials sit on your laptop, and a prompt
saying "never touch prod" does not stop them. Lagaam is a single Go binary that sits between
the agent and AWS:

- the agent gets **placeholder credentials** that only work against the local proxy;
- every AWS API call is identified and checked against **Cedar policies**: reads pass,
  deletes and identity changes **wait until you approve them from your phone**, forbidden
  calls are refused with an error the agent can understand;
- every call lands in a **hash-chained audit log**.

```text
agent ──placeholder creds──▶ lagaam ──role creds, re-signed──▶ AWS
                               │ verify · classify · Cedar · audit
                               └── ask ──▶ API Gateway + Lambda + DynamoDB ──▶ Discord / email
```

## Quick start

```bash
make build
scripts/iam-setup.sh --dry-run ACCOUNT_ID     # then without --dry-run
./bin/lagaam run --role-arn arn:aws:iam::ACCOUNT_ID:role/lagaam-agent --protect '*prod*' -- claude
```

Without an approval service, calls that need approval are refused with a reason. To approve
from your phone, deploy the stack: [docs/DEPLOY.md](docs/DEPLOY.md).

`./bin/lagaam init` moves the broker key out of `~/.aws` into 1Password or the OS keyring.
`./bin/lagaam doctor` looks for real AWS keys an agent running as you could read (`~/.aws`,
shell history, `.env` files), and prints only masked ids.

Every refusal ends with a request id: `./bin/lagaam explain <id>` shows the call, the decision
and the Cedar policy that made it.

## What the default policy does

| Call | Result |
| --- | --- |
| Get, List, Describe | allowed |
| Put, Create, Update on ordinary resources | allowed |
| The same on a protected or unnamed resource | you are asked |
| Delete, Terminate, stack updates, lifecycle and TTL rules | you are asked |
| Delete on a protected resource | refused |
| IAM, `sts:AssumeRole`, bucket policies, ACLs, versioning, Lambda permissions and function URLs | you are asked |
| Creating access keys, touching Lagaam's own approval stack | refused |
| Anything Lagaam cannot identify | you are asked |

The pack is [policies/default.cedar](policies/default.cedar), plain Cedar. `@ask` on a
`forbid` turns a deny into a question for you. `lagaam run --policies FILE` replaces it with
your own; the rule protecting the approval stack is always added.
`lagaam suggest` prints permit rules for exactly what a session did, for you to review.

Before a table deletion is approved you see its ARN, item count and size.

Terraform goes through it too (checked with 1.17.3 and AWS provider 6.75.0, locally): run it under
`lagaam run`, and a `destroy` waits for you. A `provider` block with its own `endpoints`, keys
or profile goes around Lagaam.

## Services

sts, dynamodb, s3, lambda, ec2, rds, iam, cloudformation. Anything else is refused. All eight have
been forwarded to real AWS through Lagaam. Approvals have been exercised from
Discord, and the fallback email is delivered.

## The hard parts

- **Which operation is this?** JSON and Query calls name it. S3 and Lambda do not, so their
  routers are generated from AWS's Smithy models (213 routes), with required query and header
  members breaking ties. A tie or no match is unknown, and unknown asks. Tested against every
  modelled operation and against requests recorded from the AWS CLI and boto3.
- **`ask` on top of Cedar**, which only says allow or deny.
- **Re-signing.** The proxy verifies the placeholder signature with its own SigV4
  implementation, then signs again with role credentials; S3 paths are signed as sent and
  unsigned uploads stream through.
- **Holding a call the client gives up on.** The CLI times out at 60 s; a human gets 120 s.
  The retry joins the pending question.

## Numbers

Classify and decide: about 9 µs. Whole proxy without the network: about 65 µs, plus an
`fsync` of 3-23 ms for the audit log on an SSD. Details: [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## Limits

Lagaam guards against mistakes, not against malware running as you. Read
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) before trusting it.

## Development

```bash
make test lint fuzz   # unit tests with -race, golangci-lint, fuzz targets
make e2e              # whole flow against DynamoDB Local (Docker), no AWS account
make gen              # regenerate the REST routers
```

Design: [docs/DESIGN.md](docs/DESIGN.md). Agent scenarios: [docs/SCENARIOS.md](docs/SCENARIOS.md). Working log: [docs/LOG.md](docs/LOG.md).

## AI use

Built during the event with Claude Code, which wrote the implementation, including the core
packages, working from the design document and decisions recorded in the log.
