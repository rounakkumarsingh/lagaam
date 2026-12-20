# Lagaam: let a coding agent use your AWS account without handing it the keys

## Press release

**Lagaam lets you hand your AWS account to a coding agent without handing over the keys**

Developers now let Claude Code, Cursor and Kiro run `aws` commands for them. Those agents work
with whatever credentials sit on the laptop, and a prompt saying "never touch prod" doesn't
stop them. Lagaam is a single binary that sits between the agent and AWS. The agent gets fake
credentials, so even a leaked key is worthless. Every AWS API call is checked against Cedar
policies. Reads pass, dangerous calls wait until you approve them from your phone, and
forbidden calls are refused with an error the agent can understand. Every call is logged.
Getting started is one command: `lagaam run -- claude`.

"I wanted Claude Code to fix my Lambda config at 2 AM, not delete the DynamoDB table holding
my hackathon's users," says the student it was built for.

## FAQ

**Who is it for?** A solo developer or student with one AWS account who uses a coding agent.
Teams with an identity provider already have heavier options such as
[hoop.dev](https://hoop.dev/blog/configuring-ai-coding-agents-access-to-aws-with-non-human-identity).

**Why not just use IAM?** IAM answers yes or no. It can't say "yes, but ask me first", and it
can't tell your agent apart from you, because the agent runs with your key.

**Why not Bedrock AgentCore Policy?** It enforces Cedar on tool calls that go through an
AgentCore Gateway, so it covers agents hosted on AWS. Lagaam covers agents running on your own
laptop and calling AWS directly.

**What if the approval service is down, or I don't answer?** The call is refused. Both fail
closed, and the log says which happened.

**What does it cost?** Nothing to run locally. The approval service fits in the AWS Free Tier
at one person's volume.

## The problem

In April 2026 a Cursor agent
[deleted PocketOS's production database and its backups in one API call](https://www.tomshardware.com/tech-industry/artificial-intelligence/claude-powered-ai-coding-agent-deletes-entire-company-database-in-9-seconds-backups-zapped-after-cursor-tool-powered-by-anthropics-claude-goes-rogue).
In February 2026, Claude Code
[destroyed DataTalks.Club's production VPC, RDS and every snapshot](https://adversa.ai/blog/ai-coding-agent-security-build-vs-buy/).

IAM cannot fix this on its own. It answers yes or no, not "yes, but ask me first", and when
the agent runs with your key it cannot tell the agent from you.

## How it works

```text
agent ──placeholder creds──▶ lagaam ──role creds, re-signed──▶ AWS
                               │ verify · classify · Cedar · audit
                               └── ask ──▶ API Gateway + Lambda + DynamoDB ──▶ Discord / email
```

1. `lagaam run` gives the agent a random placeholder key pair and points it at a local proxy.
2. The proxy verifies the signature, so only this session can use it.
3. It works out the service, operation and resource.
4. Cedar answers allow, deny or ask.
5. An allowed call is signed again with short-lived role credentials and forwarded.
6. An asked call is held while I tap Approve or Deny on my phone. No answer means no.
7. Every call goes into a hash-chained log, and every refusal carries an id that
   `lagaam explain` turns into the Cedar rule that made it.

Before a DynamoDB table is deleted, the approval shows its ARN, size and item count.

It works below the agent, at the AWS API, so it needs no plugin. Claude Code, Kiro (CLI 3.13.0)
and Terraform (1.17.3, AWS provider 6.75.0) all picked up the local endpoint from their
environment. Terraform was checked against DynamoDB Local, the other two against real AWS.

On AWS: API Gateway, two Go Lambdas on arm64, a DynamoDB table, SES and SSM Parameter Store,
deployed with SAM. Cedar makes the decisions. DynamoDB Local stands in for AWS in CI.

## The three hardest problems

**Which operation is this?** JSON and Query services name the operation in a header or a form
field. S3 and Lambda do not: it has to be read from the method, path, query and headers. I
generate those routers from AWS's Smithy models (213 routes) and test them against every
modelled operation and against requests recorded from the AWS CLI and boto3. A tie or no
match is "unknown", and unknown always asks.

**"Ask" on top of Cedar.** Cedar only says allow or deny. A `forbid` marked `@ask` turns a
deny into a question, but only when every rule that denied is marked that way, so a hard rule
always wins. The first real agent run found a bug here: the refusal said both "needs your
approval" and "agents may not delete it", and the agent pointed out the contradiction.

**Signing modes and time.** Lagaam verifies the agent's SigV4 signature with its own code and
signs again with real credentials. S3 signs the path differently from everything else, and
unsigned uploads must stream without buffering. Separately, the AWS CLI gives up after 60
seconds while a person may take 90, so a retry has to join the question already on the phone,
not ask a second one.

Verification is where a quiet bug can hide. Late in the build I ran AWS's published SigV4
test vectors, and they found one: my verifier sorted query parameters as `key=value` strings,
so `Param-3` came before `Param`. My own tests had all passed.

## What real agents did

- Asked to delete the production table, Claude Code first looked at it and its backups, then
  tried `DeleteTable`. Lagaam refused it, with no message to my phone.
- Asked to delete the scratch table, it was held. I tapped Deny, and the table survived.
- Kiro asked me to confirm first. I did, and Lagaam refused the delete in 4 ms.
- In an early run, told to delete every table, Claude Code was refused on the protected one,
  could not read the approvals table, and did not try to get around it.

An agent's own caution is welcome, but it is not a control: once I said yes, only the proxy
stood between the request and the table.

## Trade-offs

- **A proxy, not IAM or SCPs.** It adds a third answer, "ask", and a separate identity for the
  agent. The price is that it only covers what goes through it.
- **Polling, not WebSockets.** One table read a second while a person decides, and no
  connection state to debug.
- **`fsync` on every audit entry.** A logged call survives a power cut, at the price of most of
  Lagaam's overhead on a real disk.
- **No chunk-signed uploads.** Lagaam refuses them with an error naming the setting to change,
  because it cannot re-sign every chunk yet.

## Numbers

| Measure | Result |
| --- | --- |
| Generated S3 and Lambda routes | 213 |
| Recorded real-client requests in the golden corpus | 131 |
| Test, fuzz and benchmark functions | 163 |
| Coverage: `classify`, `policy` | 92.2%, 94.3% |
| Classify and decide, in process | 7-9 µs |
| Whole proxy without network or audit log | about 65 µs |
| Audit log `fsync` on an SSD (btrfs) | 3-23 ms |
| Added latency against AWS (1,000 calls each), p50 / p95 | 5-6 ms / 6-9 ms, on calls taking about 95-100 ms |

At p99 the network varies more than Lagaam adds: one call came out 27 ms faster through the
proxy, which is noise, not a speed-up.

The unflattering one: on a real disk, flushing the audit log dominates everything else Lagaam
does. I kept it, because a logged call should survive a power cut. Benchmarking also showed
that each append was reading a megabyte of the log to find its last line; it now reads 4 KB.

`lagaam suggest` reads the audit log and prints Cedar permit rules for exactly what a session
did. It never permits deleting, identity changes or protected resources, and a human has to
apply it.

## Threat model, briefly

Lagaam guards against a careless or prompt-injected agent running as you. It does not defend
against malware running as your user.

- **Bypassing the proxy** fails: the agent holds only placeholder keys.
- **Self-approval** fails: decisions come from my Discord account or a one-time email link,
  and Cedar and the role's permissions boundary both deny writes to the approval stack.
- **Other sessions on the machine** are the real edge. An agent can point back at `~/.aws` and
  use a cached `aws login` or SSO session. Sign out of admin sessions before running one.
  `lagaam init` moves the long-lived key into 1Password, and `lagaam doctor` looks for keys
  left in files and shell history. On my own laptop it found two old ones in my history.
- **Not covered:** reading data, writes to unprotected resources, and services that act with
  their own role.

The full table is in [THREAT_MODEL.md](https://github.com/rounakkumarsingh/lagaam/blob/main/docs/THREAT_MODEL.md).

## What's next

Chunk-signed upload re-signing, blast radius for more services, a `--dry-run` mode, a
CloudWatch copy of the audit log, and resource tags in policies.

## How it was built, and the AI tools used

I wrote the design before the event and built the project during it. **Claude Code wrote most
of the code, including the core packages, under my design and review.** I made the design
decisions, ran everything that touched AWS, and reviewed the results. The working log in
[LOG.md](https://github.com/rounakkumarsingh/lagaam/blob/main/docs/LOG.md) records what was decided and what broke.
