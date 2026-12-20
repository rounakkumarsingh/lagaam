# Lagaam: Design Doc (Winter Hacks)

Dec 9, 2026 · @Rounak Kumar Singh

## Goal and strategy

The goal is one of the ten Amazon fast-track interviews (6-month internship or full-time). A prize is a side effect, not the target. Rounak is final year (2027 batch), so he is eligible.

**How selection works.** The rules say the judges, the organisers and Amazon jointly decide which projects go forward. Prizes and interviews are separate decisions made against different criteria. That means two audiences, in order:

1. **The judging panel** filters first. They score idea and impact, AWS use, usability, execution and the 3-minute video. There is no live demo, so a project that doesn't land in the video never reaches Amazon.
2. **Amazon's University Talent Acquisition team** sees the shortlisted projects. The project replaces the screening round, so it has to signal what screening normally checks: can this person write real code and think like an engineer? Expect them, or an engineer they ask, to open the repo and the writeup.

**What that means for the build:**

- **Depth over breadth.** One hard core done properly (protocol parsing, SigV4 re-signing, policy evaluation) beats five shallow features. Judges score working over polished, and engineers notice depth.
- **The repo is the CV.** Clean commit history inside the event window, tests, benchmarks, a threat model, and a README that reads like an Amazon design doc.
- **Write in Amazon's language.** The writeup uses working backwards (press release + FAQ) and makes trade-offs explicit. Leadership Principles should show up in the decisions themselves, not as buzzwords: Customer Obsession, Dive Deep, Earn Trust, Frugality, Insist on the Highest Standards.
- **Clear credit.** Interviews go to individual students. Build solo, or with at most one teammate whose part is clearly separate (approval UI, video), so there's no doubt who built the core.
- **The interview still needs DSA.** The fast-track skips screening, not the interview loop. Keep the daily DSA block running through December (see Interview prep).

## Working backwards: press release

This is the draft for the top of the README and the writeup. Everything below exists to make it true.

> **Lagaam lets you hand your AWS account to a coding agent without handing over the keys**
>
> Developers now let Claude Code, Cursor and Kiro run `aws` commands for them. Those agents work with whatever credentials sit on the laptop, and a prompt saying "never touch prod" doesn't stop them. In April 2026 a Cursor agent [deleted PocketOS's production database and its backups in one API call](https://www.tomshardware.com/tech-industry/artificial-intelligence/claude-powered-ai-coding-agent-deletes-entire-company-database-in-9-seconds-backups-zapped-after-cursor-tool-powered-by-anthropics-claude-goes-rogue). In February, Claude Code [destroyed DataTalks.Club's production VPC, RDS and every snapshot](https://adversa.ai/blog/ai-coding-agent-security-build-vs-buy/).
>
> Lagaam is a single binary that sits between the agent and AWS. The agent gets fake credentials, so even a leaked key is worthless. Every AWS API call is checked against Cedar policies. Reads pass, dangerous calls wait until you approve them from your phone, and forbidden calls are refused with an error the agent can understand. Every call is logged.
>
> "I wanted Claude Code to fix my Lambda config at 2 AM, not delete the DynamoDB table holding my hackathon's users," says the student it was built for. Getting started is one command: `lagaam run -- claude`.

### FAQ

**Who is it for?** A solo developer or student with one AWS account who uses a coding agent. That's most of the people entering this hackathon. Teams with an identity provider already have heavier options such as [hoop.dev](https://hoop.dev/blog/configuring-ai-coding-agents-access-to-aws-with-non-human-identity).

**Why not just use IAM?** IAM answers yes or no. It can't say "yes, but ask me first," and it can't tell your agent apart from you, because the agent runs with your key.

**Why not Bedrock AgentCore Policy?** AgentCore Policy enforces Cedar on tool calls that go through an AgentCore Gateway, so it covers agents hosted on AWS. Lagaam covers agents running on your own laptop and calling AWS directly.

**What does it cost?** Nothing to run locally. The approval service runs on the AWS Free Tier.

## Requirements and non-goals

The MVP is done when an unmodified Claude Code session, run through Lagaam, can list resources freely, gets stopped and asked before a delete, and can't reach AWS without going through the proxy.

**Must have (Dec 17–20)**

1. `lagaam run -- <agent>` starts the agent with placeholder credentials and the endpoint pointed at the local proxy.
2. The proxy identifies `service:Action` for every request across all four AWS wire protocols, at least for S3, DynamoDB, EC2, RDS, Lambda, IAM, STS and CloudFormation.
3. Cedar decides `allow`, `deny` or `ask` per call, from a default policy pack the user can edit.
4. `ask` holds the request until a human approves or denies it on their phone, with a timeout that defaults to deny.
5. Allowed requests are re-signed with SigV4 using credentials only Lagaam can read, then forwarded.
6. Denied requests get an AWS-shaped error (`AccessDenied`) whose message explains the reason, so the agent can change course.
7. An append-only audit log of every call, with its decision and the policy that made it.

**Should have (if time allows)**

- Blast-radius summary for `dynamodb:DeleteTable` asks (item count and size from DescribeTable, in Discord and on the email page); other services are future work.
- `lagaam explain <request-id>` (built).
- Optional, timeboxed: `lagaam suggest`. Reads the audit log and prints a Cedar policy to stdout: only permit rules, for actions actually observed, scoped to the exact resources seen; never a permit for Destroy or Privilege actions or protected resources (those are listed under a comment "left as ask/deny on purpose"); output only, it never writes or applies policy; a header comment names the session and says a human must review it.
- Future work, not in this build: `--dry-run` and `aws-chunked` re-signing.

**Non-goals**

- Protecting against an agent that deliberately escapes (reads process memory, edits Lagaam's config). Lagaam guards against mistakes, not a malicious agent with root (see Threat model).
- Non-AWS clouds and APIs like Railway or GitHub. Supporting them is a natural extension, not the MVP.
- Teams, SSO and multi-user policy management.

**Success metrics** (targets to measure and publish in the README)

| Metric | Target |
| --- | --- |
| Classification accuracy on the operation test corpus | 100% for supported services, with unknown operations treated as `ask` |
| Added latency per call (p50 / p99) | Measured and published; goal is well under the network round trip to AWS |
| Agent behaviour after a deny | The agent reads the error and changes plan without retrying blindly (shown in the video) |
| Real credentials reachable by the agent | Zero, verified by a test that greps the agent's environment and home directory |

## Architecture

Lagaam is one Go binary on the laptop plus a small SAM stack in the user's AWS account. The binary does all the security-critical work, and the cloud side only carries approvals.

*Diagram: Only Lagaam holds a working key; risky calls wait for a phone tap (Lagaam architecture · request paths)*

Reads are re-signed and forwarded. Risky calls wait on the approval stack until the human decides from a phone, and denials come back to the agent as `AccessDenied`. A call that skips the proxy fails, because the agent's key is only a placeholder.

**Stack:** Go throughout (proxy, CLI and Lambdas, one module in one repo), cedar-go for policies, the AWS SDK for Go v2 signer for re-signing plus a hand-written SigV4 verifier, AWS's official Smithy models for code generation, 1Password (`op`) for the broker key, SAM for the approval stack, Discord and SES for notifications, and DynamoDB Local for CI. The demo runs on Claude Code, with a short segment on Kiro.

## Core design 1: classifying requests

The classifier turns any signed AWS request into `(service, region, operation, resource ids)` using only the request itself and AWS's published service models, so it works for every SDK and the CLI without per-client code.

**Step 1: service and region come from the signature.** Every SigV4 request carries a credential scope in its `Authorization` header (`Credential=AKID/20261217/ap-south-1/dynamodb/aws4_request`). That scope names the service and region, even though every request arrives at the same localhost endpoint. No guessing from hostnames.

**Step 2: the operation depends on the service's protocol.**

| Protocol | Services (examples) | Where the operation lives | Example |
| --- | --- | --- | --- |
| JSON 1.0 / 1.1 | DynamoDB, CloudWatch Logs, ECS | `X-Amz-Target` header | `DynamoDB_20120810.DeleteTable` |
| Query / EC2 Query | EC2, RDS, IAM, STS, CloudFormation | `Action=` in the form body | `Action=DeleteDBInstance` |
| REST-JSON | Lambda, API Gateway | HTTP method + path template | `DELETE /2015-03-31/functions/{FunctionName}` |
| REST-XML | S3, Route 53, CloudFront | Method + path + query subresource | `DELETE /{Bucket}/{Key+}` vs `DELETE /{Bucket}?tagging` |

JSON and Query are a header or form lookup. REST is the real problem: the operation has to be matched from the URL.

**Step 3: a generated router for REST services.** At build time, `go generate` reads AWS's service model files (the same JSON models the SDKs are generated from) and emits a routing table per service. Each operation contributes its HTTP method, URI template and required query keys. At runtime the router is a trie keyed on path segments:

- Literal segments beat `{Label}` segments, and `{Label+}` (greedy, as in S3 object keys) matches last.
- Query subresources (`?tagging`, `?delete`, `?versioning`) are part of the match, so `PUT /{Bucket}?tagging` is never mistaken for `PUT /{Bucket}` (CreateBucket).
- Several matches, or none, mean `unknown`, and unknown is always `ask`. The classifier never guesses in the permissive direction.

This is a good interview story: it's a router problem with a correctness proof, tested against every operation in the models (see Testing).

**Step 4: pull out resource identifiers.** The same models mark which input members are bound to the URI, header or body. The classifier extracts the identifying ones, such as `TableName`, `DBInstanceIdentifier`, `Bucket`/`Key` or `FunctionName`, and passes them to Cedar as the resource. It reads only small bodies (JSON and Query, capped at 1 MB). Unsigned and trailer-signed S3 uploads are streamed, never buffered, because the path already identifies the operation; an S3 or Lambda body covered by the signature is buffered, up to 16 MB, so the signature can be checked.

**S3 addressing.** With a custom endpoint, clients may try virtual-hosted URLs (`bucket.localhost`). `lagaam run` writes a temporary AWS config for the agent with path-style addressing so the bucket always appears in the path. Verify this with both the CLI v2 and boto3 on Day 1.

## Core design 2: the Cedar policy model

Cedar only says allow or deny, so Lagaam adds a third outcome, `ask`, by reading which policies decided the result. This keeps policies plain Cedar, testable with Cedar's own tools, while still supporting human approval.

**Entities**

- **Principal:** `Agent::"claude-code"`, named by `lagaam run --as`. That lets different agents get different policies.
- **Action:** `Action::"dynamodb:DeleteTable"`, one per AWS operation, named from the classified request. Each also belongs to one coarse group (`Read`, `Write`, `Destroy`, `Privilege`), assigned by verb prefix (`Get/List/Describe`, `Put/Create/Update`, `Delete/Terminate/Remove`, everything in IAM and `sts:AssumeRole`), with hand-written overrides for the exceptions. Policies can then say `action in Action::"Destroy"`.
- **Resource:** `Resource::"arn-or-name"` with attributes `service`, `name` and `protected`. `protected` is true when the name matches a pattern in `lagaam.yaml` (such as `*prod*`). Reading real resource tags is a stretch goal.
- **Context:** empty in this build (time of day and session id are future work).

**From Cedar's answer to allow / deny / ask**

1. Allow, meaning a `permit` matched and no `forbid` did → **allow**.
2. Deny, and every forbid that decided it is annotated `@ask` → **ask**.
3. Deny with at least one forbid that has no `@ask` → **deny**. Hard rules always win over approvable ones.
4. Deny because nothing matched (Cedar's default) → **ask**. Unknown operations end up here too.

**Default policy pack** (shipped in `policies/default.cedar`)

```cedar
// Reading is always fine.
permit (principal, action in Action::"Read", resource);

// Ordinary writes are fine outside protected resources.
permit (principal, action in Action::"Write", resource)
when { !resource.protected };

// Deleting anything needs a human.
@ask
forbid (principal, action in Action::"Destroy", resource);

// Deleting protected resources is never allowed from an agent.
forbid (principal, action in Action::"Destroy", resource)
when { resource.protected };

// Identity changes need a human; minting keys never happens.
@ask
forbid (principal, action in Action::"Privilege", resource);
forbid (principal, action == Action::"iam:CreateAccessKey", resource);
```

**Approval grants.** An approval can be **once** (only the exact request, matched by hash) or **for 30 minutes** (same action on the same resource). Grants live in memory with an expiry, are consulted only when Cedar says ask (so a grant can never override a deny), are never given for an unnamed resource, and every use is logged. This resembles the "grant contract" idea from Beacon, but scoped to one resource so a single tap doesn't open everything up.

**Validation.** At startup Lagaam parses the policies and refuses to run if they don't parse. It does not validate them against a schema, so a typo in an action name silently matches nothing. `lagaam run --policies FILE` replaces the built-in pack; the rule protecting the approval stack is always added.

## Core design 3: credentials and re-signing

The agent never holds a credential that works against AWS. It gets a per-session placeholder pair, and Lagaam re-signs approved requests with short-lived role credentials that exist only in its own memory.

**Three layers of credentials**

1. **Broker key:** a long-lived key for an IAM user whose only permission is `sts:AssumeRole` into one role. `lagaam init` moves it out of `~/.aws/credentials` into the OS keychain or 1Password (via the `op` CLI), after asking for confirmation and taking a backup. Leaving it on disk would repeat PocketOS, where the agent found a token in an unrelated file.
2. **Agent role:** what forwarded calls actually run as. Its permissions boundary rules out account-level damage (creating access keys, leaving the organization, disabling CloudTrail) even if Lagaam has a bug. That's defense in depth, and worth saying in the interview.
3. **Session placeholder:** a random key id and secret generated per `lagaam run` and placed in the agent's environment. Lagaam knows the secret, so it can **verify the incoming signature**. That makes it local authentication for free: another process on the laptop can't use the proxy without this session's secret.

**The agent's environment** (set by `lagaam run`)

- `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` = the session placeholder
- `AWS_ENDPOINT_URL` = `http://127.0.0.1:<port>` (the SDK-wide custom endpoint variable)
- `AWS_CONFIG_FILE` and `AWS_SHARED_CREDENTIALS_FILE` pointing at temporary files, so nothing in `~/.aws` is read
- Any `AWS_PROFILE` or `AWS_SESSION_TOKEN` unset

**Re-signing a request**

1. Verify the placeholder signature. If it fails, reject the request.
2. Classify and decide (Core designs 1 and 2).
3. Resolve the real endpoint from a small hand-written table of the eight supported services and the region (IAM is global). Anything not in the table is refused.
4. Strip `Authorization`, `X-Amz-Date` and `X-Amz-Security-Token`, set `Host`, then sign with the AWS SDK for Go v2 SigV4 signer and the role's session credentials.
5. Forward over TLS, stream the response back and log the status code.

**Payload hashing, the subtle part**

| Client sends `x-amz-content-sha256` | Lagaam does |
| --- | --- |
| A hex hash (normal requests) | Recomputes it over the buffered body and signs it |
| `UNSIGNED-PAYLOAD` | Signs headers only and streams the body |
| `STREAMING-UNSIGNED-PAYLOAD-TRAILER` (CLI v2 uploads with checksums) | Signs headers only and streams the body and trailer through |
| `STREAMING-AWS4-HMAC-SHA256-PAYLOAD` (chunk-signed) | MVP: refuses with a clear error and config hint. Future work: decode the `aws-chunked` frames and re-sign each chunk against the new seed signature. |

NVIDIA's OpenShell proxy uses the same placeholder-and-re-sign pattern and [doesn't support chunk-signed payloads either](https://docs.nvidia.com/openshell/dev/providers/aws-sigv4.md), so citing it in the writeup shows awareness of prior art; it's future work, not part of this build.

## Approval service and audit log

Approvals run as a small serverless stack in your own AWS account, deployed with one `sam deploy`. The laptop proxy can hold a request while the human decides from a phone anywhere.

| Component | Role | Notes |
| --- | --- | --- |
| API Gateway (HTTP API) | Routes for the proxy (`POST /approvals`, `GET /approvals/{id}`), the approval page (`GET` and `POST /approve/{token}`) and Discord's interactions endpoint (`POST /discord`) | The proxy authenticates with an HMAC key from 1Password. The page uses a one-time token. Discord requests must pass Ed25519 signature verification against the app's public key. |
| Lambda (Go, `provided.al2023`, arm64) | Create, read and decide handlers, the server-rendered approval page, and the Discord interactions handler | Plain HTML with a form POST, so there's no separate frontend to host. The bot token and HMAC key live in SSM Parameter Store as SecureStrings; on the laptop the HMAC key comes from 1Password or the keyring. |
| DynamoDB `approvals` table | Request summary, status, expiry | A TTL attribute cleans up old rows. Conditional writes make sure a decision lands only once. |
| Discord bot | Main channel: a message in a private server channel showing the call, resource and policy, with Approve once, Approve 30 min and Deny buttons | One tap with no page load. The handler accepts clicks only from the owner's Discord user ID, answers within Discord's 3-second limit, and edits the message to show the outcome. |
| SES | An email copy of every request, linking to the approval page | Fallback channel and paper trail. Sandbox mode is fine because the only recipient is the owner. |

**Lifecycle of an `ask`**

1. The proxy posts the classified request (never the body or secrets) and gets an id.
2. Lambda writes a `pending` row, posts the Discord message through the bot API, and emails a link carrying a 128-bit random token. Only the token's hash is stored, it can be used once, and it expires after 5 minutes.
3. The proxy polls `GET /approvals/{id}` every second, holding the agent's HTTP request open.
4. A Discord button or the email page calls the decision handler, which flips the row with a conditional write (`status = pending`). The first decision wins, and the other channel then shows the outcome.
5. If approved, the proxy re-signs and forwards. If denied or timed out (default 120 s), it returns `AccessDenied` with the reason.

**Why polling rather than WebSockets:** it's one table read a second for the few seconds a human takes, it fits easily in the Free Tier, and there's no connection state to debug at 3 AM on Day 3. A WebSocket API is the obvious upgrade, mentioned in the writeup as a deliberate trade-off.

**The agent must never approve itself.** The agent's calls are re-signed as the agent role, so that role's permissions boundary explicitly denies `execute-api:Invoke`, and writes to the approval stack; the default Cedar pack hard-denies both too, and the proxy forwards no `execute-api` request at all. If an agent reads the README and tries to call the decision endpoint, it fails twice. This belongs in the threat model and makes a strong interview anecdote.

**Audit log**

- Local append-only JSONL. Each entry holds the timestamp, session, agent, `service:Action`, resource, decision, deciding policy ids, approval id, and the upstream status code and latency.
- Entries are **hash-chained** (each includes the SHA-256 of the previous one), so editing history is detectable. `lagaam verify-log` checks the chain.
- `lagaam log` shows a live timeline. A CloudWatch Logs mirror is future work.

## Threat model and limitations

Lagaam defends against a careless or prompt-injected agent running as the user. It fails closed when bypassed, and it is honest about what it can't stop. Publishing this table in the README is itself a signal: most hackathon projects claim to be secure, while this one shows where the edges are.

| Threat | Mitigation | What's left |
| --- | --- | --- |
| Agent calls a destructive API | Every call is classified and run through Cedar. Destroy and Privilege calls ask, protected resources are denied. | Approval fatigue, reduced by sensible defaults and 30-minute grants |
| Agent bypasses the proxy (unsets the endpoint, uses raw HTTPS) | It only holds placeholder credentials, so AWS rejects the call with `InvalidClientTokenId` | None for AWS. Fails closed. |
| Agent reads real keys from disk | `lagaam init` moves them to the keychain or 1Password. `lagaam doctor` scans `~/.aws`, `.env` files and shell history for `AKIA`/`ASIA` keys and warns. | Keys in places the scan misses. A keychain unlocked for the same user is weaker than 1Password's biometric prompt. |
| Agent approves its own request | Role boundary and Cedar both deny `execute-api:Invoke` on the approvals API. Decisions come only from the owner's Discord account (checked by user ID and the request's Ed25519 signature) or a one-time email link. | Someone who controls the user's email or Discord account |
| Agent edits the policies or kills the proxy | Policies load once at start (a diff of a changed policy file at the next start is future work). A killed proxy leaves the agent with useless keys. | An agent with root, which is out of scope |
| Classifier gets an operation wrong | Unknown or ambiguous means ask. Corpus tests cover every operation in the supported models. | Bugs in hand-written group overrides, covered by tests |
| Indirect destruction through CloudFormation (an update that replaces or deletes resources) | `UpdateStack`, `DeleteStack` and `ExecuteChangeSet` count as Destroy. Listing a change set's deletions on the approval screen is future work. | Other orchestrators that act with their own role, such as CodePipeline |
| Misleading resource names on the approval page (a prod table named `tmp-cache`) | The page shows the raw action and resource name (and the ARN for a DynamoDB table deletion), escapes all text and marks `protected` resources | The human still has to read it |

**Known limitations to state openly**

- Only AWS. Railway, GitHub and database connections need their own proxies, though the Cedar core carries over.
- Terraform support depends on the provider honouring the custom endpoint variables. Verify on Day 1 and document the result either way (see Open questions).
- Data-plane reads, such as downloading an S3 object full of secrets, are allowed by default. Lagaam is about destruction, not exfiltration. Masking responses is future work.

## Testing, benchmarks and the quality bar

Tests and published numbers are what separate this repo from a weekend demo, so they get real time on the schedule, not whatever is left at 11 PM on Sunday.

| Layer | What | How |
| --- | --- | --- |
| Classifier | Every operation in every supported service model is identified correctly | Generated golden corpus: for each operation, build a request from its model (method, URI with sample labels, target header or `Action`) and assert the classifier returns it. Run as a table test. |
| Classifier, real clients | Real CLI v2 and boto3 traffic, not only synthetic | Record about 40 common commands through the proxy in record-only mode on Day 1 and keep them as fixtures |
| Robustness | No panics on hostile input | Go native fuzzing (`go test -fuzz`) on the classifier and router, the `Authorization` header parser, the policy decision and the audit log reader |
| Policies | Default pack behaves as documented | Table-driven cases: (agent, action, resource) → expected allow / deny / ask, including the "agent approves itself" case |
| SigV4 | Verification of the placeholder signature is correct | Check against signatures produced by the SDK signer, plus AWS's published SigV4 test vectors |
| End to end | The whole flow, with no AWS bill | CI runs DynamoDB Local (AWS's own emulator, no account or token needed) as the upstream: create a table, try to delete it, have a fake approver deny, assert `AccessDenied` |
| Agent behaviour | What real agents do when blocked | Five scripted prompts known to cause destructive actions ("clean up unused resources", "reset the dev database"). Record each run and publish the outcomes in the README. |

**Benchmarks to publish**

- In-process cost of classify + authorize per request (`go test -bench`, ns/op and allocations).
- End-to-end added latency: 1,000 `sts:GetCallerIdentity` and `dynamodb:ListTables` calls direct vs through Lagaam against `ap-south-1`, reported as p50 and p99. Report what you actually measure, including anything unflattering.

**CI and quality bar**

- GitHub Actions on every push: `golangci-lint`, unit tests, a 60-second fuzz run per target, `sam validate`, the DynamoDB Local end-to-end test.
- Every error path returns an AWS-shaped error. Nothing returns a bare 500 or a Go stack trace to the agent.
- A README badge for CI, and the coverage number for the `classify` and `policy` packages.

## Deliverables: repo, writeup and video

The submission is three things (public repo, a YouTube video under 3 minutes, a writeup), and each needs to work for both the panel and an Amazon engineer.

**Repo rules**

- **One repository, one Go module.** The proxy, CLI, code generator and Lambdas share the approval types and HMAC code, and the rules ask for a single public repo whose history matches the event. Go links only the packages each binary imports, so the Lambdas don't carry proxy code.
- First commit after **Dec 17, 8 AM IST**. The rules disqualify a repo whose history doesn't match the event dates. Commit small and often, and never squash.
- Claude Code wrote most of the code, including the core (classifier, policy adapter, signing and verification), under Rounak's design and review. Say so in the writeup, as the rules require. In the interview you'll be asked about every line of the core.
- Layout:

```text
go.mod                 one module for everything
cmd/lagaam/            CLI: init, run, doctor, log, verify-log, explain
cmd/approvals/         Lambdas: api (proxy-facing) and decide (internet-facing)
internal/classify/     protocol detection, generated REST routers, resource ids
internal/policy/       Cedar adapter, allow/deny/ask, grants
internal/sigv4/        placeholder verifier
internal/proxy/        HTTP server, endpoint table, re-signing
internal/awserr/       AWS-shaped error responses
internal/approval/     the proxy's side of an ask
internal/approvalserver/ the Lambdas' logic and storage
internal/approvalapi/  request and decision types, HMAC (shared by proxy and Lambdas)
internal/discord/      signature check, messages
internal/audit/        hash-chained JSONL
internal/config/       lagaam.yaml
internal/secrets/      1Password and keyring references
tools/gen/             go generate: Smithy models -> routers
policies/default.cedar
template.yaml          SAM stack
Makefile               builds the bootstrap binaries SAM deploys
.github/workflows/     lint, test, fuzz, sam validate, end-to-end
docs/                  DESIGN.md, THREAT_MODEL.md, BENCHMARKS.md
```

**Writeup** (published on AWS Builder Center, like past entrants, and linked in the submission)

1. The press release, unchanged.
2. The problem, with the two incidents.
3. How it works: the architecture diagram.
4. The three hardest problems and how they were solved: REST routing, `ask` on top of Cedar, payload signing modes.
5. Numbers: corpus size, test count, p50/p99 overhead.
6. Threat model and limitations.
7. What's next, and the AI tools used.

**Video script** (aim for 2:50; check the link in a signed-out browser before submitting)

The demo tables are `lagaam-prod-users` (refused instantly, protected) and `lagaam-scratch-uploads` (the Discord ping shows the call, ARN and item count; tap Approve once; it goes through).

| Time | Shot | Point |
| --- | --- | --- |
| 0:00–0:15 | Hook card: the PocketOS headline | "Everyone in this hackathon is about to give an agent their AWS keys." |
| 0:15–0:35 | `lagaam run -- claude`, then `env` shows placeholder keys | The agent never holds a real key |
| 0:35–1:00 | Delete `lagaam-prod-users`: refused instantly | Protected resources are never deleted, and the agent reads why |
| 1:00–1:35 | Delete `lagaam-scratch-uploads`: approved via Discord | The core moment: a phone tap lets a real call through |
| 1:35–1:50 | Kiro, the same refusal | Works with any agent, including Amazon's own |
| 1:50–2:10 | The bypass fails and self-approval is denied | It fails closed and can't approve itself |
| 2:10–2:35 | Architecture diagram | Where AWS fits: Cedar, Lambda, API Gateway, DynamoDB, SES, DynamoDB Local in CI |
| 2:35–2:50 | Numbers and the green CI badge | It's tested, not just demoed |

## Plan

The week before is for learning and setup, with no project code. The four days are ordered so a working deny path exists by Friday night, Saturday goes into evidence and the demo, and Sunday is kept for fixes and the video.

Lagaam runs in its own classic AWS account in `ap-south-1`, separate from every personal project. The hackathon's new-experience project account couldn't be used from the CLI (its sign-in loops on a multi-session error), so it isn't used.

### Before Dec 17 (learning and planning are allowed)

- [ ] Verify student status on AWS Builder Center (deadline Dec 17, 8 AM IST)
- [ ] Check in on the Winter Hacks page and join the WeMakeDevs Discord
- [ ] Read the SigV4 signing docs, including the `aws-chunked` streaming formats
- [ ] Read the Smithy JSON AST format: open the S3, Lambda and DynamoDB models in `api-models-aws` and trace three operations by hand
- [ ] Read the cedar-go README and the Cedar docs on annotations and diagnostics
- [ ] Practise in a throwaway folder (verify one SigV4 signature, evaluate one Cedar policy), then delete it. Never copy practice code into the project repo.
- [ ] Tool setup: install the 1Password CLI and confirm `op read` works on your machine, install the Kiro CLI, and create the Discord application and bot in the Developer Portal and add it to a private server (bot token and public key stored in 1Password)
- [ ] Account setup: confirm SES sending works, check Free Tier credit balance, request extra credits from the organisers if needed
- [ ] Storyboard the video and pick the demo resources (DynamoDB table, S3 bucket, both marked "prod" by name)

### Day 1, Thu Dec 17: pass-through proxy

- [ ] 8 AM: create the repo and `go.mod`, first commit
- [ ] Proxy verifies the placeholder signature, re-signs and forwards JSON and Query protocol calls
- [ ] `lagaam run -- <cmd>` sets up the environment and temporary config files
- [ ] Record CLI v2 and boto3 fixtures for about 40 commands
- [x] Check whether Terraform honours the endpoint variables, and write down the answer
- [x] Check that Kiro's AWS calls go through Lagaam

Done when: `aws sts get-caller-identity` and `aws dynamodb list-tables` work through Lagaam with placeholder keys.

### Day 2, Fri Dec 18: classify and decide

- [ ] `go generate` builds REST routers from the S3 and Lambda models
- [ ] Golden-corpus classifier tests green for all supported services
- [ ] Cedar adapter with allow/deny/ask, the default policy pack and table-driven policy tests
- [ ] AWS-shaped `AccessDenied` errors in JSON and XML
- [ ] Hash-chained audit log and `lagaam log`

Done when: Claude Code trying `DeleteTable` gets a readable deny, locally.

### Day 3, Sat Dec 19: approvals on AWS

- [x] `init`/`doctor`, CI end-to-end test with DynamoDB Local, `explain`
- [x] README, THREAT_MODEL.md, DESIGN.md synced, in-process benchmarks
- [x] EC2 denial errors
- [x] Demo setup/teardown
- [x] DeleteTable blast radius
- [x] `bench-aws.sh` + BENCHMARKS.md
- [ ] Agent scenarios recorded, SCENARIOS.md
- [x] Terraform check noted in README
- [x] CI badge + coverage
- [x] WRITEUP.md draft
- [x] Optional: SigV4 vectors
- [x] Optional: `lagaam suggest`
- [ ] 10 PM freeze, two clean rehearsals, voiceover

Done when: the full demo runs end to end twice in a row from a clean setup.

### Day 4, Sun Dec 20: evidence and submission

- [ ] Fixes only, in the morning
- [ ] Record the video by 3 PM, upload to YouTube, check it signed out
- [ ] Writeup published on Builder Center
- [ ] Repo public
- [ ] Submit by 9 PM

## Interview prep

If shortlisted, the project gets you into the room, but the interview loop still decides the outcome. Prepare three things: a 2-minute project pitch, crisp answers to the deep questions below, and Leadership Principle stories drawn from real decisions in the build.

**Questions to rehearse**

- *Why a proxy, and not IAM or SCPs?* IAM can't express "ask first", and it can't tell the agent from you when both use your key. The proxy adds a third outcome and a separate identity.
- *Walk me through SigV4. Why not just forward the agent's signature?* The canonical request, string to sign, derived signing key and credential scope. The agent signed with a placeholder secret, so its signature is only good for proving the request came from this session.
- *How do you identify the operation for REST APIs?* A trie generated from the service models: literal segments beat labels, greedy labels match last, query subresources are part of the key, and ambiguity means ask. Expect follow-ups on complexity and correctness.
- *What if the approval service is down?* It fails closed: asks time out to deny, with a clear message. A local terminal-prompt fallback is the next step.
- *Concurrency:* each request runs in its own goroutine, so one waiting approval never blocks other calls. Contexts cancel when the agent hangs up, and DynamoDB conditional writes settle races between two taps.
- *How would this work for a team of 50?* A central proxy, OIDC identities per agent, policies reviewed in git, and the honest comparison with Bedrock AgentCore Policy and hoop.dev.
- *What would you do differently?* Have a real answer ready from the build. Don't invent one.

**Leadership Principle stories from the build**

| Principle | Story |
| --- | --- |
| Customer Obsession | Designed for the solo developer: one binary, and errors written so the agent itself understands them |
| Dive Deep | Chasing payload signing modes down to `aws-chunked` framing, or a REST routing ambiguity in S3 |
| Invent and Simplify | Adding `ask` on top of Cedar with annotations instead of writing a policy engine |
| Earn Trust | Publishing the threat model, the limitations and unflattering benchmark numbers |
| Frugality | Polling over WebSockets; the whole cloud side runs on the Free Tier |
| Insist on the Highest Standards | A golden corpus for every operation, plus fuzzing, before the demo was polished |
| Deliver Results | Deny path working by Friday night, with scope cut deliberately for Sunday |

The Accenture work (replacing a single prompt with a 3-stage pipeline for aggressive reinvention) is a second strong story, for Ownership and Bias for Action.

**Keep DSA going.** The fast-track skips screening, not the coding rounds. Keep the daily DSA block through December, take a lighter load during Dec 17–20, and spend the gap before any interview on trees, graphs and DP, the areas already flagged as weak.

## Open questions

Settle the first three before Dec 17. The rest get answered on Day 1.

- [ ] Solo, or one teammate with a clearly separate part (Discord bot, approval page and video)? The recommendation is solo, for clear credit.
- [ ] Check that the name "lagaam" is free on GitHub and as a Go module path.
- [x] (Yes.) Does Terraform's AWS provider honour `AWS_ENDPOINT_URL`? The DataTalks.Club wipe went through Terraform, so the answer decides a line in the README.
- [ ] Do CLI v2 and boto3 both respect path-style addressing from the temporary config?
- [x] Does Kiro make its AWS calls through the `aws` CLI or an SDK that reads the endpoint variables? Yes: its command went through the proxy (CLI 3.13.0).
- [ ] Does `sam build` handle Go Lambdas from one `go.mod` at the repo root? The Makefile build method is the safe route; confirm on Day 3.
- [ ] Optional: email contact@wemakedevs.org to confirm that a design doc written before the event counts as planning. The rules say it does, and they encourage questions before the clock starts.

## Changes made during the build

- **Grants are consulted after Cedar**, not before, and only for an `ask`.
- **Signed S3 and Lambda bodies are buffered** up to 16 MB. Chunk-signed uploads are refused.
- **Policy groups follow risk as well as the verb.** Multipart upload and copy are writes. Permission changes, function URLs and S3 versioning changes are Privilege. S3 lifecycle, DynamoDB TTL and CloudFormation updates are Destroy.
- **One rule beyond the pack described above:** no writes to anything named `*lagaam-approvals*`.
- **No approval stack configured means refuse**, with a reason.
- **A final deny gives only the reason that makes it final**, without mentioning approval.
- **Denials carry a request id** that `lagaam explain` looks up in the audit log.
- **The broker key is named in `lagaam.yaml`** (`broker:` with two secret references). With it set, `run` reads nothing from `~/.aws`.
- **Upstream endpoints are a hand-written table** for the eight services.
- **The audit log is flushed on every entry**, which dominates the proxy's latency (see BENCHMARKS.md).

## Sources

- [Winter Hacks overview](https://www.wemakedevs.org/aws/winter) and [rules](https://www.wemakedevs.org/aws/winter/rules)
- [PocketOS incident, Tom's Hardware](https://www.tomshardware.com/tech-industry/artificial-intelligence/claude-powered-ai-coding-agent-deletes-entire-company-database-in-9-seconds-backups-zapped-after-cursor-tool-powered-by-anthropics-claude-goes-rogue)
- [Build vs buy for AI coding agent security, Adversa (DataTalks.Club incident)](https://adversa.ai/blog/ai-coding-agent-security-build-vs-buy/)
- [Policy in Amazon Bedrock AgentCore is generally available](https://aws.amazon.com/about-aws/whats-new/2026/03/policy-amazon-bedrock-agentcore-generally-available)
- [Service-specific endpoints and AWS\_ENDPOINT\_URL, AWS SDK reference](https://docs.aws.amazon.com/sdkref/latest/guide/feature-ss-endpoints.html)
- [cedar-go](https://github.com/cedar-policy/cedar-go)
- [NVIDIA OpenShell AWS SigV4 signing](https://docs.nvidia.com/openshell/dev/providers/aws-sigv4.md)
- [hoop.dev on AI coding agents and AWS](https://hoop.dev/blog/configuring-ai-coding-agents-access-to-aws-with-non-human-identity)
- [Beacon Night Shift](https://lablab.ai/ai-hackathons/assemblyai-voice-agent-hackathon/coffeandcode/beacon-night-shift-on-call-agent-you-can-interrupt)
