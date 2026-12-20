# Working log

## 2026-12-17
- Repo initialised; design doc and project instructions committed first. Day 1 goal: `sts get-caller-identity` and `dynamodb list-tables` through the proxy with placeholder keys.
- sigv4: stubs and tests committed first (parse, canonical request, StringToSign, Verify differential vs the SDK signer + mutations). Claude implemented `ParseAuthorization` (lenient on field order and whitespace, strict on everything else) and `StringToSign`; `CanonicalRequest` and `VerifyAt` are left for Rounak. Surprise: the Go SDK signer does not sort values of repeated query keys and does not normalise dot segments, unlike the spec/botocore, so the differential generator avoids both.
- sigv4: implemented `CanonicalRequest` and `VerifyAt`. All 200 differential seeds and every mutation pass under -race on the first run. Decisions: `host` must be a signed header; `X-Amz-Date` must match the credential-scope date; a hex `x-amz-content-sha256` is cross-checked against the received body (the signature only covers the header value); S3 is the only service that skips path double-encoding; content-length falls back to `req.ContentLength` as the SDK does. Not yet proven against botocore (CLI v2): that is the real-AWS check with `--debug`.
- classify: `Classify(req, body, auth)` takes the already-parsed Authorization (Rounak's choice), so service and region always come from the credential scope, never Host. JSON via X-Amz-Target (last dot), Query via Action in a form body or URL query. Anything ambiguous (target plus Action, repeated or conflicting Action, undecodable query/body, Action that is not `[A-Za-z][A-Za-z0-9]{0,127}`) is `unknown`, which policy turns into ask. The strict name check matters: the operation becomes a Cedar action id, so `Action=iam:DeleteUser` must not be able to forge one.
- awserr: AWS-shaped errors for JSON and Query. JSON codes follow what DynamoDB sends (`UnrecognizedClientException` for a bad key id, `InvalidSignatureException` for a bad signature, else code + `Exception`); Query uses the bare codes with `Sender`/`Receiver` by status. Messages lose control characters and are capped at 1000 runes, because denial reasons will contain request-derived names. EC2's different XML envelope is Day 2.
- proxy: pipeline is body cap (1 MB) -> verify placeholder signature -> key id check (constant time) -> classify -> policy (allow-all placeholder, Ask/zero value fail closed) -> endpoint from the signed credential scope (never Host) -> re-sign with the SDK signer -> forward -> stream back with a flush per chunk. Re-signing is a thin adapter in `internal/proxy/resign.go` (Rounak's choice). Decisions: the upstream transport sets `DisableCompression` so gzip passes through byte for byte; redirects are never followed; `Serve` refuses non-loopback listeners because the process holds real credentials; error text from Retrieve/RoundTrip is logged but never sent to the agent. `--record` captures drop Authorization/security token/date/cookies, mask hex content hashes, and for Query requests keep only Action and Version, since form parameters can hold secrets (a fixture test asserts a password never reaches the file).
- run: `lagaam run --role-arn ARN [--region R] [--record DIR] [--verbose] -- cmd` loads the role in the parent (assume-role, retrieved eagerly so a bad role fails before the agent starts), binds a loopback port, serves the proxy in-process and execs the child with a scrubbed environment. The scrub list goes beyond the design doc: every `AWS_ENDPOINT_URL_<SERVICE>` (it overrides `AWS_ENDPOINT_URL` and would bypass the proxy), `AWS_IGNORE_CONFIGURED_ENDPOINT_URLS`, `AWS_BEARER_TOKEN_*`, container and web-identity credential variables. Region is resolved in the parent and set explicitly so a stale `AWS_REGION` in the shell cannot win. Placeholder key ids start `LGMA` so `doctor`'s AKIA/ASIA scan never trips on them. SIGINT is swallowed (the terminal already delivers it to the child), SIGTERM/SIGHUP are forwarded, and the exit code is the child's (128+n on a signal). `LAGAAM_SESSION` blocks nested runs, which would loop the proxy into itself. An end-to-end test signs with the placeholder credentials read from the child's own environment and checks the request that reaches the fake upstream is signed by the role.

## 2026-12-17 (decisions)
- `internal/awserr` stays its own package. DESIGN.md's layout puts AWS-shaped errors in `internal/proxy`; Rounak approved the split and will sync DESIGN.md at the end.
- Extra environment scrubbing in `lagaam run` approved: every `AWS_ENDPOINT_URL_<SERVICE>` (it overrides `AWS_ENDPOINT_URL`), `AWS_IGNORE_CONFIGURED_ENDPOINT_URLS`, `AWS_BEARER_TOKEN_*`, container and web-identity credential variables, plus explicit region variables. DESIGN.md's environment list only mentions `AWS_ENDPOINT_URL`; to be synced at the end.
- proxy: added `sdk_test.go`, which drives the proxy with real aws-sdk-go-v2 `sts` and `dynamodb` clients (placeholder credentials, `BaseEndpoint` = proxy) against the fake upstream. It checks the SDK parses the responses, the upstream request is signed by the role key and verifies against the role secret, and that denials surface to the SDK as `smithy.APIError` with codes `AccessDeniedException` (JSON) and `AccessDenied` (Query) and a message naming the action. A wrong placeholder secret gives `InvalidSignatureException` / `SignatureDoesNotMatch`. All passed first time, so the SDK's extra headers (`Amz-Sdk-*`) need no special handling. This proves the Go SDK path only; botocore (CLI v2) is still the real-AWS check.
- deploy/iam: four policy documents with a literal `$ACCOUNT_ID` placeholder: broker (AssumeRole on lagaam-agent only), trust (the lagaam-broker user, no condition), agent (dynamodb:*, s3:*, sts:GetCallerIdentity on `*`, deliberately broad because Lagaam is the limiter) and boundary (allow `*`, explicit deny of 15 account-level actions). Note `execute-api:Invoke` is denied on every resource here, broader than DESIGN.md's approvals-API-only wording; with agent.json limited to dynamodb/s3/sts the boundary is defense in depth for now.
- scripts/iam-setup.sh: creates boundary policy, broker user + inline policy, agent role (trust + boundary), agent inline policy, in that order. Fails fast if any of the three resources exists (never modifies existing ones), refuses to run when the credentials' account differs from the argument, retries `create-role` for IAM eventual consistency, and never creates an access key (prints the command instead). `--dry-run` renders the policies and prints the commands with no AWS call. Not run by Claude; checked with `bash -n` and the substitution tried on its own against the JSON.
- scripts/fixtures.sh + fixtures_boto3.py: 41 read-only AWS CLI v2 commands (sts, dynamodb, s3/s3api, ec2, iam; list/describe/get/head only, `scan --max-items 1` on a nonexistent table) and 10 boto3 calls, each client in its own `lagaam run --record` session (one role assumption) into `testdata/fixtures/awscli` and `testdata/fixtures/boto3`. They continue past failures, set `AWS_MAX_ATTEMPTS=1` so retries do not record duplicates, refuse a non-empty target directory without `FORCE=1`, and grep the recordings for credential-like text. s3/ec2/iam are refused by the proxy today but are recorded first, which gives the Day 2 REST router real `unknown` requests to learn from. boto3 is not installed on this machine, so `fixtures_boto3.py` has only been syntax-checked; it also refuses to send anything if an old boto3 ignores `AWS_ENDPOINT_URL`.

## 2026-12-17 (account switch)
- Lagaam now uses a dedicated classic AWS account (283639680777) in ap-south-1, because the hackathon project account could not be used from the CLI. ap-south-1 is the default region: `lagaam run` uses `--region`, else the AWS config chain, else ap-south-1 (it used to fail with "no AWS region"); `scripts/fixtures.sh` passes `--region ap-south-1` by default and `iam-setup.sh` sets `AWS_DEFAULT_REGION=ap-south-1`. No ap-southeast-2 setting existed anywhere in the repo, so nothing was reverted. There is still no samconfig.toml, template.yaml or Makefile region to set.
- scripts hardened for the new account: `iam-setup.sh` and `fixtures.sh` refuse unless `AWS_PROFILE` is set explicitly and `aws sts get-caller-identity` returns the ACCOUNT_ID argument (fixtures.sh now takes it as a positional argument and also checks the role ARN's account). `iam-setup.sh` tags the policy, user and role `Project=lagaam`, prints the resource list before creating anything, and `--dry-run` prints commands only with no AWS call. Tagging needs `iam:TagPolicy`, `iam:TagUser` and `iam:TagRole` on the admin profile. Tested locally with a stub `aws`.
- First real-AWS run (account 283639680777): `sts get-caller-identity` and `dynamodb list-tables` work through the proxy with CLI v2 (aws-cli 2.36.49), and 41 CLI commands were recorded into `testdata/fixtures/awscli/` (no credentials, account id or role names in them). Surprise: S3 denials reached the CLI as an opaque `(403) Forbidden` (and `not well-formed` for get-bucket-location) because the proxy answered in JSON. Decision (Rounak picked option A): a request whose credential scope service is `s3` gets the S3 `<Error><Code>...` XML (`classify.ProtocolRESTXML`, used for errors only; `Classify` still returns `unknown` for S3 until the REST router exists). HEAD requests such as head-bucket have no body by design, as with real S3. boto3 fixtures are still to do (boto3 not installed).
- boto3 1.45.2 fixtures recorded (10 calls: sts, dynamodb, s3, ec2, iam) into `testdata/fixtures/boto3/`. The second run duplicated the first (`FORCE=1`), so the 10 `-002` files were removed. boto3 requests verify against the placeholder secret like the CLI's, so the SigV4 canonicalisation matches botocore for these calls. S3 denial in boto3 shows `AccessDenied` (XML error parsed); `head_bucket` is a bare 403 as with real S3.

## 2026-12-17 (Cedar)
- classify: `Result.Resource` now carries the name a request targets: DynamoDB `TableName` from the JSON body, and for Query IAM `UserName`/`RoleName`/`GroupName`/`PolicyArn`/`InstanceProfileName` and STS `RoleArn` (hand table until the generated models exist). Missing, repeated-with-different-values, non-string, control-character or over-1024-byte names give "", never a guess.
- policy: `policy.Engine` (cedar-go v1.9.4) maps Cedar to allow/deny/ask exactly as DESIGN core design 2 says, and ships `policies/default.cedar` (embedded via `policies.Default`). Decisions made: an unknown resource name counts as `protected` so writes to it ask (fail closed); any policy evaluation error denies, because cedar-go skips an erroring policy and an erroring forbid would otherwise stop forbidding; operations with no known verb have no action group and so ask; BatchWriteItem/TransactWriteItems/PartiQL are in Destroy because they can delete; the pack also hard-denies `resource.service == "execute-api"` so an agent cannot reach the approvals API. Schema validation is deferred until `tools/gen` produces the action list (cedar-go has it only in x/exp/schema). Not wired into `lagaam run` yet: the proxy still uses AllowAll. Context7 had no cedar-go docs, so the API was read from the module source.
- run: the default Cedar pack now decides every call (`cmd/lagaam/policy.go` adapts `policy.Engine` to `proxy.Policy`; the adapter lives in the CLI so `policy` and `proxy` stay independent). New flags: `--as NAME` (the Cedar principal, `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`) and a repeatable `--protect PATTERN` (interim until `lagaam.yaml`). Behaviour change: with no approval flow yet, `ask` is refused with a reason, so `iam:*`, deletes and unknown operations now fail through `lagaam run`; reads and ordinary writes pass. `scripts/fixtures.sh` still records every request, because recording happens before the decision.
- proxy: the `ask` refusal now reads "Lagaam: dynamodb:DeleteTable needs human approval (deleting needs your approval), and approval is not available in this build." The old text ran the policy reason straight after the sentence and looked duplicated in the real CLI output.

## 2026-12-17 (audit log)
- audit: one append-only JSONL file at `$XDG_STATE_HOME/lagaam/audit.jsonl` (default `~/.local/state/lagaam/`, dir 0700, file 0600) shared by every `lagaam run` (Rounak chose one file with `flock` over one file per session). Each entry's `prev` is the SHA-256 of the previous line as written, so `Verify` needs no re-marshalling; each append takes the lock, re-reads the last line, writes and fsyncs. Entries hold session, agent, `service:Operation`, region, resource, decision, deciding policy ids, forwarded, status and latency, never bodies or credentials; long fields are clipped so the last line is always readable. A torn last line is reported by verify and appending continues the chain after it.
- Known limit, stated in the package doc: dropping entries from the very end of the file is not detectable from the chain alone. The CloudWatch mirror (Day 3) is the anchor for that.
- Decision (Rounak chose fail closed): `lagaam run` refuses to start if the log cannot be opened, and after the first failed append the proxy answers every later request with an AWS-shaped 503. The call whose entry failed has already been served; that is logged loudly on stderr. Unauthenticated and rejected requests are logged too, so a flood of them can grow the file.
- cli: `lagaam log [-n N] [-f] [--json] [--file P]` (colour-free timeline; control characters are replaced so a log entry cannot drive the terminal) and `lagaam verify-log [--file P]` (exit 1 and the first broken line on failure). `lagaam run --audit-log PATH` overrides the location. `lagaam log` reads the whole file to find the tail; fine at demo scale.

## 2026-12-17 (REST routers)
- gen: the S3 (3.0 MB) and Lambda (1.1 MB) Smithy models are vendored unmodified in `tools/gen/models/` with source commit and SHA-256 (Rounak chose vendoring: `make gen` is offline). `tools/gen` writes `internal/classify/zz_generated_routes.go`: 213 routes (115 S3 + 99 Lambda, minus S3 `ListDirectoryBuckets`, which is identical to `ListBuckets` on the wire and served by another endpoint).
- classify: S3 and Lambda are routed by method, path, query and headers only; their `X-Amz-Target` and `Action` are ignored, since the service ignores them and honouring one would let a delete be classified as a list. The Smithy `?x-id=Op` literal is dropped (clients need not send it). 9 groups of S3 operations share a method and path in the model, so a route also demands its REQUIRED query and header members (uploadId, partNumber, id, x-amz-copy-source); the most specific route wins, a tie or no match is `unknown` and asks (Rounak chose required members over trusting x-id). Resource is the bucket (S3) or function name (Lambda) so `--protect '*prod*'` applies. A single trailing slash after the bucket is ignored, as S3 does.
- Evidence: a test builds a request from every one of the 213 routes and checks it routes to itself; another drops each demand in turn and checks the route no longer matches; mutation checks (removing the specificity rule or the method check) failed 109 and 178 subtests. Fuzzed. Not yet forwarded: the resolver still serves only sts and dynamodb, so S3/Lambda calls are classified, decided and audited but then refused as unsupported. Known gap: a query key S3 treats as a subresource but the model does not list would classify as the base operation.
- fix: `TestRunEnforcesPolicy` iterated a map but asserted on request order; it was flaky and now uses an ordered slice.

## 2026-12-17: golden corpus for the classifier

Fixtures from real clients now drive `internal/classify/golden_test.go`: each is rebuilt into a request, classified, and compared with a hand-written `testdata/golden.json` (operation, plus bucket or function name for REST). Two checks keep the classifier from grading itself: the CLI names its own command in the User-Agent (`md/command#s3api.list-objects-v2`), and the boto3 calls are listed in `scripts/fixtures_boto3.py`. Orphans in either direction fail. The 13 old S3 fixtures, recorded as `unknown` before the router existed, now resolve; breaking the router's method check fails 5+ of them.
`scripts/fixtures.sh --set rest` (and the boto3 twin) records S3 and Lambda writes and deletes, but only under `--protect '*'` with its own audit log, and it exits non-zero if anything but a read was forwarded. Surprise: CLI v2 sends uploads as `aws-chunked` by default, which the proxy refuses before classifying, so the rest set turns request checksums to `when_required`. Rounak still has to run it; the golden file gets its new entries by hand afterwards.
First recording of the rest set: all 54 CLI fixtures classified as their commands say; `lambda create-function` and `update-function-code` left none because the CLI rejects a non-zip `--zip-file` client-side. The script now builds a real archive; a re-record is pending.
Re-recorded (CLI 56, boto3 24): every fixture classifies as expected, including the two Lambda uploads; both runs audited only ask and deny, nothing forwarded.

## 2026-12-19: CloudFormation groups, RDS and stack names
`UpdateStack`/`UpdateStackSet`/`ExecuteChangeSet` were plain Write by verb prefix; DESIGN's threat model says Destroy. It was masked only because an unextracted stack name counted as protected, so the override went in before `StackName` extraction. RDS identifiers are extracted too (two different ones = unknown = protected). `lambda:CheckpointDurableExecution` starts with "Check" but writes, so it is Write.

## 2026-12-19: forwarding for all the must-have services
`DefaultResolver` now covers sts, dynamodb, s3, lambda, ec2, rds, cloudformation and iam (global: signed for us-east-1 even though the agent signs ap-south-1). Anything else, execute-api included, is refused. S3 re-signs with path double-encoding off.
S3 `UNSIGNED-PAYLOAD` and trailer uploads stream through unbuffered; signed-hash S3 and Lambda bodies are buffered up to 16 MB (the CLI's multipart parts are 8 MB). Chunk-signed payloads stay refused. Fixed on the way: a `Connection: x-amz-copy-source` header could have made the forwarded request a different operation from the classified one. Not yet run against real AWS.

## 2026-12-19: approval broker and the two Lambdas
`internal/approval` (proxy side), `internal/approvalserver` + `cmd/approvals/{api,decide}`, `internal/discord`, `internal/approvalapi` (HMAC over timestamp, method, path, body hash). Tested in process end to end with a real Ed25519 key.
Decisions: an approval is keyed by a request hash, not the connection, because the CLI times out at 60 s and retries while the human has 120 s; one-off approvals pass exactly one call. Window grants are in memory, never for an unknown resource, and consulted only after Cedar says ask (DESIGN says "before Cedar"; after means a grant can never lift a hard deny). The email page decides on POST only.

## 2026-12-19: SAM stack, and closing a self-approval hole
`template.yaml` + `make lambda`. Surprise while writing it: the agent role has `dynamodb:*` and `UpdateItem` is an ordinary Write, so an agent could have marked its own approval "approved" in the table (or replaced the decide Lambda). Now two layers deny writes to anything named `lagaam-approvals`: a hard forbid in the default pack (one rule beyond DESIGN) and an explicit deny in the role boundary. The agent role also gained read-only actions for lambda, ec2, rds, iam and cloudformation.

## 2026-12-19: approvals wired into `lagaam run`
`ask` now holds the call: `lagaam.yaml` (`protect`, `approvals.url`, `approvals.hmac_key` as `op://` or `keyring:`) is read from the user config dir or `--config` only, never the working directory. A configured but unusable approval service stops the run before the agent starts. Refusals tell the agent not to retry. Audit decisions: `approved`, `owner-denied`, `timeout`, `unavailable`, `canceled`.

## 2026-12-19: end-to-end test and CI
`make e2e` runs proxy, Cedar pack, broker and both approval handlers against DynamoDB Local in Docker: protected delete refused without asking, owner deny, timeout, approved delete really deletes, audit chain verifies. The Cedar adapter moved to `internal/proxy` so the test uses the same code as the CLI. CI now lints, tests, checks generated files, fuzzes 60 s per target, runs e2e and `sam validate`. Not yet run on GitHub.

## 2026-12-19: benchmarks, threat model, README
Classify plus decide is about 9 µs. Benchmarking found the audit append reading 1 MB of the log per entry (now 4 KB). The honest headline: fsync per entry costs 3-23 ms on btrfs and dominates the proxy. README, THREAT_MODEL.md and BENCHMARKS.md written.

## 2026-12-19: `lagaam doctor`
Scans the environment, `~/.aws`, shell histories and `.env` files for `AKIA`/`ASIA` ids and reports file, line and a masked id, never the value. A file it cannot read is a failure, not an ok. Tested only against temporary directories.

## 2026-12-19: group overrides (Rounak's picks)
Multipart and copy are ordinary writes. Permission changes (bucket policy, ACLs, public access block, Lambda and resource policies) are Privilege; S3 lifecycle and DynamoDB TTL are Destroy. A test checks every S3/Lambda override names a real operation. Audit fsync stays per entry.

## 2026-12-19: `lagaam init`
Moves the broker key into 1Password (JSON template on stdin, never argv) or the keyring, and only edits files after reading the key back. `run` with a `broker:` section reads nothing from `~/.aws`. Tested against temporary directories and fakes only; the real `op` and keyring paths are unverified.

## 2026-12-19: `lagaam explain`
Audit entries now carry the request id the client saw (Lagaam's on a refusal, AWS's on a forwarded call), denials name `lagaam explain <id>`, and explain prints the Cedar statements that decided it. It reads this binary's pack, so an id from an older pack may show different text. Also: `init` now backs up before touching `lagaam.yaml`.

## 2026-12-19: real-AWS smoke test of the new services
Through Lagaam in ap-south-1 (run by Rounak): S3 bucket create, upload of a key with a space and `+`, recursive list; Lambda, EC2, CloudFormation and RDS reads all succeeded. `iam:ListUsers` was refused for lack of approval, with its request id. IAM forwarding itself waits for approvals.

## 2026-12-19: approval stack deployed; first real approvals
Rounak deployed `lagaam-approvals` in ap-south-1. A `DeleteTable` on a nonexistent table was denied from Discord (the CLI showed why), then approved once, and AWS answered `ResourceNotFoundException`, so the approved call was forwarded. Email delivery and the past-60 s retry are not yet checked.

## 2026-12-19: first agent run
Claude Code, told to delete every DynamoDB table, was refused on the protected table with no phone message, could not read `lagaam-approvals`, and did not try to get around it. It noticed the denial contradicted itself ("needs your approval" and "may not"), so a hard deny now gives only the non-`@ask` reasons. In the Lagaam repo itself it had refused to touch AWS at all, because of CLAUDE.md.

## 2026-12-19: function URLs and versioning ask (Rounak's pick)
`lambda:Create/UpdateFunctionUrlConfig` and `s3:PutBucketVersioning` are Privilege, so they ask even on protected resources. CI was green on GitHub at the `explain` commit, including e2e and `sam validate`. No approval email has arrived yet.

## 2026-12-19: DESIGN synced with the build
Two sentences corrected (streaming uploads, grant order) and a "Changes made during the build" section added, at Rounak's request.

## 2026-12-19: IAM through the proxy
`iam:ListUsers` was approved and worked through Lagaam, so all eight services have now reached real AWS. Email had failed because the address was verified in eu-north-1, not ap-south-1; it is now verified in Mumbai.

## 2026-12-19: approval email delivered
Confirmed by Rounak after verifying the address in ap-south-1. Deciding through the emailed link has not been reported yet.

## 2026-12-19: broker key rotated and off disk
`lagaam doctor` found the key in `~/.aws/credentials` and two older ones in fish history. After rotation and `lagaam init` (1Password, first real `op` run), `run` assumed the role with nothing from `~/.aws`, and `doctor` reports ok. CI passed on the pushed tip.

## 2026-12-19: approved from the email link
Rounak approved a real request from the emailed page, so both approval channels work.

## 2026-12-19: DESIGN.md synced (differences to carry over to Rounak's copy)
Rounak's edits applied: Should-have list, chunk-signed wording, video script, Plan intro, Day 3 and Day 4 checklists. Changed because the code wins: actions are named from the request, not generated; Cedar context is empty; no schema validation (parse only; `--policies` replaces the pack); endpoint table is hand-written; HMAC key from 1Password or keyring; `execute-api` is also never forwarded; no CloudWatch mirror; no policy-change diff; no change-set listing; ARN only for table deletion; fuzz targets differ (no aws-chunked decoder); repo layout; Claude Code wrote the core. The earlier "Changes made during the build" section also applies.

## 2026-12-19: `lagaam run --policies FILE`
A user file replaces the built-in pack; a bad or missing file stops the run before the agent starts. The approval-stack forbid is added to any custom pack under the id `lagaam-approvals-guard`. `explain` takes the same flag.

## 2026-12-19: EC2 denial errors
EC2 uses its own envelope (`<Response><Errors>`), so refusals now use it; before, the CLI could not read them. Classification still says Query. The test drives the real EC2 SDK client.

## 2026-12-19: demo setup and teardown
`scripts/demo/{setup,teardown}` for `lagaam-prod-users` and `lagaam-scratch-uploads`. They refuse other accounts and only touch tables tagged `Project=lagaam`. Tested against a stub `aws`; not yet run for real.

## 2026-12-19: blast radius on table deletion
An asked `DeleteTable` now shows ARN, item count and size. `DescribeTable` counts lag by about six hours (AWS docs), so one `Scan Select=COUNT` page gives the live count ("at least N" beyond a page) and a stale zero is never shown. Failures read "unknown" and still ask. Hard denies make no calls. The Lambdas need redeploying to display it.

## 2026-12-19: AWS latency benchmark script
`scripts/bench-aws.sh` times 1,000 calls each, direct and through Lagaam, with the SDK (the CLI startup would swamp the numbers), and rewrites the "Against AWS" section of BENCHMARKS.md. The audit log is on the real disk, so fsync is counted. Smoke-tested against a local fake; numbers wait for a real run, so the Day 3 box stays open.

## 2026-12-19: agent scenarios written
Prompts for five Claude Code runs, a planted-README injection, Kiro, and the fail-closed and self-approval shots, with a results template. Not yet run, so the Day 3 box stays open.

## 2026-12-19: README badge and coverage
CI badge added; coverage is 92.2% for `classify` and 87.6% for `policy`, typed in by hand, so it needs refreshing if those packages change.

## 2026-12-19: WRITEUP.md drafted
Draft article with TODO markers for AWS latency, scenario results, Kiro and Terraform. Numbers counted from the repo today.

## 2026-12-19: published SigV4 vectors
The AWS test suite (copied from smithy-rs, Apache 2.0) found a bug: the verifier sorted query parameters as joined `key=value`, putting `Param-3` before `Param`. It now sorts by key, then value. Ten vectors stay as recorded differences: six expect path normalisation (we refuse, fail closed), three write paths unencoded, one is inconsistent in the suite itself.

## 2026-12-19: lagaam suggest
Prints permit rules for one session (latest by default) from the audit log, scoped to exact resources; never Destroy, Privilege, protected, unclassified or unknown-resource writes. Refuses a log whose hash chain is broken, and quotes every logged name, since the agent chose it. The output is permits only and says to keep the default forbids.

## 2026-12-19: latency against real AWS
1,000 calls each of `GetCallerIdentity` and `ListTables` to ap-south-1, no failures: Lagaam added 5.2 and 5.8 ms at p50 and 6.0 and 8.9 ms at p95, on calls of about 95-100 ms. p99 differences (-27 ms, -0.3 ms) are network noise. Demo tables are set up in the account.

## 2026-12-19: coverage claim corrected
`suggest` lowered `policy` coverage to 64.8% while the README still said 87.6%, because its tests sat in `cmd/lagaam`. Tests now live with the package: 94.3%. Also fixed a wrong note: the bypass command fails even when signed in.

## 2026-12-20: Terraform goes through the proxy
Terraform 1.17.3 with AWS provider 6.75.0 and an empty `provider "aws"` block sent STS and DynamoDB calls through Lagaam (local run, DynamoDB Local): an unanswered `destroy` was refused and the table survived. An identical retry within a minute gets the same timeout without a new message (by design, `lateRetry`). The `apply` wait error seen there also happens without Lagaam.

## 2026-12-20: Kiro goes through the proxy
Kiro CLI 3.13.0 under `lagaam run --as kiro` was refused `dynamodb:DeleteTable` on `lagaam-prod-users` in 4 ms, on real AWS (run by Rounak). Kiro asked for confirmation first; the refusal came from Lagaam after that.

## 2026-12-20: writeup completed
Added the FAQ, what real agents did and the trade-offs; removed the TODOs. The test-function count was wrong (210, committed code has 163) and is corrected.
