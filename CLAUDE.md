# Lagaam

Lagaam is a local proxy that sits between AI coding agents (Claude Code, Kiro, Cursor) and AWS. The agent gets placeholder credentials; every AWS API call is verified, classified, checked against Cedar policies (allow / deny / ask), and only then re-signed with real role credentials and forwarded. `ask` holds the call until the owner approves on Discord or by email.

**The design doc is `docs/DESIGN.md` and it is authoritative.** Read it before planning any task. If something here conflicts with it, the design doc wins; point out the conflict instead of picking silently.

## Hackathon constraints (WeMakeDevs x AWS Winter Hacks, Dec 17-20, 2026)

- All project code is written during the event. Never copy code from outside this repo, except open-source libraries pulled in as dependencies.
- Judges check that commit history matches the event dates. Make small, focused commits with conventional messages (`feat(proxy): ...`, `test(sigv4): ...`). Never rebase, squash, amend or force-push.
- AI tool use is listed in the writeup. That's fine. What matters is that Rounak can explain every line of the core in an Amazon interview.

## Who writes what

| Area | Owner | Claude's role |
| --- | --- | --- |
| `internal/sigv4` (placeholder verifier, re-signing) | Rounak | Write failing tests and test vectors first, define exported types and signatures with `TODO` bodies so it compiles, review, explain |
| `internal/classify` (protocol detection, REST router, resource ids) | Rounak | Same as above |
| `internal/policy` (Cedar adapter, allow/deny/ask, grants) | Rounak | Same as above |
| Everything else: `cmd/lagaam`, `internal/proxy`, `internal/awserr`, `internal/audit`, `internal/config`, `internal/secrets`, `internal/discord`, `internal/approvalapi`, `cmd/approvals`, `tools/gen`, `template.yaml`, Makefile, CI, `scripts/demo` | Claude | Implement; Rounak reviews |

In the three core packages, **do not write function bodies** unless Rounak explicitly says "implement it". Tests, stubs, reviews and explanations are always welcome there.

## Request flow (summary)

1. Agent signs with the per-session placeholder secret and sends to `127.0.0.1:<port>` (`AWS_ENDPOINT_URL`).
2. Proxy verifies that signature (local authentication).
3. Classify: service + region from the credential scope; operation from `X-Amz-Target` (JSON), `Action=` (Query) or the generated REST router.
4. Cedar decides. `@ask` forbids and the no-match default become `ask`; any other forbid is a hard deny.
5. Allowed: strip auth headers, re-sign with role credentials (AWS SDK for Go v2 signer), forward, stream the response back.
6. Denied or timed out: AWS-shaped `AccessDenied` with a reason the agent can read.
7. Every call goes to the hash-chained audit log.

## Layout

```text
go.mod                 one module for everything
cmd/lagaam/            CLI: init, run, doctor, log, verify-log, explain
cmd/approvals/         Lambdas: approvals-api (proxy-facing) and approvals-decide (internet-facing)
internal/classify/     protocol detection, generated REST routers, resource ids
internal/policy/       Cedar adapter, allow/deny/ask, grants
internal/sigv4/        placeholder verifier, re-signing, aws-chunked
internal/proxy/        HTTP server, upstream client
internal/awserr/       AWS-shaped error responses per protocol
internal/audit/        hash-chained JSONL, CloudWatch mirror
internal/approvalapi/  request/decision types and HMAC, shared by proxy and Lambdas
internal/discord/      Ed25519 verification, message and button builders
internal/secrets/      1Password (op) first, keyring fallback
internal/config/       lagaam.yaml
tools/gen/             go generate: Smithy models -> routers + Cedar schema
policies/default.cedar
template.yaml          SAM stack
scripts/demo/          setup/teardown for demo resources (Rounak runs these)
e2e/                   end-to-end tests, build tag `e2e`
docs/                  DESIGN.md, LOG.md, THREAT_MODEL.md, BENCHMARKS.md
```

## Conventions

- Go version as in `go.mod`. Standard library first. `CGO_ENABLED=0`; the CLI is one static binary.
- Approved dependencies: `github.com/cedar-policy/cedar-go`, `github.com/aws/aws-sdk-go-v2` (and its `config`, `credentials`, `service/*` modules), `github.com/aws/aws-lambda-go`, `github.com/zalando/go-keyring`, `gopkg.in/yaml.v3`. **Ask before adding anything else.** No Discord SDK: use its REST API and `crypto/ed25519`. No CLI framework: use `flag`.
- Fail closed. Unknown or ambiguous operations are `ask`, never `allow`. When in doubt, deny.
- No panics on request paths. Wrap errors with `%w`. Every error that reaches an agent is AWS-shaped (`internal/awserr`), never a bare 500 or a Go stack trace.
- Never log secrets, `Authorization` headers, session tokens or request bodies. Use `log/slog`.
- Tests: table-driven, `t.Parallel()` where safe, clean under `-race`. Parsers get fuzz targets. End-to-end tests sit behind `//go:build e2e` and use DynamoDB Local, never real AWS.
- Generated files are named `zz_generated_*.go` and committed. `make gen` must leave no diff.

## Commands

- `make gen`: regenerate routers and Cedar schema
- `make test`: unit tests with `-race`
- `make lint`: golangci-lint
- `make fuzz`: short fuzz run per target
- `make e2e`: end-to-end tests (DynamoDB Local in Docker)
- `make bench`: benchmarks
- `make build`: the `lagaam` binary
- `make lambda`: Lambda `bootstrap` binaries for SAM

## Safety rules for Claude in this repo

- **Never touch real AWS.** No `aws` CLI, no `sam deploy`, no `make deploy`, no `make demo-*`. Rounak runs those himself. This session's AWS config points at `/dev/null` on purpose; don't work around it.
- Never read, print or ask for credentials: `~/.aws`, 1Password (`op`), `.env` files, Parameter Store values, Discord tokens.
- Don't edit `.claude/settings.json` or this file's safety rules without being asked.

## Working log

After each completed task, append a dated entry to `docs/LOG.md`: what was built, any decision made and why, anything surprising. Two or three lines. This becomes the writeup and interview material.
