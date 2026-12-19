# Benchmarks

Measured on 2026-12-19: 12th Gen Intel Core i5-12500H, Go 1.27.5, Linux. Reproduce with
`make bench`. Numbers are reported as measured, including the unflattering one.

## In process

`BenchmarkClassifyAndDecide`: identify the operation and evaluate the default Cedar pack.

| Protocol | Time per call | Allocations |
| --- | --- | --- |
| JSON (DynamoDB) | 8.2-8.6 µs | 43 |
| Query (EC2) | 6.9-7.1 µs | 39 |
| REST (S3) | 8.7-8.8 µs | 40 |

`BenchmarkProxy`: everything the proxy does for one call except the network (verify the
placeholder signature, classify, decide, re-sign, relay), with a fake upstream.

| | No audit log | Audit on tmpfs | Audit on btrfs (SSD) |
| --- | --- | --- | --- |
| JSON | 60-67 µs | 83-86 µs | 3.5-3.6 ms |
| Query | 60-62 µs | 81-86 µs | 14-23 ms |
| REST | 64-65 µs | 81-88 µs | 22-23 ms |

**The audit log's `fsync` is almost the whole overhead on a real disk.** Each entry is
flushed before the next request can append, so a crash cannot lose a logged call. The spread
between runs is the filesystem, not the protocol: the same code takes under 90 µs on tmpfs.
Set `LAGAAM_BENCH_DIR` to measure your own disk.

A bug found by benchmarking: every append used to read up to 1 MB from the end of the log to
find the last line (about 900 KB allocated, 640 µs on tmpfs). It now reads 4 KB.

## Against AWS

Measured 2026-12-19 15:21 IST at commit 972b93f by scripts/bench-aws.sh, from the laptop to ap-south-1: sequential
calls with the AWS SDK for Go on warm connections.

| Call | Path | Calls | Failed | p50 | p95 | p99 |
| --- | --- | --- | --- | --- | --- | --- |
| sts:GetCallerIdentity | direct | 1000 | 0 | 94.9 ms | 148.1 ms | 290.7 ms |
| sts:GetCallerIdentity | through Lagaam | 1000 | 0 | 100.1 ms | 154.1 ms | 263.5 ms |
| dynamodb:ListTables | direct | 1000 | 0 | 96.4 ms | 131.5 ms | 213.4 ms |
| dynamodb:ListTables | through Lagaam | 1000 | 0 | 102.1 ms | 140.4 ms | 213.1 ms |

**Difference between the two paths** (through minus direct, percentile by percentile):

- sts:GetCallerIdentity: p50 +5.2 ms, p95 +6.0 ms, p99 -27.2 ms
- dynamodb:ListTables: p50 +5.8 ms, p95 +8.9 ms, p99 -0.3 ms

What to keep in mind: the Lagaam path includes verifying, classifying, the Cedar decision,
re-signing and an fsync of the audit log on a real disk. The direct calls use the admin
profile and the Lagaam calls the agent role, so AWS evaluates different policies for them.
The two runs happen one after the other, so network weather is part of the difference.
