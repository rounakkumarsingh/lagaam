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

Not yet measured as a benchmark. Informal calls through Lagaam to `ap-south-1` took
60-270 ms after the first, and 630-890 ms for the first call of a session (cold TLS). The
planned measurement is 1,000 `sts:GetCallerIdentity` and `dynamodb:ListTables` calls direct
and through Lagaam, reported as p50 and p99.
