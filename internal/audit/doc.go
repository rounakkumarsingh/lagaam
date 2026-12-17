// Package audit writes and verifies the hash-chained audit log.
//
// The log is one append-only JSONL file. Every entry carries "prev", the hex SHA-256 of the
// previous line exactly as written (the first entry carries 64 zeros), so editing, deleting,
// inserting or reordering any entry breaks the chain from that point on. Dropping entries from
// the very end of the file is NOT detectable by the chain alone: that needs an anchor kept
// somewhere the agent cannot write, which is what the CloudWatch mirror is for.
//
// Entries never contain request bodies, headers or credentials.
package audit
