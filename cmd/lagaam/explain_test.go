package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/rounakkumarsingh/lagaam/internal/audit"
)

func TestExplain(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	log, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []audit.Entry{
		{Action: "dynamodb:ListTables", Decision: "allow", RequestID: "other"},
		{Action: "dynamodb:DeleteTable", Resource: "prod-users\x1b[31m", Decision: "deny", PolicyIDs: []string{"policy3", "policy99"}, RequestID: "abc-123"},
	} {
		if err := log.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr strings.Builder
	if got := explainCommand([]string{"--file", path, "abc-123"}, &stdout, &stderr); got != 0 {
		t.Fatalf("exit = %d: %s", got, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{"dynamodb:DeleteTable", "refused by policy", "the resource is protected", "forbid", "(not in this pack)"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") || strings.Contains(out, "ListTables") {
		t.Errorf("output = %q", out)
	}
	stdout.Reset()
	if got := explainCommand([]string{"--file", path, "missing"}, &stdout, &stderr); got != 1 {
		t.Errorf("unknown id: exit = %d", got)
	}
}
