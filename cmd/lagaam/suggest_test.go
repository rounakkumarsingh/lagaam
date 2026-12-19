package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cedar-policy/cedar-go"

	"github.com/rounakkumarsingh/lagaam/internal/audit"
	"github.com/rounakkumarsingh/lagaam/internal/classify"
	"github.com/rounakkumarsingh/lagaam/internal/policy"
)

const nasty = "a\"b\nforbid (principal, action, resource);"

func recordedLog(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	lg, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ session, action, resource, decision string }{
		{"old", "s3:PutObject", "earlier/key", "allow"},
		{"s1", "dynamodb:ListTables", "", "allow"},
		{"s1", "dynamodb:PutItem", "scratch", "allow"},
		{"s1", "dynamodb:PutItem", "cache", "approved"},
		{"s1", "dynamodb:PutItem", "scratch", "allow"},
		{"s1", "dynamodb:PutItem", "prod-users", "approved"},
		{"s1", "dynamodb:PutItem", "", "approved"},
		{"s1", "dynamodb:GetItem", "prod-users", "allow"},
		{"s1", "dynamodb:DeleteTable", "scratch", "approved"},
		{"s1", "iam:CreateRole", "r", "approved"},
		{"s1", "lambda:Invoke", "", "approved"},
		{"s1", "s3:PutObject", "never/sent", "owner-denied"},
	} {
		sent := c.decision == "allow" || c.decision == "approved"
		if err := lg.Append(audit.Entry{Session: c.session, Action: c.action, Resource: c.resource, Decision: c.decision, Forwarded: sent}); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func suggest(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := suggestCommand(args, "", &out, &errOut)
	return out.String(), errOut.String(), code
}

func TestSuggest(t *testing.T) {
	t.Parallel()
	out, errOut, code := suggest(t, "--file", recordedLog(t), "--protect", "*prod*")
	if code != 0 {
		t.Fatal(errOut)
	}
	want := `
permit (principal, action == Action::"dynamodb:ListTables", resource)
when { resource.name == "" };

permit (principal, action == Action::"dynamodb:PutItem", resource)
when { ["cache", "scratch"].contains(resource.name) };

// Left as ask/deny on purpose:
//   "dynamodb:DeleteTable" on "scratch": it deletes things
//   "dynamodb:GetItem" on "prod-users": the resource is protected
//   "dynamodb:PutItem" on "": the resource is unknown
//   "dynamodb:PutItem" on "prod-users": the resource is protected
//   "iam:CreateRole" on "r": it changes identities or permissions
//   "lambda:Invoke" on "": the operation is in no group
`
	if _, rules, _ := strings.Cut(out, "applied: \"*prod*\"\n"); rules != want {
		t.Errorf("got:\n%s\nwant:\n%s", rules, want)
	}
	if !strings.Contains(out, `session "s1"`) || !strings.Contains(out, "MUST REVIEW") || strings.Contains(out, "earlier/key") {
		t.Errorf("header or session selection:\n%s", out)
	}
	if _, err := cedar.NewPolicySetFromBytes("suggested.cedar", []byte(out)); err != nil {
		t.Fatalf("output does not parse: %v", err)
	}
	old, _, code := suggest(t, "--file", recordedLog(t), "--session", "old")
	if code != 0 || !strings.Contains(old, `resource.name == "earlier/key"`) {
		t.Errorf("--session old:\n%s", old)
	}
}

// Resource names are chosen by the agent: they must stay inside their string, and the
// permit must match exactly that name.
func TestSuggestQuotesNames(t *testing.T) {
	t.Parallel()
	out := policy.Suggest([]policy.Observed{{Action: "s3:PutObject", Resource: nasty}, {Action: "s3:DeleteObject", Resource: nasty}}, nil)
	set, err := cedar.NewPolicySetFromBytes("suggested.cedar", out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	n := 0
	for range set.All() {
		n++
	}
	if n != 1 {
		t.Fatalf("%d policies:\n%s", n, out)
	}
	engine, err := policy.New(policy.Config{Policies: out})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]policy.Effect{nasty: policy.Allow, "a": policy.Ask} {
		d := engine.Decide(context.Background(), classify.Result{Service: "s3", Operation: "PutObject", Resource: name})
		if d.Effect != want {
			t.Errorf("%q: %v, want %v", name, d.Effect, want)
		}
	}
}

func TestSuggestRefusesAnEditedLog(t *testing.T) {
	t.Parallel()
	path := recordedLog(t)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, bytes.Replace(b, []byte("scratch"), []byte("*"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := suggest(t, "--file", path)
	if code != 1 || out != "" || !strings.Contains(errOut, "does not verify") {
		t.Errorf("code %d, out %q, err %q", code, out, errOut)
	}
}
