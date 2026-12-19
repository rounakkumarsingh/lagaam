package policy

import (
	"context"
	"strings"
	"testing"

	cedar "github.com/cedar-policy/cedar-go"

	"github.com/rounakkumarsingh/lagaam/internal/classify"
	"github.com/rounakkumarsingh/lagaam/policies"
)

func req(service, op, resource string) classify.Result {
	return classify.Result{Service: service, Region: "ap-south-1", Operation: op, Resource: resource}
}

func newEngine(t *testing.T, policyText string, protected ...string) *Engine {
	t.Helper()
	e, err := New(Config{Policies: []byte(policyText), Protected: protected})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return e
}

func TestDefaultPack(t *testing.T) {
	t.Parallel()
	e := newEngine(t, string(policies.Default), "*prod*")
	tests := []struct {
		name     string
		in       classify.Result
		want     Effect
		wantText string // substring of Reason
	}{
		{"read a table", req("dynamodb", "DescribeTable", "users"), Allow, "allowed"},
		{"read with no resource", req("dynamodb", "ListTables", ""), Allow, "allowed"},
		{"read a protected table", req("dynamodb", "Scan", "prod-users"), Allow, "allowed"},
		{"sts get-caller-identity", req("sts", "GetCallerIdentity", ""), Allow, "allowed"},
		{"write an ordinary table", req("dynamodb", "PutItem", "users"), Allow, "allowed"},
		{"write a protected table", req("dynamodb", "PutItem", "prod-users"), Ask, "no policy covers"},
		{"write with unknown resource", req("dynamodb", "PutItem", ""), Ask, "no policy covers"},
		{"delete an ordinary table", req("dynamodb", "DeleteTable", "users"), Ask, "deleting needs your approval"},
		{"delete a protected table", req("dynamodb", "DeleteTable", "PROD-users"), Deny, "protected"},
		{"delete with unknown resource", req("dynamodb", "DeleteTable", ""), Deny, "protected"},
		{"batch write can delete, so ask", req("dynamodb", "BatchWriteItem", "users"), Ask, "deleting needs your approval"},
		{"batch write to protected", req("dynamodb", "BatchWriteItem", "prod-users"), Deny, "protected"},
		{"iam read is still privilege", req("iam", "ListUsers", ""), Ask, "identities or permissions"},
		{"iam delete user", req("iam", "DeleteUser", "alice"), Ask, "identities or permissions"},
		{"assume role", req("sts", "AssumeRole", "arn:aws:iam::1:role/r"), Ask, "identities or permissions"},
		{"create access key is hard deny", req("iam", "CreateAccessKey", "alice"), Deny, "access keys"},
		{"execute-api is hard deny", req("execute-api", "Invoke", ""), Deny, "approvals API"},
		{"execute-api even when unknown", req("execute-api", classify.Unknown, ""), Deny, "approvals API"},
		{"approving itself in the table", req("dynamodb", "UpdateItem", "lagaam-approvals"), Deny, "approval stack"},
		{"by table ARN", req("dynamodb", "PutItem", "arn:aws:dynamodb:ap-south-1:1:table/lagaam-approvals"), Deny, "approval stack"},
		{"replacing the decide function", req("lambda", "UpdateFunctionCode", "lagaam-approvals-decide"), Deny, "approval stack"},
		{"updating the stack", req("cloudformation", "UpdateStack", "lagaam-approvals"), Deny, "approval stack"},
		{"reading the stack is fine", req("lambda", "GetFunction", "lagaam-approvals-api"), Allow, "allowed"},
		{"unknown operation asks", req("dynamodb", classify.Unknown, ""), Ask, "no policy covers"},
		{"unknown service asks", req(classify.Unknown, classify.Unknown, ""), Ask, "no policy covers"},
		{"unclassified verb asks", req("dynamodb", "RestoreTableFromBackup", "users"), Ask, "no policy covers"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := e.Decide(context.Background(), tt.in)
			if got.Effect != tt.want {
				t.Fatalf("Effect = %v, want %v (reason %q, policies %v)", got.Effect, tt.want, got.Reason, got.PolicyIDs)
			}
			if !strings.Contains(got.Reason, tt.wantText) {
				t.Errorf("Reason = %q, want it to contain %q", got.Reason, tt.wantText)
			}
		})
	}
}

// A hard forbid beats an approvable one that matched together with it.
func TestHardDenyBeatsAsk(t *testing.T) {
	t.Parallel()
	e := newEngine(t, `
@ask forbid (principal, action in Action::"Destroy", resource);
forbid (principal, action in Action::"Destroy", resource) when { resource.protected };`, "prod*")
	got := e.Decide(context.Background(), req("dynamodb", "DeleteTable", "prod1"))
	if got.Effect != Deny || len(got.PolicyIDs) != 2 {
		t.Errorf("got %+v, want Deny from both policies", got)
	}
	got = e.Decide(context.Background(), req("dynamodb", "DeleteTable", "dev1"))
	if got.Effect != Ask {
		t.Errorf("got %+v, want Ask when only the @ask forbid matches", got)
	}
}

func TestForbidBeatsPermit(t *testing.T) {
	t.Parallel()
	e := newEngine(t, `
permit (principal, action, resource);
forbid (principal, action in Action::"Write", resource);`)
	if got := e.Decide(context.Background(), req("dynamodb", "PutItem", "t")); got.Effect != Deny {
		t.Errorf("got %+v, want Deny", got)
	}
	if got := e.Decide(context.Background(), req("dynamodb", "ListTables", "")); got.Effect != Allow {
		t.Errorf("got %+v, want Allow", got)
	}
}

func TestEmptyPolicySetAsks(t *testing.T) {
	t.Parallel()
	e := newEngine(t, ``)
	got := e.Decide(context.Background(), req("dynamodb", "ListTables", ""))
	if got.Effect != Ask {
		t.Errorf("got %+v, want Ask: nothing matched", got)
	}
}

// Cedar skips a policy that fails to evaluate. An erroring forbid must not let the permit win.
func TestEvaluationErrorFailsClosed(t *testing.T) {
	t.Parallel()
	e := newEngine(t, `
permit (principal, action, resource);
forbid (principal, action, resource) when { resource.doesNotExist == "x" };`)
	got := e.Decide(context.Background(), req("dynamodb", "ListTables", ""))
	if got.Effect != Deny || !strings.Contains(got.Reason, "fails closed") {
		t.Errorf("got %+v, want Deny with a fails-closed reason", got)
	}
}

func TestNewRejectsBadPolicies(t *testing.T) {
	t.Parallel()
	for name, text := range map[string]string{
		"syntax error":   `permit (principal, action, resource`,
		"unknown effect": `allow (principal, action, resource);`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := New(Config{Policies: []byte(text)}); err == nil {
				t.Error("New succeeded, want a parse error")
			}
		})
	}
}

func TestPrincipalIsConfigurable(t *testing.T) {
	t.Parallel()
	e, err := New(Config{Principal: "claude-code", Policies: []byte(`
permit (principal == Agent::"claude-code", action, resource);`)})
	if err != nil {
		t.Fatal(err)
	}
	if got := e.Decide(context.Background(), req("sts", "GetCallerIdentity", "")); got.Effect != Allow {
		t.Errorf("got %+v, want Allow for the configured principal", got)
	}
	other := newEngine(t, `permit (principal == Agent::"claude-code", action, resource);`)
	if got := other.Decide(context.Background(), req("sts", "GetCallerIdentity", "")); got.Effect == Allow {
		t.Errorf("got %+v, want no allow for a different principal", got)
	}
}

// The shipped pack must parse and every policy in it must carry a reason for the agent.
func TestDefaultPackShape(t *testing.T) {
	t.Parallel()
	e := newEngine(t, string(policies.Default))
	n := 0
	for _, p := range e.set.All() {
		n++
		if p.Effect() == cedar.Forbid {
			if _, ok := p.Annotations()["reason"]; !ok {
				t.Errorf("forbid policy at %v has no @reason", p.Position())
			}
		}
	}
	if n != 8 {
		t.Errorf("default pack has %d policies, want 8; update this test with the pack", n)
	}
}

func TestZeroDecisionDenies(t *testing.T) {
	t.Parallel()
	if (Decision{}).Effect != Deny {
		t.Error("the zero Decision must be Deny")
	}
}

// FuzzDecide checks that arbitrary classifier output never panics and never slips past the
// pack's hard rules.
func FuzzDecide(f *testing.F) {
	f.Add("dynamodb", "DeleteTable", "prod-users")
	f.Add("iam", "CreateAccessKey", "alice")
	f.Add("execute-api", "Invoke", "")
	f.Add("", "", "")
	f.Add("dynamodb", "Get\x00Item", "a\"b")
	e, err := New(Config{Policies: policies.Default, Protected: []string{"*prod*"}})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, service, op, resource string) {
		got := e.Decide(context.Background(), classify.Result{Service: service, Operation: op, Resource: resource})
		if got.Effect == Allow && (service == "execute-api" || service == "iam") {
			t.Fatalf("allowed %s:%s on %q: %+v", service, op, resource, got)
		}
		if got.Effect == Allow && got.Reason == "" {
			t.Fatalf("allow without a reason: %+v", got)
		}
	})
}

// A hard deny that an @ask rule also matched must not promise an approval.
func TestHardDenyReasonDoesNotOfferApproval(t *testing.T) {
	t.Parallel()
	e, err := New(Config{Policies: policies.Default, Protected: []string{"*prod*"}})
	if err != nil {
		t.Fatal(err)
	}
	d := e.Decide(context.Background(), classify.Result{Service: "dynamodb", Operation: "DeleteTable", Resource: "prod-users", Region: "ap-south-1"})
	if d.Effect != Deny || !strings.Contains(d.Reason, "protected") || strings.Contains(d.Reason, "needs your approval") {
		t.Errorf("decision = %+v", d)
	}
}
