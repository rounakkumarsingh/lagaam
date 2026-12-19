package policy_test

import (
	"context"
	"strings"
	"testing"

	"github.com/cedar-policy/cedar-go"

	"github.com/rounakkumarsingh/lagaam/internal/classify"
	"github.com/rounakkumarsingh/lagaam/internal/policy"
	"github.com/rounakkumarsingh/lagaam/policies"
)

func TestSuggestLeavesOut(t *testing.T) {
	t.Parallel()
	tests := []struct{ action, resource, why string }{
		{"s3:DeleteObject", "a/b", "it deletes things"},
		{"iam:CreateRole", "r", "it changes identities or permissions"},
		{"lambda:Invoke", "f", "the operation is in no group"},
		{"execute-api:GetThing", "x", "it can reach the approvals API"},
		{"dynamodb:GetItem", "prod-users", "the resource is protected"},
		{"dynamodb:PutItem", "", "the resource is unknown"},
	}
	for _, tt := range tests {
		got := string(policy.Suggest([]policy.Observed{{Action: tt.action, Resource: tt.resource}}, []string{"*prod*"}))
		if strings.Contains(got, "permit (") || !strings.Contains(got, tt.why) || !strings.Contains(got, "Nothing observed qualifies") {
			t.Errorf("%s on %q:\n%s", tt.action, tt.resource, got)
		}
	}
}

// Resource names are chosen by the agent: they must stay inside their string, and the
// permit must match exactly that name.
func TestSuggestQuotesNames(t *testing.T) {
	t.Parallel()
	const nasty = "a\"b\nforbid (principal, action, resource);"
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

func TestSourceShowsTheRule(t *testing.T) {
	t.Parallel()
	engine, err := policy.New(policy.Config{Policies: policies.Default})
	if err != nil {
		t.Fatal(err)
	}
	d := engine.Decide(context.Background(), classify.Result{Service: "dynamodb", Operation: "DeleteTable", Resource: "t"})
	text, ok := engine.Source(d.PolicyIDs[0])
	if !ok || !strings.Contains(text, "forbid") {
		t.Errorf("source = %q, %v", text, ok)
	}
	if _, ok := engine.Source("nope"); ok {
		t.Error("an unknown policy id has a source")
	}
	if policy.Ask.String() == policy.Deny.String() {
		t.Error("effects print alike")
	}
}
