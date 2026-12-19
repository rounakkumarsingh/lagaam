package policy

import (
	"testing"
	"time"
)

func TestGrants(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	k := Grant{Agent: "a", Action: "dynamodb:DeleteItem", Region: "ap-south-1", Resource: "t"}
	var g Grants
	if _, ok := g.Find(k, now); ok {
		t.Fatal("empty store found a grant")
	}
	g.Add(k, "id1", now.Add(time.Minute))
	if id, ok := g.Find(k, now); !ok || id != "id1" {
		t.Errorf("Find = %q, %v", id, ok)
	}
	for name, other := range map[string]Grant{
		"agent":    {"b", k.Action, k.Region, k.Resource},
		"action":   {k.Agent, "dynamodb:DeleteTable", k.Region, k.Resource},
		"region":   {k.Agent, k.Action, "us-east-1", k.Resource},
		"resource": {k.Agent, k.Action, k.Region, "u"},
	} {
		if _, ok := g.Find(other, now); ok {
			t.Errorf("grant matched a different %s", name)
		}
	}
	if _, ok := g.Find(k, now.Add(time.Minute)); ok {
		t.Error("expired grant still matches")
	}
	unknown := Grant{Agent: "a", Action: "ec2:TerminateInstances", Region: "ap-south-1"}
	g.Add(unknown, "id2", now.Add(time.Minute))
	if _, ok := g.Find(unknown, now); ok {
		t.Error("a grant without a resource was stored")
	}
}
