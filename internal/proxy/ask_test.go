package proxy

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/rounakkumarsingh/lagaam/internal/approval"
	"github.com/rounakkumarsingh/lagaam/internal/classify"
	"github.com/rounakkumarsingh/lagaam/internal/policy"
	"github.com/rounakkumarsingh/lagaam/policies"
)

type approverFunc func(approval.Request) approval.Result

func (f approverFunc) Approve(_ context.Context, r approval.Request) approval.Result { return f(r) }

func TestAskWithApprover(t *testing.T) {
	t.Parallel()
	// upstream counts the two reads for the blast radius, plus the deletion when approved.
	tests := []struct {
		outcome, decision, message string
		status, upstream           int
	}{
		{approval.Approved, "approved", "", 200, 3},
		{approval.Denied, "owner-denied", "the owner denied it", 403, 2},
		{approval.TimedOut, "timeout", "nobody answered", 403, 2},
		{approval.Unavailable, "unavailable", "could not be reached", 403, 2},
		{"something-new", "unavailable", "was not approved", 403, 2},
	}
	for _, tt := range tests {
		t.Run(tt.outcome, func(t *testing.T) {
			t.Parallel()
			a := &memAudit{}
			var got approval.Request
			h := newHarness(t, withAudit(a), func(c *Config) {
				c.Policy = policyFunc(func(classify.Result) Decision {
					return Decision{Effect: Ask, Reason: "deleting needs your approval", PolicyIDs: []string{"p2"}}
				})
				c.Approver = approverFunc(func(r approval.Request) approval.Result {
					got = r
					return approval.Result{Outcome: tt.outcome, ApprovalID: "ap9"}
				})
			})
			sp := listTables
			sp.target, sp.body = "DynamoDB_20120810.DeleteTable", `{"TableName":"users","secretish":"value"}`
			resp, body := do(t, h.signed(t, sp))
			if resp.StatusCode != tt.status || h.up.count() != tt.upstream {
				t.Fatalf("status %d, upstream %d: %s", resp.StatusCode, h.up.count(), body)
			}
			if !strings.Contains(body, tt.message) {
				t.Errorf("body = %s", body)
			}
			if got.Action != "dynamodb:DeleteTable" || got.Resource != "users" || got.Hash == "" || !got.Replayable {
				t.Errorf("approval request = %+v", got)
			}
			if strings.Contains(mustJSON(t, got), "secretish") {
				t.Error("the request body reached the approval request")
			}
			e := a.last(t)
			if e.Decision != tt.decision || e.ApprovalID != "ap9" || e.Forwarded != (tt.upstream == 3) {
				t.Errorf("audit entry = %+v", e)
			}
		})
	}
}

// A retry signs again at a new time but must hash the same; a different call must not.
func TestRequestHash(t *testing.T) {
	t.Parallel()
	var hashes []string
	h := newHarness(t, func(c *Config) {
		c.Policy = policyFunc(func(classify.Result) Decision { return Decision{Effect: Ask} })
		c.Approver = approverFunc(func(r approval.Request) approval.Result {
			hashes = append(hashes, r.Hash)
			return approval.Result{Outcome: approval.Denied}
		})
	})
	for _, sp := range []reqSpec{
		listTables, listTables,
		{service: "dynamodb", ctype: json10, target: "DynamoDB_20120810.ListTables", body: `{"Limit":1}`},
		{service: "dynamodb", ctype: json10, target: "DynamoDB_20120810.DeleteTable", body: listTables.body},
	} {
		do(t, h.signed(t, sp))
	}
	if hashes[0] != hashes[1] || hashes[0] == hashes[2] || hashes[0] == hashes[3] {
		t.Errorf("hashes = %v", hashes)
	}
}

// The id in a denial is the one in the audit log, so `lagaam explain` can find it.
func TestDenialRequestIDIsAudited(t *testing.T) {
	t.Parallel()
	log := &memAudit{}
	engine, err := policy.New(policy.Config{Policies: policies.Default})
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, withAudit(log), func(c *Config) { c.Policy = CedarPolicy(engine) })
	resp, body := do(t, h.signed(t, reqSpec{service: "dynamodb", ctype: json10, target: "DynamoDB_20120810.DeleteTable", body: `{"TableName":"t"}`}))
	id := resp.Header.Get("X-Amzn-Requestid")
	// The entry is written after the response is sent, so give the handler a moment.
	for range 100 {
		log.mu.Lock()
		n := len(log.entries)
		log.mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if id == "" || log.last(t).RequestID != id || !strings.Contains(body, "lagaam explain "+id) {
		t.Errorf("status %d, id = %q, audited %q, body %s", resp.StatusCode, id, log.last(t).RequestID, body)
	}
}
