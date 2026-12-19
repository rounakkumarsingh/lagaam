package proxy

import (
	"net/http"
	"strings"
	"testing"

	"github.com/rounakkumarsingh/lagaam/internal/approval"
	"github.com/rounakkumarsingh/lagaam/internal/policy"
	"github.com/rounakkumarsingh/lagaam/policies"
)

func TestBlastRadius(t *testing.T) {
	t.Parallel()
	describe := `{"Table":{"TableArn":"arn:aws:dynamodb:ap-south-1:1:table/scratch","ItemCount":0,"TableSizeBytes":0}}`
	tests := []struct {
		name, table, describe, scan string
		status                      int
		items, arn, size            string
		reads                       int
	}{
		{name: "live count", table: "scratch", status: 200, describe: describe, scan: `{"Count":5}`,
			items: "5", arn: "arn:aws:dynamodb:ap-south-1:1:table/scratch", size: "unknown", reads: 2},
		{name: "more than a page", table: "big", status: 200, describe: `{"Table":{"ItemCount":90,"TableSizeBytes":2048}}`,
			scan: `{"Count":1000,"LastEvaluatedKey":{"id":{"S":"x"}}}`, items: "at least 1000", size: "2048 bytes (updated about every 6 hours)", reads: 2},
		{name: "describe fails", table: "scratch", status: 400, describe: `{}`, scan: `{}`, items: "unknown", size: "unknown", reads: 1},
		{name: "scan unreadable, stale zero is not shown", table: "scratch", status: 200, describe: describe, scan: `not json`,
			items: "unknown", arn: "arn:aws:dynamodb:ap-south-1:1:table/scratch", size: "unknown", reads: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			engine, err := policy.New(policy.Config{Policies: policies.Default})
			if err != nil {
				t.Fatal(err)
			}
			var asked approval.Request
			h := newHarness(t, func(c *Config) {
				c.Policy = CedarPolicy(engine)
				c.Approver = approverFunc(func(r approval.Request) approval.Result {
					asked = r
					return approval.Result{Outcome: approval.Denied}
				})
			})
			h.up.handler = func(r *http.Request) (*http.Response, error) {
				if !strings.Contains(r.Header.Get("Authorization"), roleKey) {
					t.Error("the read was not signed with the role credentials")
				}
				switch r.Header.Get("X-Amz-Target") {
				case "DynamoDB_20120810.DescribeTable":
					return reply(tt.status, tt.describe), nil
				case "DynamoDB_20120810.Scan":
					b := h.up.last(t).body
					if !strings.Contains(string(b), `"Select":"COUNT"`) {
						t.Errorf("scan body = %s", b)
					}
					return reply(200, tt.scan), nil
				}
				t.Errorf("unexpected call %s", r.Header.Get("X-Amz-Target"))
				return reply(500, ""), nil
			}
			do(t, h.signed(t, reqSpec{service: "dynamodb", ctype: json10, target: "DynamoDB_20120810.DeleteTable", body: `{"TableName":"` + tt.table + `"}`}))
			if asked.ItemCount != tt.items || asked.ARN != tt.arn || asked.SizeBytes != tt.size || h.up.count() != tt.reads {
				t.Errorf("items %q, arn %q, size %q, %d reads", asked.ItemCount, asked.ARN, asked.SizeBytes, h.up.count())
			}
		})
	}
}

// Nothing is read for other calls, nor for a call that is refused outright.
func TestBlastRadiusOnlyForAskedDeletions(t *testing.T) {
	t.Parallel()
	engine, err := policy.New(policy.Config{Policies: policies.Default, Protected: []string{"*prod*"}})
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, func(c *Config) {
		c.Policy = CedarPolicy(engine)
		c.Approver = approverFunc(func(r approval.Request) approval.Result {
			if r.ItemCount != "" || r.ARN != "" {
				t.Errorf("blast radius on %s", r.Action)
			}
			return approval.Result{Outcome: approval.Denied}
		})
	})
	for _, c := range [][2]string{{"DeleteItem", `{"TableName":"t"}`}, {"DeleteTable", `{"TableName":"prod-users"}`}} {
		do(t, h.signed(t, reqSpec{service: "dynamodb", ctype: json10, target: "DynamoDB_20120810." + c[0], body: c[1]}))
	}
	if h.up.count() != 0 {
		t.Errorf("%d calls reached AWS", h.up.count())
	}
}
