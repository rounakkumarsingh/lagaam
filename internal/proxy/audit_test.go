package proxy

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rounakkumarsingh/lagaam/internal/audit"
	"github.com/rounakkumarsingh/lagaam/internal/classify"
)

type memAudit struct {
	mu      sync.Mutex
	entries []audit.Entry
	err     error // returned by every Append when set
	calls   int
}

func (m *memAudit) Append(e audit.Entry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	if m.err != nil {
		return m.err
	}
	m.entries = append(m.entries, e)
	return nil
}

func (m *memAudit) all() []audit.Entry {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]audit.Entry(nil), m.entries...)
}

// last waits for the entry: it is appended after the response has been written.
func (m *memAudit) last(t *testing.T) audit.Entry {
	t.Helper()
	for range 500 {
		if e := m.all(); len(e) > 0 {
			return e[len(e)-1]
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("no audit entry")
	return audit.Entry{}
}

func withAudit(a Auditor) func(*Config) {
	return func(c *Config) { c.Audit, c.Session, c.Agent = a, "sess-1", "claude-code" }
}

func TestAuditEntries(t *testing.T) {
	t.Parallel()
	deleteTable := listTables
	deleteTable.target = "DynamoDB_20120810.DeleteTable"
	deleteTable.body = `{"TableName":"prod-users","Item":{"secret-payload":"hunter2"}}`

	tests := []struct {
		name      string
		mutate    func(*Config)
		build     func(*testing.T, *harness) *http.Request
		wantEntry audit.Entry // only the fields set here are compared
		wantIDs   []string
	}{
		{name: "allowed and forwarded",
			build: func(t *testing.T, h *harness) *http.Request { return h.signed(t, listTables) },
			wantEntry: audit.Entry{Session: "sess-1", Agent: "claude-code", Action: "dynamodb:ListTables", Region: "ap-south-1",
				Decision: "allow", Forwarded: true, Status: 200}},
		{name: "denied by policy",
			mutate: func(c *Config) {
				c.Policy = policyFunc(func(classify.Result) Decision {
					return Decision{Effect: Deny, Reason: "protected.", PolicyIDs: []string{"policy3"}}
				})
			},
			build:     func(t *testing.T, h *harness) *http.Request { return h.signed(t, deleteTable) },
			wantEntry: audit.Entry{Action: "dynamodb:DeleteTable", Resource: "prod-users", Decision: "deny", Forwarded: false, Status: 403},
			wantIDs:   []string{"policy3"}},
		{name: "ask is recorded as ask",
			mutate: func(c *Config) {
				c.Policy = policyFunc(func(classify.Result) Decision { return Decision{Effect: Ask, PolicyIDs: []string{"policy2"}} })
			},
			build:     func(t *testing.T, h *harness) *http.Request { return h.signed(t, deleteTable) },
			wantEntry: audit.Entry{Action: "dynamodb:DeleteTable", Decision: "ask", Forwarded: false, Status: 403},
			wantIDs:   []string{"policy2"}},
		{name: "bad signature",
			build: func(t *testing.T, h *harness) *http.Request {
				sp := listTables
				sp.secret = "not-the-placeholder-secret-at-all-0123456789"
				return h.signed(t, sp)
			},
			wantEntry: audit.Entry{Action: "unknown:unknown", Decision: "unauthenticated", Forwarded: false, Status: 403}},
		{name: "service not supported",
			build: func(t *testing.T, h *harness) *http.Request {
				return h.signed(t, reqSpec{method: "GET", path: "/", service: "sqs"})
			},
			wantEntry: audit.Entry{Decision: "deny", Forwarded: false, Status: 403}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a := &memAudit{}
			muts := []func(*Config){withAudit(a)}
			if tt.mutate != nil {
				muts = append(muts, tt.mutate)
			}
			h := newHarness(t, muts...)
			do(t, tt.build(t, h))
			got := a.all()
			if len(got) != 1 {
				t.Fatalf("%d audit entries, want exactly 1", len(got))
			}
			e, w := got[0], tt.wantEntry
			if e.Time.IsZero() {
				t.Error("entry has no time")
			}
			if w.Session != "" && e.Session != w.Session || w.Agent != "" && e.Agent != w.Agent ||
				w.Action != "" && e.Action != w.Action || w.Region != "" && e.Region != w.Region ||
				w.Resource != "" && e.Resource != w.Resource ||
				e.Decision != w.Decision || e.Forwarded != w.Forwarded || e.Status != w.Status {
				t.Errorf("entry = %+v, want it to match %+v", e, w)
			}
			if tt.wantIDs != nil && strings.Join(e.PolicyIDs, ",") != strings.Join(tt.wantIDs, ",") {
				t.Errorf("PolicyIDs = %v, want %v", e.PolicyIDs, tt.wantIDs)
			}
			// No bodies, secrets or tokens in an entry.
			b, _ := json.Marshal(e)
			for _, leak := range []string{"hunter2", "secret-payload", placeholderSecret, roleSecret, roleToken} {
				if strings.Contains(string(b), leak) {
					t.Errorf("audit entry leaks %q: %s", leak, b)
				}
			}
		})
	}
}

// A failed write fails closed: the call just served stands, every later call is refused
// with an AWS-shaped error, and nothing more reaches AWS.
func TestAuditWriteFailureFailsClosed(t *testing.T) {
	t.Parallel()
	a := &memAudit{err: errors.New("disk full")}
	h := newHarness(t, withAudit(a))

	if resp, body := do(t, h.signed(t, listTables)); resp.StatusCode != 200 {
		t.Fatalf("first call = %d %s, want it served (its entry could not be written)", resp.StatusCode, body)
	}
	resp, body := do(t, h.signed(t, listTables))
	if resp.StatusCode != 503 {
		t.Fatalf("second call = %d %s, want 503", resp.StatusCode, body)
	}
	code, msg := jsonCode(t, body)
	if code != "ServiceUnavailableException" || !strings.Contains(msg, "audit log") {
		t.Errorf("second call error = %q %q, want an AWS-shaped ServiceUnavailable about the audit log", code, msg)
	}
	if strings.Contains(body, "disk full") {
		t.Errorf("internal error text leaked: %s", body)
	}
	if h.up.count() != 1 {
		t.Errorf("upstream saw %d calls, want only the first", h.up.count())
	}
	if a.calls != 1 {
		t.Errorf("Append called %d times, want 1 (no attempts once refusing)", a.calls)
	}
}

// With the real file log, every request lands in one verifiable chain.
func TestAuditChainOnDisk(t *testing.T) {
	t.Parallel()
	l, err := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, withAudit(l), func(c *Config) {
		c.Policy = policyFunc(func(r classify.Result) Decision {
			if r.Operation == "DeleteTable" {
				return Decision{Effect: Deny, Reason: "no."}
			}
			return Decision{Effect: Allow}
		})
	})
	del := listTables
	del.target = "DynamoDB_20120810.DeleteTable"
	for _, sp := range []reqSpec{listTables, del, listTables, del, listTables} {
		do(t, h.signed(t, sp))
	}
	f, err := os.Open(l.Path())
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rep, err := audit.Verify(f)
	if err != nil || rep.Entries != 5 {
		t.Fatalf("Verify = %+v, %v, want 5 chained entries", rep, err)
	}
}

func TestNoAuditorMeansNoAudit(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	if resp, _ := do(t, h.signed(t, listTables)); resp.StatusCode != 200 {
		t.Errorf("status = %d, want 200 without an auditor", resp.StatusCode)
	}
}
