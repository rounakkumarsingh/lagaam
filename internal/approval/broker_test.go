package approval

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/rounakkumarsingh/lagaam/internal/approvalapi"
	"github.com/rounakkumarsingh/lagaam/internal/policy"
)

type fakeAPI struct {
	mu            sync.Mutex
	status, scope string
	createErr     error
	created       int
}

func (f *fakeAPI) Create(context.Context, approvalapi.Request) (approvalapi.Created, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.created++
	return approvalapi.Created{ID: "ap1"}, f.createErr
}

func (f *fakeAPI) Get(context.Context, string) (approvalapi.State, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return approvalapi.State{ID: "ap1", Status: f.status, Scope: f.scope}, nil
}

func (f *fakeAPI) answer(status, scope string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status, f.scope = status, scope
}

func (f *fakeAPI) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.created
}

func broker(api API) *Broker {
	return &Broker{API: api, Grants: &policy.Grants{}, Timeout: 500 * time.Millisecond, Poll: time.Millisecond}
}

func req(hash string) Request {
	return Request{Hash: hash, Replayable: true, Request: approvalapi.Request{
		Agent: "a", Action: "dynamodb:DeleteTable", Region: "ap-south-1", Resource: "t"}}
}

func TestOutcomes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, status, scope string
		createErr           error
		want                string
	}{
		{"approved once", "approved", "once", nil, Approved},
		{"approved for a window", "approved", "30m", nil, Approved},
		{"approved with an unknown scope", "approved", "forever", nil, Denied},
		{"denied", "denied", "", nil, Denied},
		{"unknown status", "maybe", "", nil, Denied},
		{"expired", "expired", "", nil, TimedOut},
		{"never answered", "pending", "", nil, TimedOut},
		{"service down", "approved", "once", errors.New("down"), Unavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b := broker(&fakeAPI{status: tt.status, scope: tt.scope, createErr: tt.createErr})
			if got := b.Approve(context.Background(), req("h")); got.Outcome != tt.want {
				t.Errorf("Outcome = %q, want %q", got.Outcome, tt.want)
			}
		})
	}
}

func TestOnceApprovalIsSpentByOneCall(t *testing.T) {
	t.Parallel()
	api := &fakeAPI{status: "approved", scope: "once"}
	b := broker(api)
	for i := range 2 {
		if got := b.Approve(context.Background(), req("h")); got.Outcome != Approved {
			t.Fatalf("call %d: %q", i, got.Outcome)
		}
	}
	if api.count() != 2 {
		t.Errorf("the human was asked %d times for 2 calls, want 2", api.count())
	}
}

func TestWindowApprovalCoversTheResourceOnly(t *testing.T) {
	t.Parallel()
	api := &fakeAPI{status: "approved", scope: "30m"}
	b := broker(api)
	b.Approve(context.Background(), req("h1"))
	b.Approve(context.Background(), req("h2"))
	if api.count() != 1 {
		t.Errorf("asked %d times, want 1", api.count())
	}
	other := req("h3")
	other.Resource = "u"
	b.Approve(context.Background(), other)
	if api.count() != 2 {
		t.Errorf("a different resource did not ask: %d", api.count())
	}
}

// The CLI gives up after 60 s and retries; the retry must join the same question.
func TestRetryJoinsThePendingApproval(t *testing.T) {
	t.Parallel()
	api := &fakeAPI{status: "pending"}
	b := broker(api)
	b.Timeout = 5 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if got := b.Approve(ctx, req("h")); got.Outcome != Canceled {
		t.Fatalf("first attempt: %q", got.Outcome)
	}
	done := make(chan Result)
	go func() { done <- b.Approve(context.Background(), req("h")) }()
	time.Sleep(10 * time.Millisecond)
	api.answer("approved", "once")
	if got := <-done; got.Outcome != Approved {
		t.Errorf("retry: %q", got.Outcome)
	}
	if api.count() != 1 {
		t.Errorf("asked %d times, want 1", api.count())
	}
}

func TestStreamedApprovalIsNotKeptForARetry(t *testing.T) {
	t.Parallel()
	api := &fakeAPI{status: "pending"}
	b := broker(api)
	b.Timeout = 5 * time.Second
	r := req("h")
	r.Replayable = false
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	b.Approve(ctx, r)
	api.answer("approved", "once")
	time.Sleep(30 * time.Millisecond) // answered with nobody connected
	b.Approve(context.Background(), r)
	if api.count() != 2 {
		t.Errorf("asked %d times, want 2: the stale approval was reused", api.count())
	}
}

func TestConcurrentIdenticalCallsGetOneApproval(t *testing.T) {
	t.Parallel()
	api := &fakeAPI{status: "pending"}
	b := broker(api)
	b.Timeout = 5 * time.Second
	results := make(chan Result, 5)
	for range 5 {
		go func() { results <- b.Approve(context.Background(), req("h")) }()
	}
	time.Sleep(20 * time.Millisecond)
	api.answer("approved", "once")
	approved := 0
	for range 5 {
		if (<-results).Outcome == Approved {
			approved++
		}
	}
	if approved != 1 {
		t.Errorf("%d calls passed on one approval, want 1", approved)
	}
}
