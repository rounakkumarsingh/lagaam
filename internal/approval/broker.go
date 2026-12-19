// Package approval holds an "ask" call while a human answers.
package approval

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/rounakkumarsingh/lagaam/internal/approvalapi"
	"github.com/rounakkumarsingh/lagaam/internal/policy"
)

// API is the part of the approvals service the broker uses. *approvalapi.Client implements it.
type API interface {
	Create(ctx context.Context, r approvalapi.Request) (approvalapi.Created, error)
	Get(ctx context.Context, id string) (approvalapi.State, error)
}

// Request is one call waiting for a human.
type Request struct {
	approvalapi.Request
	// Hash identifies the exact request, so a client that times out and retries joins the
	// question already on the human's phone instead of raising a new one.
	Hash string
	// Replayable is false when Hash does not cover the body (a streamed upload): an approval
	// then counts only for a caller that is still connected.
	Replayable bool
}

// Outcome kinds, also used as audit decisions.
const (
	Approved    = "approved"
	Denied      = "denied"
	TimedOut    = "timeout"
	Unavailable = "unavailable"
	Canceled    = "canceled"
)

// Result is what became of a Request. Only Approved lets the call through.
type Result struct {
	Outcome    string
	ApprovalID string
}

// Broker creates approvals, polls them and remembers window grants.
type Broker struct {
	API     API
	Grants  *policy.Grants
	Timeout time.Duration // default approvalapi.DefaultTimeout
	Poll    time.Duration // default 1s
	Logger  *slog.Logger

	mu      sync.Mutex
	pending map[string]*pending
}

type pending struct {
	done     chan struct{} // closed once res and until are set
	res      Result
	until    time.Time // how long the answer stays for a retry
	consumed bool      // an approval is good for one call
}

// lateRetry is how long an answer nobody collected waits for the client to retry.
const lateRetry = time.Minute

// Approve blocks until the request is answered, times out or ctx ends. Every outcome except
// Approved means the call must be refused.
func (b *Broker) Approve(ctx context.Context, r Request) Result {
	grant := policy.Grant{Agent: r.Agent, Action: r.Action, Region: r.Region, Resource: r.Resource}
	if id, ok := b.Grants.Find(grant, time.Now()); ok {
		return Result{Outcome: Approved, ApprovalID: id}
	}

	p := b.join(r, grant)
	select {
	case <-p.done:
	case <-ctx.Done():
		return Result{Outcome: Canceled}
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	res := p.res
	if res.Outcome != Approved {
		return res
	}
	if p.consumed {
		// A window approval is in Grants; a one-off has been spent.
		if id, ok := b.Grants.Find(grant, time.Now()); ok {
			return Result{Outcome: Approved, ApprovalID: id}
		}
		return Result{Outcome: Denied, ApprovalID: res.ApprovalID}
	}
	if ctx.Err() == nil {
		p.consumed = true
		return res
	}
	return Result{Outcome: Canceled, ApprovalID: res.ApprovalID}
}

// join returns the pending approval for r.Hash, starting one if there is none.
func (b *Broker) join(r Request, grant policy.Grant) *pending {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	for h, p := range b.pending {
		select {
		case <-p.done:
			if p.consumed || !now.Before(p.until) {
				delete(b.pending, h)
			}
		default:
		}
	}
	if p, ok := b.pending[r.Hash]; ok {
		return p
	}
	p := &pending{done: make(chan struct{})}
	if b.pending == nil {
		b.pending = map[string]*pending{}
	}
	b.pending[r.Hash] = p
	go b.wait(r, grant, p)
	return p
}

// wait runs one approval to its end, independent of any caller's connection.
func (b *Broker) wait(r Request, grant policy.Grant, p *pending) {
	timeout, poll := b.Timeout, b.Poll
	if timeout <= 0 {
		timeout = approvalapi.DefaultTimeout
	}
	if poll <= 0 {
		poll = time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	res, scope := b.ask(ctx, r.Request, poll)

	b.mu.Lock()
	defer b.mu.Unlock()
	p.res = res
	switch {
	case res.Outcome == Approved && scope == approvalapi.ScopeWindow:
		b.Grants.Add(grant, res.ApprovalID, time.Now().Add(approvalapi.GrantDuration))
		p.until = time.Now() // later calls use the grant
		if grant.Resource == "" {
			p.until = time.Now().Add(lateRetry)
		}
	case res.Outcome == Approved && !r.Replayable:
		p.until = time.Now()
	case res.Outcome == Unavailable:
		p.until = time.Now() // let the next attempt try the service again
	default:
		p.until = time.Now().Add(lateRetry)
	}
	close(p.done)
}

func (b *Broker) ask(ctx context.Context, r approvalapi.Request, poll time.Duration) (Result, string) {
	log := b.Logger
	if log == nil {
		log = slog.Default()
	}
	created, err := b.API.Create(ctx, r)
	if err != nil {
		log.Warn("could not request approval", "error", err.Error())
		return Result{Outcome: Unavailable}, ""
	}
	res := Result{ApprovalID: created.ID, Outcome: TimedOut}
	tick := time.NewTicker(poll)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return res, ""
		case <-tick.C:
		}
		st, err := b.API.Get(ctx, created.ID)
		if err != nil {
			log.Debug("could not poll approval", "error", err.Error()) // keep trying until the timeout
			continue
		}
		switch st.Status {
		case approvalapi.StatusPending:
		case approvalapi.StatusApproved:
			if st.Scope != approvalapi.ScopeOnce && st.Scope != approvalapi.ScopeWindow {
				res.Outcome = Denied // an answer this build does not understand
				return res, ""
			}
			res.Outcome = Approved
			return res, st.Scope
		case approvalapi.StatusExpired:
			return res, ""
		default:
			res.Outcome = Denied
			return res, ""
		}
	}
}
