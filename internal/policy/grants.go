package policy

import (
	"sync"
	"time"
)

// Grant is what a time-window approval covers: one agent doing one action on one resource.
type Grant struct {
	Agent, Action, Region, Resource string
}

// Grants holds the unexpired window approvals of one session, in memory: they die with the
// session. A grant is only consulted after Cedar says "ask", so it can never lift a deny.
type Grants struct {
	mu sync.Mutex
	m  map[Grant]grantValue
}

type grantValue struct {
	approvalID string
	expires    time.Time
}

// Add records a grant. A grant without a resource is refused: it would cover every resource.
func (g *Grants) Add(k Grant, approvalID string, expires time.Time) {
	if k.Resource == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.m == nil {
		g.m = map[Grant]grantValue{}
	}
	g.m[k] = grantValue{approvalID: approvalID, expires: expires}
}

// Find returns the approval behind an unexpired grant for exactly k.
func (g *Grants) Find(k Grant, now time.Time) (approvalID string, ok bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	v, ok := g.m[k]
	if !ok {
		return "", false
	}
	if !now.Before(v.expires) {
		delete(g.m, k)
		return "", false
	}
	return v.approvalID, true
}
