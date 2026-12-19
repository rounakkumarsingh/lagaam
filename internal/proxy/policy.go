package proxy

import (
	"context"

	"github.com/rounakkumarsingh/lagaam/internal/classify"
)

// Effect is the outcome of a policy decision.
type Effect int

// Policy effects. Ask means "hold until a human approves"; without an Approver it is a
// denial that says so.
const (
	Deny Effect = iota // zero value: a forgotten field fails closed
	Allow
	Ask
)

// Decision is a policy answer with a reason the agent can read.
type Decision struct {
	Effect    Effect
	Reason    string
	PolicyIDs []string // the policies that decided, for the audit log
	Protected bool     // the resource matched a protected pattern
}

// Policy decides whether a classified request may go upstream.
type Policy interface {
	Decide(ctx context.Context, c classify.Result) Decision
}

// AllowAll is the Day 1 placeholder: every request that verified and resolved is allowed.
// It is replaced by the Cedar adapter in internal/policy.
type AllowAll struct{}

// Decide implements Policy.
func (AllowAll) Decide(context.Context, classify.Result) Decision {
	return Decision{Effect: Allow, Reason: "allow-all placeholder policy"}
}
