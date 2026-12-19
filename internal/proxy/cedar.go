package proxy

import (
	"context"

	"github.com/rounakkumarsingh/lagaam/internal/classify"
	"github.com/rounakkumarsingh/lagaam/internal/policy"
)

// CedarPolicy adapts a Cedar engine to the proxy. Anything but an explicit allow or ask is
// a deny.
func CedarPolicy(e *policy.Engine) Policy { return cedarPolicy{e} }

type cedarPolicy struct{ engine *policy.Engine }

// Decide implements Policy.
func (c cedarPolicy) Decide(ctx context.Context, r classify.Result) Decision {
	d := c.engine.Decide(ctx, r)
	out := Decision{Effect: Deny, Reason: d.Reason, PolicyIDs: d.PolicyIDs, Protected: d.Protected}
	switch d.Effect {
	case policy.Allow:
		out.Effect = Allow
	case policy.Ask:
		out.Effect = Ask
	}
	return out
}
