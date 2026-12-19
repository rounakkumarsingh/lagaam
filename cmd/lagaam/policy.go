package main

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/rounakkumarsingh/lagaam/internal/classify"
	"github.com/rounakkumarsingh/lagaam/internal/policy"
	"github.com/rounakkumarsingh/lagaam/internal/proxy"
	"github.com/rounakkumarsingh/lagaam/policies"
)

// cedarPolicy adapts a policy.Engine to the proxy's Policy interface.
type cedarPolicy struct{ engine *policy.Engine }

// Decide implements proxy.Policy. Anything but an explicit allow or ask is a deny.
func (c cedarPolicy) Decide(ctx context.Context, r classify.Result) proxy.Decision {
	d := c.engine.Decide(ctx, r)
	switch d.Effect {
	case policy.Allow:
		return proxy.Decision{Effect: proxy.Allow, Reason: d.Reason, PolicyIDs: d.PolicyIDs}
	case policy.Ask:
		return proxy.Decision{Effect: proxy.Ask, Reason: d.Reason, PolicyIDs: d.PolicyIDs, Protected: d.Protected}
	default:
		return proxy.Decision{Effect: proxy.Deny, Reason: d.Reason, PolicyIDs: d.PolicyIDs}
	}
}

// principalRE limits --as to a short, boring identifier: it becomes a Cedar entity id and
// appears in logs.
var principalRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// newCedarPolicy builds the default-pack engine for one session.
func newCedarPolicy(principal string, protected []string) (cedarPolicy, error) {
	if principal != "" && !principalRE.MatchString(principal) {
		return cedarPolicy{}, fmt.Errorf("--as %q: use letters, digits, '.', '_' or '-' (at most 64 characters)", principal)
	}
	for _, p := range protected {
		if strings.TrimSpace(p) == "" {
			return cedarPolicy{}, fmt.Errorf("--protect needs a non-empty pattern")
		}
	}
	e, err := policy.New(policy.Config{Policies: policies.Default, Protected: protected, Principal: principal})
	if err != nil {
		return cedarPolicy{}, fmt.Errorf("load the default policy pack: %w", err)
	}
	return cedarPolicy{engine: e}, nil
}

// patternList is a repeatable string flag.
type patternList []string

func (p *patternList) String() string { return strings.Join(*p, ",") }

func (p *patternList) Set(v string) error {
	*p = append(*p, v)
	return nil
}
