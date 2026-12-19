package main

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/rounakkumarsingh/lagaam/internal/policy"
	"github.com/rounakkumarsingh/lagaam/internal/proxy"
	"github.com/rounakkumarsingh/lagaam/policies"
)

// principalRE limits --as to a short, boring identifier: it becomes a Cedar entity id and
// appears in logs.
var principalRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// newCedarPolicy builds the default-pack engine for one session.
func newCedarPolicy(principal string, protected []string) (proxy.Policy, error) {
	if principal != "" && !principalRE.MatchString(principal) {
		return nil, fmt.Errorf("--as %q: use letters, digits, '.', '_' or '-' (at most 64 characters)", principal)
	}
	for _, p := range protected {
		if strings.TrimSpace(p) == "" {
			return nil, fmt.Errorf("--protect needs a non-empty pattern")
		}
	}
	e, err := policy.New(policy.Config{Policies: policies.Default, Protected: protected, Principal: principal})
	if err != nil {
		return nil, fmt.Errorf("load the default policy pack: %w", err)
	}
	return proxy.CedarPolicy(e), nil
}

// patternList is a repeatable string flag.
type patternList []string

func (p *patternList) String() string { return strings.Join(*p, ",") }

func (p *patternList) Set(v string) error {
	*p = append(*p, v)
	return nil
}
