package main

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/rounakkumarsingh/lagaam/internal/policy"
	"github.com/rounakkumarsingh/lagaam/internal/proxy"
	"github.com/rounakkumarsingh/lagaam/policies"
)

// principalRE limits --as to a short, boring identifier: it becomes a Cedar entity id and
// appears in logs.
var principalRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// maxPolicyBytes bounds a policy file.
const maxPolicyBytes = 1 << 20

// policyConfig is the engine configuration for path, or for the built-in pack when empty.
func policyConfig(path string) (policy.Config, error) {
	if path == "" {
		return policy.Config{Policies: policies.Default}, nil
	}
	f, err := os.Open(path) //nolint:gosec // the user names their own policy file
	if err != nil {
		return policy.Config{}, fmt.Errorf("--policies: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxPolicyBytes+1))
	if err != nil {
		return policy.Config{}, fmt.Errorf("--policies %s: %w", path, err)
	}
	if len(b) > maxPolicyBytes {
		return policy.Config{}, fmt.Errorf("--policies %s: larger than %d bytes", path, maxPolicyBytes)
	}
	return policy.Config{Policies: b, Guard: true}, nil
}

// newCedarPolicy builds the engine for one session.
func newCedarPolicy(principal string, protected []string, path string) (proxy.Policy, error) {
	if principal != "" && !principalRE.MatchString(principal) {
		return nil, fmt.Errorf("--as %q: use letters, digits, '.', '_' or '-' (at most 64 characters)", principal)
	}
	for _, p := range protected {
		if strings.TrimSpace(p) == "" {
			return nil, fmt.Errorf("--protect needs a non-empty pattern")
		}
	}
	cfg, err := policyConfig(path)
	if err != nil {
		return nil, err
	}
	cfg.Protected, cfg.Principal = protected, principal
	e, err := policy.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("load policies: %w", err)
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
