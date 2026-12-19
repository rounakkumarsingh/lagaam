// Package policy adapts Cedar policies to allow, deny and ask decisions and manages approval grants.
package policy

import (
	"context"
	"fmt"
	"slices"
	"strings"

	cedar "github.com/cedar-policy/cedar-go"
	"github.com/cedar-policy/cedar-go/types"

	"github.com/rounakkumarsingh/lagaam/internal/classify"
)

// Effect is the outcome of a decision.
type Effect int

// Effects. Deny is the zero value so a forgotten field fails closed.
const (
	Deny Effect = iota
	Allow
	Ask
)

func (e Effect) String() string {
	switch e {
	case Allow:
		return "allow"
	case Ask:
		return "ask"
	default:
		return "deny"
	}
}

// Decision is the engine's answer, with a reason the agent can read and the ids of the
// policies that produced it (for the audit log and `lagaam explain`).
type Decision struct {
	Effect    Effect
	Reason    string
	PolicyIDs []string
	Protected bool // the resource matched a protected pattern, or could not be determined
}

// DefaultPrincipal is the principal id used when Config.Principal is empty.
const DefaultPrincipal = "default"

// Config configures an Engine.
type Config struct {
	Policies  []byte   // Cedar policy text
	Protected []string // resource-name patterns (* wildcard) that make a resource protected
	Principal string   // Agent entity id; DefaultPrincipal if empty
	Guard     bool     // add the approval-stack rule, for a pack the user wrote
}

// guardID names the rule added to a user's pack. A forbid beats every permit, so no pack can
// let the agent rewrite the thing that approves it.
const (
	guardID   = cedar.PolicyID("lagaam-approvals-guard")
	guardRule = `@reason("agents may not change Lagaam's own approval stack")
forbid (principal, action, resource)
when { resource.name like "*lagaam-approvals*" }
unless { action in Action::"Read" };`
)

// Engine evaluates classified requests against a Cedar policy set. It is safe for
// concurrent use: the policy set is never modified after New.
type Engine struct {
	set       *cedar.PolicySet
	protected []string
	principal types.EntityUID
}

// New parses the policies. Any syntax error is returned, so a bad pack fails at startup.
func New(cfg Config) (*Engine, error) {
	set, err := cedar.NewPolicySetFromBytes("policies.cedar", cfg.Policies)
	if err != nil {
		return nil, fmt.Errorf("parse Cedar policies: %w", err)
	}
	if cfg.Guard {
		var guard cedar.Policy
		if err := guard.UnmarshalCedar([]byte(guardRule)); err != nil {
			return nil, fmt.Errorf("parse the built-in guard rule: %w", err)
		}
		if !set.Add(guardID, &guard) {
			return nil, fmt.Errorf("a policy is already named %q", guardID)
		}
	}
	id := cfg.Principal
	if id == "" {
		id = DefaultPrincipal
	}
	return &Engine{
		set:       set,
		protected: slices.Clone(cfg.Protected),
		principal: cedar.NewEntityUID("Agent", cedar.String(id)),
	}, nil
}

// Decide maps Cedar's answer to allow, deny or ask (DESIGN, core design 2):
//
//  1. a permit matched and no forbid did: allow;
//  2. denied, and every forbid that decided it carries @ask: ask;
//  3. denied by at least one forbid without @ask: deny (hard rules beat approvable ones);
//  4. denied because nothing matched: ask.
//
// Any evaluation error in any policy denies, even if the rest allowed: Cedar skips a policy
// that errors, so an erroring forbid would otherwise silently stop forbidding.
func (e *Engine) Decide(ctx context.Context, c classify.Result) Decision {
	d := e.decide(ctx, c)
	// Only a named resource is reported as protected: "unknown" is already shown as such.
	d.Protected = c.Resource != "" && e.isProtected(c.Resource)
	return d
}

func (e *Engine) decide(_ context.Context, c classify.Result) Decision {
	action := actionUID(c)
	resource := cedar.NewEntityUID("Resource", cedar.String(resourceID(c)))
	entities := e.entities(c, action, resource)

	decision, diag := cedar.Authorize(e.set, entities, cedar.Request{
		Principal: e.principal,
		Action:    action,
		Resource:  resource,
		Context:   cedar.NewRecord(nil),
	})

	ids := make([]string, 0, len(diag.Reasons))
	for _, r := range diag.Reasons {
		ids = append(ids, string(r.PolicyID))
	}
	name := c.Service + ":" + c.Operation

	if len(diag.Errors) > 0 {
		bad := make([]string, 0, len(diag.Errors))
		for _, er := range diag.Errors {
			bad = append(bad, string(er.PolicyID))
		}
		return Decision{Effect: Deny, PolicyIDs: bad,
			Reason: fmt.Sprintf("a policy failed to evaluate for %s (%s), so Lagaam fails closed.", name, strings.Join(bad, ", "))}
	}
	if decision == cedar.Allow {
		return Decision{Effect: Allow, PolicyIDs: ids, Reason: "allowed by policy " + strings.Join(ids, ", ")}
	}
	if len(ids) == 0 {
		return Decision{Effect: Ask, Reason: "no policy covers " + name + ", so it needs approval."}
	}

	// An ask needs every deciding forbid to be @ask. A final deny explains itself with the
	// other forbids only: "needs your approval" next to "may not" would contradict itself.
	var asking, refusing []string
	allAsk := true
	for _, r := range diag.Reasons {
		p := e.set.Get(r.PolicyID)
		if p == nil {
			allAsk = false
			continue
		}
		ann := p.Annotations()
		reasons := &asking
		if _, ok := ann["ask"]; !ok {
			allAsk = false
			reasons = &refusing
		}
		if why, ok := ann["reason"]; ok && !slices.Contains(*reasons, string(why)) {
			*reasons = append(*reasons, string(why))
		}
	}
	if allAsk {
		why := strings.Join(asking, "; ")
		return Decision{Effect: Ask, PolicyIDs: ids, Reason: orDefault(why, "policy "+strings.Join(ids, ", ")+" requires approval") + "."}
	}
	why := strings.Join(refusing, "; ")
	return Decision{Effect: Deny, PolicyIDs: ids, Reason: orDefault(why, "policy "+strings.Join(ids, ", ")+" forbids it") + "."}
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// actionUID is Action::"service:Operation". The classifier only produces operation names
// made of letters and digits, so the id cannot be forged by a request.
func actionUID(c classify.Result) types.EntityUID {
	return cedar.NewEntityUID("Action", cedar.String(c.Service+":"+c.Operation))
}

// resourceID is the entity id of the resource: its name, or "service:*" when unknown.
func resourceID(c classify.Result) string {
	if c.Resource == "" {
		return c.Service + ":*"
	}
	return c.Service + ":" + c.Resource
}

// entities builds the entity set for one request: the agent, the action with its group as
// parent, and the resource with its service, name and protected attributes.
func (e *Engine) entities(c classify.Result, action, resource types.EntityUID) cedar.EntityMap {
	m := cedar.EntityMap{
		e.principal: {UID: e.principal, Attributes: cedar.NewRecord(nil)},
	}
	act := cedar.Entity{UID: action, Attributes: cedar.NewRecord(nil)}
	if g := Group(c.Service, c.Operation); g != "" {
		gid := cedar.NewEntityUID("Action", cedar.String(g))
		act.Parents = cedar.NewEntityUIDSet(gid)
		m[gid] = cedar.Entity{UID: gid, Attributes: cedar.NewRecord(nil)}
	}
	m[action] = act
	m[resource] = cedar.Entity{UID: resource, Attributes: cedar.NewRecord(cedar.RecordMap{
		"service":   cedar.String(c.Service),
		"name":      cedar.String(c.Resource),
		"protected": cedar.Boolean(e.isProtected(c.Resource)),
	})}
	return m
}

// isProtected fails closed: an unknown (empty) name is protected, so writes to it ask.
func (e *Engine) isProtected(name string) bool {
	return name == "" || matchesAny(e.protected, name)
}

func matchesAny(patterns []string, name string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool { return globMatch(p, name) })
}

// Source returns the Cedar text of a policy, for explaining a past decision.
func (e *Engine) Source(id string) (string, bool) {
	p := e.set.Get(cedar.PolicyID(id))
	if p == nil {
		return "", false
	}
	return string(p.MarshalCedar()), true
}
