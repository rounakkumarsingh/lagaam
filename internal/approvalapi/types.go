// Package approvalapi holds the request and decision types and the HMAC scheme shared by
// the proxy and the approval Lambdas.
package approvalapi

import "time"

// Statuses of an approval.
const (
	StatusPending  = "pending"
	StatusApproved = "approved"
	StatusDenied   = "denied"
	StatusExpired  = "expired"
)

// Scopes of an approval: the exact request once, or the same action on the same resource
// for GrantDuration.
const (
	ScopeOnce   = "once"
	ScopeWindow = "30m"
)

// GrantDuration is how long a ScopeWindow approval lasts.
const GrantDuration = 30 * time.Minute

// DefaultTimeout is how long a human has to answer before the call is denied.
const DefaultTimeout = 120 * time.Second

// Request describes a call that needs a human. It is classified metadata only: never a
// body, header value, query string or credential.
type Request struct {
	Action    string   `json:"action"` // "service:Operation"
	Region    string   `json:"region"`
	Resource  string   `json:"resource,omitempty"` // "" when unknown
	Detail    string   `json:"detail,omitempty"`   // method and path, for REST calls
	Agent     string   `json:"agent"`
	Session   string   `json:"session"`
	Reason    string   `json:"reason,omitempty"`
	PolicyIDs []string `json:"policy_ids,omitempty"`
	Protected bool     `json:"protected,omitempty"`

	// Blast radius, filled for a DynamoDB table deletion only. "unknown" when Lagaam could
	// not find out.
	ARN       string `json:"arn,omitempty"`
	ItemCount string `json:"item_count,omitempty"`
	SizeBytes string `json:"size_bytes,omitempty"`
}

// Created answers a new approval.
type Created struct {
	ID        string    `json:"id"`
	ExpiresAt time.Time `json:"expires_at"`
}

// State is the current answer to an approval.
type State struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Scope  string `json:"scope,omitempty"`
}
