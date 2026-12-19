// Package approvalserver is the logic of the two approval Lambdas: approvals-api, which only
// the proxy can call, and approvals-decide, which faces the internet and records decisions.
package approvalserver

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/rounakkumarsingh/lagaam/internal/approvalapi"
)

// Record is one stored approval.
type Record struct {
	ID        string
	Request   approvalapi.Request
	Status    string
	Scope     string
	DecidedBy string // "discord" or "email"
	TokenHash string // hex SHA-256 of the email link token; the token itself is never stored
	MessageID string // the Discord message, edited once a decision lands
	ExpiresAt time.Time
}

// status is the stored status, except that a pending approval past its time is expired.
func (r Record) status(now time.Time) string {
	if r.Status == approvalapi.StatusPending && !now.Before(r.ExpiresAt) {
		return approvalapi.StatusExpired
	}
	return r.Status
}

// Store errors.
var (
	ErrNotFound = errors.New("approvalserver: no such approval")
	ErrDecided  = errors.New("approvalserver: already decided or expired")
)

// Store keeps approvals. Decide must be atomic: only the first decision of a pending,
// unexpired approval succeeds.
type Store interface {
	Create(ctx context.Context, r Record) error
	Get(ctx context.Context, id string) (Record, error)
	Decide(ctx context.Context, id, status, scope, by string, now time.Time) (Record, error)
	SetMessage(ctx context.Context, id, messageID string) error
}

// MemoryStore is a Store for tests and local runs.
type MemoryStore struct {
	mu sync.Mutex
	m  map[string]Record
}

// Create implements Store.
func (s *MemoryStore) Create(_ context.Context, r Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]Record{}
	}
	if _, ok := s.m[r.ID]; ok {
		return errors.New("approvalserver: duplicate id")
	}
	s.m[r.ID] = r
	return nil
}

// Get implements Store.
func (s *MemoryStore) Get(_ context.Context, id string) (Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.m[id]
	if !ok {
		return Record{}, ErrNotFound
	}
	return r, nil
}

// Decide implements Store.
func (s *MemoryStore) Decide(_ context.Context, id, status, scope, by string, now time.Time) (Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.m[id]
	if !ok {
		return Record{}, ErrNotFound
	}
	if r.status(now) != approvalapi.StatusPending {
		return r, ErrDecided
	}
	r.Status, r.Scope, r.DecidedBy = status, scope, by
	s.m[id] = r
	return r, nil
}

// SetMessage implements Store.
func (s *MemoryStore) SetMessage(_ context.Context, id, messageID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.m[id]
	if !ok {
		return ErrNotFound
	}
	r.MessageID = messageID
	s.m[id] = r
	return nil
}
