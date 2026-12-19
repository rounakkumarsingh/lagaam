package secrets

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/zalando/go-keyring"
)

// Service is the keyring service name of every Lagaam secret.
const Service = "lagaam"

// Store resolves secret references: "op://vault/item/field" through 1Password, or
// "keyring:NAME" from the OS keyring.
type Store struct {
	// OP runs `op read ref`. Nil runs the real CLI.
	OP func(ctx context.Context, ref string) (string, error)
}

// Get returns the secret behind ref. Errors never include secret values.
func (s Store) Get(ctx context.Context, ref string) (string, error) {
	var (
		v   string
		err error
	)
	switch {
	case strings.HasPrefix(ref, "op://"):
		read := s.OP
		if read == nil {
			read = opRead
		}
		v, err = read(ctx, ref)
	case strings.HasPrefix(ref, "keyring:"):
		v, err = keyring.Get(Service, strings.TrimPrefix(ref, "keyring:"))
	default:
		return "", fmt.Errorf("secrets: %q is not an op:// or keyring: reference", ref)
	}
	if err != nil {
		return "", fmt.Errorf("secrets: read %s: %w", ref, err)
	}
	if v = strings.TrimSpace(v); v == "" {
		return "", errors.New("secrets: " + ref + " is empty")
	}
	return v, nil
}

// opRead runs the 1Password CLI without a shell. stderr is not captured into the error: op
// prints its own messages there, and nothing of the secret's can end up in our logs.
func opRead(ctx context.Context, ref string) (string, error) {
	out, err := exec.CommandContext(ctx, "op", "read", "--no-newline", ref).Output() //nolint:gosec // no shell; ref comes from the user's config
	if err != nil {
		return "", fmt.Errorf("op read failed (is the 1Password CLI signed in?): %w", err)
	}
	return string(out), nil
}

// SetKeyring stores value in the OS keyring under name, as read back by "keyring:name".
func SetKeyring(name, value string) error {
	if err := keyring.Set(Service, name, value); err != nil {
		return fmt.Errorf("secrets: write keyring:%s: %w", name, err)
	}
	return nil
}
