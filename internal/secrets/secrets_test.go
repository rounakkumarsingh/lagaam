package secrets

import (
	"context"
	"errors"
	"testing"

	"github.com/zalando/go-keyring"
)

func TestGet(t *testing.T) {
	keyring.MockInit() // process-wide, so no t.Parallel here
	if err := keyring.Set(Service, "approvals", "from-keyring\n"); err != nil {
		t.Fatal(err)
	}
	s := Store{OP: func(_ context.Context, ref string) (string, error) {
		if ref == "op://v/i/bad" {
			return "", errors.New("not found")
		}
		return "from-op", nil
	}}
	for ref, want := range map[string]string{
		"op://v/i/f": "from-op", "keyring:approvals": "from-keyring",
		"op://v/i/bad": "", "keyring:missing": "", "plaintext-secret": "",
	} {
		got, err := s.Get(context.Background(), ref)
		if got != want || (err != nil) != (want == "") {
			t.Errorf("Get(%q) = %q, %v", ref, got, err)
		}
	}
}
