package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoad(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, yaml string
		ok         bool
	}{
		{"empty file", "", true},
		{"full", "protect: ['*prod*']\napprovals:\n  url: https://x.example\n  hmac_key: op://v/i/f\n  timeout: 90s\n", true},
		{"misspelled key", "protct: ['x']\n", false},
		{"url without a key", "approvals:\n  url: https://x.example\n", false},
		{"absurd timeout", "approvals:\n  timeout: 2h\n", false},
		{"not yaml", "\tprotect", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := filepath.Join(t.TempDir(), "lagaam.yaml")
			if err := os.WriteFile(p, []byte(tt.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			c, err := Load(p, true)
			if (err == nil) != tt.ok {
				t.Fatalf("err = %v", err)
			}
			if tt.name == "full" && (c.Approvals.Timeout != 90*time.Second || len(c.Protect) != 1) {
				t.Errorf("config = %+v", c)
			}
		})
	}
}

func TestMissingFile(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "none.yaml")
	if _, err := Load(p, false); err != nil {
		t.Errorf("optional: %v", err)
	}
	if _, err := Load(p, true); err == nil {
		t.Error("required: no error")
	}
}
