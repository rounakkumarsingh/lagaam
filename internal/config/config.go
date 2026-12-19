package config

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is lagaam.yaml.
type Config struct {
	Protect   []string  `yaml:"protect,omitempty"` // resource-name patterns, * is a wildcard
	Approvals Approvals `yaml:"approvals,omitempty"`
	Broker    Broker    `yaml:"broker,omitempty"`
}

// Broker holds secret references (op://... or keyring:NAME) to the broker user's access
// key. Unset means the AWS SDK's default chain, which honours AWS_PROFILE.
type Broker struct {
	AccessKeyID     string `yaml:"access_key_id,omitempty"`
	SecretAccessKey string `yaml:"secret_access_key,omitempty"`
}

// Approvals points at the deployed approval stack. An empty URL means none: calls that need
// approval are refused.
type Approvals struct {
	URL     string        `yaml:"url,omitempty"`
	HMACKey string        `yaml:"hmac_key,omitempty"` // a secret reference: op://... or keyring
	Timeout time.Duration `yaml:"timeout,omitempty"`
}

// DefaultPath is $XDG_CONFIG_HOME/lagaam/lagaam.yaml, else ~/.config/lagaam/lagaam.yaml.
func DefaultPath() (string, error) {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if !filepath.IsAbs(dir) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("config: find home directory: %w", err)
		}
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "lagaam", "lagaam.yaml"), nil
}

// Load reads path. A missing file is an empty configuration unless required is set. Unknown
// keys are errors, so a misspelled "protect" cannot silently protect nothing.
func Load(path string, required bool) (Config, error) {
	var c Config
	f, err := os.Open(path) //nolint:gosec // the user names their own config file
	if errors.Is(err, fs.ErrNotExist) && !required {
		return c, nil
	}
	if err != nil {
		return c, fmt.Errorf("config: %w", err)
	}
	defer f.Close()
	dec := yaml.NewDecoder(io.LimitReader(f, 1<<20))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return Config{}, fmt.Errorf("config: %s: %w", path, err)
	}
	if (c.Broker.AccessKeyID == "") != (c.Broker.SecretAccessKey == "") {
		return Config{}, fmt.Errorf("config: %s: broker needs both access_key_id and secret_access_key", path)
	}
	if c.Approvals.URL != "" && c.Approvals.HMACKey == "" {
		return Config{}, fmt.Errorf("config: %s: approvals.url needs approvals.hmac_key", path)
	}
	if t := c.Approvals.Timeout; t < 0 || t > 10*time.Minute {
		return Config{}, fmt.Errorf("config: %s: approvals.timeout must be between 0 and 10m", path)
	}
	return c, nil
}
