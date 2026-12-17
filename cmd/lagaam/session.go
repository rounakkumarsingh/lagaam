package main

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
)

// placeholder is the per-session credential pair the agent signs with. It has no meaning to
// AWS: only this process knows the secret, and it exists to authenticate the agent locally.
type placeholder struct {
	KeyID  string
	Secret string
}

// newPlaceholder returns a random key id and secret. The key id starts with "LGMA" rather
// than AKIA/ASIA so that `lagaam doctor`'s scan for real keys never trips on it.
func newPlaceholder() (placeholder, error) {
	var idBytes [10]byte
	var secretBytes [30]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return placeholder{}, fmt.Errorf("generate placeholder key id: %w", err)
	}
	if _, err := rand.Read(secretBytes[:]); err != nil {
		return placeholder{}, fmt.Errorf("generate placeholder secret: %w", err)
	}
	return placeholder{
		KeyID:  "LGMA" + base32.StdEncoding.EncodeToString(idBytes[:])[:16],
		Secret: base64.RawStdEncoding.EncodeToString(secretBytes[:]), // 40 characters, like an AWS secret
	}, nil
}

func newSessionID() (string, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate session id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

var regionRE = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)

// writeAWSFiles creates the agent's private AWS config and an empty credentials file in a
// fresh 0700 directory and returns their paths. The config forces path-style S3 addressing,
// because with a custom endpoint a virtual-hosted bucket name would resolve to a host that is
// not the proxy.
func writeAWSFiles(dir, region string) (configPath, credsPath string, err error) {
	if !regionRE.MatchString(region) {
		return "", "", fmt.Errorf("invalid region %q", region)
	}
	configPath = filepath.Join(dir, "config")
	credsPath = filepath.Join(dir, "credentials")
	cfg := "[default]\nregion = " + region + "\ns3 =\n    addressing_style = path\n"
	if err := os.WriteFile(configPath, []byte(cfg), 0o600); err != nil {
		return "", "", fmt.Errorf("write AWS config: %w", err)
	}
	if err := os.WriteFile(credsPath, nil, 0o600); err != nil {
		return "", "", fmt.Errorf("write AWS credentials file: %w", err)
	}
	return configPath, credsPath, nil
}
