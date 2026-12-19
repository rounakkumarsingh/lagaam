package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
)

// A configuration that cannot be honoured must stop the run before the agent starts.
func TestRunConfig(t *testing.T) {
	t.Parallel()
	key := strings.Repeat("k", 32)
	const approvals = "approvals:\n  url: https://api.example\n  hmac_key: op://v/i/f\n"
	tests := []struct {
		name, yaml, secret string
		secretErr          error
		wantExit           int
		wantStderr         string
	}{
		{"protect from the file", "protect: ['*prod*']\n", "", nil, 0, "1 protected pattern(s)"},
		{"approvals configured", approvals, key, nil, 0, "approvals go to https://api.example"},
		{"misspelled key", "protects: ['x']\n", "", nil, 1, "protects"},
		{"secret unavailable", approvals, "", errors.New("op is locked"), 1, "op is locked"},
		{"short key", approvals, "short", nil, 1, "at least 32 bytes"},
		{"plain http", strings.Replace(approvals, "https", "http", 1), key, nil, 1, "https"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "lagaam.yaml")
			if err := os.WriteFile(path, []byte(tt.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			ran := filepath.Join(t.TempDir(), "child-ran")
			var stderr strings.Builder
			got := runCommand([]string{"--role-arn", roleARN, "--config", path, "--", "touch", ran},
				deps{stdin: strings.NewReader(""), stdout: io.Discard, stderr: &stderr, environ: baseEnv(), loadCreds: fakeLoader,
					secret: func(context.Context, string) (string, error) { return tt.secret, tt.secretErr }})
			if got != tt.wantExit || !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("exit = %d, stderr = %q", got, stderr.String())
			}
			if _, err := os.Stat(ran); (err == nil) != (tt.wantExit == 0) {
				t.Errorf("child ran = %v with exit %d", err == nil, got)
			}
			if strings.Contains(stderr.String(), key) {
				t.Error("the key was printed")
			}
		})
	}
}

// A broker section in lagaam.yaml is resolved and handed to the loader.
func TestRunUsesTheBrokerKey(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "lagaam.yaml")
	write(t, path, "broker:\n  access_key_id: keyring:id\n  secret_access_key: keyring:secret\n")
	var got *aws.Credentials
	var stderr strings.Builder
	exit := runCommand([]string{"--config", path, "--role-arn", "arn:aws:iam::123456789012:role/lagaam-agent", "--", "true"},
		deps{stdin: strings.NewReader(""), stdout: io.Discard, stderr: &stderr, environ: baseEnv(),
			secret: func(_ context.Context, ref string) (string, error) { return "value of " + ref, nil },
			loadCreds: func(ctx context.Context, broker *aws.Credentials, roleARN, region, session string) (aws.CredentialsProvider, string, error) {
				got = broker
				return fakeLoader(ctx, broker, roleARN, region, session)
			}})
	if exit != 0 || got == nil || got.AccessKeyID != "value of keyring:id" || got.SecretAccessKey != "value of keyring:secret" {
		t.Errorf("exit = %d, broker = %+v, stderr = %q", exit, got, stderr.String())
	}
}
