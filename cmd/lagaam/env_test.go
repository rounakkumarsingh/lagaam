package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestBuildEnv(t *testing.T) {
	t.Parallel()
	p := envParams{
		KeyID: "LGMAAAAAAAAAAAAAAAAA", Secret: "s3cr3t", Endpoint: "http://127.0.0.1:4000",
		ConfigFile: "/tmp/l/config", CredsFile: "/tmp/l/credentials", Region: "ap-south-1", SessionID: "abcd1234",
	}
	parent := []string{
		"PATH=/usr/bin", "HOME=/home/x", "AWS_CA_BUNDLE=/etc/ca.pem", "EMPTYVAL=", "NOEQUALS",
		"AWS_ACCESS_KEY_ID=AKIAREAL", "AWS_SECRET_ACCESS_KEY=real", "AWS_SESSION_TOKEN=tok", "AWS_SECURITY_TOKEN=tok2",
		"AWS_PROFILE=prod", "AWS_DEFAULT_PROFILE=prod", "AWS_CONFIG_FILE=/home/x/.aws/config",
		"AWS_SHARED_CREDENTIALS_FILE=/home/x/.aws/credentials", "AWS_REGION=eu-west-1", "AWS_DEFAULT_REGION=eu-west-1",
		"AWS_ENDPOINT_URL=https://elsewhere", "AWS_ENDPOINT_URL_S3=https://s3.elsewhere", "AWS_ENDPOINT_URL_DYNAMODB=https://d",
		"AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true", "AWS_BEARER_TOKEN_BEDROCK=bearer",
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI=/creds", "AWS_CONTAINER_CREDENTIALS_FULL_URI=http://x",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN=t", "AWS_WEB_IDENTITY_TOKEN_FILE=/tok", "AWS_ROLE_ARN=arn:x",
		"AWS_EC2_METADATA_DISABLED=false", "AWS_ACCESS_KEY=old", "AWS_SECRET_KEY=old", "LAGAAM_SESSION=stale",
	}
	got := buildEnv(parent, p)

	count := map[string]int{}
	vals := map[string]string{}
	for _, kv := range got {
		k, v, _ := strings.Cut(kv, "=")
		count[k]++
		vals[k] = v
	}
	for k, n := range count {
		if n != 1 {
			t.Errorf("%s appears %d times", k, n)
		}
	}
	want := map[string]string{
		"AWS_ACCESS_KEY_ID": p.KeyID, "AWS_SECRET_ACCESS_KEY": p.Secret, "AWS_ENDPOINT_URL": p.Endpoint,
		"AWS_CONFIG_FILE": p.ConfigFile, "AWS_SHARED_CREDENTIALS_FILE": p.CredsFile,
		"AWS_REGION": p.Region, "AWS_DEFAULT_REGION": p.Region, "AWS_EC2_METADATA_DISABLED": "true",
		"LAGAAM_SESSION": p.SessionID,
		"PATH":           "/usr/bin", "HOME": "/home/x", "AWS_CA_BUNDLE": "/etc/ca.pem", "EMPTYVAL": "",
	}
	for k, v := range want {
		if got, ok := vals[k]; !ok || got != v {
			t.Errorf("%s = %q (present %v), want %q", k, got, ok, v)
		}
	}
	for _, gone := range []string{
		"AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN", "AWS_PROFILE", "AWS_DEFAULT_PROFILE",
		"AWS_ENDPOINT_URL_S3", "AWS_ENDPOINT_URL_DYNAMODB", "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "AWS_BEARER_TOKEN_BEDROCK",
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN",
		"AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN", "AWS_ACCESS_KEY", "AWS_SECRET_KEY",
	} {
		if _, ok := vals[gone]; ok {
			t.Errorf("%s survived scrubbing", gone)
		}
	}
	if strings.Contains(strings.Join(got, "\n"), "AKIAREAL") {
		t.Error("the parent's access key reached the agent environment")
	}
}

func TestNewPlaceholder(t *testing.T) {
	t.Parallel()
	idRE := regexp.MustCompile(`^LGMA[A-Z2-7]{16}$`)
	secretRE := regexp.MustCompile(`^[A-Za-z0-9+/]{40}$`)
	seen := map[string]bool{}
	for range 100 {
		p, err := newPlaceholder()
		if err != nil {
			t.Fatal(err)
		}
		if !idRE.MatchString(p.KeyID) || !secretRE.MatchString(p.Secret) {
			t.Fatalf("bad placeholder %+v", p)
		}
		if strings.HasPrefix(p.KeyID, "AKIA") || strings.HasPrefix(p.KeyID, "ASIA") {
			t.Fatalf("placeholder %q looks like a real key", p.KeyID)
		}
		if seen[p.KeyID] || seen[p.Secret] {
			t.Fatal("placeholder repeated")
		}
		seen[p.KeyID], seen[p.Secret] = true, true
	}
}

func TestWriteAWSFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg, creds, err := writeAWSFiles(dir, "ap-south-1")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(cfg)
	if string(data) != "[default]\nregion = ap-south-1\ns3 =\n    addressing_style = path\n" {
		t.Errorf("config = %q", data)
	}
	if st, err := os.Stat(creds); err != nil || st.Size() != 0 {
		t.Errorf("credentials file = %v, %v; want an empty file", st, err)
	}
	for _, f := range []string{cfg, creds} {
		if st, _ := os.Stat(f); st.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %o, want 600", filepath.Base(f), st.Mode().Perm())
		}
	}
	for _, bad := range []string{"", "us-east-1\n[profile evil]", "../x", "US-EAST-1", "x"} {
		if _, _, err := writeAWSFiles(t.TempDir(), bad); err == nil {
			t.Errorf("region %q accepted", bad)
		}
	}
}
