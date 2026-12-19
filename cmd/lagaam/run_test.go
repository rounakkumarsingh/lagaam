package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"

	"github.com/rounakkumarsingh/lagaam/internal/sigv4"
)

const (
	realKeyID  = "ASIAREALROLEKEY00000"
	realSecret = "real-role-secret-do-not-leak-0123456789ab"
	realToken  = "REAL-ROLE-SESSION-TOKEN"
	roleARN    = "arn:aws:iam::123456789012:role/agent"
)

type staticProvider struct{}

func (staticProvider) Retrieve(context.Context) (aws.Credentials, error) {
	return aws.Credentials{AccessKeyID: realKeyID, SecretAccessKey: realSecret, SessionToken: realToken}, nil
}

func fakeLoader(context.Context, *aws.Credentials, string, string, string) (aws.CredentialsProvider, string, error) {
	return staticProvider{}, "ap-south-1", nil
}

func baseEnv() []string {
	return []string{
		"PATH=" + os.Getenv("PATH"), "HOME=/home/someone",
		"AWS_PROFILE=prod", "AWS_SESSION_TOKEN=parent-token", "AWS_ENDPOINT_URL_STS=https://sts.example.com",
		"AWS_ACCESS_KEY_ID=AKIAPARENTKEY00000", "AWS_REGION=eu-west-1",
	}
}

func parseEnv(out string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && k != "" && !strings.ContainsAny(k, " \t") {
			m[k] = v
		}
	}
	return m
}

func TestRunUsageErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		args []string
		env  []string
		want int
	}{
		{"no role arn", []string{"--", "true"}, nil, 2},
		{"no command", []string{"--role-arn", roleARN}, nil, 2},
		{"unknown flag", []string{"--nope", "--", "true"}, nil, 2},
		{"nested session", []string{"--role-arn", roleARN, "--", "true"}, []string{"LAGAAM_SESSION=abc"}, 1},
		{"command not found", []string{"--role-arn", roleARN, "--", "definitely-not-a-command-lagaam"}, nil, 127},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var stderr bytes.Buffer
			got := runCommand(tt.args, deps{stdin: strings.NewReader(""), stdout: io.Discard, stderr: &stderr, environ: tt.env, loadCreds: fakeLoader})
			if got != tt.want {
				t.Errorf("exit = %d, want %d\nstderr: %s", got, tt.want, stderr.String())
			}
		})
	}

	t.Run("credential failure", func(t *testing.T) {
		t.Parallel()
		var stderr bytes.Buffer
		d := deps{stdin: strings.NewReader(""), stdout: io.Discard, stderr: &stderr, environ: nil,
			loadCreds: func(context.Context, *aws.Credentials, string, string, string) (aws.CredentialsProvider, string, error) {
				return nil, "", errors.New("AccessDenied: not authorized to assume")
			}}
		if got := runCommand([]string{"--role-arn", roleARN, "--", "true"}, d); got != 1 {
			t.Errorf("exit = %d, want 1", got)
		}
		if !strings.Contains(stderr.String(), roleARN) || !strings.Contains(stderr.String(), "AccessDenied") {
			t.Errorf("error should name the role and the cause: %s", stderr.String())
		}
	})
}

func TestRunExitCodes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, script string
		want         int
	}{
		{"zero", "exit 0", 0},
		{"propagates the child's code", "exit 3", 3},
		{"killed by a signal is 128+n", "kill -9 $$", 137},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := runCommand([]string{"--role-arn", roleARN, "--", "sh", "-c", tt.script},
				deps{stdin: strings.NewReader(""), stdout: io.Discard, stderr: io.Discard, environ: baseEnv(), loadCreds: fakeLoader})
			if got != tt.want {
				t.Errorf("exit = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestRunChildEnvironmentAndCleanup(t *testing.T) {
	t.Parallel()
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	d := deps{stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr, environ: baseEnv(), loadCreds: fakeLoader}
	// The config files are removed when run returns, so the child prints them.
	script := `env; echo ---CONFIG---; cat "$AWS_CONFIG_FILE"; echo ---CREDS---; wc -c < "$AWS_SHARED_CREDENTIALS_FILE"`
	if code := runCommand([]string{"--role-arn", roleARN, "--", "sh", "-c", script}, d); code != 0 {
		t.Fatalf("exit = %d\n%s", code, stderr.String())
	}
	out := stdout.String()
	envPart, rest, _ := strings.Cut(out, "---CONFIG---")
	configPart, credsPart, _ := strings.Cut(rest, "---CREDS---")
	env := parseEnv(envPart)

	if id := env["AWS_ACCESS_KEY_ID"]; !regexp.MustCompile(`^LGMA[A-Z2-7]{16}$`).MatchString(id) {
		t.Errorf("AWS_ACCESS_KEY_ID = %q, want a 20-character LGMA placeholder", id)
	}
	if len(env["AWS_SECRET_ACCESS_KEY"]) != 40 {
		t.Errorf("AWS_SECRET_ACCESS_KEY has length %d, want 40", len(env["AWS_SECRET_ACCESS_KEY"]))
	}
	if !regexp.MustCompile(`^http://127\.0\.0\.1:[0-9]+$`).MatchString(env["AWS_ENDPOINT_URL"]) {
		t.Errorf("AWS_ENDPOINT_URL = %q", env["AWS_ENDPOINT_URL"])
	}
	for _, gone := range []string{"AWS_PROFILE", "AWS_SESSION_TOKEN", "AWS_ENDPOINT_URL_STS"} {
		if v, ok := env[gone]; ok {
			t.Errorf("%s leaked into the agent environment: %q", gone, v)
		}
	}
	if env["AWS_REGION"] != "ap-south-1" || env["AWS_DEFAULT_REGION"] != "ap-south-1" {
		t.Errorf("region = %q / %q, want the resolved ap-south-1, not the parent's", env["AWS_REGION"], env["AWS_DEFAULT_REGION"])
	}
	if env["HOME"] != "/home/someone" || env["PATH"] == "" {
		t.Errorf("ordinary variables were not preserved: HOME=%q", env["HOME"])
	}
	if env["AWS_EC2_METADATA_DISABLED"] != "true" || env["LAGAAM_SESSION"] == "" {
		t.Errorf("session markers missing: %v", env)
	}
	for _, secret := range []string{realKeyID, realSecret, realToken, "AKIAPARENTKEY00000", "parent-token"} {
		if strings.Contains(out, secret) {
			t.Errorf("a real credential reached the agent's output: %q", secret)
		}
	}
	if !strings.Contains(configPart, "region = ap-south-1") || !strings.Contains(configPart, "addressing_style = path") {
		t.Errorf("AWS config = %q", configPart)
	}
	if strings.TrimSpace(credsPart) != "0" {
		t.Errorf("credentials file should be empty, wc -c says %q", strings.TrimSpace(credsPart))
	}
	if _, err := os.Stat(env["AWS_CONFIG_FILE"]); !os.IsNotExist(err) {
		t.Errorf("temp config still exists after run returned: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(env["AWS_CONFIG_FILE"])); !os.IsNotExist(err) {
		t.Errorf("temp directory still exists after run returned: %v", err)
	}
}

// fakeAWS records upstream requests and answers like DynamoDB would.
type fakeAWS struct{ got chan *http.Request }

func (f fakeAWS) RoundTrip(r *http.Request) (*http.Response, error) {
	f.got <- r
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/x-amz-json-1.0"}},
		Body: io.NopCloser(strings.NewReader(`{"TableNames":["users"]}`))}, nil
}

// TestRunEndToEnd starts a child that prints its environment and waits, then signs a request
// with the placeholder credentials taken from that environment, sends it to the endpoint from
// that environment, and checks what reaches the (fake) AWS.
func TestRunEndToEnd(t *testing.T) {
	t.Parallel()
	stdoutR, stdoutW := io.Pipe()
	stdinR, stdinW := io.Pipe()
	upstream := fakeAWS{got: make(chan *http.Request, 1)}
	fixtures := filepath.Join(t.TempDir(), "fixtures")

	code := make(chan int, 1)
	go func() {
		defer stdoutW.Close()
		code <- runCommand([]string{"--role-arn", roleARN, "--record", fixtures, "--", "sh", "-c", `env; echo READY; read x; true`},
			deps{stdin: stdinR, stdout: stdoutW, stderr: io.Discard, environ: baseEnv(), loadCreds: fakeLoader, transport: upstream})
	}()

	var envLines strings.Builder
	sc := bufio.NewScanner(stdoutR)
	for sc.Scan() {
		if sc.Text() == "READY" {
			break
		}
		envLines.WriteString(sc.Text() + "\n")
	}
	go io.Copy(io.Discard, stdoutR) // keep draining so the child never blocks
	env := parseEnv(envLines.String())

	body := "{}"
	req, err := http.NewRequest("POST", env["AWS_ENDPOINT_URL"]+"/", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.0")
	req.Header.Set("X-Amz-Target", "DynamoDB_20120810.ListTables")
	sum := sha256.Sum256([]byte(body))
	err = v4.NewSigner().SignHTTP(context.Background(),
		aws.Credentials{AccessKeyID: env["AWS_ACCESS_KEY_ID"], SecretAccessKey: env["AWS_SECRET_ACCESS_KEY"]},
		req, hex.EncodeToString(sum[:]), "dynamodb", env["AWS_REGION"], time.Now())
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request through the proxy failed: %v", err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(respBody) != `{"TableNames":["users"]}` {
		t.Fatalf("response = %d %s", resp.StatusCode, respBody)
	}

	select {
	case up := <-upstream.got:
		auth, err := sigv4.ParseAuthorization(up.Header.Get("Authorization"))
		if err != nil || auth.AccessKeyID != realKeyID {
			t.Errorf("upstream request signed with %+v (%v), want the role key %s", auth, err, realKeyID)
		}
		if up.Header.Get("X-Amz-Security-Token") != realToken || up.Host != "dynamodb.ap-south-1.amazonaws.com" {
			t.Errorf("upstream host %q token %q", up.Host, up.Header.Get("X-Amz-Security-Token"))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nothing reached upstream")
	}

	stdinW.Close() // child's `read` returns and it exits
	select {
	case c := <-code:
		if c != 0 {
			t.Errorf("exit = %d", c)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not return after the child exited")
	}
	if _, err := os.Stat(filepath.Join(fixtures, "dynamodb-ListTables-001.json")); err != nil {
		t.Errorf("--record produced no fixture: %v", err)
	}
	// The same request signed with the wrong secret must be refused locally; checked in the
	// proxy package. Here the proxy is gone, so connections must now fail.
	if _, err := http.Post(env["AWS_ENDPOINT_URL"], "text/plain", nil); err == nil {
		t.Error("proxy still accepts connections after run returned")
	}
}

// TestRunSignalHandling is deliberately not parallel: it signals this test process, so no
// other test may be running.
func TestRunSignalHandling(t *testing.T) {
	stdoutR, stdoutW := io.Pipe()
	code := make(chan int, 1)
	go func() {
		defer stdoutW.Close()
		code <- runCommand([]string{"--role-arn", roleARN, "--", "sh", "-c",
			`trap 'echo got-term; exit 9' TERM; echo ready; while :; do sleep 0.05; done`},
			deps{stdin: strings.NewReader(""), stdout: stdoutW, stderr: io.Discard, environ: baseEnv(), loadCreds: fakeLoader})
	}()
	sc := bufio.NewScanner(stdoutR)
	if !sc.Scan() || sc.Text() != "ready" {
		t.Fatalf("child did not start: %q", sc.Text())
	}
	go io.Copy(io.Discard, stdoutR)

	// SIGINT must neither kill run nor be forwarded (the child has no INT trap and would die).
	if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	select {
	case c := <-code:
		t.Fatalf("run returned %d after SIGINT; it should have been swallowed", c)
	case <-time.After(300 * time.Millisecond):
	}

	// SIGTERM is forwarded; the child's trap exits with 9, and run reports it.
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case c := <-code:
		if c != 9 {
			t.Errorf("exit = %d, want 9 from the child's SIGTERM trap", c)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("SIGTERM was not forwarded to the child")
	}
}

func TestResolveRegion(t *testing.T) {
	t.Parallel()
	tests := []struct{ name, configured, want string }{
		{"nothing configured falls back to the default", "", "ap-south-1"},
		{"a configured region wins", "eu-west-1", "eu-west-1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := resolveRegion(tc.configured); got != tc.want {
				t.Errorf("resolveRegion(%q) = %q, want %q", tc.configured, got, tc.want)
			}
		})
	}
}
