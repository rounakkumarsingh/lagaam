package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"

	"github.com/rounakkumarsingh/lagaam/internal/classify"
	"github.com/rounakkumarsingh/lagaam/internal/proxy"
)

func TestCedarPolicyAdapter(t *testing.T) {
	t.Parallel()
	p, err := newCedarPolicy("", []string{"*prod*"})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		in   classify.Result
		want proxy.Effect
	}{
		{"read", classify.Result{Service: "dynamodb", Operation: "ListTables"}, proxy.Allow},
		{"delete asks", classify.Result{Service: "dynamodb", Operation: "DeleteTable", Resource: "users"}, proxy.Ask},
		{"delete protected denies", classify.Result{Service: "dynamodb", Operation: "DeleteTable", Resource: "prod-db"}, proxy.Deny},
		{"unknown asks", classify.Result{Service: "dynamodb", Operation: classify.Unknown}, proxy.Ask},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := p.Decide(context.Background(), tt.in)
			if got.Effect != tt.want || got.Reason == "" {
				t.Errorf("Decide = %+v, want effect %v and a reason", got, tt.want)
			}
		})
	}
}

func TestNewCedarPolicyValidation(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		as      string
		protect []string
		ok      bool
	}{
		"defaults":             {"", nil, true},
		"named agent":          {"claude-code", []string{"*prod*"}, true},
		"principal with quote": {`a"b`, nil, false},
		"principal with colon": {"Agent::x", nil, false},
		"principal too long":   {strings.Repeat("a", 65), nil, false},
		"empty pattern":        {"", []string{" "}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := newCedarPolicy(tc.as, tc.protect); (err == nil) != tc.ok {
				t.Errorf("err = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}

// TestRunEnforcesPolicy sends signed requests through a real `lagaam run` proxy and checks
// that the default pack decides: reads pass, protected deletes are refused before upstream.
func TestRunEnforcesPolicy(t *testing.T) {
	t.Parallel()
	stdoutR, stdoutW := io.Pipe()
	stdinR, stdinW := io.Pipe()
	upstream := fakeAWS{got: make(chan *http.Request, 8)}
	code := make(chan int, 1)
	go func() {
		defer stdoutW.Close()
		code <- runCommand([]string{"--role-arn", roleARN, "--protect", "*prod*", "--", "sh", "-c", `env; echo READY; read x; true`},
			deps{stdin: stdinR, stdout: stdoutW, stderr: io.Discard, environ: baseEnv(), loadCreds: fakeLoader, transport: upstream})
	}()
	var envLines strings.Builder
	sc := bufio.NewScanner(stdoutR)
	for sc.Scan() && sc.Text() != "READY" {
		envLines.WriteString(sc.Text() + "\n")
	}
	go io.Copy(io.Discard, stdoutR)
	env := parseEnv(envLines.String())

	send := func(target, body string) (int, string) {
		req, err := http.NewRequest("POST", env["AWS_ENDPOINT_URL"]+"/", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-amz-json-1.0")
		req.Header.Set("X-Amz-Target", target)
		sum := sha256.Sum256([]byte(body))
		err = v4.NewSigner().SignHTTP(context.Background(),
			aws.Credentials{AccessKeyID: env["AWS_ACCESS_KEY_ID"], SecretAccessKey: env["AWS_SECRET_ACCESS_KEY"]},
			req, hex.EncodeToString(sum[:]), "dynamodb", env["AWS_REGION"], time.Now())
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	if status, body := send("DynamoDB_20120810.ListTables", "{}"); status != 200 {
		t.Errorf("ListTables = %d %s, want 200", status, body)
	}
	if len(upstream.got) != 1 {
		t.Fatalf("upstream saw %d requests after the read, want 1", len(upstream.got))
	}
	for name, tc := range map[string]struct{ body, want string }{
		"protected table": {`{"TableName":"prod-users"}`, "protected"},
		"ordinary table":  {`{"TableName":"users"}`, "needs your approval"},
		"no table name":   {`{}`, "protected"},
	} {
		status, body := send("DynamoDB_20120810.DeleteTable", tc.body)
		if status != 403 || !strings.Contains(body, "AccessDeniedException") || !strings.Contains(body, tc.want) {
			t.Errorf("DeleteTable (%s) = %d %s, want a 403 AccessDeniedException mentioning %q", name, status, body, tc.want)
		}
	}
	if len(upstream.got) != 1 {
		t.Errorf("upstream saw %d requests, want only the read: denied calls must not be forwarded", len(upstream.got))
	}

	stdinW.Close()
	select {
	case c := <-code:
		if c != 0 {
			t.Errorf("exit = %d", c)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not return")
	}
}

func TestRunRejectsBadPolicyFlags(t *testing.T) {
	t.Parallel()
	var stderr strings.Builder
	got := runCommand([]string{"--role-arn", roleARN, "--as", "bad name", "--", "true"},
		deps{stdin: strings.NewReader(""), stdout: io.Discard, stderr: &stderr, environ: baseEnv(), loadCreds: fakeLoader})
	if got != 1 || !strings.Contains(stderr.String(), "--as") {
		t.Errorf("exit = %d, stderr = %q, want 1 mentioning --as", got, stderr.String())
	}
}
