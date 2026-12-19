package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"

	"github.com/rounakkumarsingh/lagaam/internal/audit"
	"github.com/rounakkumarsingh/lagaam/internal/classify"
	"github.com/rounakkumarsingh/lagaam/internal/policy"
	"github.com/rounakkumarsingh/lagaam/internal/sigv4"
	"github.com/rounakkumarsingh/lagaam/policies"
)

var benchCalls = []struct {
	name, method, path, service, ctype, target, body string
}{
	{"json", "POST", "/", "dynamodb", json10, "DynamoDB_20120810.DescribeTable", `{"TableName":"users"}`},
	{"query", "POST", "/", "ec2", formType, "", "Action=DescribeInstances&Version=2016-11-15"},
	{"rest", "GET", "/bucket?list-type=2&prefix=a", "s3", "", "", ""},
}

func benchEngine(b *testing.B) *policy.Engine {
	b.Helper()
	e, err := policy.New(policy.Config{Policies: policies.Default, Protected: []string{"*prod*"}})
	if err != nil {
		b.Fatal(err)
	}
	return e
}

func benchRequest(b *testing.B, method, path, service, ctype, target, body string) *http.Request {
	b.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, "http://127.0.0.1:1"+path, bytes.NewReader([]byte(body)))
	if err != nil {
		b.Fatal(err)
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	if target != "" {
		req.Header.Set("X-Amz-Target", target)
	}
	sum := sha256.Sum256([]byte(body))
	hash := hex.EncodeToString(sum[:])
	if service == "s3" {
		req.Header.Set("X-Amz-Content-Sha256", hash)
	}
	if err := v4.NewSigner().SignHTTP(context.Background(), aws.Credentials{AccessKeyID: placeholderKey, SecretAccessKey: placeholderSecret},
		req, hash, service, "ap-south-1", time.Now(), func(o *v4.SignerOptions) { o.DisableURIPathEscaping = service == "s3" }); err != nil {
		b.Fatal(err)
	}
	return req
}

// The cost of deciding what a request is and whether it may pass.
func BenchmarkClassifyAndDecide(b *testing.B) {
	engine := CedarPolicy(benchEngine(b))
	for _, c := range benchCalls {
		b.Run(c.name, func(b *testing.B) {
			req := benchRequest(b, c.method, c.path, c.service, c.ctype, c.target, c.body)
			auth := sigv4.Authorization{Service: c.service, Region: "ap-south-1"}
			b.ReportAllocs()
			for b.Loop() {
				engine.Decide(context.Background(), classify.Classify(req, []byte(c.body), auth))
			}
		})
	}
}

// Everything the proxy does for one call except the network: verify, classify, decide,
// re-sign, relay, and optionally the audit log's write and fsync.
func BenchmarkProxy(b *testing.B) {
	upstream := rtFunc(func(*http.Request) (*http.Response, error) { return reply(200, "{}"), nil })
	for _, audited := range []bool{false, true} {
		for _, c := range benchCalls {
			name := c.name
			if audited {
				name += "-audited"
			}
			b.Run(name, func(b *testing.B) {
				cfg := Config{
					PlaceholderKeyID: placeholderKey, PlaceholderSecret: placeholderSecret,
					Credentials: staticCreds{creds: aws.Credentials{AccessKeyID: roleKey, SecretAccessKey: roleSecret, SessionToken: roleToken}},
					Transport:   upstream,
					Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
					Policy:      CedarPolicy(benchEngine(b)),
				}
				if audited {
					// LAGAAM_BENCH_DIR puts the log on a real disk: fsync on tmpfs is free.
					dir := os.Getenv("LAGAAM_BENCH_DIR")
					if dir == "" {
						dir = b.TempDir()
					}
					path := filepath.Join(dir, strings.ReplaceAll(b.Name(), "/", "-")+".jsonl")
					b.Cleanup(func() { _ = os.Remove(path) })
					l, err := audit.Open(path)
					if err != nil {
						b.Fatal(err)
					}
					cfg.Audit = l
				}
				s, err := New(cfg)
				if err != nil {
					b.Fatal(err)
				}
				req := benchRequest(b, c.method, c.path, c.service, c.ctype, c.target, c.body)
				b.ReportAllocs()
				for b.Loop() {
					r := req.Clone(context.Background())
					r.Body = io.NopCloser(bytes.NewReader([]byte(c.body)))
					w := httptest.NewRecorder()
					s.ServeHTTP(w, r)
					if w.Code != 200 {
						b.Fatalf("status %d: %s", w.Code, w.Body)
					}
				}
			})
		}
	}
}
