package proxy

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rounakkumarsingh/lagaam/internal/classify"
	"github.com/rounakkumarsingh/lagaam/internal/sigv4"
)

// assertUpstream checks what reached AWS: host, signing region and a signature that
// verifies with the role secret.
func assertUpstream(t *testing.T, c call, host, service, region string) {
	t.Helper()
	if c.req.Host != host {
		t.Errorf("host = %q, want %q", c.req.Host, host)
	}
	a, err := sigv4.ParseAuthorization(c.req.Header.Get("Authorization"))
	if err != nil {
		t.Fatal(err)
	}
	if a.Service != service || a.Region != region || a.AccessKeyID != roleKey {
		t.Errorf("signed as %+v, want %s in %s with the role key", a, service, region)
	}
	if _, err := sigv4.VerifyAt(c.req, c.body, roleSecret, time.Now()); err != nil {
		t.Errorf("upstream signature does not verify: %v", err)
	}
}

func TestForwardsEachService(t *testing.T) {
	t.Parallel()
	body := strings.Repeat("x", DefaultMaxBodyBytes+1) // larger than the JSON/Query cap
	tests := []struct {
		name         string
		sp           reqSpec
		host, region string
		wantPath     string
	}{
		{"s3 list", reqSpec{method: "GET", path: "/bucket?list-type=2&prefix=a%2Fb", service: "s3", headers: map[string]string{"X-Amz-Content-Sha256": "HEX"}},
			"s3.ap-south-1.amazonaws.com", "ap-south-1", "/bucket"},
		{"s3 key with characters that must not be escaped twice", reqSpec{method: "PUT", path: "/bucket/a%20b/c%2Bd~e", service: "s3", body: "hi", headers: map[string]string{"X-Amz-Content-Sha256": "HEX"}},
			"s3.ap-south-1.amazonaws.com", "ap-south-1", "/bucket/a%20b/c%2Bd~e"},
		{"s3 signed upload over 1 MB", reqSpec{method: "PUT", path: "/bucket/big", service: "s3", body: body, headers: map[string]string{"X-Amz-Content-Sha256": "HEX"}},
			"s3.ap-south-1.amazonaws.com", "ap-south-1", "/bucket/big"},
		{"lambda", reqSpec{method: "GET", path: "/2015-03-31/functions/f", service: "lambda"},
			"lambda.ap-south-1.amazonaws.com", "ap-south-1", "/2015-03-31/functions/f"},
		{"ec2", reqSpec{service: "ec2", ctype: formType, body: "Action=DescribeInstances&Version=2016-11-15"},
			"ec2.ap-south-1.amazonaws.com", "ap-south-1", "/"},
		{"iam is global and signed for us-east-1", reqSpec{service: "iam", ctype: formType, body: "Action=ListUsers&Version=2010-05-08"},
			"iam.amazonaws.com", "us-east-1", "/"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			if resp, b := do(t, h.signed(t, tt.sp)); resp.StatusCode != 200 {
				t.Fatalf("status %d: %s", resp.StatusCode, b)
			}
			c := h.up.last(t)
			assertUpstream(t, c, tt.host, tt.sp.service, tt.region)
			if got := c.req.URL.EscapedPath(); got != tt.wantPath {
				t.Errorf("path = %q, want %q", got, tt.wantPath)
			}
			if string(c.body) != tt.sp.body {
				t.Errorf("forwarded body has %d bytes, want %d", len(c.body), len(tt.sp.body))
			}
		})
	}
}

// Unsigned and trailer uploads stream through without being buffered or capped.
func TestStreamsUnsignedS3Uploads(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"UNSIGNED-PAYLOAD", "STREAMING-UNSIGNED-PAYLOAD-TRAILER"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, func(c *Config) { c.MaxBodyBytes, c.MaxRESTBodyBytes = 16, 16 })
			payload := strings.Repeat("y", 4096)
			req := h.signed(t, reqSpec{method: "PUT", path: "/bucket/k", service: "s3",
				headers: map[string]string{"X-Amz-Content-Sha256": mode, "X-Amz-Decoded-Content-Length": "4096"}})
			req.Body = io.NopCloser(strings.NewReader(payload))
			req.ContentLength = int64(len(payload))
			// Content-Length is not signed by this test signer's empty-body request.
			resp, b := do(t, req)
			if resp.StatusCode != 200 {
				t.Fatalf("status %d: %s", resp.StatusCode, b)
			}
			c := h.up.last(t)
			if string(c.body) != payload || c.req.ContentLength != 4096 {
				t.Errorf("forwarded %d bytes with length %d, want 4096", len(c.body), c.req.ContentLength)
			}
			if got := c.req.Header.Get("X-Amz-Content-Sha256"); got != mode {
				t.Errorf("x-amz-content-sha256 = %q, want %q", got, mode)
			}
			assertUpstream(t, c, "s3.ap-south-1.amazonaws.com", "s3", "ap-south-1")
		})
	}
}

func TestForwardingRefusals(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		sp     reqSpec
		status int
	}{
		{"chunk-signed s3 upload", reqSpec{method: "PUT", path: "/b/k", service: "s3", headers: map[string]string{"X-Amz-Content-Sha256": "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"}}, 501},
		{"trailer outside s3", reqSpec{service: "iam", ctype: formType, body: "Action=ListUsers", headers: map[string]string{"X-Amz-Content-Sha256": "STREAMING-UNSIGNED-PAYLOAD-TRAILER"}}, 501},
		{"signed s3 body over the cap", reqSpec{method: "PUT", path: "/b/k", service: "s3", body: strings.Repeat("z", 100), headers: map[string]string{"X-Amz-Content-Sha256": "HEX"}}, 413},
		{"streamed upload with the wrong secret", reqSpec{method: "PUT", path: "/b/k", service: "s3", secret: "nope", headers: map[string]string{"X-Amz-Content-Sha256": "UNSIGNED-PAYLOAD"}}, 403},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, func(c *Config) { c.MaxRESTBodyBytes = 64 })
			resp, b := do(t, h.signed(t, tt.sp))
			if resp.StatusCode != tt.status {
				t.Fatalf("status %d, want %d: %s", resp.StatusCode, tt.status, b)
			}
			if h.up.count() != 0 {
				t.Error("upstream was called")
			}
		})
	}
}

func TestConnectionHeaderCannotDropAmzHeaders(t *testing.T) {
	t.Parallel()
	var seen classify.Result
	h := newHarness(t, func(c *Config) {
		c.Policy = policyFunc(func(r classify.Result) Decision { seen = r; return Decision{Effect: Allow} })
	})
	req := h.signed(t, reqSpec{method: "PUT", path: "/b/k", service: "s3",
		headers: map[string]string{"X-Amz-Content-Sha256": "HEX", "X-Amz-Copy-Source": "src/key"}})
	req.Header.Set("Connection", "X-Amz-Copy-Source")
	if resp, b := do(t, req); resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, b)
	}
	if seen.Operation != "CopyObject" {
		t.Fatalf("classified %q, want CopyObject", seen.Operation)
	}
	if h.up.last(t).req.Header.Get("X-Amz-Copy-Source") != "src/key" {
		t.Error("x-amz-copy-source was dropped, so AWS would run a different operation")
	}
}
