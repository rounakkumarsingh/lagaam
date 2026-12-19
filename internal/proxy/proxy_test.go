package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"

	"github.com/rounakkumarsingh/lagaam/internal/classify"
	"github.com/rounakkumarsingh/lagaam/internal/sigv4"
)

const (
	placeholderKey    = "LGMATESTKEYID00000"
	placeholderSecret = "placeholder-secret-0123456789abcdefghij"
	roleKey           = "ASIAROLEKEYID000000"
	roleSecret        = "role-secret-ABCDEFGHIJKLMNOPQRSTUVWXYZ012345"
	roleToken         = "ROLE-SESSION-TOKEN"
	json10            = "application/x-amz-json-1.0"
	formType          = "application/x-www-form-urlencoded; charset=utf-8"
)

type staticCreds struct {
	creds aws.Credentials
	err   error
}

func (s staticCreds) Retrieve(context.Context) (aws.Credentials, error) { return s.creds, s.err }

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type call struct {
	req  *http.Request
	body []byte
}

// fakeUpstream stands in for AWS: it records every request and answers with handler.
type fakeUpstream struct {
	mu      sync.Mutex
	calls   []call
	handler func(*http.Request) (*http.Response, error)
}

func (f *fakeUpstream) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
	}
	f.mu.Lock()
	f.calls = append(f.calls, call{req: r, body: body})
	h := f.handler
	f.mu.Unlock()
	if h != nil {
		return h(r)
	}
	return reply(200, `{"TableNames":[]}`, "X-Amzn-Requestid", "up-1", "Content-Type", json10), nil
}

func (f *fakeUpstream) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeUpstream) last(t *testing.T) call {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		t.Fatal("upstream was never called")
	}
	return f.calls[len(f.calls)-1]
}

func reply(status int, body string, kv ...string) *http.Response {
	h := http.Header{}
	for i := 0; i+1 < len(kv); i += 2 {
		h.Set(kv[i], kv[i+1])
	}
	return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body))}
}

type harness struct {
	srv *httptest.Server
	up  *fakeUpstream
}

func newHarness(t *testing.T, mutate ...func(*Config)) *harness {
	t.Helper()
	up := &fakeUpstream{}
	cfg := Config{
		PlaceholderKeyID:  placeholderKey,
		PlaceholderSecret: placeholderSecret,
		Credentials:       staticCreds{creds: aws.Credentials{AccessKeyID: roleKey, SecretAccessKey: roleSecret, SessionToken: roleToken}},
		Transport:         up,
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	for _, m := range mutate {
		m(&cfg)
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	return &harness{srv: ts, up: up}
}

type reqSpec struct {
	method, path, service, region string
	ctype, target, body           string
	headers                       map[string]string // set before signing (signed)
	keyID, secret                 string            // default: the placeholder pair
}

// signed builds a request to the proxy, signed like an agent would sign it.
func (h *harness) signed(t *testing.T, sp reqSpec) *http.Request {
	t.Helper()
	if sp.method == "" {
		sp.method = "POST"
	}
	if sp.path == "" {
		sp.path = "/"
	}
	if sp.region == "" {
		sp.region = "ap-south-1"
	}
	if sp.keyID == "" {
		sp.keyID = placeholderKey
	}
	if sp.secret == "" {
		sp.secret = placeholderSecret
	}
	req, err := http.NewRequest(sp.method, h.srv.URL+sp.path, strings.NewReader(sp.body))
	if err != nil {
		t.Fatal(err)
	}
	if sp.ctype != "" {
		req.Header.Set("Content-Type", sp.ctype)
	}
	if sp.target != "" {
		req.Header.Set("X-Amz-Target", sp.target)
	}
	for k, v := range sp.headers {
		req.Header.Set(k, v)
	}
	sum := sha256.Sum256([]byte(sp.body))
	payload := hex.EncodeToString(sum[:])
	if v := req.Header.Get("X-Amz-Content-Sha256"); v != "" && v != "HEX" {
		payload = v
	} else if v == "HEX" {
		req.Header.Set("X-Amz-Content-Sha256", payload)
	}
	err = v4.NewSigner().SignHTTP(context.Background(), aws.Credentials{AccessKeyID: sp.keyID, SecretAccessKey: sp.secret},
		req, payload, sp.service, sp.region, time.Now(), func(o *v4.SignerOptions) { o.DisableURIPathEscaping = sp.service == "s3" })
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func do(t *testing.T, req *http.Request) (*http.Response, string) {
	t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func jsonCode(t *testing.T, body string) (code, msg string) {
	t.Helper()
	var e struct {
		Type    string `json:"__type"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal([]byte(body), &e); err != nil {
		t.Fatalf("not an AWS JSON error: %v\n%s", err, body)
	}
	return e.Type, e.Message
}

func xmlCode(t *testing.T, body string) (code, msg string) {
	t.Helper()
	var e struct {
		Error struct{ Code, Message string }
	}
	if err := xml.Unmarshal([]byte(body), &e); err != nil {
		t.Fatalf("not an AWS XML error: %v\n%s", err, body)
	}
	return e.Error.Code, e.Error.Message
}

var listTables = reqSpec{service: "dynamodb", ctype: json10, target: "DynamoDB_20120810.ListTables", body: "{}"}

func TestForwardsJSONRequestReSigned(t *testing.T) {
	t.Parallel()
	h := newHarness(t)

	sp := listTables
	sp.headers = map[string]string{"User-Agent": "aws-cli/2.99 test"}
	req := h.signed(t, sp)
	// Unsigned extras an agent could add: a hop-by-hop header and a smuggled session token.
	req.Header.Set("X-Amz-Security-Token", "attacker-token")
	req.Header.Set("Connection", "keep-alive, X-Hop")
	req.Header.Set("X-Hop", "1")

	resp, body := do(t, req)
	if resp.StatusCode != 200 || body != `{"TableNames":[]}` {
		t.Fatalf("response = %d %q", resp.StatusCode, body)
	}
	if resp.Header.Get("X-Amzn-Requestid") != "up-1" {
		t.Errorf("upstream response header not relayed: %v", resp.Header)
	}

	c := h.up.last(t)
	if got := c.req.URL.String(); got != "https://dynamodb.ap-south-1.amazonaws.com/" {
		t.Errorf("upstream URL = %s", got)
	}
	if c.req.Host != "dynamodb.ap-south-1.amazonaws.com" {
		t.Errorf("upstream Host = %q", c.req.Host)
	}
	if string(c.body) != "{}" || c.req.Method != "POST" {
		t.Errorf("upstream got %s %q", c.req.Method, c.body)
	}
	auth, err := sigv4.ParseAuthorization(c.req.Header.Get("Authorization"))
	if err != nil {
		t.Fatalf("outbound Authorization: %v", err)
	}
	if auth.AccessKeyID != roleKey || auth.Service != "dynamodb" || auth.Region != "ap-south-1" {
		t.Errorf("outbound signed as %+v, want role key in dynamodb/ap-south-1", auth)
	}
	if got := c.req.Header.Get("X-Amz-Security-Token"); got != roleToken {
		t.Errorf("X-Amz-Security-Token = %q, want the role token", got)
	}
	if _, err := sigv4.VerifyAt(c.req, c.body, roleSecret, time.Now()); err != nil {
		t.Errorf("outbound signature does not verify against the role secret: %v", err)
	}
	for _, name := range []string{"X-Hop", "Connection"} {
		if v := c.req.Header.Get(name); v != "" {
			t.Errorf("hop-by-hop header %s forwarded: %q", name, v)
		}
	}
	for k, vs := range c.req.Header {
		for _, v := range vs {
			for _, secret := range []string{placeholderKey, placeholderSecret, "attacker-token"} {
				if strings.Contains(v, secret) {
					t.Errorf("header %s leaks %q", k, secret)
				}
			}
		}
	}
	if c.req.Header.Get("User-Agent") != "aws-cli/2.99 test" || c.req.Header.Get("X-Amz-Target") != "DynamoDB_20120810.ListTables" {
		t.Errorf("end-to-end headers not forwarded: %v", c.req.Header)
	}
}

func TestForwardsQueryRequest(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.up.handler = func(*http.Request) (*http.Response, error) {
		return reply(200, "<GetCallerIdentityResponse/>", "Content-Type", "text/xml"), nil
	}
	req := h.signed(t, reqSpec{service: "sts", region: "us-east-1", ctype: formType,
		body: "Action=GetCallerIdentity&Version=2011-06-15"})
	resp, body := do(t, req)
	if resp.StatusCode != 200 || body != "<GetCallerIdentityResponse/>" {
		t.Fatalf("response = %d %q", resp.StatusCode, body)
	}
	c := h.up.last(t)
	if c.req.Host != "sts.us-east-1.amazonaws.com" || string(c.body) != "Action=GetCallerIdentity&Version=2011-06-15" {
		t.Errorf("upstream got host %q body %q", c.req.Host, c.body)
	}
	if _, err := sigv4.VerifyAt(c.req, c.body, roleSecret, time.Now()); err != nil {
		t.Errorf("outbound signature invalid: %v", err)
	}
}

func TestPayloadHashHeaderHandling(t *testing.T) {
	t.Parallel()
	sum := sha256.Sum256([]byte("{}"))
	hexHash := hex.EncodeToString(sum[:])

	tests := []struct{ name, header, want string }{
		{"none stays none", "", ""},
		{"hex is recomputed", "HEX", hexHash},
		{"unsigned payload kept", "UNSIGNED-PAYLOAD", "UNSIGNED-PAYLOAD"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			sp := listTables
			if tt.header != "" {
				sp.headers = map[string]string{"X-Amz-Content-Sha256": tt.header}
			}
			if resp, body := do(t, h.signed(t, sp)); resp.StatusCode != 200 {
				t.Fatalf("status %d: %s", resp.StatusCode, body)
			}
			c := h.up.last(t)
			if got := c.req.Header.Get("X-Amz-Content-Sha256"); got != tt.want {
				t.Errorf("forwarded x-amz-content-sha256 = %q, want %q", got, tt.want)
			}
			if _, err := sigv4.VerifyAt(c.req, c.body, roleSecret, time.Now()); err != nil {
				t.Errorf("outbound signature invalid: %v", err)
			}
		})
	}
}

func TestRejections(t *testing.T) {
	t.Parallel()

	tamper := func(r *http.Request) *http.Request {
		r.Body = io.NopCloser(strings.NewReader(`{"TableName":"x"}`))
		r.ContentLength = int64(len(`{"TableName":"x"}`))
		return r
	}

	tests := []struct {
		name     string
		mutate   func(*Config)
		build    func(t *testing.T, h *harness) *http.Request
		status   int
		wantCode string // JSON __type or Query Code
		wantMsg  string
		query    bool // response is Query XML
	}{
		{name: "tampered body", status: 403, wantCode: "InvalidSignatureException", wantMsg: "signature does not match",
			build: func(t *testing.T, h *harness) *http.Request { return tamper(h.signed(t, listTables)) }},
		{name: "tampered body, query protocol", status: 403, wantCode: "SignatureDoesNotMatch", query: true, wantMsg: "signature does not match",
			build: func(t *testing.T, h *harness) *http.Request {
				r := h.signed(t, reqSpec{service: "sts", ctype: formType, body: "Action=GetCallerIdentity"})
				r.Body = io.NopCloser(strings.NewReader("Action=AssumeRole"))
				r.ContentLength = int64(len("Action=AssumeRole"))
				return r
			}},
		{name: "wrong secret", status: 403, wantCode: "InvalidSignatureException",
			build: func(t *testing.T, h *harness) *http.Request {
				sp := listTables
				sp.secret = "some-other-secret"
				return h.signed(t, sp)
			}},
		{name: "valid signature but not this session's key id", status: 403, wantCode: "UnrecognizedClientException", wantMsg: "placeholder",
			build: func(t *testing.T, h *harness) *http.Request {
				sp := listTables
				sp.keyID = "LGMAOTHERSESSION000"
				return h.signed(t, sp)
			}},
		{name: "no Authorization header", status: 403, wantCode: "UnrecognizedClientException", wantMsg: "lagaam run",
			build: func(t *testing.T, h *harness) *http.Request {
				r, _ := http.NewRequest("POST", h.srv.URL+"/", strings.NewReader("{}"))
				r.Header.Set("Content-Type", json10)
				r.Header.Set("X-Amz-Target", "DynamoDB_20120810.ListTables")
				return r
			}},
		{name: "no Authorization header, query", status: 403, wantCode: "InvalidClientTokenId", query: true,
			build: func(t *testing.T, h *harness) *http.Request {
				r, _ := http.NewRequest("POST", h.srv.URL+"/", strings.NewReader("Action=GetCallerIdentity"))
				r.Header.Set("Content-Type", formType)
				return r
			}},
		{name: "body over the cap", status: 413, wantCode: "RequestEntityTooLargeException", wantMsg: "100 bytes",
			mutate: func(c *Config) { c.MaxBodyBytes = 100 },
			build: func(t *testing.T, h *harness) *http.Request {
				sp := listTables
				sp.body = strings.Repeat("x", 101)
				return h.signed(t, sp)
			}},
		{name: "service not supported yet", status: 403, wantCode: "AccessDeniedException", wantMsg: `"sqs"`,
			build: func(t *testing.T, h *harness) *http.Request {
				return h.signed(t, reqSpec{method: "GET", path: "/", service: "sqs"})
			}},
		{name: "region that is not a region", status: 403, wantCode: "AccessDeniedException", wantMsg: "not support",
			build: func(t *testing.T, h *harness) *http.Request {
				sp := listTables
				sp.region = "evil.example.com"
				return h.signed(t, sp)
			}},
		{name: "streaming payload signing", status: 501, wantCode: "NotImplementedException", wantMsg: "aws-chunked",
			build: func(t *testing.T, h *harness) *http.Request {
				sp := listTables
				sp.headers = map[string]string{"X-Amz-Content-Sha256": "STREAMING-UNSIGNED-PAYLOAD-TRAILER"}
				return h.signed(t, sp)
			}},
		{name: "policy denies", status: 403, wantCode: "AccessDeniedException", wantMsg: "dynamodb:DeleteTable",
			mutate: func(c *Config) {
				c.Policy = policyFunc(func(classify.Result) Decision { return Decision{Effect: Deny, Reason: "protected table."} })
			},
			build: func(t *testing.T, h *harness) *http.Request {
				sp := listTables
				sp.target = "DynamoDB_20120810.DeleteTable"
				return h.signed(t, sp)
			}},
		{name: "policy asks with a reason", status: 403, wantCode: "AccessDeniedException",
			wantMsg: "needs human approval (deleting needs your approval), and no approval service is configured",
			mutate: func(c *Config) {
				c.Policy = policyFunc(func(classify.Result) Decision {
					return Decision{Effect: Ask, Reason: "deleting needs your approval."}
				})
			},
			build: func(t *testing.T, h *harness) *http.Request { return h.signed(t, listTables) }},
		{name: "policy asks, approval unavailable", status: 403, wantCode: "AccessDeniedException", wantMsg: "needs human approval",
			mutate: func(c *Config) {
				c.Policy = policyFunc(func(classify.Result) Decision { return Decision{Effect: Ask} })
			},
			build: func(t *testing.T, h *harness) *http.Request { return h.signed(t, listTables) }},
		{name: "policy deny, query protocol", status: 403, wantCode: "AccessDenied", query: true, wantMsg: "iam:DeleteUser",
			mutate: func(c *Config) {
				c.Policy = policyFunc(func(classify.Result) Decision { return Decision{} }) // zero Decision denies
			},
			build: func(t *testing.T, h *harness) *http.Request {
				return h.signed(t, reqSpec{service: "iam", region: "us-east-1", ctype: formType, body: "Action=DeleteUser&UserName=bob"})
			}},
		{name: "role credentials unavailable", status: 503, wantCode: "ServiceUnavailableException", wantMsg: "role credentials",
			mutate: func(c *Config) { c.Credentials = staticCreds{err: errors.New("sso token expired")} },
			build:  func(t *testing.T, h *harness) *http.Request { return h.signed(t, listTables) }},
		{name: "upstream unreachable", status: 503, wantCode: "ServiceUnavailableException", wantMsg: "could not reach",
			mutate: func(c *Config) {
				c.Transport = rtFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("dial tcp: connection refused") })
			},
			build: func(t *testing.T, h *harness) *http.Request { return h.signed(t, listTables) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var muts []func(*Config)
			if tt.mutate != nil {
				muts = append(muts, tt.mutate)
			}
			h := newHarness(t, muts...)
			resp, body := do(t, tt.build(t, h))
			if resp.StatusCode != tt.status {
				t.Fatalf("status = %d, want %d\n%s", resp.StatusCode, tt.status, body)
			}
			var code, msg string
			if tt.query {
				code, msg = xmlCode(t, body)
			} else {
				code, msg = jsonCode(t, body)
			}
			if code != tt.wantCode {
				t.Errorf("code = %q, want %q", code, tt.wantCode)
			}
			if !strings.Contains(msg, tt.wantMsg) {
				t.Errorf("message = %q, want it to contain %q", msg, tt.wantMsg)
			}
			if resp.Header.Get("X-Amzn-Requestid") == "" {
				t.Error("error response has no request id")
			}
			if strings.Contains(body, "sso token expired") || strings.Contains(body, "connection refused") {
				t.Errorf("internal error text leaked to the agent: %s", body)
			}
			// Everything that is not a successful forward must never reach upstream; the
			// credentials and transport failure cases do reach RoundTrip or Retrieve only.
			if h.up.count() > 0 && tt.name != "upstream unreachable" {
				t.Errorf("upstream was called %d time(s) for a rejected request", h.up.count())
			}
		})
	}
}

type policyFunc func(classify.Result) Decision

func (f policyFunc) Decide(_ context.Context, c classify.Result) Decision { return f(c) }

func TestNewValidatesConfig(t *testing.T) {
	t.Parallel()
	good := Config{PlaceholderKeyID: "k", PlaceholderSecret: "s", Credentials: staticCreds{}}
	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{"no key id", func(c *Config) { c.PlaceholderKeyID = "" }},
		{"no secret", func(c *Config) { c.PlaceholderSecret = "" }},
		{"no credentials", func(c *Config) { c.Credentials = nil }},
	}
	if _, err := New(good); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := good
			tt.mutate(&cfg)
			if _, err := New(cfg); err == nil {
				t.Error("New() accepted an invalid config")
			}
		})
	}
}

func TestClientDisconnectCancelsUpstream(t *testing.T) {
	t.Parallel()
	started := make(chan struct{})
	canceled := make(chan error, 1)
	h := newHarness(t, func(c *Config) {
		c.Transport = rtFunc(func(r *http.Request) (*http.Response, error) {
			close(started)
			select {
			case <-r.Context().Done():
				canceled <- r.Context().Err()
				return nil, r.Context().Err()
			case <-time.After(10 * time.Second):
				canceled <- errors.New("upstream context never canceled")
				return nil, errors.New("timeout")
			}
		})
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := h.signed(t, listTables).WithContext(ctx)
	go func() { _, _ = http.DefaultClient.Do(req) }()

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("request never reached upstream")
	}
	cancel()
	select {
	case err := <-canceled:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("upstream saw %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("upstream was not canceled after the client disconnected")
	}
}

func TestResponseIsStreamed(t *testing.T) {
	t.Parallel()
	pr, pw := io.Pipe()
	release := make(chan struct{})
	go func() {
		_, _ = pw.Write([]byte("first"))
		<-release
		_, _ = pw.Write([]byte("second"))
		pw.Close()
	}()
	h := newHarness(t, func(c *Config) {
		c.Transport = rtFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/plain"}}, Body: pr}, nil
		})
	})

	resp, err := http.DefaultClient.Do(h.signed(t, listTables))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	got := make(chan string, 1)
	go func() {
		buf := make([]byte, 5)
		_, _ = io.ReadFull(resp.Body, buf)
		got <- string(buf)
	}()
	select {
	case s := <-got:
		if s != "first" {
			t.Fatalf("first chunk = %q", s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first chunk was not delivered while upstream was still writing: response is buffered")
	}
	close(release)
	rest, _ := io.ReadAll(resp.Body)
	if string(rest) != "second" {
		t.Errorf("rest = %q", rest)
	}
}

// S3 clients parse an XML <Error>; a JSON denial would reach the agent as an opaque 403.
func TestS3DenialIsXML(t *testing.T) {
	t.Parallel()
	h := newHarness(t, func(c *Config) {
		c.Policy = policyFunc(func(classify.Result) Decision { return Decision{Reason: "not allowed here."} })
	})
	resp, body := do(t, h.signed(t, reqSpec{method: "GET", path: "/bucket", service: "s3"}))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403\n%s", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/xml" {
		t.Errorf("Content-Type = %q, want application/xml", ct)
	}
	var e struct {
		Code, Message, RequestId string
	}
	if err := xml.Unmarshal([]byte(body), &e); err != nil {
		t.Fatalf("body is not an S3 <Error>: %v\n%s", err, body)
	}
	if e.Code != "AccessDenied" || !strings.Contains(e.Message, "s3:") || e.RequestId == "" {
		t.Errorf("unexpected error %+v", e)
	}
	if resp.Header.Get("X-Amz-Request-Id") == "" {
		t.Error("no x-amz-request-id header")
	}
	if h.up.count() > 0 {
		t.Errorf("upstream was called %d time(s)", h.up.count())
	}
}

// Lambda clients read the error type from X-Amzn-Errortype in a JSON body.
func TestLambdaDenialIsRESTJSON(t *testing.T) {
	t.Parallel()
	h := newHarness(t, func(c *Config) {
		c.Policy = policyFunc(func(classify.Result) Decision { return Decision{Reason: "not allowed here."} })
	})
	resp, body := do(t, h.signed(t, reqSpec{method: "GET", path: "/2015-03-31/functions", service: "lambda"}))
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get("X-Amzn-Errortype") != "AccessDeniedException" ||
		resp.Header.Get("Content-Type") != "application/json" {
		t.Errorf("lambda denial = %d %v %s", resp.StatusCode, resp.Header, body)
	}
}
