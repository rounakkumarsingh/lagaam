package sigv4

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

// signingTime is the fixed instant every generated request is signed at.
var signingTime = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

const (
	differentialSeeds = 200
	secretAlphabet    = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)

// signed is a request signed by the SDK signer and round-tripped through the HTTP wire
// format, so it has the shape net/http gives the proxy: Host in req.Host, URL with only path
// and query, Authorization and X-Amz-* in Header.
type signed struct {
	req     *http.Request
	body    []byte
	secret  string
	keyID   string
	service string
	region  string
	payload string // payload hash the SDK signed with
	hexHdr  bool   // whether x-amz-content-sha256 carries the hex body hash
}

var (
	pathSegs = []string{
		"a", "tables", "my table", "ü", "a:b", "x!y", "p+q", "50%", "a b c", "~tilde", "dot.dot",
		"under_score", "a=b", "a&b", "a,b", "UPPER", "2015-03-31", "fn(1)", "it's",
	}
	valueChars = []string{"a", "B", "7", " ", "+", "&", "=", "/", "ü", "~", "-", "_", ".", "*", "%", "'"}
	services   = []string{"dynamodb", "sts", "iam", "ec2", "lambda", "s3", "logs", "rds"}
	regions    = []string{"us-east-1", "ap-south-1", "eu-west-2"}
	methods    = []string{"GET", "POST", "PUT", "DELETE", "PATCH"}
)

func randString(r *rand.Rand, alphabet []string, minLen, maxLen int) string {
	n := minLen + r.IntN(maxLen-minLen+1)
	var b strings.Builder
	for range n {
		b.WriteString(alphabet[r.IntN(len(alphabet))])
	}
	return b.String()
}

func randToken(r *rand.Rand, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = secretAlphabet[r.IntN(len(secretAlphabet))]
	}
	return string(b)
}

func signWith(s signed, req *http.Request) error {
	creds := aws.Credentials{AccessKeyID: s.keyID, SecretAccessKey: s.secret}
	return v4.NewSigner().SignHTTP(context.Background(), creds, req, s.payload, s.service, s.region, signingTime,
		func(o *v4.SignerOptions) { o.DisableURIPathEscaping = s.service == "s3" })
}

// genSigned builds a random request for the given seed and signs it with the SDK signer.
func genSigned(t *testing.T, seed uint64) signed {
	t.Helper()
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))

	s := signed{
		secret:  randToken(r, 40),
		keyID:   "LGMA" + strings.ToUpper(randToken(r, 16)),
		service: services[r.IntN(len(services))],
		region:  regions[r.IntN(len(regions))],
	}

	method := methods[r.IntN(len(methods))]
	if method != "GET" && method != "DELETE" && r.IntN(4) > 0 {
		s.body = []byte(randString(r, valueChars, 0, 48))
	}

	// Path: 0..4 segments; never empty segments, "." or "..", so SDK and spec agree.
	var segs []string
	for range r.IntN(5) {
		segs = append(segs, pathSegs[r.IntN(len(pathSegs))])
	}
	u := url.URL{Scheme: "https", Path: "/" + strings.Join(segs, "/")}
	if r.IntN(2) == 0 {
		u.Host = fmt.Sprintf("%s.%s.amazonaws.com", s.service, s.region)
	} else {
		u.Host = fmt.Sprintf("127.0.0.1:%d", 20000+r.IntN(20000))
	}
	// Query: unique keys only. The SDK does not sort the values of a repeated key, the spec does.
	q := url.Values{}
	for i := range r.IntN(4) {
		q.Set(fmt.Sprintf("k%d%s", i, randString(r, valueChars[:7], 0, 2)), randString(r, valueChars, 0, 6))
	}
	u.RawQuery = q.Encode()

	client, err := http.NewRequest(method, u.String(), bytes.NewReader(s.body))
	if err != nil {
		t.Fatalf("seed %d: NewRequest: %v", seed, err)
	}
	if len(s.body) == 0 {
		client.Body, client.ContentLength = http.NoBody, 0
	}
	client.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	if r.IntN(2) == 0 {
		client.Header.Set("X-Amz-Target", "Svc_20120810.Op"+randString(r, valueChars[:3], 1, 4))
	}
	for i := range r.IntN(3) {
		client.Header.Set(fmt.Sprintf("X-Custom-%d", i), "v"+randString(r, []string{"a", "b", "  ", "x", "9"}, 1, 6)+"z")
	}

	sum := sha256.Sum256(s.body)
	s.payload = hex.EncodeToString(sum[:])
	s.hexHdr = s.service == "s3" || r.IntN(2) == 0
	if s.hexHdr {
		client.Header.Set("X-Amz-Content-Sha256", s.payload)
	}

	if err := signWith(s, client); err != nil {
		t.Fatalf("seed %d: SignHTTP: %v", seed, err)
	}

	var wire bytes.Buffer
	if err := client.Write(&wire); err != nil {
		t.Fatalf("seed %d: Write: %v", seed, err)
	}
	s.req, err = http.ReadRequest(bufio.NewReader(&wire))
	if err != nil {
		t.Fatalf("seed %d: ReadRequest: %v", seed, err)
	}
	s.req.Body = http.NoBody
	return s
}

func (s signed) clone() signed {
	c := s
	c.req = s.req.Clone(context.Background())
	c.body = bytes.Clone(s.body)
	return c
}

func (s signed) verify(now time.Time) (Authorization, error) {
	return VerifyAt(s.req, s.body, s.secret, now)
}

func seedName(seed uint64) string { return fmt.Sprintf("seed=%d", seed) }

// TestGeneratorMatchesSDK guards the test code itself: re-signing the wire-parsed request
// with the SDK must reproduce the same Authorization header. It does not call Verify.
func TestGeneratorMatchesSDK(t *testing.T) {
	t.Parallel()
	for seed := range uint64(differentialSeeds) {
		t.Run(seedName(seed), func(t *testing.T) {
			t.Parallel()
			s := genSigned(t, seed)
			want := s.req.Header.Get("Authorization")

			re := s.req.Clone(context.Background())
			re.Header.Del("Authorization")
			re.Header.Del("X-Amz-Date")
			if err := signWith(s, re); err != nil {
				t.Fatalf("re-sign: %v", err)
			}
			if got := re.Header.Get("Authorization"); got != want {
				t.Fatalf("round-tripped request signs differently:\n got: %s\nwant: %s", got, want)
			}
		})
	}
}

// TestVerifyDifferential signs random requests with the SDK signer; Verify must accept them.
func TestVerifyDifferential(t *testing.T) {
	t.Parallel()
	for seed := range uint64(differentialSeeds) {
		t.Run(seedName(seed), func(t *testing.T) {
			t.Parallel()
			s := genSigned(t, seed)
			auth, err := s.verify(signingTime.Add(time.Minute))
			if err != nil {
				t.Fatalf("VerifyAt() error = %v\nAuthorization: %s\nrequest: %s %s Host=%s",
					err, s.req.Header.Get("Authorization"), s.req.Method, s.req.RequestURI, s.req.Host)
			}
			if auth.AccessKeyID != s.keyID || auth.Service != s.service || auth.Region != s.region || auth.Date != "20261217" {
				t.Errorf("VerifyAt() returned %+v, want key %q service %q region %q", auth, s.keyID, s.service, s.region)
			}
		})
	}
}

// TestVerifyTonightsRequests covers the two calls Day 1 must pass, written out by hand.
func TestVerifyTonightsRequests(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, service, target, contentType, body string
	}{
		{"sts GetCallerIdentity (Query)", "sts", "",
			"application/x-www-form-urlencoded; charset=utf-8", "Action=GetCallerIdentity&Version=2011-06-15"},
		{"dynamodb ListTables (JSON 1.0)", "dynamodb", "DynamoDB_20120810.ListTables",
			"application/x-amz-json-1.0", "{}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			body := []byte(tt.body)
			req, err := http.NewRequest("POST", "http://127.0.0.1:43111/", bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", tt.contentType)
			if tt.target != "" {
				req.Header.Set("X-Amz-Target", tt.target)
			}
			sum := sha256.Sum256(body)
			s := signed{
				keyID: "LGMAEXAMPLEKEYID000", secret: "placeholder-secret-placeholder-secret-0000",
				service: tt.service, region: "ap-south-1", payload: hex.EncodeToString(sum[:]),
			}
			if err := signWith(s, req); err != nil {
				t.Fatal(err)
			}
			var wire bytes.Buffer
			if err := req.Write(&wire); err != nil {
				t.Fatal(err)
			}
			srv, err := http.ReadRequest(bufio.NewReader(&wire))
			if err != nil {
				t.Fatal(err)
			}
			auth, err := VerifyAt(srv, body, s.secret, signingTime.Add(time.Second))
			if err != nil {
				t.Fatalf("VerifyAt() error = %v", err)
			}
			if auth.AccessKeyID != s.keyID || auth.Service != tt.service {
				t.Errorf("VerifyAt() = %+v", auth)
			}
		})
	}
}

type mutation struct {
	name    string
	want    error // error the mutated request must wrap
	mutate  func(s *signed)
	applies func(s signed) bool // nil means always
}

// TestVerifyMutations changes one signed element at a time; Verify must reject every one.
func TestVerifyMutations(t *testing.T) {
	t.Parallel()

	muts := []mutation{
		{name: "method", want: ErrSignatureMismatch, mutate: func(s *signed) {
			if s.req.Method == "GET" {
				s.req.Method = "DELETE"
			} else {
				s.req.Method = "GET"
			}
		}},
		{name: "path appended", want: ErrSignatureMismatch, mutate: func(s *signed) {
			s.req.URL.Path += "/x"
			s.req.URL.RawPath = ""
		}},
		{name: "path replaced", want: ErrSignatureMismatch, mutate: func(s *signed) {
			s.req.URL.Path, s.req.URL.RawPath = "/zz", ""
		}},
		{name: "query param added", want: ErrSignatureMismatch, mutate: func(s *signed) {
			if s.req.URL.RawQuery != "" {
				s.req.URL.RawQuery += "&"
			}
			s.req.URL.RawQuery += "zz=1"
		}},
		{name: "query value changed", want: ErrSignatureMismatch,
			applies: func(s signed) bool { return s.req.URL.RawQuery != "" },
			mutate:  func(s *signed) { s.req.URL.RawQuery += "x" }},
		{name: "Host changed", want: ErrSignatureMismatch, mutate: func(s *signed) { s.req.Host = "evil.example.com" }},
		{name: "Content-Type changed", want: ErrSignatureMismatch, mutate: func(s *signed) {
			s.req.Header.Set("Content-Type", "text/plain")
		}},
		{name: "body byte appended", want: ErrSignatureMismatch, mutate: func(s *signed) { s.body = append(s.body, 'x') }},
		{name: "body byte flipped", want: ErrSignatureMismatch,
			applies: func(s signed) bool { return len(s.body) > 0 },
			mutate:  func(s *signed) { s.body[0] ^= 0xff }},
		{name: "signature changed", want: ErrSignatureMismatch, mutate: func(s *signed) {
			h := s.req.Header.Get("Authorization")
			i := strings.LastIndex(h, "Signature=") + len("Signature=")
			flip := "0"
			if h[i] == '0' {
				flip = "1"
			}
			s.req.Header.Set("Authorization", h[:i]+flip+h[i+1:])
		}},
		{name: "wrong secret", want: ErrSignatureMismatch, mutate: func(s *signed) { s.secret += "x" }},
		{name: "X-Amz-Date changed", want: ErrSignatureMismatch, mutate: func(s *signed) {
			s.req.Header.Set("X-Amz-Date", "20261217T100001Z")
		}},
		{name: "signed header removed", want: ErrMissingHeader, mutate: func(s *signed) {
			s.req.Header.Del("Content-Type")
		}},
		{name: "Authorization removed", want: ErrMalformed, mutate: func(s *signed) {
			s.req.Header.Del("Authorization")
		}},
		{name: "Authorization garbage", want: ErrMalformed, mutate: func(s *signed) {
			s.req.Header.Set("Authorization", "Bearer abc")
		}},
		{name: "signed custom header value changed", want: ErrSignatureMismatch,
			applies: func(s signed) bool { return s.req.Header.Get("X-Custom-0") != "" },
			mutate: func(s *signed) {
				s.req.Header.Set("X-Custom-0", s.req.Header.Get("X-Custom-0")+"x")
			}},
		// The signature only covers the x-amz-content-sha256 header value, so a tampered body
		// must be caught by comparing it with that header.
		{name: "body tampered while x-amz-content-sha256 still carries the old hash", want: ErrSignatureMismatch,
			applies: func(s signed) bool { return s.hexHdr },
			mutate:  func(s *signed) { s.body = append(s.body, 'x') }},
	}
	for _, m := range muts {
		t.Run(m.name, func(t *testing.T) {
			t.Parallel()
			ran := 0
			for seed := range uint64(differentialSeeds) {
				base := genSigned(t, seed)
				if m.applies != nil && !m.applies(base) {
					continue
				}
				s := base.clone()
				m.mutate(&s)
				_, err := s.verify(signingTime.Add(time.Minute))
				if !errors.Is(err, m.want) {
					t.Fatalf("%s: VerifyAt() error = %v, want errors.Is %v\nAuthorization: %s",
						seedName(seed), err, m.want, base.req.Header.Get("Authorization"))
				}
				ran++
			}
			if ran == 0 {
				t.Fatal("mutation never applied to any generated request")
			}
		})
	}
}

// TestVerifyNegativeControls checks that things the signature does not cover are not rejected.
func TestVerifyNegativeControls(t *testing.T) {
	t.Parallel()
	for seed := range uint64(differentialSeeds) {
		t.Run(seedName(seed), func(t *testing.T) {
			t.Parallel()
			s := genSigned(t, seed)
			a, err := ParseAuthorization(s.req.Header.Get("Authorization"))
			if err != nil {
				t.Fatalf("test needs a working ParseAuthorization: %v", err)
			}
			if slices.Contains(a.SignedHeaders, "x-unsigned") || slices.Contains(a.SignedHeaders, "user-agent") {
				t.Fatal("generator signed a header the control expects to be unsigned")
			}
			s.req.Header.Set("X-Unsigned", "anything")
			s.req.Header.Set("User-Agent", "changed/1.0")
			if _, err := s.verify(signingTime.Add(time.Minute)); err != nil {
				t.Errorf("changes to unsigned headers must not matter, got %v", err)
			}
		})
	}
}

func TestVerifyClockSkew(t *testing.T) {
	t.Parallel()
	s := genSigned(t, 7)
	tests := []struct {
		name string
		now  time.Time
		want error
	}{
		{"exactly at signing time", signingTime, nil},
		{"14 minutes later", signingTime.Add(14 * time.Minute), nil},
		{"14 minutes earlier", signingTime.Add(-14 * time.Minute), nil},
		{"16 minutes later", signingTime.Add(16 * time.Minute), ErrExpired},
		{"16 minutes earlier", signingTime.Add(-16 * time.Minute), ErrExpired},
		{"a day later", signingTime.Add(24 * time.Hour), ErrExpired},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := s.clone().verify(tt.now)
			if tt.want == nil && err != nil {
				t.Errorf("VerifyAt() error = %v, want nil", err)
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Errorf("VerifyAt() error = %v, want errors.Is %v", err, tt.want)
			}
		})
	}
}
