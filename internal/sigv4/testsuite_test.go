package sigv4

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// knownDifferences are suite cases the verifier deliberately or knowingly does not match,
// with why. The test fails if one of them starts matching, so the list cannot go stale.
var knownDifferences = map[string]string{
	// The verifier signs the path as it arrived. It does not collapse "//" or resolve "."
	// and ".." first, so a client that normalises before signing is refused (fail closed).
	"get-relative-normalized":            "path normalisation",
	"get-relative-relative-normalized":   "path normalisation",
	"get-slash-dot-slash-normalized":     "path normalisation",
	"get-slash-normalized":               "path normalisation",
	"get-slash-pointless-dot-normalized": "path normalisation",
	"get-slashes-normalized":             "path normalisation",
	// The suite writes these paths unencoded and encodes them once. On the wire a client
	// sends them already encoded, and SigV4 encodes that a second time.
	"get-space-normalized":   "unencoded request target",
	"get-space-unnormalized": "unencoded request target",
	"get-utf8":               "unencoded request target",
	// Its canonical request is dated 2021 and its signed request 2015, and the secret
	// behind the signature is not published.
	"double-encode-path": "inconsistent vector",
}

// suiteRequest parses the suite's request files, which are HTTP-like but allow spaces and
// raw UTF-8 in the target.
func suiteRequest(t *testing.T, text string) (*http.Request, []byte) {
	t.Helper()
	head, body, _ := strings.Cut(strings.ReplaceAll(text, "\r\n", "\n"), "\n\n")
	lines := strings.Split(strings.TrimRight(head, "\n"), "\n")
	method, rest, _ := strings.Cut(lines[0], " ")
	target := rest
	if i := strings.LastIndex(rest, " HTTP/"); i >= 0 {
		target = rest[:i]
	}
	path, query, _ := strings.Cut(target, "?")
	decoded, err := url.PathUnescape(path)
	if err != nil {
		t.Fatal(err)
	}
	req := &http.Request{Method: method, Header: http.Header{}, URL: &url.URL{Scheme: "https", Path: decoded, RawPath: path, RawQuery: query}}
	last := ""
	for _, line := range lines[1:] {
		if last != "" && (strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")) {
			v := req.Header[last]
			v[len(v)-1] += " " + line
			continue
		}
		name, value, _ := strings.Cut(line, ":")
		if strings.EqualFold(name, "host") {
			req.Host = strings.TrimSpace(value)
			continue
		}
		last = http.CanonicalHeaderKey(name)
		req.Header.Add(name, value)
	}
	req.ContentLength = int64(len(body))
	return req, []byte(body)
}

// The published AWS SigV4 vectors: our canonical request and verification must agree.
func TestPublishedVectors(t *testing.T) {
	t.Parallel()
	const dir = "testdata/aws-signing-test-suite"
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		ran++
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			read := func(file string) string {
				b, err := os.ReadFile(filepath.Join(dir, name, file))
				if err != nil {
					t.Fatal(err)
				}
				return string(b)
			}
			var ctx struct {
				Credentials struct {
					Secret string `json:"secret_access_key"`
				} `json:"credentials"`
				Timestamp time.Time `json:"timestamp"`
			}
			// The two migrated double-encoding cases carry no context file.
			ctx.Credentials.Secret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
			if b, err := os.ReadFile(filepath.Join(dir, name, "context.json")); err == nil {
				if err := json.Unmarshal(b, &ctx); err != nil {
					t.Fatal(err)
				}
			}
			req, body := suiteRequest(t, read("header-signed-request.txt"))
			if ctx.Timestamp.IsZero() {
				ctx.Timestamp, _ = time.Parse("20060102T150405Z", req.Header.Get("X-Amz-Date"))
			}
			auth, err := ParseAuthorization(req.Header.Get("Authorization"))
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(body)
			hash := hex.EncodeToString(sum[:])
			if h := req.Header.Get("X-Amz-Content-Sha256"); h != "" {
				hash = h
			}
			canonical, err := CanonicalRequest(req, auth.SignedHeaders, hash, true)
			if err != nil {
				t.Fatal(err)
			}
			want := strings.TrimRight(read("header-canonical-request.txt"), "\n")
			_, verifyErr := VerifyAt(req, body, ctx.Credentials.Secret, ctx.Timestamp)
			matches := canonical == want && verifyErr == nil
			switch why, known := knownDifferences[name]; {
			case known && matches:
				t.Errorf("now matches; remove it from knownDifferences (%s)", why)
			case !known && !matches:
				t.Errorf("verify: %v\ncanonical request:\n%q\nwant:\n%q", verifyErr, canonical, want)
			}
		})
	}
	if ran < 40 {
		t.Errorf("only %d vectors found", ran)
	}
}
