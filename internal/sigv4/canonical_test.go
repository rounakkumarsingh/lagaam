package sigv4

import (
	"bufio"
	"errors"
	"net/http"
	"strings"
	"testing"
)

// hashOfEmptyJSON is hex(sha256("{}")).
const hashOfEmptyJSON = "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"

// clientReq builds a client-side request (URL carries the host, like the SDK sees it).
func clientReq(t *testing.T, method, rawURL string, hdr map[string][]string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, rawURL, nil)
	if err != nil {
		t.Fatalf("NewRequest(%q): %v", rawURL, err)
	}
	for k, vs := range hdr {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	return req
}

// serverReq parses raw HTTP bytes the way net/http does on the proxy's side: the URL holds
// only the path and query, Host is in req.Host and not in req.Header.
func serverReq(t *testing.T, raw string) *http.Request {
	t.Helper()
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
	if err != nil {
		t.Fatalf("ReadRequest: %v", err)
	}
	return req
}

func TestCanonicalRequest(t *testing.T) {
	t.Parallel()

	const iamDate = "20150830T123600Z"
	iamHeaders := map[string][]string{
		"Content-Type": {"application/x-www-form-urlencoded; charset=utf-8"},
		"X-Amz-Date":   {iamDate},
	}
	iamWant := "GET\n" +
		"/\n" +
		"Action=ListUsers&Version=2010-05-08\n" +
		"content-type:application/x-www-form-urlencoded; charset=utf-8\n" +
		"host:iam.amazonaws.com\n" +
		"x-amz-date:" + iamDate + "\n" +
		"\n" +
		"content-type;host;x-amz-date\n" +
		EmptyPayloadHash

	tests := []struct {
		name       string
		req        func(t *testing.T) *http.Request
		signed     []string
		payload    string
		escapePath bool
		want       string
	}{
		{
			name: "IAM ListUsers (AWS docs shape)",
			req: func(t *testing.T) *http.Request {
				return clientReq(t, "GET", "http://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", iamHeaders)
			},
			signed: []string{"content-type", "host", "x-amz-date"}, payload: EmptyPayloadHash, escapePath: true,
			want: iamWant,
		},
		{
			name: "signed header list unsorted and mixed case",
			req: func(t *testing.T) *http.Request {
				return clientReq(t, "GET", "http://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", iamHeaders)
			},
			signed: []string{"X-Amz-Date", "Host", "Content-Type"}, payload: EmptyPayloadHash, escapePath: true,
			want: iamWant,
		},
		{
			name: "header values trimmed and inner whitespace collapsed",
			req: func(t *testing.T) *http.Request {
				return clientReq(t, "GET", "http://example.amazonaws.com/", map[string][]string{"X-Custom": {"  a   b\t c  "}})
			},
			signed: []string{"host", "x-custom"}, payload: EmptyPayloadHash, escapePath: true,
			want: "GET\n/\n\nhost:example.amazonaws.com\nx-custom:a b c\n\nhost;x-custom\n" + EmptyPayloadHash,
		},
		{
			name: "repeated header values joined with comma",
			req: func(t *testing.T) *http.Request {
				return clientReq(t, "GET", "http://example.amazonaws.com/", map[string][]string{"X-Custom": {"a", " b "}})
			},
			signed: []string{"host", "x-custom"}, payload: EmptyPayloadHash, escapePath: true,
			want: "GET\n/\n\nhost:example.amazonaws.com\nx-custom:a,b\n\nhost;x-custom\n" + EmptyPayloadHash,
		},
		{
			name: "query sorted by key then value, encoded with %20 and unreserved kept",
			req: func(t *testing.T) *http.Request {
				return clientReq(t, "GET", "http://h.amazonaws.com/?b=2&a=2&a=1&c=&d=a%20b&e=a+b&f=%7E-._&g=*", nil)
			},
			signed: []string{"host"}, payload: EmptyPayloadHash, escapePath: true,
			want: "GET\n/\na=1&a=2&b=2&c=&d=a%20b&e=a%20b&f=~-._&g=%2A\nhost:h.amazonaws.com\n\nhost\n" + EmptyPayloadHash,
		},
		{
			name: "path is encoded twice for non-S3 services",
			req: func(t *testing.T) *http.Request {
				return clientReq(t, "GET", "http://h.amazonaws.com/my%20path/%C3%BC/a%2Fb", nil)
			},
			signed: []string{"host"}, payload: EmptyPayloadHash, escapePath: true,
			want: "GET\n/my%2520path/%25C3%25BC/a%252Fb\n\nhost:h.amazonaws.com\n\nhost\n" + EmptyPayloadHash,
		},
		{
			name: "path is encoded once for S3 (escapePath false)",
			req: func(t *testing.T) *http.Request {
				return clientReq(t, "GET", "http://h.amazonaws.com/my%20path/%C3%BC/a%2Fb", nil)
			},
			signed: []string{"host"}, payload: EmptyPayloadHash, escapePath: false,
			want: "GET\n/my%20path/%C3%BC/a%2Fb\n\nhost:h.amazonaws.com\n\nhost\n" + EmptyPayloadHash,
		},
		{
			name: "reserved path characters are percent-encoded in the second pass",
			req: func(t *testing.T) *http.Request {
				return clientReq(t, "GET", "http://h.amazonaws.com/a:b!c", nil)
			},
			signed: []string{"host"}, payload: EmptyPayloadHash, escapePath: true,
			want: "GET\n/a%3Ab%21c\n\nhost:h.amazonaws.com\n\nhost\n" + EmptyPayloadHash,
		},
		{
			name: "empty path becomes slash",
			req: func(t *testing.T) *http.Request {
				return clientReq(t, "GET", "http://h.amazonaws.com", nil)
			},
			signed: []string{"host"}, payload: EmptyPayloadHash, escapePath: true,
			want: "GET\n/\n\nhost:h.amazonaws.com\n\nhost\n" + EmptyPayloadHash,
		},
		{
			name: "Host comes from req.Host, not the URL",
			req: func(t *testing.T) *http.Request {
				r := clientReq(t, "GET", "http://127.0.0.1:9/", nil)
				r.Host = "dynamodb.ap-south-1.amazonaws.com"
				return r
			},
			signed: []string{"host"}, payload: EmptyPayloadHash, escapePath: true,
			want: "GET\n/\n\nhost:dynamodb.ap-south-1.amazonaws.com\n\nhost\n" + EmptyPayloadHash,
		},
		{
			name: "server-side parsed DynamoDB request (Host not in Header)",
			req: func(t *testing.T) *http.Request {
				return serverReq(t, "POST /?x=1 HTTP/1.1\r\nHost: 127.0.0.1:5000\r\n"+
					"Content-Type: application/x-amz-json-1.0\r\nX-Amz-Target: DynamoDB_20120810.ListTables\r\n"+
					"Content-Length: 2\r\n\r\n{}")
			},
			signed: []string{"content-type", "host", "x-amz-target"}, payload: hashOfEmptyJSON, escapePath: true,
			want: "POST\n/\nx=1\ncontent-type:application/x-amz-json-1.0\nhost:127.0.0.1:5000\n" +
				"x-amz-target:DynamoDB_20120810.ListTables\n\ncontent-type;host;x-amz-target\n" + hashOfEmptyJSON,
		},
		{
			name: "payload hash is used as given (UNSIGNED-PAYLOAD)",
			req: func(t *testing.T) *http.Request {
				return clientReq(t, "PUT", "http://h.amazonaws.com/b/k", nil)
			},
			signed: []string{"host"}, payload: "UNSIGNED-PAYLOAD", escapePath: false,
			want: "PUT\n/b/k\n\nhost:h.amazonaws.com\n\nhost\nUNSIGNED-PAYLOAD",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := CanonicalRequest(tt.req(t), tt.signed, tt.payload, tt.escapePath)
			if err != nil {
				t.Fatalf("CanonicalRequest() error = %v", err)
			}
			if got != tt.want {
				t.Errorf("CanonicalRequest() mismatch\n got: %q\nwant: %q", got, tt.want)
			}
		})
	}
}

func TestCanonicalRequestMissingSignedHeader(t *testing.T) {
	t.Parallel()
	req := clientReq(t, "GET", "http://h.amazonaws.com/", nil)
	_, err := CanonicalRequest(req, []string{"host", "x-amz-date"}, EmptyPayloadHash, true)
	if !errors.Is(err, ErrMissingHeader) {
		t.Errorf("CanonicalRequest() error = %v, want errors.Is ErrMissingHeader", err)
	}
}

func TestStringToSign(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, amzDate, scope, canonical, want string
	}{
		{
			name:      "short canonical request",
			amzDate:   "20261217T101500Z",
			scope:     "20261217/ap-south-1/dynamodb/aws4_request",
			canonical: "canon",
			want: "AWS4-HMAC-SHA256\n20261217T101500Z\n20261217/ap-south-1/dynamodb/aws4_request\n" +
				"7a5356659c5b128bf2a1cfa958aca12b66573ecc89e0089dd5a74018541868aa",
		},
		{
			name:      "empty canonical request hashes to the empty-body hash",
			amzDate:   "20150830T123600Z",
			scope:     "20150830/us-east-1/iam/aws4_request",
			canonical: "",
			want:      "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/iam/aws4_request\n" + EmptyPayloadHash,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := StringToSign(tt.amzDate, tt.scope, tt.canonical); got != tt.want {
				t.Errorf("StringToSign() = %q, want %q", got, tt.want)
			}
		})
	}
}
