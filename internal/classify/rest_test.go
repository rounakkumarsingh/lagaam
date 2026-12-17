package classify

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// request builds what an S3 or Lambda client would send to the proxy.
func restReq(t *testing.T, method, target string, headers map[string]string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, "http://127.0.0.1:43111"+target, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return req
}

func TestRESTClassification(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		service  string
		method   string
		target   string
		headers  map[string]string
		wantOp   string
		wantRes  string
		wantType Protocol
	}{
		// S3: the requests the AWS CLI and boto3 actually send.
		{name: "ls: list buckets", service: "s3", method: "GET", target: "/", wantOp: "ListBuckets"},
		{name: "list objects v2", service: "s3", method: "GET", target: "/my-bucket?list-type=2&prefix=a%2F&delimiter=%2F&encoding-type=url", wantOp: "ListObjectsV2", wantRes: "my-bucket"},
		{name: "list objects v1", service: "s3", method: "GET", target: "/my-bucket", wantOp: "ListObjects", wantRes: "my-bucket"},
		{name: "list objects, trailing slash", service: "s3", method: "GET", target: "/my-bucket/?list-type=2", wantOp: "ListObjectsV2", wantRes: "my-bucket"},
		{name: "head bucket", service: "s3", method: "HEAD", target: "/my-bucket", wantOp: "HeadBucket", wantRes: "my-bucket"},
		{name: "create bucket", service: "s3", method: "PUT", target: "/new-bucket", wantOp: "CreateBucket", wantRes: "new-bucket"},
		{name: "delete bucket", service: "s3", method: "DELETE", target: "/my-bucket", wantOp: "DeleteBucket", wantRes: "my-bucket"},
		{name: "bucket tagging is not CreateBucket", service: "s3", method: "PUT", target: "/my-bucket?tagging", wantOp: "PutBucketTagging", wantRes: "my-bucket"},
		{name: "get bucket location", service: "s3", method: "GET", target: "/my-bucket?location", wantOp: "GetBucketLocation", wantRes: "my-bucket"},
		{name: "get object", service: "s3", method: "GET", target: "/my-bucket/dir/key.txt", wantOp: "GetObject", wantRes: "my-bucket"},
		{name: "get object with x-id", service: "s3", method: "GET", target: "/my-bucket/key.txt?x-id=GetObject", wantOp: "GetObject", wantRes: "my-bucket"},
		{name: "put object", service: "s3", method: "PUT", target: "/my-bucket/key.txt", wantOp: "PutObject", wantRes: "my-bucket"},
		{name: "copy object is told by its header", service: "s3", method: "PUT", target: "/my-bucket/key.txt", headers: map[string]string{"x-amz-copy-source": "/src/key"}, wantOp: "CopyObject", wantRes: "my-bucket"},
		{name: "upload part", service: "s3", method: "PUT", target: "/my-bucket/key.txt?partNumber=1&uploadId=abc", wantOp: "UploadPart", wantRes: "my-bucket"},
		{name: "upload part copy", service: "s3", method: "PUT", target: "/my-bucket/key.txt?partNumber=1&uploadId=abc", headers: map[string]string{"x-amz-copy-source": "/src/key"}, wantOp: "UploadPartCopy", wantRes: "my-bucket"},
		{name: "delete object", service: "s3", method: "DELETE", target: "/my-bucket/key.txt", wantOp: "DeleteObject", wantRes: "my-bucket"},
		{name: "abort multipart upload is not DeleteObject", service: "s3", method: "DELETE", target: "/my-bucket/key.txt?uploadId=abc", wantOp: "AbortMultipartUpload", wantRes: "my-bucket"},
		{name: "list parts is not GetObject", service: "s3", method: "GET", target: "/my-bucket/key.txt?uploadId=abc", wantOp: "ListParts", wantRes: "my-bucket"},
		{name: "create multipart upload", service: "s3", method: "POST", target: "/my-bucket/key.txt?uploads", wantOp: "CreateMultipartUpload", wantRes: "my-bucket"},
		{name: "delete objects (batch)", service: "s3", method: "POST", target: "/my-bucket?delete", wantOp: "DeleteObjects", wantRes: "my-bucket"},
		{name: "get bucket analytics config", service: "s3", method: "GET", target: "/my-bucket?analytics&id=a1", wantOp: "GetBucketAnalyticsConfiguration", wantRes: "my-bucket"},
		{name: "list bucket analytics configs", service: "s3", method: "GET", target: "/my-bucket?analytics", wantOp: "ListBucketAnalyticsConfigurations", wantRes: "my-bucket"},
		{name: "key with encoded characters", service: "s3", method: "GET", target: "/my-bucket/a%20b/%E2%9C%93.txt", wantOp: "GetObject", wantRes: "my-bucket"},
		{name: "bucket name is decoded", service: "s3", method: "HEAD", target: "/my%2Dbucket", wantOp: "HeadBucket", wantRes: "my-bucket"},
		// A request that is no operation is unknown, never a guess.
		{name: "unmodelled method", service: "s3", method: "PATCH", target: "/my-bucket/key", wantOp: Unknown},
		{name: "object-level request with no key", service: "s3", method: "POST", target: "/my-bucket/", wantOp: Unknown},
		// The service ignores X-Amz-Target and Action, so must the classifier.
		{name: "X-Amz-Target cannot rename a delete", service: "s3", method: "DELETE", target: "/my-bucket/key.txt",
			headers: map[string]string{"X-Amz-Target": "S3.ListBuckets"}, wantOp: "DeleteObject", wantRes: "my-bucket"},
		{name: "Action cannot rename a delete", service: "s3", method: "DELETE", target: "/my-bucket?Action=ListBuckets", wantOp: "DeleteBucket", wantRes: "my-bucket"},
		// Lambda.
		{name: "list functions", service: "lambda", method: "GET", target: "/2015-03-31/functions", wantOp: "ListFunctions"},
		{name: "invoke", service: "lambda", method: "POST", target: "/2015-03-31/functions/my-fn/invocations?Qualifier=prod", wantOp: "Invoke", wantRes: "my-fn"},
		{name: "get function", service: "lambda", method: "GET", target: "/2015-03-31/functions/my-fn", wantOp: "GetFunction", wantRes: "my-fn"},
		{name: "delete function", service: "lambda", method: "DELETE", target: "/2015-03-31/functions/my-fn", wantOp: "DeleteFunction", wantRes: "my-fn"},
		{name: "create function", service: "lambda", method: "POST", target: "/2015-03-31/functions", wantOp: "CreateFunction"},
		{name: "function arn as the name", service: "lambda", method: "GET", target: "/2015-03-31/functions/arn:aws:lambda:ap-south-1:1:function:f/configuration", wantOp: "GetFunctionConfiguration", wantRes: "arn:aws:lambda:ap-south-1:1:function:f"},
		{name: "unknown lambda path", service: "lambda", method: "GET", target: "/nope", wantOp: Unknown},
		{name: "wrong method on a lambda path", service: "lambda", method: "PATCH", target: "/2015-03-31/functions", wantOp: Unknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := restReq(t, tt.method, tt.target, tt.headers)
			got := Classify(req, nil, scope(tt.service))
			if got.Operation != tt.wantOp {
				t.Fatalf("Operation = %q, want %q (result %+v)", got.Operation, tt.wantOp, got)
			}
			if got.Resource != tt.wantRes {
				t.Errorf("Resource = %q, want %q", got.Resource, tt.wantRes)
			}
			want := ProtocolRESTXML
			if tt.service == "lambda" {
				want = ProtocolRESTJSON
			}
			if got.Protocol != want {
				t.Errorf("Protocol = %v, want %v (even an unknown operation gets the service's error shape)", got.Protocol, want)
			}
		})
	}
}

// synth builds a request that satisfies exactly the demands of one route.
func synth(t *testing.T, r route) *http.Request {
	t.Helper()
	var b strings.Builder
	for _, s := range strings.Split(strings.TrimPrefix(r.Path, "/"), "/") {
		if s == "" {
			continue
		}
		b.WriteByte('/')
		switch {
		case strings.HasSuffix(s, "+}"):
			b.WriteString("some/key")
		case strings.HasPrefix(s, "{"):
			b.WriteString("name1")
		default:
			b.WriteString(s)
		}
	}
	path := b.String()
	if path == "" {
		path = "/"
	}
	q := url.Values{}
	for _, lit := range r.Query {
		k, v, hasValue := strings.Cut(lit, "=")
		if hasValue {
			q.Set(k, v)
		} else {
			q.Set(k, "")
		}
	}
	for _, k := range r.ReqQuery {
		q.Set(k, "v")
	}
	headers := map[string]string{}
	for _, h := range r.ReqHeader {
		headers[h] = "v"
	}
	target := path
	if len(q) > 0 {
		target += "?" + q.Encode()
	}
	return restReq(t, r.Method, target, headers)
}

// Every operation in the models must route to itself from a request built from its own
// template, and to nothing else. This is the correctness check DESIGN promises: a request
// that satisfies a route's demands is never mistaken for a different operation.
func TestEveryOperationRoutesToItself(t *testing.T) {
	t.Parallel()
	total := 0
	for service, routes := range restRoutes {
		for _, r := range routes {
			total++
			t.Run(service+"/"+r.Operation, func(t *testing.T) {
				t.Parallel()
				got, ok := classifyREST(service, synth(t, r))
				if !ok || got.operation != r.Operation {
					t.Fatalf("request built from %s %s routed to %q (matched=%v), want %s", r.Method, r.Path, got.operation, ok, r.Operation)
				}
				if r.Resource != "" && got.resource == "" {
					t.Errorf("no resource extracted for label %s", r.Resource)
				}
			})
		}
	}
	if total < 200 {
		t.Errorf("only %d routes checked; the generated tables look incomplete", total)
	}
}

// Dropping any one demand of a route must stop that route matching: the request is then
// another operation or unknown, never silently the original.
func TestDroppingADemandLeavesTheOperation(t *testing.T) {
	t.Parallel()
	for service, routes := range restRoutes {
		for _, r := range routes {
			t.Run(service+"/"+r.Operation, func(t *testing.T) {
				t.Parallel()
				for _, drop := range demands(r) {
					req := synth(t, r)
					switch drop.kind {
					case "q":
						q := req.URL.Query()
						q.Del(drop.name)
						req.URL.RawQuery = q.Encode()
					case "h":
						req.Header.Del(drop.name)
					}
					if got, ok := classifyREST(service, req); ok && got.operation == r.Operation {
						t.Errorf("%s still routed to itself without %s %q", r.Operation, drop.kind, drop.name)
					}
				}
			})
		}
	}
}

type demand struct{ kind, name string }

func demands(r route) []demand {
	var out []demand
	for _, q := range r.Query {
		k, _, _ := strings.Cut(q, "=")
		out = append(out, demand{"q", k})
	}
	for _, q := range r.ReqQuery {
		out = append(out, demand{"q", q})
	}
	for _, h := range r.ReqHeader {
		out = append(out, demand{"h", h})
	}
	return out
}

// The same request, the same answer, however the routes are ordered or the maps iterate.
func TestRoutingIsDeterministic(t *testing.T) {
	t.Parallel()
	req := restReq(t, "PUT", "/b/k", map[string]string{"x-amz-copy-source": "/a/b"})
	for i := 0; i < 50; i++ {
		got, ok := classifyREST("s3", req)
		if !ok || got.operation != "CopyObject" {
			t.Fatalf("run %d: %+v ok=%v", i, got, ok)
		}
	}
}

func TestExcludedOperationsAreNotRouted(t *testing.T) {
	t.Parallel()
	if _, ok := excludedOperations["s3:ListDirectoryBuckets"]; !ok {
		t.Error("ListDirectoryBuckets should be recorded as excluded")
	}
	for _, r := range restRoutes["s3"] {
		if r.Operation == "ListDirectoryBuckets" {
			t.Error("an excluded operation is in the route table")
		}
	}
}

func TestRESTProtocol(t *testing.T) {
	t.Parallel()
	for service, want := range map[string]Protocol{"s3": ProtocolRESTXML, "lambda": ProtocolRESTJSON, "dynamodb": ProtocolUnknown, "": ProtocolUnknown} {
		if got := RESTProtocol(service); got != want {
			t.Errorf("RESTProtocol(%q) = %v, want %v", service, got, want)
		}
	}
}

func FuzzClassifyREST(f *testing.F) {
	f.Add("GET", "/", "")
	f.Add("PUT", "/b/k?partNumber=1&uploadId=u", "x-amz-copy-source")
	f.Add("DELETE", "/b//k/%2F/%00", "")
	f.Add("POST", "/2015-03-31/functions/f/invocations", "")
	f.Fuzz(func(t *testing.T, method, target, header string) {
		u, err := url.Parse("http://127.0.0.1:1" + target)
		if err != nil || strings.ContainsAny(method, " \t\r\n") {
			t.Skip()
		}
		req := &http.Request{Method: method, URL: u, Header: http.Header{}}
		if header != "" {
			req.Header.Set(header, "v")
		}
		for _, svc := range []string{"s3", "lambda"} {
			got := Classify(req, nil, scope(svc))
			if got.Operation != Unknown && !opName.MatchString(got.Operation) {
				t.Fatalf("malformed operation %q", got.Operation)
			}
			if len(got.Resource) > maxResource || strings.ContainsAny(got.Resource, "\x00\n\r") {
				t.Fatalf("bad resource %q", got.Resource)
			}
		}
	})
}

func TestPathSegments(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in   string
		want []string
		ok   bool
	}{
		{"/", nil, true},
		{"", nil, true},
		{"/b", []string{"b"}, true},
		{"/b/", []string{"b"}, true}, // one trailing slash after the bucket
		{"/b/k", []string{"b", "k"}, true},
		{"/b/k/", []string{"b", "k", ""}, true}, // a key ending in a slash keeps it
		{"/b//k", []string{"b", "", "k"}, true},
		{"/b/a%2Fb", []string{"b", "a/b"}, true}, // an encoded slash stays inside one segment
		{"/b/%zz", nil, false},
	}
	for _, tt := range tests {
		got, ok := pathSegments(tt.in)
		if ok != tt.ok || strings.Join(got, "|") != strings.Join(tt.want, "|") {
			t.Errorf("pathSegments(%q) = %q, %v; want %q, %v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}
