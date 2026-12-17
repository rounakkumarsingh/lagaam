package proxy

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rounakkumarsingh/lagaam/internal/classify"
)

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestNewCaptureSanitizes(t *testing.T) {
	t.Parallel()

	t.Run("json protocol", func(t *testing.T) {
		t.Parallel()
		r, _ := http.NewRequest("POST", "http://127.0.0.1:1/path?x=1", nil)
		r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=LGMASECRETKEYID/20261217/ap-south-1/dynamodb/aws4_request, Signature=abc")
		r.Header.Set("X-Amz-Security-Token", "TOKEN-123")
		r.Header.Set("X-Amz-Date", "20261217T100000Z")
		r.Header.Set("Cookie", "session=hunter2")
		r.Header.Set("X-Amz-Content-Sha256", strings.Repeat("a", 64))
		r.Header.Set("X-Amz-Target", "DynamoDB_20120810.PutItem")
		r.Header.Set("User-Agent", "aws-cli/2.99")
		body := []byte(`{"TableName":"users","Item":{"password":{"S":"hunter2"}}}`)
		res := classify.Result{Service: "dynamodb", Region: "ap-south-1", Operation: "PutItem", Protocol: classify.ProtocolJSON}

		c := newCapture(r, body, res)
		out := mustJSON(t, c)
		for _, secret := range []string{"hunter2", "TOKEN-123", "LGMASECRETKEYID", "Signature=abc", "20261217T100000Z", strings.Repeat("a", 64), "users"} {
			if strings.Contains(out, secret) {
				t.Errorf("capture leaks %q: %s", secret, out)
			}
		}
		if c.BodyLength != len(body) || c.Operation != "PutItem" || c.Service != "dynamodb" || c.Protocol != "json" {
			t.Errorf("capture = %+v", c)
		}
		if c.Header["X-Amz-Target"][0] != "DynamoDB_20120810.PutItem" || c.Header["User-Agent"][0] != "aws-cli/2.99" {
			t.Errorf("useful headers missing: %v", c.Header)
		}
		if c.Header["X-Amz-Content-Sha256"][0] != "<sha256>" {
			t.Errorf("hex content hash not masked: %v", c.Header["X-Amz-Content-Sha256"])
		}
		if c.Resource != "" {
			t.Errorf("Resource = %q, want empty when the classifier found none", c.Resource)
		}
		if c.Path != "/path" || c.Query != "x=1" {
			t.Errorf("path/query = %q %q", c.Path, c.Query)
		}
	})

	t.Run("query protocol keeps only Action and Version", func(t *testing.T) {
		t.Parallel()
		r, _ := http.NewRequest("POST", "http://127.0.0.1:1/?Secret=urlsecret", nil)
		r.Header.Set("Content-Type", formType)
		body := []byte("Action=CreateUser&Version=2010-05-08&UserName=alice&Password=hunter2")
		res := classify.Result{Service: "iam", Region: "us-east-1", Operation: "CreateUser", Protocol: classify.ProtocolQuery}

		c := newCapture(r, body, res)
		out := mustJSON(t, c)
		for _, secret := range []string{"hunter2", "alice", "urlsecret", "UserName", "Password"} {
			if strings.Contains(out, secret) {
				t.Errorf("capture leaks %q: %s", secret, out)
			}
		}
		if c.Action != "CreateUser" || c.Version != "2010-05-08" || c.Query != "" {
			t.Errorf("capture = %+v", c)
		}
	})
}

func TestNewCaptureRecordsResource(t *testing.T) {
	t.Parallel()
	r, _ := http.NewRequest("GET", "http://127.0.0.1:1/bucket?list-type=2", nil)
	res := classify.Result{Service: "s3", Region: "ap-south-1", Operation: "ListObjectsV2", Resource: "bucket", Protocol: classify.ProtocolRESTXML}
	if c := newCapture(r, nil, res); c.Resource != "bucket" || !strings.Contains(mustJSON(t, c), `"resource":"bucket"`) {
		t.Errorf("capture = %+v", c)
	}
}

func TestFileRecorder(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "fixtures")
	rec, err := NewFileRecorder(dir)
	if err != nil {
		t.Fatal(err)
	}
	c := Capture{Service: "dynamodb", Operation: "ListTables", Header: map[string][]string{}}
	for range 2 {
		if err := rec.Record(c); err != nil {
			t.Fatal(err)
		}
	}
	// A new recorder on the same directory must continue, not overwrite.
	rec2, err := NewFileRecorder(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := rec2.Record(c); err != nil {
		t.Fatal(err)
	}
	// Hostile names stay inside the directory.
	if err := rec2.Record(Capture{Service: "../../etc", Operation: "a/b\x00c", Header: map[string][]string{}}); err != nil {
		t.Fatal(err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	want := []string{"______etc-a_b_c-001.json", "dynamodb-ListTables-001.json", "dynamodb-ListTables-002.json", "dynamodb-ListTables-003.json"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Errorf("files = %v, want %v", names, want)
	}
	data, err := os.ReadFile(filepath.Join(dir, "dynamodb-ListTables-001.json"))
	if err != nil {
		t.Fatal(err)
	}
	var back Capture
	if err := json.Unmarshal(data, &back); err != nil || back.Operation != "ListTables" {
		t.Errorf("fixture does not round-trip: %v %+v", err, back)
	}
}

type recorderFunc func(Capture) error

func (f recorderFunc) Record(c Capture) error { return f(c) }

func TestProxyRecordsAndSurvivesRecorderFailure(t *testing.T) {
	t.Parallel()

	t.Run("records allowed and denied requests, never credentials", func(t *testing.T) {
		t.Parallel()
		rec, err := NewFileRecorder(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		var captured []Capture
		h := newHarness(t, func(c *Config) {
			c.Recorder = recorderFunc(func(cap Capture) error {
				captured = append(captured, cap)
				return rec.Record(cap)
			})
			c.Policy = policyFunc(func(r classify.Result) Decision {
				if r.Operation == "DeleteTable" {
					return Decision{Effect: Deny, Reason: "no."}
				}
				return Decision{Effect: Allow}
			})
		})
		if resp, _ := do(t, h.signed(t, listTables)); resp.StatusCode != 200 {
			t.Fatalf("status %d", resp.StatusCode)
		}
		del := listTables
		del.target = "DynamoDB_20120810.DeleteTable"
		if resp, _ := do(t, h.signed(t, del)); resp.StatusCode != 403 {
			t.Fatalf("status %d", resp.StatusCode)
		}
		if len(captured) != 2 || captured[0].Operation != "ListTables" || captured[1].Operation != "DeleteTable" {
			t.Fatalf("captured %+v", captured)
		}
		for _, c := range captured {
			if _, ok := c.Header["Authorization"]; ok {
				t.Error("Authorization header recorded")
			}
			if strings.Contains(mustJSON(t, c), placeholderKey) {
				t.Error("placeholder key id recorded")
			}
		}
	})

	t.Run("unauthenticated requests are not recorded", func(t *testing.T) {
		t.Parallel()
		n := 0
		h := newHarness(t, func(c *Config) { c.Recorder = recorderFunc(func(Capture) error { n++; return nil }) })
		sp := listTables
		sp.secret = "wrong"
		do(t, h.signed(t, sp))
		if n != 0 {
			t.Errorf("recorded %d unauthenticated requests", n)
		}
	})

	t.Run("a failing recorder does not fail the request", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t, func(c *Config) {
			c.Recorder = recorderFunc(func(Capture) error { return errors.New("disk full") })
		})
		resp, body := do(t, h.signed(t, listTables))
		if resp.StatusCode != 200 || strings.Contains(body, "disk full") {
			t.Errorf("status %d body %q", resp.StatusCode, body)
		}
	})
}
