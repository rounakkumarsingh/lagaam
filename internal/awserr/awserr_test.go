package awserr

import (
	"encoding/json"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/rounakkumarsingh/lagaam/internal/classify"
)

const rid = "11111111-2222-4333-8444-555555555555"

func TestBuildGolden(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		p           classify.Protocol
		status      int
		code, msg   string
		wantBody    string
		wantType    string // Content-Type
		wantErrType string // X-Amzn-Errortype, JSON only
	}{
		{"json access denied", classify.ProtocolJSON, 403, CodeAccessDenied, "denied by policy",
			`{"__type":"AccessDeniedException","message":"denied by policy"}`, "application/x-amz-json-1.0", "AccessDeniedException"},
		{"json bad key", classify.ProtocolJSON, 403, CodeInvalidClientTokenID, "bad key",
			`{"__type":"UnrecognizedClientException","message":"bad key"}`, "application/x-amz-json-1.0", "UnrecognizedClientException"},
		{"json bad signature", classify.ProtocolJSON, 403, CodeSignatureDoesNotMatch, "bad sig",
			`{"__type":"InvalidSignatureException","message":"bad sig"}`, "application/x-amz-json-1.0", "InvalidSignatureException"},
		{"json generic code gets Exception suffix", classify.ProtocolJSON, 500, CodeInternalFailure, "oops",
			`{"__type":"InternalFailureException","message":"oops"}`, "application/x-amz-json-1.0", "InternalFailureException"},
		{"json code already an exception", classify.ProtocolJSON, 400, "ValidationException", "x",
			`{"__type":"ValidationException","message":"x"}`, "application/x-amz-json-1.0", "ValidationException"},
		{"s3 rest-xml error", classify.ProtocolRESTXML, 403, CodeAccessDenied, "denied <x>",
			`<?xml version="1.0" encoding="UTF-8"?><Error><Code>AccessDenied</Code><Message>denied &lt;x&gt;</Message><RequestId>` + rid + `</RequestId></Error>`, "application/xml", ""},
		{"unknown protocol falls back to json", classify.ProtocolUnknown, 403, CodeAccessDenied, "denied",
			`{"__type":"AccessDeniedException","message":"denied"}`, "application/x-amz-json-1.0", "AccessDeniedException"},
		{"query access denied", classify.ProtocolQuery, 403, CodeAccessDenied, "denied by policy",
			`<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>denied by policy</Message></Error><RequestId>` + rid + `</RequestId></ErrorResponse>`,
			"text/xml", ""},
		{"query server fault is Receiver", classify.ProtocolQuery, 503, CodeServiceUnavailable, "upstream down",
			`<ErrorResponse><Error><Type>Receiver</Type><Code>ServiceUnavailable</Code><Message>upstream down</Message></Error><RequestId>` + rid + `</RequestId></ErrorResponse>`,
			"text/xml", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := build(tt.p, tt.status, tt.code, tt.msg, rid)
			if r.Status != tt.status {
				t.Errorf("Status = %d, want %d", r.Status, tt.status)
			}
			if string(r.Body) != tt.wantBody {
				t.Errorf("Body = %s\nwant   %s", r.Body, tt.wantBody)
			}
			if got := r.Header.Get("Content-Type"); got != tt.wantType {
				t.Errorf("Content-Type = %q, want %q", got, tt.wantType)
			}
			if got := r.Header.Get("X-Amzn-Errortype"); got != tt.wantErrType {
				t.Errorf("X-Amzn-ErrorType = %q, want %q", got, tt.wantErrType)
			}
			if got := r.Header.Get("X-Amzn-Requestid"); got != rid {
				t.Errorf("X-Amzn-RequestId = %q, want %q", got, rid)
			}
			if got := r.Header.Get("Content-Length"); got != strconv.Itoa(len(r.Body)) {
				t.Errorf("Content-Length = %q, want %d", got, len(r.Body))
			}
		})
	}
}

// nastyMessage has every character that breaks naive XML or JSON building.
const nastyMessage = "a<b>&\"c'd\\ \n\x00 ü ☃ </Message><injected/>"

func TestRoundTrip(t *testing.T) {
	t.Parallel()

	t.Run("json", func(t *testing.T) {
		t.Parallel()
		r := build(classify.ProtocolJSON, 403, CodeAccessDenied, nastyMessage, rid)
		var got struct {
			Type    string `json:"__type"`
			Message string `json:"message"`
		}
		if err := json.Unmarshal(r.Body, &got); err != nil {
			t.Fatalf("body is not valid JSON: %v\n%s", err, r.Body)
		}
		if got.Type != "AccessDeniedException" {
			t.Errorf("__type = %q", got.Type)
		}
		if got.Message != cleanMessage(nastyMessage) {
			t.Errorf("message = %q, want %q", got.Message, cleanMessage(nastyMessage))
		}
	})

	t.Run("query", func(t *testing.T) {
		t.Parallel()
		r := build(classify.ProtocolQuery, 403, CodeAccessDenied, nastyMessage, rid)
		var got struct {
			XMLName xml.Name `xml:"ErrorResponse"`
			Error   struct {
				Type    string `xml:"Type"`
				Code    string `xml:"Code"`
				Message string `xml:"Message"`
			} `xml:"Error"`
			RequestID string `xml:"RequestId"`
		}
		if err := xml.Unmarshal(r.Body, &got); err != nil {
			t.Fatalf("body is not valid XML: %v\n%s", err, r.Body)
		}
		if got.Error.Code != "AccessDenied" || got.Error.Type != "Sender" || got.RequestID != rid {
			t.Errorf("parsed %+v", got)
		}
		if got.Error.Message != cleanMessage(nastyMessage) {
			t.Errorf("message = %q, want %q", got.Error.Message, cleanMessage(nastyMessage))
		}
		if strings.Contains(string(r.Body), "<injected/>") {
			t.Error("message was not escaped")
		}
	})
}

func TestCleanMessage(t *testing.T) {
	t.Parallel()
	if got := cleanMessage("a\x00b\nc\td"); got != "a b c d" {
		t.Errorf("control characters: got %q", got)
	}
	long := strings.Repeat("ü", maxMessage+50)
	got := cleanMessage(long)
	if r := []rune(got); len(r) != maxMessage+3 || !strings.HasSuffix(got, "...") {
		t.Errorf("truncation: got %d runes, want %d ending in ...", len(r), maxMessage+3)
	}
	if got := cleanMessage("short"); got != "short" {
		t.Errorf("short message changed: %q", got)
	}
}

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestNewRequestID(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for range 50 {
		id := newRequestID()
		if !uuidRE.MatchString(id) {
			t.Fatalf("not a v4 uuid: %q", id)
		}
		if seen[id] {
			t.Fatalf("duplicate id %q", id)
		}
		seen[id] = true
	}
}

func TestAccessDeniedAndWrite(t *testing.T) {
	t.Parallel()
	r := AccessDenied(classify.ProtocolQuery, "iam:DeleteUser needs approval")
	if r.Status != http.StatusForbidden {
		t.Fatalf("Status = %d, want 403", r.Status)
	}
	rec := httptest.NewRecorder()
	r.Write(rec)
	res := rec.Result()
	defer res.Body.Close()
	if res.StatusCode != 403 {
		t.Errorf("written status = %d", res.StatusCode)
	}
	if res.Header.Get("Content-Type") != "text/xml" || res.Header.Get("X-Amzn-Requestid") == "" {
		t.Errorf("headers = %v", res.Header)
	}
	if !strings.Contains(rec.Body.String(), "iam:DeleteUser needs approval") {
		t.Errorf("body missing reason: %s", rec.Body)
	}
}

func TestRESTJSONError(t *testing.T) {
	t.Parallel()
	r := build(classify.ProtocolRESTJSON, 403, CodeAccessDenied, "denied", rid)
	if r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-Amzn-Errortype") != "AccessDeniedException" ||
		string(r.Body) != `{"__type":"AccessDeniedException","message":"denied"}` {
		t.Errorf("rest-json error = %v %s", r.Header, r.Body)
	}
}
