package awserr

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"net/http"
	"strconv"
	"strings"
	"unicode"

	"github.com/rounakkumarsingh/lagaam/internal/classify"
)

// Error codes the proxy returns. The Query protocol uses them as written; the JSON protocol
// uses the matching name from jsonCodes (what DynamoDB and friends send for the same fault).
const (
	CodeAccessDenied          = "AccessDenied"
	CodeInvalidClientTokenID  = "InvalidClientTokenId"
	CodeSignatureDoesNotMatch = "SignatureDoesNotMatch"
	CodeRequestTooLarge       = "RequestEntityTooLarge"
	CodeInternalFailure       = "InternalFailure"
	CodeServiceUnavailable    = "ServiceUnavailable"
)

// jsonCodes maps a Query-style code to the exception name JSON-protocol services use.
// Codes not listed get an "Exception" suffix.
var jsonCodes = map[string]string{
	CodeAccessDenied:          "AccessDeniedException",
	CodeInvalidClientTokenID:  "UnrecognizedClientException",
	CodeSignatureDoesNotMatch: "InvalidSignatureException",
}

// maxMessage caps the message so a reason built from request data cannot bloat a response.
const maxMessage = 1000

// Response is a complete AWS-shaped error, ready to write.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// AccessDenied returns a 403 AccessDenied whose message explains why, for the agent to read.
func AccessDenied(p classify.Protocol, reason string) Response {
	id := newRequestID()
	return build(p, http.StatusForbidden, CodeAccessDenied, reason+" (details: lagaam explain "+id+")", id)
}

// Error builds an error response in the shape clients of protocol p expect. An unknown
// protocol falls back to the JSON shape. ProtocolRESTXML produces the S3 <Error> shape and
// ProtocolEC2 the EC2 one, which differs from the other Query services.
func Error(p classify.Protocol, status int, code, message string) Response {
	return build(p, status, code, message, newRequestID())
}

func build(p classify.Protocol, status int, code, message, requestID string) Response {
	message = cleanMessage(message)
	h := http.Header{}
	h.Set("X-Amzn-Requestid", requestID)

	var body []byte
	switch p {
	case classify.ProtocolRESTXML:
		body = s3Body(code, message, requestID)
		h.Set("Content-Type", "application/xml")
		h.Set("X-Amz-Request-Id", requestID)
	case classify.ProtocolEC2:
		body = ec2Body(code, message, requestID)
		h.Set("Content-Type", "text/xml")
	case classify.ProtocolQuery:
		errType := "Sender"
		if status >= 500 {
			errType = "Receiver"
		}
		body = queryBody(errType, code, message, requestID)
		h.Set("Content-Type", "text/xml")
	case classify.ProtocolRESTJSON:
		jc := jsonCode(code)
		body = jsonBody(jc, message)
		h.Set("Content-Type", "application/json")
		h.Set("X-Amzn-Errortype", jc)
	default:
		jc := jsonCode(code)
		body = jsonBody(jc, message)
		h.Set("Content-Type", "application/x-amz-json-1.0")
		h.Set("X-Amzn-Errortype", jc)
	}
	h.Set("Content-Length", strconv.Itoa(len(body)))
	return Response{Status: status, Header: h, Body: body}
}

// Write sends the response.
func (r Response) Write(w http.ResponseWriter) {
	dst := w.Header()
	for k, vs := range r.Header {
		dst[k] = append([]string(nil), vs...)
	}
	w.WriteHeader(r.Status)
	_, _ = w.Write(r.Body)
}

func jsonCode(code string) string {
	if c, ok := jsonCodes[code]; ok {
		return c
	}
	if strings.HasSuffix(code, "Exception") {
		return code
	}
	return code + "Exception"
}

func jsonBody(code, message string) []byte {
	b, err := json.Marshal(struct {
		Type    string `json:"__type"`
		Message string `json:"message"`
	}{code, message})
	if err != nil { // unreachable for two strings, but never panic on a request path
		return []byte(`{"__type":"InternalFailureException","message":"error encoding failed"}`)
	}
	return b
}

func queryBody(errType, code, message, requestID string) []byte {
	var b strings.Builder
	b.WriteString("<ErrorResponse><Error><Type>")
	b.WriteString(errType)
	b.WriteString("</Type><Code>")
	b.WriteString(xmlEscape(code))
	b.WriteString("</Code><Message>")
	b.WriteString(xmlEscape(message))
	b.WriteString("</Message></Error><RequestId>")
	b.WriteString(xmlEscape(requestID))
	b.WriteString("</RequestId></ErrorResponse>")
	return []byte(b.String())
}

func ec2Body(code, message, requestID string) []byte {
	return []byte("<Response><Errors><Error><Code>" + xmlEscape(code) + "</Code><Message>" + xmlEscape(message) +
		"</Message></Error></Errors><RequestID>" + xmlEscape(requestID) + "</RequestID></Response>")
}

// s3Body is the REST-XML error S3 sends: a bare <Error>, not the Query <ErrorResponse> wrapper.
func s3Body(code, message, requestID string) []byte {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><Error><Code>`)
	b.WriteString(xmlEscape(code))
	b.WriteString("</Code><Message>")
	b.WriteString(xmlEscape(message))
	b.WriteString("</Message><RequestId>")
	b.WriteString(xmlEscape(requestID))
	b.WriteString("</RequestId></Error>")
	return []byte(b.String())
}

func xmlEscape(s string) string {
	var b strings.Builder
	if err := xml.EscapeText(&b, []byte(s)); err != nil {
		return ""
	}
	return b.String()
}

// cleanMessage drops control characters (they are not valid in XML and would corrupt logs)
// and truncates to maxMessage runes.
func cleanMessage(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > maxMessage {
		s = string(r[:maxMessage]) + "..."
	}
	return s
}

// newRequestID returns a random UUID-shaped id, like the x-amzn-RequestId AWS sends.
func newRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "00000000-0000-0000-0000-000000000000"
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}
