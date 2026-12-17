package classify

import (
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/rounakkumarsingh/lagaam/internal/sigv4"
)

// Unknown is the Operation, Service or Region reported when it cannot be determined.
// Unknown is never treated as allowed: the policy layer turns it into "ask".
const Unknown = "unknown"

// Protocol is the AWS wire protocol of a request.
type Protocol int

// Wire protocols Day 1 can detect. REST-JSON and REST-XML arrive with the generated routers.
const (
	ProtocolUnknown Protocol = iota
	ProtocolJSON             // operation in the X-Amz-Target header
	ProtocolQuery            // operation in the Action parameter
	// ProtocolRESTXML is never returned by Classify yet. The proxy uses it to pick the S3 error
	// shape for requests whose credential scope says s3.
	ProtocolRESTXML
)

// String returns a short name for logs and errors.
func (p Protocol) String() string {
	switch p {
	case ProtocolJSON:
		return "json"
	case ProtocolQuery:
		return "query"
	case ProtocolRESTXML:
		return "rest-xml"
	default:
		return Unknown
	}
}

// Result is what the proxy learns about a request without consulting any policy.
type Result struct {
	Service   string // signing name from the credential scope, e.g. "dynamodb"
	Region    string // region from the credential scope
	Operation string // e.g. "ListTables", or Unknown
	Protocol  Protocol
}

// Classify identifies the service, region and operation of a request whose SigV4
// Authorization header has already been parsed (and verified) by the caller.
//
// Service and Region come from the credential scope, never from the Host header. The
// operation comes from X-Amz-Target (JSON protocol) or the Action parameter (Query
// protocol, form body or URL query). Anything missing, malformed or ambiguous yields
// Operation == Unknown; Classify never returns an error and never guesses.
func Classify(req *http.Request, body []byte, auth sigv4.Authorization) Result {
	res := Result{
		Service:   orUnknown(auth.Service),
		Region:    orUnknown(auth.Region),
		Operation: Unknown,
		Protocol:  ProtocolUnknown,
	}

	targets := req.Header.Values("X-Amz-Target")
	action, actionSeen := queryAction(req, body)

	switch {
	case len(targets) > 0 && actionSeen:
		// Two protocols at once: ambiguous, so unknown.
	case len(targets) > 0:
		res.Protocol = ProtocolJSON
		if len(targets) == 1 {
			res.Operation = jsonOperation(targets[0])
		}
	case actionSeen && action != "":
		res.Protocol = ProtocolQuery
		res.Operation = action
	}
	return res
}

func orUnknown(s string) string {
	if s == "" {
		return Unknown
	}
	return s
}

// jsonOperation extracts the operation from "<Prefix>.<Operation>", e.g.
// "DynamoDB_20120810.ListTables". It returns Unknown if either side is missing or the
// operation is not a plain identifier.
func jsonOperation(target string) string {
	i := strings.LastIndexByte(target, '.')
	if i <= 0 || !validOperation(target[i+1:]) {
		return Unknown
	}
	return target[i+1:]
}

// queryAction looks for the Query-protocol Action parameter in the URL query and in a
// form-encoded body. seen reports whether any Action parameter (or an undecodable query or
// body that might hide one) was present. action is non-empty only when exactly one
// distinct, well-formed value was found everywhere.
func queryAction(req *http.Request, body []byte) (action string, seen bool) {
	var values []string
	bad := false

	collect := func(raw string) {
		q, err := url.ParseQuery(raw)
		if err != nil {
			bad = true
		}
		values = append(values, q["Action"]...)
	}
	collect(req.URL.RawQuery)
	if len(body) > 0 && isForm(req.Header.Get("Content-Type")) {
		collect(string(body))
	}

	if len(values) == 0 && !bad {
		return "", false
	}
	if bad || !validOperation(values[0]) {
		return "", true
	}
	for _, v := range values[1:] {
		if v != values[0] {
			return "", true
		}
	}
	return values[0], true
}

func isForm(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	return err == nil && mt == "application/x-www-form-urlencoded"
}

// validOperation accepts [A-Za-z][A-Za-z0-9]{0,127}. The name later becomes part of a Cedar
// action id ("service:Operation"), so anything else, such as a colon, is refused.
func validOperation(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		letter := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
		if !letter && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return true
}
