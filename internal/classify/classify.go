package classify

import (
	"net/http"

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
)

// String returns a short name for logs and errors.
func (p Protocol) String() string {
	switch p {
	case ProtocolJSON:
		return "json"
	case ProtocolQuery:
		return "query"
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
	// TODO: implement.
	return Result{}
}
