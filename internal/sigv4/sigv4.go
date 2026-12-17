package sigv4

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Algorithm is the only signing algorithm the verifier accepts.
const Algorithm = "AWS4-HMAC-SHA256"

// EmptyPayloadHash is the hex SHA-256 of an empty body.
const EmptyPayloadHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// MaxClockSkew is how far X-Amz-Date may differ from the verifier's clock, as AWS allows.
const MaxClockSkew = 15 * time.Minute

// Sentinel errors. Callers test them with errors.Is.
var (
	// ErrNotImplemented is returned by every stub until it is implemented.
	ErrNotImplemented = errors.New("sigv4: not implemented")
	// ErrMalformed means the Authorization header or the request cannot be parsed.
	ErrMalformed = errors.New("sigv4: malformed authorization")
	// ErrSignatureMismatch means the signature does not match the recomputed one.
	ErrSignatureMismatch = errors.New("sigv4: signature does not match")
	// ErrExpired means X-Amz-Date is outside MaxClockSkew of the verifier's clock.
	ErrExpired = errors.New("sigv4: request time outside allowed clock skew")
	// ErrMissingHeader means a header named in SignedHeaders (or X-Amz-Date) is absent.
	ErrMissingHeader = errors.New("sigv4: signed header missing from request")
)

// Authorization is the parsed Authorization header of a SigV4 request.
type Authorization struct {
	AccessKeyID   string   // from Credential=<id>/...
	Date          string   // credential scope date, yyyymmdd
	Region        string   // credential scope region
	Service       string   // credential scope service (the signing name)
	SignedHeaders []string // as listed in the header
	Signature     string   // 64 lowercase hex characters
}

// ParseAuthorization parses an "AWS4-HMAC-SHA256 Credential=..., SignedHeaders=..., Signature=..."
// header value. Any failure wraps ErrMalformed.
func ParseAuthorization(header string) (Authorization, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(header), Algorithm)
	if !ok || rest == "" || (rest[0] != ' ' && rest[0] != '\t') {
		return Authorization{}, fmt.Errorf("%w: header must start with %s", ErrMalformed, Algorithm)
	}

	var (
		a                          Authorization
		haveCred, haveSH, haveSign bool
	)
	// Fields are comma separated, in any order, with optional whitespace around commas.
	for _, part := range strings.Split(rest, ",") {
		key, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			return Authorization{}, fmt.Errorf("%w: field without '='", ErrMalformed)
		}
		var err error
		switch key {
		case "Credential":
			if haveCred {
				return Authorization{}, fmt.Errorf("%w: duplicate Credential", ErrMalformed)
			}
			haveCred = true
			err = parseCredential(&a, val)
		case "SignedHeaders":
			if haveSH {
				return Authorization{}, fmt.Errorf("%w: duplicate SignedHeaders", ErrMalformed)
			}
			haveSH = true
			err = parseSignedHeaders(&a, val)
		case "Signature":
			if haveSign {
				return Authorization{}, fmt.Errorf("%w: duplicate Signature", ErrMalformed)
			}
			haveSign = true
			err = parseSignature(&a, val)
		default:
			err = fmt.Errorf("unknown field %q", key)
		}
		if err != nil {
			return Authorization{}, fmt.Errorf("%w: %w", ErrMalformed, err)
		}
	}
	if !haveCred || !haveSH || !haveSign {
		return Authorization{}, fmt.Errorf("%w: need Credential, SignedHeaders and Signature", ErrMalformed)
	}
	return a, nil
}

// parseCredential parses "<key id>/<yyyymmdd>/<region>/<service>/aws4_request".
func parseCredential(a *Authorization, v string) error {
	parts := strings.Split(v, "/")
	if len(parts) != 5 || parts[4] != "aws4_request" {
		return errors.New("credential scope must be <key>/<date>/<region>/<service>/aws4_request")
	}
	if len(parts[1]) != 8 || strings.Trim(parts[1], "0123456789") != "" {
		return errors.New("credential scope date must be yyyymmdd")
	}
	for _, p := range parts[:4] {
		if !isToken(p) {
			return errors.New("credential scope has an empty or invalid component")
		}
	}
	a.AccessKeyID, a.Date, a.Region, a.Service = parts[0], parts[1], parts[2], parts[3]
	return nil
}

func parseSignedHeaders(a *Authorization, v string) error {
	names := strings.Split(v, ";")
	for _, n := range names {
		if !isToken(n) {
			return errors.New("SignedHeaders has an empty or invalid header name")
		}
	}
	a.SignedHeaders = names
	return nil
}

func parseSignature(a *Authorization, v string) error {
	if len(v) != 64 || strings.Trim(v, "0123456789abcdef") != "" {
		return errors.New("signature must be 64 lowercase hex characters")
	}
	a.Signature = v
	return nil
}

// isToken reports whether s is non-empty printable ASCII without the separators that the
// header grammar uses, so a parsed field can never smuggle in a delimiter.
func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= ' ' || c >= 0x7f || c == '/' || c == ',' || c == ';' || c == '=' {
			return false
		}
	}
	return true
}

// CanonicalRequest builds the SigV4 canonical request string for req.
//
// signedHeaders may be in any order and any case; the result lists them lowercase and sorted.
// The Host header is taken from req.Host, because net/http removes it from req.Header.
// payloadHash is used as given (hex hash, UNSIGNED-PAYLOAD, ...). escapePath selects the
// non-S3 behaviour of URI-encoding the already-encoded path a second time; S3 passes false.
// A header in signedHeaders that the request lacks wraps ErrMissingHeader.
func CanonicalRequest(req *http.Request, signedHeaders []string, payloadHash string, escapePath bool) (string, error) {
	// TODO(rounak): implement.
	return "", ErrNotImplemented
}

// StringToSign builds the string to sign:
// "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex(sha256(canonicalRequest)).
// scope is "yyyymmdd/region/service/aws4_request".
func StringToSign(amzDate, scope, canonicalRequest string) string {
	sum := sha256.Sum256([]byte(canonicalRequest))
	return Algorithm + "\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(sum[:])
}

// Verify checks the SigV4 signature on req against secret, using the current time.
// body is the full request body (at most the proxy's 1 MB cap). On success it returns the
// parsed Authorization so the caller can compare AccessKeyID and read the credential scope.
//
// Errors wrap ErrMalformed, ErrMissingHeader, ErrExpired or ErrSignatureMismatch.
func Verify(req *http.Request, body []byte, secret string) (Authorization, error) {
	return VerifyAt(req, body, secret, time.Now())
}

// VerifyAt is Verify with an injectable clock.
//
// Payload hash rules: if the request carries x-amz-content-sha256, use that value, and when
// it is a hex hash it must equal sha256(body) (otherwise the body was tampered with, because
// the signature only covers the header value). Without the header, hash body directly.
// The path is double-encoded unless the credential scope service is "s3".
func VerifyAt(req *http.Request, body []byte, secret string, now time.Time) (Authorization, error) {
	// TODO(rounak): implement.
	return Authorization{}, ErrNotImplemented
}
