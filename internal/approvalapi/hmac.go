package approvalapi

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"time"
)

// Headers carrying the proxy's authentication to the approvals API.
const (
	HeaderTimestamp = "X-Lagaam-Timestamp"
	HeaderSignature = "X-Lagaam-Signature"
)

// maxSkew is how far a signed timestamp may be from the server's clock.
const maxSkew = 5 * time.Minute

// MinKeyBytes is the shortest shared key accepted.
const MinKeyBytes = 32

// ErrBadSignature covers every authentication failure, so the response says nothing about which.
var ErrBadSignature = errors.New("approvalapi: missing, expired or wrong signature")

// Sign returns the timestamp and signature headers for one request.
func Sign(key []byte, method, path string, body []byte, now time.Time) (timestamp, signature string) {
	timestamp = strconv.FormatInt(now.Unix(), 10)
	return timestamp, hex.EncodeToString(mac(key, timestamp, method, path, body))
}

// Verify checks a request signed by Sign.
func Verify(key []byte, method, path string, body []byte, timestamp, signature string, now time.Time) error {
	if len(key) < MinKeyBytes {
		return ErrBadSignature
	}
	sec, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return ErrBadSignature
	}
	if d := now.Sub(time.Unix(sec, 0)); d > maxSkew || d < -maxSkew {
		return ErrBadSignature
	}
	got, err := hex.DecodeString(signature)
	if err != nil || !hmac.Equal(got, mac(key, timestamp, method, path, body)) {
		return ErrBadSignature
	}
	return nil
}

func mac(key []byte, timestamp, method, path string, body []byte) []byte {
	sum := sha256.Sum256(body)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(timestamp + "\n" + method + "\n" + path + "\n" + hex.EncodeToString(sum[:])))
	return m.Sum(nil)
}
