package proxy

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"

	"github.com/rounakkumarsingh/lagaam/internal/approval"
	"github.com/rounakkumarsingh/lagaam/internal/audit"
	"github.com/rounakkumarsingh/lagaam/internal/awserr"
	"github.com/rounakkumarsingh/lagaam/internal/classify"
	"github.com/rounakkumarsingh/lagaam/internal/sigv4"
)

// DefaultMaxBodyBytes caps buffered JSON and Query request bodies at 1 MB.
const DefaultMaxBodyBytes = 1 << 20

// DefaultMaxRESTBodyBytes caps buffered S3 and Lambda bodies whose hash the agent signed.
// The CLI and SDKs split larger S3 uploads into 8 MB parts.
const DefaultMaxRESTBodyBytes = 16 << 20

// DefaultShutdownTimeout is how long in-flight requests get to finish after shutdown starts.
const DefaultShutdownTimeout = 10 * time.Second

// Verifier checks the placeholder signature on an incoming request.
type Verifier func(req *http.Request, body []byte) (sigv4.Authorization, error)

// Auditor records one entry per request. *audit.Log implements it.
type Auditor interface {
	Append(audit.Entry) error
}

// Classifier identifies the service, region and operation of a verified request.
type Classifier func(req *http.Request, body []byte, auth sigv4.Authorization) classify.Result

// Approver holds a call while a human decides. *approval.Broker implements it.
type Approver interface {
	Approve(ctx context.Context, r approval.Request) approval.Result
}

// Config holds everything a Server needs. Zero values for the optional fields select the
// production behaviour.
type Config struct {
	// PlaceholderKeyID and PlaceholderSecret are the per-session credentials the agent signs with.
	PlaceholderKeyID  string
	PlaceholderSecret string

	// Credentials supplies the real role credentials used to re-sign forwarded requests.
	Credentials aws.CredentialsProvider

	Verify    Verifier          // default: sigv4.Verify with PlaceholderSecret
	Classify  Classifier        // default: classify.Classify
	Policy    Policy            // default: AllowAll
	Resolver  Resolver          // default: DefaultResolver
	Signer    Signer            // default: AWS SDK v4 signer
	Transport http.RoundTripper // default: NewTransport()
	Recorder  Recorder          // optional: sanitized request capture
	Approver  Approver          // optional: without it, calls that need approval are refused
	Audit     Auditor           // optional: if set, every request is logged, and once a write fails every later request is refused
	Session   string            // session id for audit entries
	Agent     string            // agent (Cedar principal) name for audit entries
	Logger    *slog.Logger      // default: slog.Default()

	MaxBodyBytes     int64            // JSON and Query; default: DefaultMaxBodyBytes
	MaxRESTBodyBytes int64            // S3 and Lambda; default: DefaultMaxRESTBodyBytes
	ShutdownTimeout  time.Duration    // default: DefaultShutdownTimeout
	Now              func() time.Time // default: time.Now
}

// Server is the local AWS proxy. It implements http.Handler.
type Server struct {
	cfg         Config
	log         *slog.Logger
	auditBroken atomic.Bool // set by the first failed audit write; fail closed from then on
}

// New validates cfg, fills in defaults and returns a Server.
func New(cfg Config) (*Server, error) {
	if cfg.PlaceholderKeyID == "" || cfg.PlaceholderSecret == "" {
		return nil, errors.New("proxy: placeholder key id and secret are required")
	}
	if cfg.Credentials == nil {
		return nil, errors.New("proxy: a credentials provider is required")
	}
	if cfg.Verify == nil {
		secret := cfg.PlaceholderSecret
		cfg.Verify = func(req *http.Request, body []byte) (sigv4.Authorization, error) {
			return sigv4.Verify(req, body, secret)
		}
	}
	if cfg.Classify == nil {
		cfg.Classify = classify.Classify
	}
	if cfg.Policy == nil {
		cfg.Policy = AllowAll{}
	}
	if cfg.Resolver == nil {
		cfg.Resolver = DefaultResolver
	}
	if cfg.Signer == nil {
		cfg.Signer = newSDKSigner()
	}
	if cfg.Transport == nil {
		cfg.Transport = NewTransport()
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if cfg.MaxRESTBodyBytes <= 0 {
		cfg.MaxRESTBodyBytes = DefaultMaxRESTBodyBytes
	}
	if cfg.ShutdownTimeout <= 0 {
		cfg.ShutdownTimeout = DefaultShutdownTimeout
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Server{cfg: cfg, log: cfg.Logger}, nil
}

// NewTransport returns the upstream transport. Compression is left alone (the agent's
// Accept-Encoding passes through and the response is relayed byte for byte), and redirects
// are never followed because RoundTrip is called directly.
func NewTransport() *http.Transport {
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 2 * time.Minute,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   10,
	}
}

// outcome is what a request did, for the access log.
type outcome struct {
	res       classify.Result
	decision  string
	policyIDs []string
	approval  string
	forwarded bool // the request was sent to AWS
	requestID string
}

// ServeHTTP verifies, classifies, authorises, re-signs and forwards one request.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	sw := &statusWriter{ResponseWriter: w}
	o := outcome{res: classify.Result{Service: classify.Unknown, Region: classify.Unknown, Operation: classify.Unknown}, decision: "-"}

	if s.cfg.Audit != nil && s.auditBroken.Load() {
		// The audit log cannot be written, so nothing more may pass unrecorded.
		awserr.Error(guessProtocol(r), http.StatusServiceUnavailable, awserr.CodeServiceUnavailable,
			"Lagaam cannot write its audit log, so it refuses all requests. Check the terminal running `lagaam run`.").Write(sw)
		s.log.Warn("request refused: audit log unwritable", "method", r.Method)
		return
	}

	defer func() {
		if rec := recover(); rec != nil {
			s.log.Error("panic while handling request", "panic", fmt.Sprint(rec))
			if sw.status == 0 {
				awserr.Error(guessProtocol(r), http.StatusInternalServerError, awserr.CodeInternalFailure,
					"Lagaam hit an internal error handling this request.").Write(sw)
			}
		}
		s.log.Info("request",
			"method", r.Method,
			"service", o.res.Service,
			"region", o.res.Region,
			"operation", o.res.Operation,
			"decision", o.decision,
			"status", sw.status,
			"duration_ms", time.Since(start).Milliseconds(),
		)
		// The id the client saw: Lagaam's own on an error, AWS's on a forwarded response.
		o.requestID = cmp.Or(sw.Header().Get("X-Amzn-Requestid"), sw.Header().Get("X-Amz-Request-Id"))
		s.audit(start, &o, sw.status)
	}()

	s.handle(sw, r, &o)
}

func (s *Server) handle(w *statusWriter, r *http.Request, o *outcome) {
	p := guessProtocol(r)
	ctx := r.Context()

	// The scope names the service before the signature is checked. It only chooses how the
	// body is read; the signature, which covers the scope, is verified next.
	scope, _ := sigv4.ParseAuthorization(r.Header.Get("Authorization"))
	payload := r.Header.Get("X-Amz-Content-Sha256")

	// An S3 upload whose body is not covered by the signature is streamed, never buffered:
	// the method, path, query and headers already identify the operation.
	streaming := scope.Service == "s3" && (payload == unsignedPayload || payload == unsignedTrailer)

	var body []byte
	if !streaming {
		limit := s.cfg.MaxBodyBytes
		if classify.RESTProtocol(scope.Service) != classify.ProtocolUnknown {
			limit = s.cfg.MaxRESTBodyBytes
		}
		var err error
		body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
		if err != nil {
			o.decision = "rejected"
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				awserr.Error(p, http.StatusRequestEntityTooLarge, awserr.CodeRequestTooLarge,
					fmt.Sprintf("Lagaam only buffers this kind of request up to %d bytes. Use a multipart upload with parts no larger than that.", limit)).Write(w)
				return
			}
			awserr.Error(p, http.StatusBadRequest, "InvalidRequest", "Lagaam could not read the request body.").Write(w)
			return
		}
	}

	// 1. Local authentication: the request must be signed with this session's placeholder secret.
	auth, err := s.cfg.Verify(r, body)
	if err != nil {
		o.decision = "unauthenticated"
		s.log.Debug("placeholder signature rejected", "error", err.Error())
		s.denyAuth(w, p, err)
		return
	}
	if subtle.ConstantTimeCompare([]byte(auth.AccessKeyID), []byte(s.cfg.PlaceholderKeyID)) != 1 {
		o.decision = "unauthenticated"
		awserr.Error(p, http.StatusForbidden, awserr.CodeInvalidClientTokenID,
			"The security token included in the request is invalid. Lagaam only accepts this session's placeholder key.").Write(w)
		return
	}

	// Chunk-signed uploads would need every chunk re-signed, which is not supported. Trailer
	// uploads pass through for S3 only; elsewhere the body is needed to classify.
	if strings.HasPrefix(payload, "STREAMING-") && !streaming {
		o.decision = "rejected"
		awserr.Error(p, http.StatusNotImplemented, "NotImplemented",
			"Lagaam does not support chunk-signed (aws-chunked) payloads. Set request_checksum_calculation = when_required in the AWS config.").Write(w)
		return
	}

	// 2. Classify.
	res := s.cfg.Classify(r, body, auth)
	o.res = res
	if res.Protocol != classify.ProtocolUnknown {
		p = res.Protocol
	}
	if auth.Service == "ec2" {
		p = classify.ProtocolEC2 // classified as Query, but its errors have their own envelope
	}
	if s.cfg.Recorder != nil {
		if err := s.cfg.Recorder.Record(newCapture(r, body, res)); err != nil {
			s.log.Warn("could not record request", "error", err.Error())
		}
	}

	// 3. Decide.
	d := s.cfg.Policy.Decide(ctx, res)
	o.policyIDs = d.PolicyIDs
	action := res.Service + ":" + res.Operation
	switch d.Effect {
	case Allow:
		o.decision = "allow"
	case Ask:
		if s.cfg.Approver == nil {
			o.decision = "ask"
			why := ""
			if r := strings.TrimRight(d.Reason, ". "); r != "" {
				why = " (" + r + ")"
			}
			awserr.AccessDenied(p, fmt.Sprintf("Lagaam: %s needs human approval%s, and no approval service is configured.", action, why)).Write(w)
			return
		}
		ask := s.approvalRequest(r, body, streaming, res, d)
		if action == "dynamodb:DeleteTable" {
			s.blastRadius(ctx, auth.Region, res.Resource, &ask.Request)
		}
		res := s.cfg.Approver.Approve(ctx, ask)
		o.approval = res.ApprovalID
		if res.Outcome != approval.Approved {
			s.refuseApproval(ctx, w, p, o, action, res.Outcome)
			return
		}
		o.decision = "approved"
	default:
		o.decision = "deny"
		awserr.AccessDenied(p, fmt.Sprintf("Lagaam denied %s. %s", action, d.Reason)).Write(w)
		return
	}

	// 4. Resolve the upstream from the signed scope only.
	up, ok := s.cfg.Resolver(auth.Service, auth.Region)
	if !ok {
		o.decision = "deny"
		awserr.AccessDenied(p, fmt.Sprintf("Lagaam does not support service %q in region %q yet.", auth.Service, auth.Region)).Write(w)
		return
	}

	// 5. Re-sign with the real role credentials and forward.
	out, payloadHash := s.outbound(ctx, r, body, streaming, up.Host)
	creds, err := s.cfg.Credentials.Retrieve(ctx)
	if err != nil {
		s.log.Error("could not retrieve role credentials", "error", err.Error())
		awserr.Error(p, http.StatusServiceUnavailable, awserr.CodeServiceUnavailable,
			"Lagaam could not obtain the role credentials it re-signs requests with. Check the terminal running `lagaam run`.").Write(w)
		return
	}
	if err := s.cfg.Signer.Sign(ctx, out, creds, payloadHash, auth.Service, up.Region, s.cfg.Now()); err != nil {
		s.log.Error("could not re-sign request", "error", err.Error())
		awserr.Error(p, http.StatusInternalServerError, awserr.CodeInternalFailure, "Lagaam could not re-sign the request.").Write(w)
		return
	}

	o.forwarded = true
	resp, err := s.cfg.Transport.RoundTrip(out)
	if err != nil {
		if ctx.Err() != nil {
			o.decision = "canceled"
			return // the agent hung up; nobody is listening
		}
		s.log.Warn("upstream request failed", "error", err.Error())
		awserr.Error(p, http.StatusServiceUnavailable, awserr.CodeServiceUnavailable,
			"Lagaam could not reach the AWS endpoint for this request.").Write(w)
		return
	}
	defer resp.Body.Close()
	relay(w, resp)
}

// audit appends the entry for a finished request. A failed write is loud, and it makes the
// server refuse everything after it: the call that was just served is already done.
func (s *Server) audit(start time.Time, o *outcome, status int) {
	if s.cfg.Audit == nil {
		return
	}
	err := s.cfg.Audit.Append(audit.Entry{
		RequestID:  o.requestID,
		Time:       start,
		Session:    s.cfg.Session,
		Agent:      s.cfg.Agent,
		Action:     o.res.Service + ":" + o.res.Operation,
		Region:     o.res.Region,
		Resource:   o.res.Resource,
		Decision:   o.decision,
		PolicyIDs:  o.policyIDs,
		ApprovalID: o.approval,
		Forwarded:  o.forwarded,
		Status:     status,
		LatencyMS:  time.Since(start).Milliseconds(),
	})
	if err != nil {
		s.auditBroken.Store(true)
		s.log.Error("audit log write failed; refusing all further requests", "error", err.Error())
	}
}

// Payload hash values that do not cover the body.
const (
	unsignedPayload = "UNSIGNED-PAYLOAD"
	unsignedTrailer = "STREAMING-UNSIGNED-PAYLOAD-TRAILER"
)

// outbound builds the upstream request: same method, path, query and body, with the agent's
// credentials and hop-by-hop headers removed. It returns the payload hash to sign with. When
// streaming, body is nil and the agent's body is piped through as it arrives.
func (s *Server) outbound(ctx context.Context, r *http.Request, body []byte, streaming bool, host string) (*http.Request, string) {
	u := url.URL{Scheme: "https", Host: host, Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery}
	if u.Path == "" {
		u.Path = "/"
	}
	// NewRequestWithContext only fails on a bad method or URL; the method came from a parsed
	// request line and the URL was built above. A failure falls through to a nil-safe request.
	out, err := http.NewRequestWithContext(ctx, r.Method, u.String(), bytes.NewReader(body))
	if err != nil {
		out = &http.Request{Method: r.Method, URL: &u, Host: host, Header: http.Header{}, Body: http.NoBody}
		out = out.WithContext(ctx)
	}

	if streaming && r.ContentLength != 0 {
		out.Body = io.NopCloser(r.Body)
		out.GetBody = nil
		out.ContentLength = r.ContentLength
	}

	drop := connectionTokens(r.Header)
	for k, vs := range r.Header {
		// An X-Amz-* header can change which operation runs (x-amz-copy-source), so a
		// Connection header cannot make the forwarded request differ from the classified one.
		if hopByHop[k] || dropOnForward[k] || (drop[k] && !strings.HasPrefix(k, "X-Amz-")) {
			continue
		}
		out.Header[k] = append([]string(nil), vs...)
	}

	sum := sha256.Sum256(body)
	payloadHash := hex.EncodeToString(sum[:])
	switch orig := r.Header.Get("X-Amz-Content-Sha256"); {
	case orig == "":
		// DynamoDB and STS do not send it; none is added.
	case orig == unsignedPayload || (streaming && orig == unsignedTrailer):
		out.Header.Set("X-Amz-Content-Sha256", orig)
		payloadHash = orig
	default:
		out.Header.Set("X-Amz-Content-Sha256", payloadHash)
	}
	return out, payloadHash
}

// hopByHop headers are meaningful for one connection only and are never forwarded.
var hopByHop = map[string]bool{
	"Connection": true, "Proxy-Connection": true, "Keep-Alive": true, "Proxy-Authenticate": true,
	"Proxy-Authorization": true, "Te": true, "Trailer": true, "Transfer-Encoding": true, "Upgrade": true,
}

// dropOnForward headers are replaced or rebuilt for the upstream request.
var dropOnForward = map[string]bool{
	"Authorization": true, "X-Amz-Date": true, "X-Amz-Security-Token": true,
	"X-Amz-Content-Sha256": true, "Content-Length": true, "Expect": true, "Host": true,
}

// connectionTokens returns the canonical names listed in Connection headers.
func connectionTokens(h http.Header) map[string]bool {
	out := map[string]bool{}
	for _, v := range h.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if tok = strings.TrimSpace(tok); tok != "" {
				out[http.CanonicalHeaderKey(tok)] = true
			}
		}
	}
	return out
}

// relay copies the upstream response to the agent, flushing as data arrives so streamed
// responses are not held back.
func relay(w *statusWriter, resp *http.Response) {
	drop := connectionTokens(resp.Header)
	dst := w.Header()
	for k, vs := range resp.Header {
		if hopByHop[k] || drop[k] {
			continue
		}
		dst[k] = append([]string(nil), vs...)
	}
	for k := range resp.Trailer {
		dst.Add("Trailer", k)
	}
	w.WriteHeader(resp.StatusCode)

	rc := http.NewResponseController(w)
	buf := make([]byte, 32*1024)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			_ = rc.Flush()
		}
		if err != nil {
			break // io.EOF, or an upstream read error: the client sees a short body
		}
	}
	for k, vs := range resp.Trailer {
		dst[http.TrailerPrefix+k] = append([]string(nil), vs...)
	}
}

// denyAuth maps a verification failure to the error a real AWS endpoint would give.
func (s *Server) denyAuth(w http.ResponseWriter, p classify.Protocol, err error) {
	switch {
	case errors.Is(err, sigv4.ErrSignatureMismatch):
		awserr.Error(p, http.StatusForbidden, awserr.CodeSignatureDoesNotMatch,
			"The request signature does not match. Lagaam only accepts requests signed with this session's placeholder credentials.").Write(w)
	case errors.Is(err, sigv4.ErrExpired):
		awserr.Error(p, http.StatusForbidden, awserr.CodeSignatureDoesNotMatch,
			"The request time is too far from the proxy's clock (more than 15 minutes).").Write(w)
	default:
		awserr.Error(p, http.StatusForbidden, awserr.CodeInvalidClientTokenID,
			"The request is not signed with valid credentials. Run the agent through `lagaam run` so it gets the session credentials.").Write(w)
	}
}

// guessProtocol picks an error shape before the request is classified.
func guessProtocol(r *http.Request) classify.Protocol {
	// REST services (S3 expects an XML <Error>, Lambda a JSON body) get their own error shape
	// whatever the request looks like. The credential scope names the service; a header that
	// does not parse just falls through to the checks below.
	if a, err := sigv4.ParseAuthorization(r.Header.Get("Authorization")); err == nil {
		if p := classify.RESTProtocol(a.Service); p != classify.ProtocolUnknown {
			return p
		}
		if a.Service == "ec2" {
			return classify.ProtocolEC2
		}
	}
	if r.Header.Get("X-Amz-Target") != "" {
		return classify.ProtocolJSON
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err == nil && mt == "application/x-www-form-urlencoded" {
		return classify.ProtocolQuery
	}
	return classify.ProtocolJSON
}

// statusWriter remembers the status code for the access log and exposes the underlying
// writer so http.ResponseController can flush.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
