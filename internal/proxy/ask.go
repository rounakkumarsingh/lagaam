package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/rounakkumarsingh/lagaam/internal/approval"
	"github.com/rounakkumarsingh/lagaam/internal/approvalapi"
	"github.com/rounakkumarsingh/lagaam/internal/awserr"
	"github.com/rounakkumarsingh/lagaam/internal/classify"
)

// approvalRequest describes a call to the human: classified metadata only. The hash covers
// everything that decides what the call does, so a retry matches and a changed one does not.
func (s *Server) approvalRequest(r *http.Request, body []byte, streaming bool, res classify.Result, d Decision) approval.Request {
	detail := ""
	if res.Protocol == classify.ProtocolRESTXML || res.Protocol == classify.ProtocolRESTJSON {
		detail = r.Method + " " + r.URL.EscapedPath()
	}
	return approval.Request{
		Hash:       requestHash(r, body, res),
		Replayable: !streaming,
		Request: approvalapi.Request{
			Action:    res.Service + ":" + res.Operation,
			Region:    res.Region,
			Resource:  res.Resource,
			Detail:    detail,
			Agent:     s.cfg.Agent,
			Session:   s.cfg.Session,
			Reason:    d.Reason,
			PolicyIDs: d.PolicyIDs,
			Protected: d.Protected,
		},
	}
}

// requestHash identifies a request independently of when it was signed.
func requestHash(r *http.Request, body []byte, res classify.Result) string {
	var headers []string
	for k, vs := range r.Header {
		switch k {
		case "X-Amz-Date", "X-Amz-Security-Token", "X-Amz-User-Agent":
			continue
		}
		if strings.HasPrefix(k, "X-Amz-") || k == "Content-Length" {
			headers = append(headers, k+":"+strings.Join(vs, ","))
		}
	}
	slices.Sort(headers)
	sum := sha256.Sum256(body)
	h := sha256.New()
	for _, part := range append([]string{res.Service, res.Region, r.Method, r.URL.EscapedPath(), r.URL.RawQuery, hex.EncodeToString(sum[:])}, headers...) {
		fmt.Fprintf(h, "%d:%s", len(part), part)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// refuseApproval tells the agent why the call did not happen, so it changes course instead
// of retrying blindly.
func (s *Server) refuseApproval(ctx context.Context, w http.ResponseWriter, p classify.Protocol, o *outcome, action, result string) {
	var why string
	switch result {
	case approval.Denied:
		o.decision, why = "owner-denied", "the owner denied it. Do not retry; choose another approach or ask the user"
	case approval.TimedOut:
		o.decision, why = "timeout", "nobody answered in time. Do not retry until the user is ready to approve it"
	case approval.Canceled:
		o.decision = "canceled"
		if ctx.Err() != nil {
			return // the agent hung up; its retry joins the same approval
		}
		why = "the request was canceled"
	default:
		o.decision, why = "unavailable", "the approval service could not be reached"
	}
	awserr.AccessDenied(p, fmt.Sprintf("Lagaam: %s was not approved: %s.", action, why)).Write(w)
}
