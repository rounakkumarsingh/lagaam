package proxy

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/rounakkumarsingh/lagaam/internal/classify"
)

// Capture is sanitized request metadata for building classifier fixtures. It never holds
// credentials, signatures or the request body.
type Capture struct {
	Method     string              `json:"method"`
	Path       string              `json:"path"`
	Query      string              `json:"query,omitempty"`
	Header     map[string][]string `json:"headers"`
	Service    string              `json:"service"`
	Region     string              `json:"region"`
	Operation  string              `json:"operation"`
	Resource   string              `json:"resource,omitempty"`
	Protocol   string              `json:"protocol"`
	BodyLength int                 `json:"body_length"`
	// Action and Version are recorded for the Query protocol only; every other parameter,
	// name and value, is dropped.
	Action  string `json:"action,omitempty"`
	Version string `json:"version,omitempty"`
}

// Recorder receives a Capture for every request that passed signature verification.
type Recorder interface {
	Record(c Capture) error
}

// droppedHeaders never appear in a Capture.
var droppedHeaders = map[string]bool{
	"Authorization":        true,
	"X-Amz-Security-Token": true,
	"X-Amz-Date":           true,
	"Cookie":               true,
	"Proxy-Authorization":  true,
}

func newCapture(r *http.Request, body []byte, res classify.Result) Capture {
	c := Capture{
		Method:     r.Method,
		Path:       r.URL.EscapedPath(),
		Query:      "",
		Header:     map[string][]string{},
		Service:    res.Service,
		Region:     res.Region,
		Operation:  res.Operation,
		Resource:   res.Resource,
		Protocol:   res.Protocol.String(),
		BodyLength: len(body),
	}
	for k, vs := range r.Header {
		switch {
		case droppedHeaders[k]:
		case k == "X-Amz-Content-Sha256" && len(vs) == 1 && !strings.HasPrefix(vs[0], "UNSIGNED") && !strings.HasPrefix(vs[0], "STREAMING"):
			c.Header[k] = []string{"<sha256>"}
		default:
			c.Header[k] = append([]string(nil), vs...)
		}
	}
	if res.Protocol == classify.ProtocolQuery {
		c.Action, c.Version = queryParams(r, body)
		// Only Action and Version are kept; the URL query of a Query request is dropped.
	} else {
		c.Query = r.URL.RawQuery
	}
	return c
}

// queryParams returns the Action and Version parameters from the URL query and form body.
func queryParams(r *http.Request, body []byte) (action, version string) {
	for _, raw := range []string{r.URL.RawQuery, string(body)} {
		q, _ := url.ParseQuery(raw)
		if action == "" {
			action = q.Get("Action")
		}
		if version == "" {
			version = q.Get("Version")
		}
	}
	return action, version
}
