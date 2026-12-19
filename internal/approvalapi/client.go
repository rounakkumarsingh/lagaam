package approvalapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client is the proxy's view of the approvals API.
type Client struct {
	base *url.URL
	key  []byte
	http *http.Client
}

// NewClient requires an https base URL (http only for loopback, used in tests) and a key of
// at least MinKeyBytes. A nil hc gets a client that never follows redirects.
func NewClient(baseURL string, key []byte, hc *http.Client) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("approvalapi: %q is not a URL", baseURL)
	}
	loopback := u.Scheme == "http" && u.Hostname() == "127.0.0.1"
	if u.Scheme != "https" && !loopback {
		return nil, fmt.Errorf("approvalapi: %q must use https", baseURL)
	}
	if len(key) < MinKeyBytes {
		return nil, fmt.Errorf("approvalapi: the shared key must be at least %d bytes", MinKeyBytes)
	}
	if hc == nil {
		hc = &http.Client{
			Timeout:       15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return &Client{base: u, key: key, http: hc}, nil
}

// Create posts a new approval, which notifies the human.
func (c *Client) Create(ctx context.Context, r Request) (Created, error) {
	body, err := json.Marshal(r)
	if err != nil {
		return Created{}, fmt.Errorf("approvalapi: encode request: %w", err)
	}
	var out Created
	if err := c.do(ctx, http.MethodPost, "/approvals", body, &out); err != nil {
		return Created{}, err
	}
	if out.ID == "" {
		return Created{}, fmt.Errorf("approvalapi: the response has no approval id")
	}
	return out, nil
}

// Get returns the state of an approval.
func (c *Client) Get(ctx context.Context, id string) (State, error) {
	var out State
	if err := c.do(ctx, http.MethodGet, "/approvals/"+url.PathEscape(id), nil, &out); err != nil {
		return State{}, err
	}
	if out.ID != id {
		return State{}, fmt.Errorf("approvalapi: the response is for another approval")
	}
	return out, nil
}

func (c *Client) do(ctx context.Context, method, path string, body []byte, out any) error {
	u := *c.base
	u.Path += path
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("approvalapi: %w", err)
	}
	ts, sig := Sign(c.key, method, u.EscapedPath(), body, time.Now())
	req.Header.Set(HeaderTimestamp, ts)
	req.Header.Set(HeaderSignature, sig)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("approvalapi: %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return fmt.Errorf("approvalapi: read response: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("approvalapi: %s %s: status %d", method, path, resp.StatusCode)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("approvalapi: decode response: %w", err)
	}
	return nil
}
