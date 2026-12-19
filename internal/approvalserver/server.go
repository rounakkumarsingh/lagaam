package approvalserver

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/aws/aws-lambda-go/events"

	"github.com/rounakkumarsingh/lagaam/internal/approvalapi"
	"github.com/rounakkumarsingh/lagaam/internal/discord"
)

// Bot posts and edits Discord messages. discord.Bot implements it.
type Bot interface {
	Post(ctx context.Context, m *discord.Message) (string, error)
	Edit(ctx context.Context, id string, m *discord.Message) error
}

// Mailer sends the fallback email.
type Mailer interface {
	Send(ctx context.Context, subject, body string) error
}

// Request and Response are the API Gateway HTTP API events.
type (
	Request  = events.APIGatewayV2HTTPRequest
	Response = events.APIGatewayV2HTTPResponse
)

const maxRequestBody = 16 << 10

// API serves the proxy's routes, POST /approvals and GET /approvals/{id}. Every request
// must carry the shared-key HMAC.
type API struct {
	Store   Store
	Key     []byte
	Bot     Bot    // may be nil
	Mail    Mailer // may be nil
	Timeout time.Duration
	Now     func() time.Time
	Log     *slog.Logger
}

// Handle implements the Lambda handler.
func (a *API) Handle(ctx context.Context, req Request) (Response, error) {
	body, ok := bodyOf(req)
	if !ok || len(body) > maxRequestBody {
		return jsonError(http.StatusBadRequest, "bad body"), nil
	}
	method := req.RequestContext.HTTP.Method
	err := approvalapi.Verify(a.Key, method, req.RawPath, body,
		header(req, approvalapi.HeaderTimestamp), header(req, approvalapi.HeaderSignature), a.now())
	if err != nil {
		return jsonError(http.StatusUnauthorized, "unauthorized"), nil
	}
	switch {
	case method == http.MethodPost && req.RawPath == "/approvals":
		return a.create(ctx, req, body), nil
	case method == http.MethodGet && strings.HasPrefix(req.RawPath, "/approvals/"):
		return a.get(ctx, strings.TrimPrefix(req.RawPath, "/approvals/")), nil
	}
	return jsonError(http.StatusNotFound, "not found"), nil
}

func (a *API) create(ctx context.Context, req Request, body []byte) Response {
	var r approvalapi.Request
	if err := json.Unmarshal(body, &r); err != nil || r.Action == "" {
		return jsonError(http.StatusBadRequest, "bad approval request")
	}
	id, err := randomToken()
	if err != nil {
		return a.fail("generate id", err)
	}
	secret, err := randomToken()
	if err != nil {
		return a.fail("generate token", err)
	}
	timeout := a.Timeout
	if timeout <= 0 {
		timeout = approvalapi.DefaultTimeout
	}
	rec := Record{ID: id, Request: r, Status: approvalapi.StatusPending, TokenHash: tokenHash(secret), ExpiresAt: a.now().Add(timeout)}
	if err := a.Store.Create(ctx, rec); err != nil {
		return a.fail("store approval", err)
	}

	// One working channel is enough. With none, nobody can answer, so say so now.
	notified := false
	if a.Bot != nil {
		m := discord.Text(describe(r))
		m.Components = discord.Buttons(id, r.Resource != "")
		if msgID, err := a.Bot.Post(ctx, m); err != nil {
			a.log().Error("discord notification failed", "error", err.Error())
		} else {
			notified = true
			if err := a.Store.SetMessage(ctx, id, msgID); err != nil {
				a.log().Warn("could not remember the discord message", "error", err.Error())
			}
		}
	}
	if a.Mail != nil {
		link := "https://" + req.RequestContext.DomainName + "/approve/" + id + "." + secret
		text := describe(r) + "\n\nApprove or deny (expires " + rec.ExpiresAt.UTC().Format("15:04:05 MST") + "):\n" + link + "\n"
		if err := a.Mail.Send(ctx, "Lagaam approval: "+clean(r.Action, 100), text); err != nil {
			a.log().Error("email notification failed", "error", err.Error())
		} else {
			notified = true
		}
	}
	if !notified {
		return jsonError(http.StatusBadGateway, "could not notify the owner")
	}
	return jsonResponse(http.StatusCreated, approvalapi.Created{ID: id, ExpiresAt: rec.ExpiresAt})
}

func (a *API) get(ctx context.Context, id string) Response {
	rec, err := a.Store.Get(ctx, id)
	if errors.Is(err, ErrNotFound) {
		return jsonError(http.StatusNotFound, "not found")
	}
	if err != nil {
		return a.fail("read approval", err)
	}
	return jsonResponse(http.StatusOK, approvalapi.State{ID: rec.ID, Status: rec.status(a.now()), Scope: rec.Scope})
}

func (a *API) fail(what string, err error) Response {
	a.log().Error(what+" failed", "error", err.Error())
	return jsonError(http.StatusInternalServerError, "internal error")
}

func (a *API) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *API) log() *slog.Logger {
	if a.Log != nil {
		return a.Log
	}
	return slog.Default()
}

// describe is the text a human decides on: the raw action and resource, nothing invented.
func describe(r approvalapi.Request) string {
	resource := clean(r.Resource, 200)
	if resource == "" {
		resource = "(unknown)"
	}
	var b strings.Builder
	b.WriteString("An agent wants to run:\n```\n")
	fmt.Fprintf(&b, "action:   %s\nresource: %s\nregion:   %s\nagent:    %s\nsession:  %s\n",
		clean(r.Action, 100), resource, clean(r.Region, 30), clean(r.Agent, 64), clean(r.Session, 64))
	for _, row := range [][2]string{{"arn", r.ARN}, {"items", r.ItemCount}, {"size", r.SizeBytes}} {
		if row[1] != "" {
			fmt.Fprintf(&b, "%-9s %s\n", row[0]+":", clean(row[1], 200))
		}
	}
	if r.Detail != "" {
		fmt.Fprintf(&b, "request:  %s\n", clean(r.Detail, 300))
	}
	if r.Reason != "" {
		fmt.Fprintf(&b, "why:      %s\n", clean(r.Reason, 300))
	}
	if len(r.PolicyIDs) > 0 {
		fmt.Fprintf(&b, "policy:   %s\n", clean(strings.Join(r.PolicyIDs, ", "), 200))
	}
	b.WriteString("```")
	if r.Protected {
		b.WriteString("\n**This resource is marked protected.**")
	}
	return b.String()
}

// clean drops control and format characters (including bidi overrides) and backticks, so a
// resource name cannot reshape the message, and caps the length.
func clean(s string, limit int) string {
	out := []rune(strings.Map(func(r rune) rune {
		switch {
		case r == '`':
			return '\''
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), r == '\u2028', r == '\u2029':
			return '?'
		}
		return r
	}, s))
	if len(out) > limit {
		return string(out[:limit]) + "..."
	}
	return string(out)
}

func randomToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func tokenHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func header(req Request, name string) string {
	if v, ok := req.Headers[strings.ToLower(name)]; ok { // HTTP APIs lower-case header names
		return v
	}
	return req.Headers[name]
}

func bodyOf(req Request) ([]byte, bool) {
	if !req.IsBase64Encoded {
		return []byte(req.Body), true
	}
	b, err := base64.StdEncoding.DecodeString(req.Body)
	return b, err == nil
}

func jsonResponse(status int, v any) Response {
	b, err := json.Marshal(v)
	if err != nil {
		return Response{StatusCode: http.StatusInternalServerError, Body: `{"error":"internal error"}`}
	}
	return Response{StatusCode: status, Headers: map[string]string{"Content-Type": "application/json"}, Body: string(b)}
}

func jsonError(status int, msg string) Response {
	return jsonResponse(status, map[string]string{"error": msg})
}
