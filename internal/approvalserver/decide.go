package approvalserver

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/rounakkumarsingh/lagaam/internal/approvalapi"
	"github.com/rounakkumarsingh/lagaam/internal/discord"
)

// Decide serves the internet-facing routes: the email link's page (GET and POST
// /approve/{token}) and Discord's interactions endpoint (POST /discord). It can only read and
// decide approvals that the proxy created.
type Decide struct {
	Store     Store
	Bot       Bot    // may be nil; used to show an email decision on the Discord message
	PublicKey string // the Discord application's Ed25519 public key, hex
	OwnerID   string // the only Discord user whose clicks count
	Now       func() time.Time
	Log       *slog.Logger
}

// Handle implements the Lambda handler.
func (d *Decide) Handle(ctx context.Context, req Request) (Response, error) {
	method := req.RequestContext.HTTP.Method
	switch {
	case method == http.MethodPost && req.RawPath == "/discord":
		return d.discord(ctx, req), nil
	case strings.HasPrefix(req.RawPath, "/approve/") && (method == http.MethodGet || method == http.MethodPost):
		return d.page(ctx, req, strings.TrimPrefix(req.RawPath, "/approve/")), nil
	}
	return jsonError(http.StatusNotFound, "not found"), nil
}

func (d *Decide) discord(ctx context.Context, req Request) Response {
	body, ok := bodyOf(req)
	if !ok || len(body) > maxRequestBody ||
		!discord.Verify(d.PublicKey, header(req, "X-Signature-Ed25519"), header(req, "X-Signature-Timestamp"), body, d.now()) {
		return jsonError(http.StatusUnauthorized, "invalid request signature")
	}
	var in discord.Interaction
	if err := json.Unmarshal(body, &in); err != nil {
		return jsonError(http.StatusBadRequest, "bad interaction")
	}
	switch in.Type {
	case discord.TypePing:
		return jsonResponse(http.StatusOK, discord.Response{Type: discord.ResponsePong})
	case discord.TypeComponent:
	default:
		return jsonError(http.StatusBadRequest, "unsupported interaction")
	}
	if d.OwnerID == "" || in.UserID() != d.OwnerID {
		return jsonResponse(http.StatusOK, discord.Ephemeral("Only the owner of this Lagaam can decide."))
	}
	verb, id, ok := discord.ParseCustomID(in.Data.CustomID)
	if !ok {
		return jsonResponse(http.StatusOK, discord.Ephemeral("Unknown button."))
	}
	rec, err := d.decide(ctx, id, verb, "discord")
	switch {
	case errors.Is(err, ErrNotFound):
		return jsonResponse(http.StatusOK, discord.Ephemeral("This approval no longer exists."))
	case err != nil && !errors.Is(err, ErrDecided):
		d.log().Error("decision failed", "error", err.Error())
		return jsonResponse(http.StatusOK, discord.Ephemeral("Could not record the decision. Try again."))
	}
	// Either this click or an earlier one decided it: show the outcome and drop the buttons.
	return jsonResponse(http.StatusOK, discord.Response{Type: discord.ResponseUpdateMessage, Data: discord.Text(d.outcomeText(rec))})
}

func (d *Decide) decide(ctx context.Context, id, verb, by string) (Record, error) {
	switch verb {
	case discord.VerbOnce:
		return d.Store.Decide(ctx, id, approvalapi.StatusApproved, approvalapi.ScopeOnce, by, d.now())
	case discord.VerbDeny:
		return d.Store.Decide(ctx, id, approvalapi.StatusDenied, "", by, d.now())
	case discord.VerbWindow:
		rec, err := d.Store.Get(ctx, id)
		if err != nil {
			return rec, err
		}
		scope := approvalapi.ScopeWindow
		if rec.Request.Resource == "" {
			scope = approvalapi.ScopeOnce // nothing to limit a window to
		}
		return d.Store.Decide(ctx, id, approvalapi.StatusApproved, scope, by, d.now())
	}
	return Record{}, errors.New("approvalserver: unknown decision")
}

func (d *Decide) outcomeText(rec Record) string {
	var verdict string
	switch rec.status(d.now()) {
	case approvalapi.StatusApproved:
		verdict = "Approved once"
		if rec.Scope == approvalapi.ScopeWindow {
			verdict = "Approved for 30 minutes"
		}
		verdict += " (" + rec.DecidedBy + ")"
	case approvalapi.StatusDenied:
		verdict = "Denied (" + rec.DecidedBy + ")"
	case approvalapi.StatusExpired:
		verdict = "Expired: nobody answered in time, so the call was denied"
	default:
		verdict = "Pending"
	}
	return "**" + verdict + "**\n" + describe(rec.Request)
}

// The page decides only on POST: mail scanners and link previews follow GET links.
var pageTemplate = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Lagaam approval</title>
<style>body{font:16px system-ui;margin:2rem auto;max-width:36rem;padding:0 1rem}dt{color:#666;margin-top:.6rem}dd{margin:0;font-family:monospace;overflow-wrap:anywhere}button{font:inherit;padding:.6rem 1rem;margin:1rem .5rem 0 0}.warn{color:#b00;font-weight:bold}</style></head><body>
<h1>{{.Title}}</h1>
{{with .Request}}<dl>
<dt>Action</dt><dd>{{.Action}}</dd>
<dt>Resource</dt><dd>{{if .Resource}}{{.Resource}}{{else}}(unknown){{end}}</dd>
<dt>Region</dt><dd>{{.Region}}</dd>
{{if .ARN}}<dt>ARN</dt><dd>{{.ARN}}</dd>{{end}}
{{if .ItemCount}}<dt>Items</dt><dd>{{.ItemCount}}</dd>{{end}}
{{if .SizeBytes}}<dt>Size</dt><dd>{{.SizeBytes}}</dd>{{end}}
<dt>Agent</dt><dd>{{.Agent}} (session {{.Session}})</dd>
{{if .Detail}}<dt>Request</dt><dd>{{.Detail}}</dd>{{end}}
{{if .Reason}}<dt>Why it asks</dt><dd>{{.Reason}}</dd>{{end}}
{{if .PolicyIDs}}<dt>Policy</dt><dd>{{range .PolicyIDs}}{{.}} {{end}}</dd>{{end}}
</dl>{{if .Protected}}<p class="warn">This resource is marked protected.</p>{{end}}{{end}}
{{if .Buttons}}<form method="post">
<button name="decision" value="once">Approve once</button>
{{if .Window}}<button name="decision" value="window">Approve 30 min</button>{{end}}
<button name="decision" value="deny">Deny</button>
</form>{{end}}
</body></html>`))

type pageData struct {
	Title   string
	Request *approvalapi.Request
	Buttons bool
	Window  bool
}

func (d *Decide) page(ctx context.Context, req Request, token string) Response {
	invalid := func() Response { return htmlPage(http.StatusNotFound, pageData{Title: "This link is not valid."}) }
	id, secret, ok := strings.Cut(token, ".")
	if !ok {
		return invalid()
	}
	rec, err := d.Store.Get(ctx, id)
	if errors.Is(err, ErrNotFound) {
		return invalid()
	}
	if err != nil {
		d.log().Error("read approval failed", "error", err.Error())
		return htmlPage(http.StatusInternalServerError, pageData{Title: "Something went wrong. Try again."})
	}
	if subtle.ConstantTimeCompare([]byte(tokenHash(secret)), []byte(rec.TokenHash)) != 1 {
		return invalid()
	}

	if req.RequestContext.HTTP.Method == http.MethodPost {
		body, ok := bodyOf(req)
		form, perr := url.ParseQuery(string(body))
		if !ok || perr != nil {
			return htmlPage(http.StatusBadRequest, pageData{Title: "Bad form."})
		}
		updated, err := d.decide(ctx, id, form.Get("decision"), "email")
		switch {
		case errors.Is(err, ErrDecided):
			rec = updated
		case err != nil:
			d.log().Error("decision failed", "error", err.Error())
			return htmlPage(http.StatusBadRequest, pageData{Title: "Could not record the decision."})
		default:
			rec = updated
			if d.Bot != nil && rec.MessageID != "" {
				if err := d.Bot.Edit(ctx, rec.MessageID, discord.Text(d.outcomeText(rec))); err != nil {
					d.log().Warn("could not update the discord message", "error", err.Error())
				}
			}
		}
	}

	data := pageData{Request: &rec.Request}
	switch rec.status(d.now()) {
	case approvalapi.StatusPending:
		data.Title, data.Buttons, data.Window = "Approve this AWS call?", true, rec.Request.Resource != ""
	case approvalapi.StatusApproved:
		data.Title = "Approved."
	case approvalapi.StatusDenied:
		data.Title = "Denied."
	default:
		data.Title = "Expired: the call was denied."
	}
	return htmlPage(http.StatusOK, data)
}

func htmlPage(status int, data pageData) Response {
	var b strings.Builder
	if err := pageTemplate.Execute(&b, data); err != nil {
		return jsonError(http.StatusInternalServerError, "internal error")
	}
	return Response{StatusCode: status, Body: b.String(), Headers: map[string]string{
		"Content-Type":            "text/html; charset=utf-8",
		"Cache-Control":           "no-store",
		"Referrer-Policy":         "no-referrer",
		"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
	}}
}

func (d *Decide) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func (d *Decide) log() *slog.Logger {
	if d.Log != nil {
		return d.Log
	}
	return slog.Default()
}
