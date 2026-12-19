package approvalserver

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rounakkumarsingh/lagaam/internal/approval"
	"github.com/rounakkumarsingh/lagaam/internal/approvalapi"
	"github.com/rounakkumarsingh/lagaam/internal/discord"
	"github.com/rounakkumarsingh/lagaam/internal/policy"
)

const owner = "111"

var testKey = []byte(strings.Repeat("k", 32))

type fakeBot struct {
	mu     sync.Mutex
	posted []*discord.Message
	edited []*discord.Message
	err    error
}

func (b *fakeBot) Post(_ context.Context, m *discord.Message) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.posted = append(b.posted, m)
	return "msg1", b.err
}

func (b *fakeBot) Edit(_ context.Context, _ string, m *discord.Message) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.edited = append(b.edited, m)
	return nil
}

func (b *fakeBot) lastPost(t *testing.T) *discord.Message {
	t.Helper()
	for range 500 {
		b.mu.Lock()
		if n := len(b.posted); n > 0 {
			m := b.posted[n-1]
			b.mu.Unlock()
			return m
		}
		b.mu.Unlock()
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("nothing was posted")
	return nil
}

type fakeMail struct {
	mu   sync.Mutex
	body string
	err  error
}

func (m *fakeMail) Send(_ context.Context, _, body string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.body = body
	return m.err
}

type world struct {
	store  *MemoryStore
	bot    *fakeBot
	mail   *fakeMail
	api    *API
	decide *Decide
	priv   ed25519.PrivateKey
	url    string
}

// newWorld serves the API handler over HTTP the way API Gateway would call it.
func newWorld(t *testing.T) *world {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	w := &world{store: &MemoryStore{}, bot: &fakeBot{}, mail: &fakeMail{}, priv: priv}
	w.api = &API{Store: w.store, Key: testKey, Bot: w.bot, Mail: w.mail, Log: quiet}
	w.decide = &Decide{Store: w.store, Bot: w.bot, PublicKey: hex.EncodeToString(pub), OwnerID: owner, Log: quiet}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req Request
		req.RawPath = r.URL.EscapedPath()
		req.Body = string(body)
		req.RequestContext.HTTP.Method = r.Method
		req.RequestContext.DomainName = "example.test"
		req.Headers = map[string]string{}
		for k := range r.Header {
			req.Headers[strings.ToLower(k)] = r.Header.Get(k)
		}
		res, _ := w.api.Handle(r.Context(), req)
		rw.WriteHeader(res.StatusCode)
		_, _ = io.WriteString(rw, res.Body)
	}))
	t.Cleanup(srv.Close)
	w.url = srv.URL
	return w
}

func (w *world) broker(t *testing.T) *approval.Broker {
	t.Helper()
	c, err := approvalapi.NewClient(w.url, testKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &approval.Broker{API: c, Grants: &policy.Grants{}, Timeout: 5 * time.Second, Poll: 2 * time.Millisecond}
}

func (w *world) click(t *testing.T, user, customID string) discord.Response {
	t.Helper()
	body := `{"type":3,"data":{"custom_id":"` + customID + `"},"member":{"user":{"id":"` + user + `"}}}`
	res := w.interaction(t, body)
	var out discord.Response
	if err := json.Unmarshal([]byte(res.Body), &out); err != nil {
		t.Fatalf("%d %s", res.StatusCode, res.Body)
	}
	return out
}

func (w *world) interaction(t *testing.T, body string) Response {
	t.Helper()
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	var req Request
	req.RawPath, req.Body = "/discord", body
	req.RequestContext.HTTP.Method = "POST"
	req.Headers = map[string]string{
		"x-signature-timestamp": ts,
		"x-signature-ed25519":   hex.EncodeToString(ed25519.Sign(w.priv, []byte(ts+body))),
	}
	res, err := w.decide.Handle(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func buttonIDs(m *discord.Message) []string {
	var ids []string
	for _, row := range m.Components {
		for _, b := range row.Components {
			ids = append(ids, b.CustomID)
		}
	}
	return ids
}

func ask(resource string) approval.Request {
	return approval.Request{Hash: "h-" + resource, Replayable: true, Request: approvalapi.Request{
		Action: "dynamodb:DeleteTable", Region: "ap-south-1", Resource: resource, Agent: "claude-code", Session: "s1"}}
}

func TestDiscordDecisionReleasesTheCall(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		button int
		want   string
	}{{0, approval.Approved}, {1, approval.Approved}, {2, approval.Denied}} {
		w := newWorld(t)
		b := w.broker(t)
		done := make(chan approval.Result)
		go func() { done <- b.Approve(context.Background(), ask("users")) }()
		ids := buttonIDs(w.bot.lastPost(t))
		if len(ids) != 3 {
			t.Fatalf("buttons = %v", ids)
		}
		stranger := w.click(t, "999", ids[0])
		if stranger.Type != discord.ResponseMessage {
			t.Errorf("a stranger's click was answered with type %d", stranger.Type)
		}
		if got := w.click(t, owner, ids[tt.button]); got.Type != discord.ResponseUpdateMessage || len(got.Data.Components) != 0 {
			t.Errorf("response = %+v", got)
		}
		if got := <-done; got.Outcome != tt.want {
			t.Errorf("button %d: outcome %q, want %q", tt.button, got.Outcome, tt.want)
		}
		// A second tap cannot change the decision.
		again := w.click(t, owner, ids[2])
		if tt.want == approval.Approved && !strings.Contains(again.Data.Content, "Approved") {
			t.Errorf("second tap changed the outcome: %q", again.Data.Content)
		}
	}
}

func TestEmailLink(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	b := w.broker(t)
	done := make(chan approval.Result)
	go func() { done <- b.Approve(context.Background(), ask(`<script>x</script>`)) }()
	w.bot.lastPost(t)
	var link string
	for range 500 {
		w.mail.mu.Lock()
		link = regexp.MustCompile(`https://example\.test(/approve/\S+)`).FindString(w.mail.body)
		w.mail.mu.Unlock()
		if link != "" {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	path := strings.TrimPrefix(link, "https://example.test")
	if path == "" {
		t.Fatal("no link in the email")
	}
	page := func(method, p, body string) Response {
		var req Request
		req.RawPath, req.Body = p, body
		req.RequestContext.HTTP.Method = method
		res, err := w.decide.Handle(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	got := page("GET", path, "")
	if got.StatusCode != 200 || !strings.Contains(got.Body, "Approve once") || strings.Contains(got.Body, "<script>") {
		t.Fatalf("page: %d %s", got.StatusCode, got.Body)
	}
	select {
	case r := <-done:
		t.Fatalf("a GET decided the approval: %+v", r)
	case <-time.After(20 * time.Millisecond):
	}
	if bad := page("POST", path[:len(path)-2]+"zz", "decision=once"); bad.StatusCode != 404 {
		t.Errorf("wrong token: %d", bad.StatusCode)
	}
	if res := page("POST", path, "decision=nonsense"); res.StatusCode != 400 {
		t.Errorf("unknown decision: %d", res.StatusCode)
	}
	if res := page("POST", path, "decision=once"); !strings.Contains(res.Body, "Approved.") {
		t.Errorf("post: %s", res.Body)
	}
	if r := <-done; r.Outcome != approval.Approved {
		t.Errorf("outcome %q", r.Outcome)
	}
	if res := page("POST", path, "decision=deny"); !strings.Contains(res.Body, "Approved.") {
		t.Errorf("a used link changed the decision: %s", res.Body)
	}
	w.bot.mu.Lock()
	defer w.bot.mu.Unlock()
	if len(w.bot.edited) != 1 {
		t.Errorf("the discord message was edited %d times, want 1", len(w.bot.edited))
	}
}

func TestUnknownResourceCannotGetAWindow(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	b := w.broker(t)
	done := make(chan approval.Result)
	go func() { done <- b.Approve(context.Background(), ask("")) }()
	ids := buttonIDs(w.bot.lastPost(t))
	if len(ids) != 2 {
		t.Fatalf("buttons = %v, want approve once and deny", ids)
	}
	forged := strings.Replace(ids[0], ":once:", ":window:", 1)
	w.click(t, owner, forged)
	r := <-done
	rec, err := w.store.Get(context.Background(), r.ApprovalID)
	if err != nil || rec.Scope != approvalapi.ScopeOnce {
		t.Errorf("scope = %q, %v", rec.Scope, err)
	}
}

func TestExpiredApprovalCannotBeDecided(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	now := time.Now()
	if err := w.store.Create(context.Background(), Record{ID: "x", Status: approvalapi.StatusPending, ExpiresAt: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.store.Decide(context.Background(), "x", approvalapi.StatusApproved, approvalapi.ScopeOnce, "discord", now); !errors.Is(err, ErrDecided) {
		t.Errorf("err = %v", err)
	}
}

func TestAPIRejectsUnsignedRequests(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	wrong, err := approvalapi.NewClient(w.url, []byte(strings.Repeat("z", 32)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrong.Create(context.Background(), approvalapi.Request{Action: "a:B"}); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("wrong key: %v", err)
	}
	resp, err := http.Post(w.url+"/approvals", "application/json", strings.NewReader(`{"action":"a:B"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Errorf("unsigned: %d", resp.StatusCode)
	}
	if len(w.bot.posted) != 0 {
		t.Error("an unauthenticated request notified the owner")
	}
}

func TestNoNotificationChannelFails(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.bot.err, w.mail.err = errors.New("down"), errors.New("down")
	if got := w.broker(t).Approve(context.Background(), ask("t")); got.Outcome != approval.Unavailable {
		t.Errorf("outcome = %q", got.Outcome)
	}
}

func TestDiscordEndpoint(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	if res := w.interaction(t, `{"type":1}`); res.Body != `{"type":1}` {
		t.Errorf("ping = %d %s", res.StatusCode, res.Body)
	}
	var req Request
	req.RawPath, req.Body = "/discord", `{"type":1}`
	req.RequestContext.HTTP.Method = "POST"
	req.Headers = map[string]string{"x-signature-timestamp": strconv.FormatInt(time.Now().Unix(), 10), "x-signature-ed25519": strings.Repeat("0", 128)}
	if res, _ := w.decide.Handle(context.Background(), req); res.StatusCode != 401 {
		t.Errorf("forged ping = %d", res.StatusCode)
	}
}

func TestDescribeNeutralisesResourceNames(t *testing.T) {
	t.Parallel()
	got := describe(approvalapi.Request{Action: "s3:DeleteBucket", Resource: "a```\n@everyone\u202eb"})
	if strings.Count(got, "```") != 2 || strings.ContainsRune(got, '\u202e') || strings.Contains(got, "\n@everyone") {
		t.Errorf("unsafe description: %q", got)
	}
}

func TestDescribeShowsBlastRadius(t *testing.T) {
	t.Parallel()
	got := describe(approvalapi.Request{Action: "dynamodb:DeleteTable", Resource: "t", ARN: "arn:aws:dynamodb:r:1:table/t", ItemCount: "5", SizeBytes: "unknown"})
	for _, want := range []string{"arn:      arn:aws:dynamodb:r:1:table/t", "items:    5", "size:     unknown"} {
		if !strings.Contains(got, want) {
			t.Errorf("message lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(describe(approvalapi.Request{Action: "s3:DeleteBucket"}), "items:") {
		t.Error("items shown for a call without a blast radius")
	}
}
