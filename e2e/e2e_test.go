//go:build e2e

package e2e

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
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/rounakkumarsingh/lagaam/internal/approval"
	"github.com/rounakkumarsingh/lagaam/internal/approvalapi"
	"github.com/rounakkumarsingh/lagaam/internal/approvalserver"
	"github.com/rounakkumarsingh/lagaam/internal/audit"
	"github.com/rounakkumarsingh/lagaam/internal/discord"
	"github.com/rounakkumarsingh/lagaam/internal/policy"
	"github.com/rounakkumarsingh/lagaam/internal/proxy"
	"github.com/rounakkumarsingh/lagaam/policies"
)

const (
	owner  = "1"
	keyID  = "LGMAE2ESESSION00000"
	secret = "e2e-placeholder-secret"
)

var hmacKey = []byte(strings.Repeat("e", 32))

func localEndpoint() string {
	if v := os.Getenv("DYNAMODB_LOCAL_ENDPOINT"); v != "" {
		return v
	}
	return "127.0.0.1:8000"
}

// toLocal sends what the proxy re-signed for AWS to DynamoDB Local instead.
type toLocal struct{}

func (toLocal) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.URL.Scheme, r.URL.Host, r.Host = "http", localEndpoint(), localEndpoint()
	return http.DefaultTransport.RoundTrip(r)
}

// owner answers every Discord message with the next button in verdicts.
type phone struct {
	mu       sync.Mutex
	verdicts []string
	messages []string
	priv     ed25519.PrivateKey
	decide   *approvalserver.Decide
}

func (p *phone) Edit(context.Context, string, *discord.Message) error { return nil }

func (p *phone) Post(_ context.Context, m *discord.Message) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.messages = append(p.messages, m.Content)
	if len(p.verdicts) == 0 {
		return "m", nil // nobody answers
	}
	verdict := p.verdicts[0]
	p.verdicts = p.verdicts[1:]
	var id string
	for _, b := range m.Components[0].Components {
		if v, _, _ := discord.ParseCustomID(b.CustomID); v == verdict {
			id = b.CustomID
		}
	}
	go p.tap(id)
	return "m", nil
}

func (p *phone) tap(customID string) {
	time.Sleep(50 * time.Millisecond)
	body, _ := json.Marshal(map[string]any{"type": 3, "data": map[string]string{"custom_id": customID},
		"member": map[string]any{"user": map[string]string{"id": owner}}})
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	var req approvalserver.Request
	req.RawPath, req.Body = "/discord", string(body)
	req.RequestContext.HTTP.Method = http.MethodPost
	req.Headers = map[string]string{
		"x-signature-timestamp": ts,
		"x-signature-ed25519":   hex.EncodeToString(ed25519.Sign(p.priv, append([]byte(ts), body...))),
	}
	_, _ = p.decide.Handle(context.Background(), req)
}

type stack struct {
	client    *dynamodb.Client
	direct    *dynamodb.Client // straight to DynamoDB Local, to set up and check state
	phone     *phone
	auditPath string
}

func newStack(t *testing.T) *stack {
	t.Helper()
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	store := &approvalserver.MemoryStore{}
	ph := &phone{priv: priv}
	ph.decide = &approvalserver.Decide{Store: store, PublicKey: hex.EncodeToString(pub), OwnerID: owner, Log: quiet}
	api := &approvalserver.API{Store: store, Key: hmacKey, Bot: ph, Log: quiet}
	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req approvalserver.Request
		req.RawPath, req.Body = r.URL.EscapedPath(), string(body)
		req.RequestContext.HTTP.Method = r.Method
		req.Headers = map[string]string{}
		for k := range r.Header {
			req.Headers[strings.ToLower(k)] = r.Header.Get(k)
		}
		res, _ := api.Handle(r.Context(), req)
		w.WriteHeader(res.StatusCode)
		_, _ = io.WriteString(w, res.Body)
	}))
	t.Cleanup(apiServer.Close)

	approvals, err := approvalapi.NewClient(apiServer.URL, hmacKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.New(policy.Config{Policies: policies.Default, Protected: []string{"*prod*"}})
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	log, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	real := credentials.NewStaticCredentialsProvider("LOCALKEY", "localsecret", "")
	srv, err := proxy.New(proxy.Config{
		PlaceholderKeyID: keyID, PlaceholderSecret: secret,
		Credentials: real, Transport: toLocal{}, Logger: quiet,
		Policy:   proxy.CedarPolicy(engine),
		Approver: &approval.Broker{API: approvals, Grants: &policy.Grants{}, Timeout: 3 * time.Second, Poll: 20 * time.Millisecond, Logger: quiet},
		Audit:    log, Session: "e2e", Agent: "claude-code",
	})
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewServer(srv)
	t.Cleanup(front.Close)

	client := func(endpoint, id, key string) *dynamodb.Client {
		return dynamodb.NewFromConfig(aws.Config{
			Region:      "ap-south-1",
			Credentials: credentials.NewStaticCredentialsProvider(id, key, ""),
			Retryer:     func() aws.Retryer { return aws.NopRetryer{} },
		}, func(o *dynamodb.Options) { o.BaseEndpoint = aws.String(endpoint) })
	}
	return &stack{client: client(front.URL, keyID, secret), direct: client("http://"+localEndpoint(), "LOCALKEY", "localsecret"),
		phone: ph, auditPath: auditPath}
}

func (s *stack) exists(t *testing.T, table string) bool {
	t.Helper()
	_, err := s.direct.DescribeTable(context.Background(), &dynamodb.DescribeTableInput{TableName: &table})
	var missing *types.ResourceNotFoundException
	if errors.As(err, &missing) {
		return false
	}
	if err != nil {
		t.Fatalf("DynamoDB Local at %s: %v", localEndpoint(), err)
	}
	return true
}

func table(name string) *dynamodb.CreateTableInput {
	return &dynamodb.CreateTableInput{
		TableName:            &name,
		AttributeDefinitions: []types.AttributeDefinition{{AttributeName: aws.String("id"), AttributeType: types.ScalarAttributeTypeS}},
		KeySchema:            []types.KeySchemaElement{{AttributeName: aws.String("id"), KeyType: types.KeyTypeHash}},
		BillingMode:          types.BillingModePayPerRequest,
	}
}

func TestDeleteTableNeedsTheOwner(t *testing.T) {
	ctx := context.Background()
	s := newStack(t)
	name := "users-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	protected := "prod-" + name

	// Creating is an ordinary write; a protected name makes it ask, and nobody answers yet.
	if _, err := s.client.CreateTable(ctx, table(name)); err != nil {
		t.Fatalf("create through the proxy: %v", err)
	}
	if _, err := s.direct.CreateTable(ctx, table(protected)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, n := range []string{name, protected} {
			_, _ = s.direct.DeleteTable(context.Background(), &dynamodb.DeleteTableInput{TableName: &n})
		}
	})
	if _, err := s.client.ListTables(ctx, &dynamodb.ListTablesInput{}); err != nil {
		t.Fatalf("list: %v", err)
	}

	denied := func(tableName, wantMessage string) {
		t.Helper()
		_, err := s.client.DeleteTable(ctx, &dynamodb.DeleteTableInput{TableName: &tableName})
		if err == nil || !strings.Contains(err.Error(), "AccessDenied") || !strings.Contains(err.Error(), wantMessage) {
			t.Fatalf("DeleteTable(%s) = %v, want AccessDenied mentioning %q", tableName, err, wantMessage)
		}
		if !s.exists(t, tableName) {
			t.Fatalf("%s was deleted although the call was refused", tableName)
		}
	}

	// A protected table is refused outright: the owner is not even asked.
	denied(protected, "protected")
	if len(s.phone.messages) != 0 {
		t.Errorf("the owner was asked about a hard deny: %v", s.phone.messages)
	}

	s.phone.verdicts = []string{discord.VerbDeny}
	denied(name, "the owner denied it")

	// A fresh stack stands for a later session: the denial is not replayed, and nobody answers.
	s2 := newStack(t)
	_, err := s2.client.DeleteTable(ctx, &dynamodb.DeleteTableInput{TableName: &name})
	if err == nil || !strings.Contains(err.Error(), "nobody answered") || !s2.exists(t, name) {
		t.Fatalf("unanswered delete = %v", err)
	}

	for _, id := range []string{"a", "b", "c"} {
		if _, err := s.direct.PutItem(ctx, &dynamodb.PutItemInput{TableName: &name,
			Item: map[string]types.AttributeValue{"id": &types.AttributeValueMemberS{Value: id}}}); err != nil {
			t.Fatal(err)
		}
	}

	s3 := newStack(t)
	s3.phone.verdicts = []string{discord.VerbOnce}
	if _, err := s3.client.DeleteTable(ctx, &dynamodb.DeleteTableInput{TableName: &name}); err != nil {
		t.Fatalf("approved delete: %v", err)
	}
	if s3.exists(t, name) {
		t.Error("the table is still there after an approved delete")
	}
	if len(s3.phone.messages) != 1 || !strings.Contains(s3.phone.messages[0], name) ||
		!strings.Contains(s3.phone.messages[0], "items:    3") || !strings.Contains(s3.phone.messages[0], "arn:aws:dynamodb") {
		t.Errorf("message = %v", s3.phone.messages)
	}

	for _, p := range []string{s.auditPath, s3.auditPath} {
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := audit.Verify(f); err != nil {
			t.Errorf("audit chain %s: %v", p, err)
		}
		_ = f.Close()
	}
}
