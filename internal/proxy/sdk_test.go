package proxy

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	"github.com/rounakkumarsingh/lagaam/internal/classify"
	"github.com/rounakkumarsingh/lagaam/internal/sigv4"
)

const getCallerIdentityXML = `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <GetCallerIdentityResult>
    <Arn>arn:aws:sts::123456789012:assumed-role/lagaam-agent/lagaam-abcd1234</Arn>
    <UserId>AROAEXAMPLEID000000:lagaam-abcd1234</UserId>
    <Account>123456789012</Account>
  </GetCallerIdentityResult>
  <ResponseMetadata><RequestId>01234567-89ab-cdef-0123-456789abcdef</RequestId></ResponseMetadata>
</GetCallerIdentityResponse>`

// sdkConfig is what an agent's SDK ends up with under `lagaam run`: the session's placeholder
// credentials and the proxy as the endpoint. It deliberately avoids LoadDefaultConfig so the
// test never reads the developer's environment or ~/.aws.
func sdkConfig() aws.Config {
	return aws.Config{
		Region:      "ap-south-1",
		Credentials: credentials.NewStaticCredentialsProvider(placeholderKey, placeholderSecret, ""),
		Retryer:     func() aws.Retryer { return aws.NopRetryer{} },
	}
}

func stsClient(h *harness) *sts.Client {
	return sts.NewFromConfig(sdkConfig(), func(o *sts.Options) { o.BaseEndpoint = aws.String(h.srv.URL) })
}

func dynamoClient(h *harness) *dynamodb.Client {
	return dynamodb.NewFromConfig(sdkConfig(), func(o *dynamodb.Options) { o.BaseEndpoint = aws.String(h.srv.URL) })
}

// assertSignedByRole checks the request that reached the fake AWS was re-signed with the role
// credentials for the expected host, and that its signature verifies.
func assertSignedByRole(t *testing.T, c call, wantHost, wantService string) {
	t.Helper()
	if c.req.Host != wantHost {
		t.Errorf("upstream host = %q, want %q", c.req.Host, wantHost)
	}
	auth, err := sigv4.ParseAuthorization(c.req.Header.Get("Authorization"))
	if err != nil {
		t.Fatalf("upstream Authorization: %v", err)
	}
	if auth.AccessKeyID != roleKey || auth.Service != wantService || auth.Region != "ap-south-1" {
		t.Errorf("upstream signed as %+v, want role key for %s in ap-south-1", auth, wantService)
	}
	if got := c.req.Header.Get("X-Amz-Security-Token"); got != roleToken {
		t.Errorf("upstream X-Amz-Security-Token = %q, want the role token", got)
	}
	if _, err := sigv4.VerifyAt(c.req, c.body, roleSecret, time.Now()); err != nil {
		t.Errorf("upstream signature does not verify against the role secret: %v", err)
	}
	for k, vs := range c.req.Header {
		for _, v := range vs {
			if strings.Contains(v, placeholderKey) || strings.Contains(v, placeholderSecret) {
				t.Errorf("placeholder credential leaked upstream in header %s", k)
			}
		}
	}
}

func TestSDKStsGetCallerIdentity(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.up.handler = func(*http.Request) (*http.Response, error) {
		return reply(200, getCallerIdentityXML, "Content-Type", "text/xml"), nil
	}

	out, err := stsClient(h).GetCallerIdentity(context.Background(), &sts.GetCallerIdentityInput{})
	if err != nil {
		t.Fatalf("GetCallerIdentity() error = %v", err)
	}
	if aws.ToString(out.Account) != "123456789012" ||
		aws.ToString(out.Arn) != "arn:aws:sts::123456789012:assumed-role/lagaam-agent/lagaam-abcd1234" ||
		aws.ToString(out.UserId) != "AROAEXAMPLEID000000:lagaam-abcd1234" {
		t.Errorf("parsed response = %+v", out)
	}
	c := h.up.last(t)
	assertSignedByRole(t, c, "sts.ap-south-1.amazonaws.com", "sts")
	if !strings.Contains(string(c.body), "Action=GetCallerIdentity") {
		t.Errorf("upstream body = %q", c.body)
	}
}

func TestSDKDynamoDBListTables(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.up.handler = func(*http.Request) (*http.Response, error) {
		return reply(200, `{"TableNames":["orders","users"]}`, "Content-Type", json10), nil
	}

	out, err := dynamoClient(h).ListTables(context.Background(), &dynamodb.ListTablesInput{})
	if err != nil {
		t.Fatalf("ListTables() error = %v", err)
	}
	if strings.Join(out.TableNames, ",") != "orders,users" {
		t.Errorf("TableNames = %v", out.TableNames)
	}
	c := h.up.last(t)
	assertSignedByRole(t, c, "dynamodb.ap-south-1.amazonaws.com", "dynamodb")
	if got := c.req.Header.Get("X-Amz-Target"); got != "DynamoDB_20120810.ListTables" {
		t.Errorf("upstream X-Amz-Target = %q", got)
	}
}

// TestSDKSeesReadableDenials is the point of AWS-shaped errors: a real SDK parses them into
// an APIError whose code and message the agent can act on.
func TestSDKSeesReadableDenials(t *testing.T) {
	t.Parallel()
	deny := func(c *Config) {
		c.Policy = policyFunc(func(classify.Result) Decision {
			return Decision{Effect: Deny, Reason: "Tables marked protected cannot be changed by an agent."}
		})
	}

	t.Run("dynamodb (json protocol)", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t, deny)
		_, err := dynamoClient(h).DeleteTable(context.Background(), &dynamodb.DeleteTableInput{TableName: aws.String("users")})
		var apiErr smithy.APIError
		if !errors.As(err, &apiErr) {
			t.Fatalf("DeleteTable() error = %v, want a smithy.APIError", err)
		}
		if apiErr.ErrorCode() != "AccessDeniedException" {
			t.Errorf("code = %q", apiErr.ErrorCode())
		}
		if !strings.Contains(apiErr.ErrorMessage(), "dynamodb:DeleteTable") || !strings.Contains(apiErr.ErrorMessage(), "protected") {
			t.Errorf("message = %q, want the action and the reason", apiErr.ErrorMessage())
		}
		if h.up.count() != 0 {
			t.Error("a denied request reached upstream")
		}
	})

	t.Run("sts (query protocol)", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t, deny)
		_, err := stsClient(h).GetCallerIdentity(context.Background(), &sts.GetCallerIdentityInput{})
		var apiErr smithy.APIError
		if !errors.As(err, &apiErr) {
			t.Fatalf("GetCallerIdentity() error = %v, want a smithy.APIError", err)
		}
		if apiErr.ErrorCode() != "AccessDenied" {
			t.Errorf("code = %q", apiErr.ErrorCode())
		}
		if !strings.Contains(apiErr.ErrorMessage(), "sts:GetCallerIdentity") {
			t.Errorf("message = %q", apiErr.ErrorMessage())
		}
		if h.up.count() != 0 {
			t.Error("a denied request reached upstream")
		}
	})
}

// TestSDKWithWrongSecret is a process that has a different secret than this session's, for
// example another agent on the machine: it must be refused before anything goes upstream.
func TestSDKWithWrongSecret(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	cfg := sdkConfig()
	cfg.Credentials = credentials.NewStaticCredentialsProvider(placeholderKey, "another-secret-entirely-0123456789abcd", "")

	_, err := dynamodb.NewFromConfig(cfg, func(o *dynamodb.Options) { o.BaseEndpoint = aws.String(h.srv.URL) }).
		ListTables(context.Background(), &dynamodb.ListTablesInput{})
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) || apiErr.ErrorCode() != "InvalidSignatureException" {
		t.Fatalf("ListTables() error = %v, want InvalidSignatureException", err)
	}

	_, err = sts.NewFromConfig(cfg, func(o *sts.Options) { o.BaseEndpoint = aws.String(h.srv.URL) }).
		GetCallerIdentity(context.Background(), &sts.GetCallerIdentityInput{})
	if !errors.As(err, &apiErr) || apiErr.ErrorCode() != "SignatureDoesNotMatch" {
		t.Fatalf("GetCallerIdentity() error = %v, want SignatureDoesNotMatch", err)
	}
	if h.up.count() != 0 {
		t.Error("an unauthenticated request reached upstream")
	}
}
