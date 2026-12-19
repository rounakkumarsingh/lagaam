package proxy

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/smithy-go"

	"github.com/rounakkumarsingh/lagaam/internal/policy"
	"github.com/rounakkumarsingh/lagaam/policies"
)

// The real SDK client must be able to read an EC2 refusal, code and message both.
func TestEC2DenialIsReadableByTheSDK(t *testing.T) {
	t.Parallel()
	engine, err := policy.New(policy.Config{Policies: policies.Default})
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, func(c *Config) { c.Policy = CedarPolicy(engine) })
	client := func(secret string) *ec2.Client {
		return ec2.New(ec2.Options{
			Region: "ap-south-1", BaseEndpoint: aws.String(h.srv.URL), RetryMaxAttempts: 1,
			Credentials: credentials.NewStaticCredentialsProvider(placeholderKey, secret, ""),
		})
	}
	tests := []struct {
		name, secret, code, message string
	}{
		{"denied by policy", placeholderSecret, "AccessDenied", "TerminateInstances"},
		{"bad signature, before classification", "wrong", "SignatureDoesNotMatch", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client(tt.secret).TerminateInstances(context.Background(), &ec2.TerminateInstancesInput{InstanceIds: []string{"i-0123456789abcdef0"}})
			var api smithy.APIError
			if !errors.As(err, &api) {
				t.Fatalf("not an API error: %v", err)
			}
			if api.ErrorCode() != tt.code || !strings.Contains(api.ErrorMessage(), tt.message) || api.ErrorMessage() == "" {
				t.Errorf("code = %q, message = %q", api.ErrorCode(), api.ErrorMessage())
			}
		})
	}
	if h.up.count() != 0 {
		t.Error("a refused call reached AWS")
	}
}
