package proxy

import (
	"context"
	"net/http"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

// Signer signs an outbound request with real credentials.
type Signer interface {
	Sign(ctx context.Context, req *http.Request, creds aws.Credentials, payloadHash, service, region string, at time.Time) error
}

// sdkSigner re-signs with the AWS SDK for Go v2 SigV4 signer. It sets Authorization and
// X-Amz-Date, and X-Amz-Security-Token when the credentials carry a session token.
type sdkSigner struct{ signer *v4.Signer }

func newSDKSigner() sdkSigner { return sdkSigner{signer: v4.NewSigner()} }

func (s sdkSigner) Sign(ctx context.Context, req *http.Request, creds aws.Credentials, payloadHash, service, region string, at time.Time) error {
	return s.signer.SignHTTP(ctx, creds, req, payloadHash, service, region, at.UTC(), func(o *v4.SignerOptions) {
		// S3 signs the path as sent; every other service URI-encodes it a second time.
		o.DisableURIPathEscaping = service == "s3"
	})
}
