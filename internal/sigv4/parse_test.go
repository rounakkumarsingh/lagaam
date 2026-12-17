package sigv4

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

const (
	sig64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cred  = "Credential=LGMAAAAAAAAAAAAAAAAA/20261217/ap-south-1/dynamodb/aws4_request"
)

func TestParseAuthorization(t *testing.T) {
	t.Parallel()

	want := Authorization{
		AccessKeyID:   "LGMAAAAAAAAAAAAAAAAA",
		Date:          "20261217",
		Region:        "ap-south-1",
		Service:       "dynamodb",
		SignedHeaders: []string{"content-type", "host", "x-amz-date", "x-amz-target"},
		Signature:     sig64,
	}
	sh := "SignedHeaders=content-type;host;x-amz-date;x-amz-target"
	sig := "Signature=" + sig64

	tests := []struct {
		name   string
		header string
		want   Authorization
	}{
		{"comma and space (SDK style)", Algorithm + " " + cred + ", " + sh + ", " + sig, want},
		{"comma only (no spaces)", Algorithm + " " + cred + "," + sh + "," + sig, want},
		{"extra spaces around commas", Algorithm + "  " + cred + " ,   " + sh + "  ,  " + sig, want},
		// AWS does not care about field order; so the verifier must not either.
		{"fields in different order", Algorithm + " " + sig + ", " + sh + ", " + cred, want},
		{
			"single signed header",
			Algorithm + " " + cred + ", SignedHeaders=host, " + sig,
			func() Authorization { a := want; a.SignedHeaders = []string{"host"}; return a }(),
		},
		{
			"global service scope",
			Algorithm + " Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=host;x-amz-date, " + sig,
			Authorization{
				AccessKeyID: "AKIDEXAMPLE", Date: "20150830", Region: "us-east-1", Service: "iam",
				SignedHeaders: []string{"host", "x-amz-date"}, Signature: sig64,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseAuthorization(tt.header)
			if err != nil {
				t.Fatalf("ParseAuthorization() error = %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("ParseAuthorization() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestParseAuthorizationMalformed(t *testing.T) {
	t.Parallel()

	sh := "SignedHeaders=host;x-amz-date"
	sig := "Signature=" + sig64

	tests := []struct {
		name   string
		header string
	}{
		{"empty", ""},
		{"only whitespace", "   "},
		{"algorithm only", Algorithm},
		{"wrong algorithm", "AWS4-HMAC-SHA512 " + cred + ", " + sh + ", " + sig},
		{"no algorithm", cred + ", " + sh + ", " + sig},
		{"lowercase algorithm", strings.ToLower(Algorithm) + " " + cred + ", " + sh + ", " + sig},
		{"missing Credential", Algorithm + " " + sh + ", " + sig},
		{"missing SignedHeaders", Algorithm + " " + cred + ", " + sig},
		{"missing Signature", Algorithm + " " + cred + ", " + sh},
		{"empty SignedHeaders", Algorithm + " " + cred + ", SignedHeaders=, " + sig},
		{"empty Signature", Algorithm + " " + cred + ", " + sh + ", Signature="},
		{"signature too short", Algorithm + " " + cred + ", " + sh + ", Signature=abcdef"},
		{"signature too long", Algorithm + " " + cred + ", " + sh + ", Signature=" + sig64 + "00"},
		{"signature not hex", Algorithm + " " + cred + ", " + sh + ", Signature=" + strings.Repeat("z", 64)},
		{"scope missing terminator", Algorithm + " Credential=K/20261217/ap-south-1/dynamodb, " + sh + ", " + sig},
		{"scope wrong terminator", Algorithm + " Credential=K/20261217/ap-south-1/dynamodb/aws5_request, " + sh + ", " + sig},
		{"scope too many parts", Algorithm + " Credential=K/20261217/ap-south-1/dynamodb/x/aws4_request, " + sh + ", " + sig},
		{"scope date not 8 digits", Algorithm + " Credential=K/2026-12-17/ap-south-1/dynamodb/aws4_request, " + sh + ", " + sig},
		{"scope date letters", Algorithm + " Credential=K/2026121a/ap-south-1/dynamodb/aws4_request, " + sh + ", " + sig},
		{"empty access key id", Algorithm + " Credential=/20261217/ap-south-1/dynamodb/aws4_request, " + sh + ", " + sig},
		{"empty region", Algorithm + " Credential=K/20261217//dynamodb/aws4_request, " + sh + ", " + sig},
		{"empty service", Algorithm + " Credential=K/20261217/ap-south-1//aws4_request, " + sh + ", " + sig},
		{"duplicate Credential", Algorithm + " " + cred + ", " + cred + ", " + sh + ", " + sig},
		{"field without equals", Algorithm + " " + cred + ", SignedHeaders, " + sig},
		{"empty signed header name", Algorithm + " " + cred + ", SignedHeaders=host;;x-amz-date, " + sig},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := ParseAuthorization(tt.header)
			if !errors.Is(err, ErrMalformed) {
				t.Errorf("ParseAuthorization() error = %v, want errors.Is ErrMalformed", err)
			}
		})
	}
}

// FuzzParseAuthorization checks that the parser never panics and that a successful parse
// yields a usable scope.
func FuzzParseAuthorization(f *testing.F) {
	f.Add(Algorithm + " " + cred + ", SignedHeaders=host;x-amz-date, Signature=" + sig64)
	f.Add("")
	f.Add(Algorithm + " Credential=///, SignedHeaders=;, Signature=")
	f.Fuzz(func(t *testing.T, header string) {
		a, err := ParseAuthorization(header)
		if err != nil {
			return
		}
		if a.AccessKeyID == "" || a.Region == "" || a.Service == "" || len(a.SignedHeaders) == 0 {
			t.Fatalf("accepted %q with empty fields: %+v", header, a)
		}
		if strings.ContainsAny(a.AccessKeyID+a.Date+a.Region+a.Service, "/ ,") {
			t.Fatalf("scope fields contain separators: %+v", a)
		}
		if len(a.Signature) != 64 || len(a.Date) != 8 {
			t.Fatalf("bad signature/date lengths: %+v", a)
		}
	})
}
