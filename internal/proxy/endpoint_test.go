package proxy

import "testing"

func TestDefaultResolver(t *testing.T) {
	t.Parallel()
	tests := []struct {
		service, region string
		wantHost        string
		wantOK          bool
	}{
		{"sts", "us-east-1", "sts.us-east-1.amazonaws.com", true},
		{"sts", "ap-south-1", "sts.ap-south-1.amazonaws.com", true},
		{"dynamodb", "eu-west-2", "dynamodb.eu-west-2.amazonaws.com", true},
		{"dynamodb", "us-gov-west-1", "dynamodb.us-gov-west-1.amazonaws.com", true},
		{"s3", "us-east-1", "", false},
		{"lambda", "us-east-1", "", false},
		{"unknown", "us-east-1", "", false},
		{"", "us-east-1", "", false},
		{"dynamodb", "", "", false},
		{"dynamodb", "US-EAST-1", "", false},
		{"dynamodb", "us-east-1.evil.com", "", false},
		{"dynamodb", "us-east-1/../x", "", false},
		{"dynamodb", "x", "", false},
		{"dynamodb", "us-east-1\n", "", false},
		{"dynamodb.evil.com#", "us-east-1", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.service+"/"+tt.region, func(t *testing.T) {
			t.Parallel()
			host, ok := DefaultResolver(tt.service, tt.region)
			if host != tt.wantHost || ok != tt.wantOK {
				t.Errorf("DefaultResolver(%q, %q) = (%q, %v), want (%q, %v)", tt.service, tt.region, host, ok, tt.wantHost, tt.wantOK)
			}
		})
	}
}
