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
		{"s3", "ap-south-1", "s3.ap-south-1.amazonaws.com", true},
		{"lambda", "ap-south-1", "lambda.ap-south-1.amazonaws.com", true},
		{"ec2", "ap-south-1", "ec2.ap-south-1.amazonaws.com", true},
		{"rds", "ap-south-1", "rds.ap-south-1.amazonaws.com", true},
		{"cloudformation", "ap-south-1", "cloudformation.ap-south-1.amazonaws.com", true},
		{"s3", "cn-north-1", "s3.cn-north-1.amazonaws.com.cn", true},
		{"iam", "ap-south-1", "iam.amazonaws.com", true},
		{"iam", "cn-north-1", "", false},
		{"iam", "us-gov-west-1", "", false},
		{"execute-api", "ap-south-1", "", false},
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
			up, ok := DefaultResolver(tt.service, tt.region)
			wantRegion := ""
			if tt.wantOK {
				wantRegion = tt.region
				if tt.service == "iam" {
					wantRegion = "us-east-1"
				}
			}
			if up.Region != wantRegion {
				t.Errorf("signing region = %q, want %q", up.Region, wantRegion)
			}
			if host := up.Host; host != tt.wantHost || ok != tt.wantOK {
				t.Errorf("DefaultResolver(%q, %q) = (%q, %v), want (%q, %v)", tt.service, tt.region, up.Host, ok, tt.wantHost, tt.wantOK)
			}
		})
	}
}
