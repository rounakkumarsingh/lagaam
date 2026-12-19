package policy

import (
	"strings"
	"testing"

	"github.com/rounakkumarsingh/lagaam/internal/classify"
)

func TestGroup(t *testing.T) {
	t.Parallel()
	tests := []struct{ service, op, want string }{
		{"dynamodb", "ListTables", GroupRead},
		{"dynamodb", "DescribeTable", GroupRead},
		{"dynamodb", "GetItem", GroupRead},
		{"dynamodb", "BatchGetItem", GroupRead},
		{"dynamodb", "Query", GroupRead},
		{"dynamodb", "Scan", GroupRead},
		{"dynamodb", "PutItem", GroupWrite},
		{"dynamodb", "UpdateItem", GroupWrite},
		{"dynamodb", "CreateTable", GroupWrite},
		{"dynamodb", "TagResource", GroupWrite},
		{"cloudformation", "UpdateStack", GroupDestroy},
		{"cloudformation", "UpdateStackSet", GroupDestroy},
		{"cloudformation", "ExecuteChangeSet", GroupDestroy},
		{"cloudformation", "DeleteStack", GroupDestroy},
		{"cloudformation", "CreateStack", GroupWrite},
		{"lambda", "CheckpointDurableExecution", GroupWrite},
		{"s3", "CopyObject", GroupWrite},
		{"s3", "UploadPart", GroupWrite},
		{"s3", "CreateMultipartUpload", GroupWrite},
		{"s3", "CompleteMultipartUpload", GroupWrite},
		{"s3", "PutBucketPolicy", GroupPrivilege},
		{"s3", "PutBucketAcl", GroupPrivilege},
		{"lambda", "AddPermission", GroupPrivilege},
		{"lambda", "CreateFunctionUrlConfig", GroupPrivilege},
		{"lambda", "UpdateFunctionUrlConfig", GroupPrivilege},
		{"s3", "PutBucketVersioning", GroupPrivilege},
		{"s3", "PutBucketLifecycleConfiguration", GroupDestroy},
		{"dynamodb", "UpdateTimeToLive", GroupDestroy},
		{"s3", "PutObject", GroupWrite},
		{"dynamodb", "DeleteItem", GroupDestroy},
		{"dynamodb", "DeleteTable", GroupDestroy},
		{"dynamodb", "BatchWriteItem", GroupDestroy},
		{"dynamodb", "TransactWriteItems", GroupDestroy},
		{"dynamodb", "ExecuteStatement", GroupDestroy},
		{"ec2", "TerminateInstances", GroupDestroy},
		{"ec2", "DescribeInstances", GroupRead},
		{"sts", "GetCallerIdentity", GroupRead},
		{"sts", "AssumeRole", GroupPrivilege},
		{"sts", "AssumeRoleWithWebIdentity", GroupPrivilege},
		{"sts", "GetSessionToken", GroupPrivilege},
		{"iam", "ListUsers", GroupPrivilege},
		{"iam", "GetRole", GroupPrivilege},
		{"iam", "CreateAccessKey", GroupPrivilege},
		{"dynamodb", "RestoreTableFromBackup", ""}, // no known verb: ungrouped, so it asks
		{"dynamodb", "unknown", ""},
		{"dynamodb", "", ""},
		{"dynamodb", "getItem", ""}, // case matters: not a recognised verb
	}
	for _, tt := range tests {
		t.Run(tt.service+":"+tt.op, func(t *testing.T) {
			t.Parallel()
			if got := Group(tt.service, tt.op); got != tt.want {
				t.Errorf("Group(%q, %q) = %q, want %q", tt.service, tt.op, got, tt.want)
			}
		})
	}
}

// Every S3 and Lambda name in the override table must exist in the generated routes: a typo
// would silently leave the operation in its old group.
func TestOverridesNameRealOperations(t *testing.T) {
	t.Parallel()
	for key := range groupOverrides {
		service, op, _ := strings.Cut(key, ":")
		if service == "s3" || service == "lambda" {
			if !classify.HasRoute(service, op) {
				t.Errorf("override %q is not an operation in the model", key)
			}
		}
	}
}
