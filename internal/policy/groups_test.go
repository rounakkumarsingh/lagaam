package policy

import "testing"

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
