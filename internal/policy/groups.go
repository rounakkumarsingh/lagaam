package policy

import "strings"

// Action groups. Policies refer to them as Action::"Read" and so on.
const (
	GroupRead      = "Read"
	GroupWrite     = "Write"
	GroupDestroy   = "Destroy"
	GroupPrivilege = "Privilege"
)

// groupOverrides win over the verb prefix. Keys are "service:Operation".
//
// BatchWriteItem, the transact/PartiQL writers and friends can delete, so they are Destroy:
// they ask, and a protected table makes them a hard deny. Token-minting calls are Privilege.
var groupOverrides = map[string]string{
	"dynamodb:Query":                 GroupRead,
	"dynamodb:Scan":                  GroupRead,
	"dynamodb:BatchWriteItem":        GroupDestroy,
	"dynamodb:TransactWriteItems":    GroupDestroy,
	"dynamodb:ExecuteStatement":      GroupDestroy,
	"dynamodb:BatchExecuteStatement": GroupDestroy,
	"dynamodb:ExecuteTransaction":    GroupDestroy,
	"sts:GetSessionToken":            GroupPrivilege,
	"sts:GetFederationToken":         GroupPrivilege,

	// A stack update or change set can replace or delete resources (DESIGN, threat model).
	"cloudformation:UpdateStack":          GroupDestroy,
	"cloudformation:UpdateStackSet":       GroupDestroy,
	"cloudformation:UpdateStackInstances": GroupDestroy,
	"cloudformation:ExecuteChangeSet":     GroupDestroy,

	// Copies and multipart uploads are ordinary writes, like PutObject. (CreateMultipartUpload
	// already is one by its verb.)
	"s3:CopyObject":              GroupWrite,
	"s3:UploadPart":              GroupWrite,
	"s3:UploadPartCopy":          GroupWrite,
	"s3:CompleteMultipartUpload": GroupWrite,
	"s3:AbortMultipartUpload":    GroupWrite,

	// Writes by verb that change who can reach a resource.
	"s3:PutBucketPolicy":               GroupPrivilege,
	"s3:PutBucketAcl":                  GroupPrivilege,
	"s3:PutObjectAcl":                  GroupPrivilege,
	"s3:PutPublicAccessBlock":          GroupPrivilege,
	"s3:PutBucketOwnershipControls":    GroupPrivilege,
	"lambda:AddPermission":             GroupPrivilege,
	"lambda:AddLayerVersionPermission": GroupPrivilege,
	"lambda:PutResourcePolicy":         GroupPrivilege,
	"dynamodb:PutResourcePolicy":       GroupPrivilege,

	// A function URL can expose a function to the internet. Suspending versioning means
	// later overwrites and deletes can no longer be undone.
	"lambda:CreateFunctionUrlConfig": GroupPrivilege,
	"lambda:UpdateFunctionUrlConfig": GroupPrivilege,
	"s3:PutBucketVersioning":         GroupPrivilege,

	// Writes by verb that make AWS delete data later.
	"s3:PutBucketLifecycleConfiguration": GroupDestroy,
	"dynamodb:UpdateTimeToLive":          GroupDestroy,

	// Reads by name, but it writes execution state.
	"lambda:CheckpointDurableExecution": GroupWrite,
}

// verbGroups assigns a group by the verb an operation name starts with.
var verbGroups = []struct {
	group    string
	prefixes []string
}{
	{GroupRead, []string{"Get", "List", "Describe", "BatchGet", "Head", "Lookup", "Check"}},
	{GroupWrite, []string{"Put", "Create", "Update", "Add", "Tag", "Untag"}},
	{GroupDestroy, []string{"Delete", "Terminate", "Remove", "Destroy", "Deregister"}},
}

// Group returns the coarse group of an operation, or "" when it has none. An operation with
// no group matches none of the default permits, so it asks: Lagaam never guesses permissively.
func Group(service, operation string) string {
	if g, ok := groupOverrides[service+":"+operation]; ok {
		return g
	}
	// "everything in IAM and sts:AssumeRole" (DESIGN, core design 2).
	if service == "iam" || strings.HasPrefix(operation, "AssumeRole") {
		return GroupPrivilege
	}
	for _, vg := range verbGroups {
		for _, p := range vg.prefixes {
			if strings.HasPrefix(operation, p) {
				return vg.group
			}
		}
	}
	return ""
}
