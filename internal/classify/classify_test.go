package classify

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/rounakkumarsingh/lagaam/internal/sigv4"
)

const (
	formType = "application/x-www-form-urlencoded; charset=utf-8"
	json10   = "application/x-amz-json-1.0"
)

func scope(service string) sigv4.Authorization {
	return sigv4.Authorization{
		AccessKeyID: "LGMAAAAAAAAAAAAAAAAA", Date: "20261217", Region: "ap-south-1", Service: service,
		SignedHeaders: []string{"host", "x-amz-date"},
	}
}

func newReq(t *testing.T, method, rawURL, contentType, target string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if target != "" {
		req.Header.Set("X-Amz-Target", target)
	}
	return req
}

func TestClassify(t *testing.T) {
	t.Parallel()

	const base = "http://127.0.0.1:43111/"
	tests := []struct {
		name                string
		method, url, ctype  string
		target, body        string
		auth                sigv4.Authorization
		wantService, wantOp string
		wantRegion          string
		wantProto           Protocol
	}{
		// JSON protocol: operation after the last dot of X-Amz-Target.
		{name: "dynamodb ListTables (json 1.0)", method: "POST", url: base, ctype: json10,
			target: "DynamoDB_20120810.ListTables", body: "{}", auth: scope("dynamodb"),
			wantService: "dynamodb", wantRegion: "ap-south-1", wantOp: "ListTables", wantProto: ProtocolJSON},
		{name: "dynamodb DeleteTable (json 1.0)", method: "POST", url: base, ctype: json10,
			target: "DynamoDB_20120810.DeleteTable", body: `{"TableName":"users"}`, auth: scope("dynamodb"),
			wantService: "dynamodb", wantRegion: "ap-south-1", wantOp: "DeleteTable", wantProto: ProtocolJSON},
		{name: "logs (json 1.1)", method: "POST", url: base, ctype: "application/x-amz-json-1.1",
			target: "Logs_20140328.DescribeLogGroups", body: "{}", auth: scope("logs"),
			wantService: "logs", wantRegion: "ap-south-1", wantOp: "DescribeLogGroups", wantProto: ProtocolJSON},
		{name: "target prefix without underscore (kms)", method: "POST", url: base, ctype: "application/x-amz-json-1.1",
			target: "TrentService.ListKeys", body: "{}", auth: scope("kms"),
			wantService: "kms", wantRegion: "ap-south-1", wantOp: "ListKeys", wantProto: ProtocolJSON},
		{name: "target with extra dots keeps the last segment", method: "POST", url: base, ctype: json10,
			target: "com.amazonaws.Svc_1.GetThing", body: "{}", auth: scope("svc"),
			wantService: "svc", wantRegion: "ap-south-1", wantOp: "GetThing", wantProto: ProtocolJSON},
		{name: "target present, content type irrelevant", method: "POST", url: base, ctype: "",
			target: "DynamoDB_20120810.ListTables", auth: scope("dynamodb"),
			wantService: "dynamodb", wantRegion: "ap-south-1", wantOp: "ListTables", wantProto: ProtocolJSON},

		// Query protocol: Action in the form body (or URL query).
		{name: "sts GetCallerIdentity", method: "POST", url: base, ctype: formType,
			body: "Action=GetCallerIdentity&Version=2011-06-15", auth: scope("sts"),
			wantService: "sts", wantRegion: "ap-south-1", wantOp: "GetCallerIdentity", wantProto: ProtocolQuery},
		{name: "Action not first", method: "POST", url: base, ctype: formType,
			body: "Version=2010-05-08&Action=ListUsers", auth: scope("iam"),
			wantService: "iam", wantRegion: "ap-south-1", wantOp: "ListUsers", wantProto: ProtocolQuery},
		{name: "ec2 with nested params", method: "POST", url: base, ctype: formType,
			body: "Action=DescribeInstances&Version=2016-11-15&Filter.1.Name=tag%3Aenv&Filter.1.Value.1=prod", auth: scope("ec2"),
			wantService: "ec2", wantRegion: "ap-south-1", wantOp: "DescribeInstances", wantProto: ProtocolQuery},
		{name: "plain form content type, upper case", method: "POST", url: base, ctype: "Application/X-WWW-Form-Urlencoded",
			body: "Action=ListUsers&Version=2010-05-08", auth: scope("iam"),
			wantService: "iam", wantRegion: "ap-south-1", wantOp: "ListUsers", wantProto: ProtocolQuery},
		{name: "GET with Action in URL query", method: "GET", url: base + "?Action=ListUsers&Version=2010-05-08", ctype: "",
			auth: scope("iam"), wantService: "iam", wantRegion: "ap-south-1", wantOp: "ListUsers", wantProto: ProtocolQuery},
		{name: "POST with Action only in URL query", method: "POST", url: base + "?Action=ListUsers", ctype: formType,
			body: "", auth: scope("iam"), wantService: "iam", wantRegion: "ap-south-1", wantOp: "ListUsers", wantProto: ProtocolQuery},
		{name: "same Action in URL and body", method: "POST", url: base + "?Action=ListUsers", ctype: formType,
			body: "Action=ListUsers&Version=2010-05-08", auth: scope("iam"),
			wantService: "iam", wantRegion: "ap-south-1", wantOp: "ListUsers", wantProto: ProtocolQuery},
		{name: "Action is case sensitive and kept as sent", method: "POST", url: base, ctype: formType,
			body: "Action=listUsers", auth: scope("iam"),
			wantService: "iam", wantRegion: "ap-south-1", wantOp: "listUsers", wantProto: ProtocolQuery},

		// Ambiguous or missing: unknown, never a guess.
		{name: "different Action in URL and body", method: "POST", url: base + "?Action=ListUsers", ctype: formType,
			body: "Action=DeleteUser", auth: scope("iam"),
			wantService: "iam", wantRegion: "ap-south-1", wantOp: Unknown, wantProto: ProtocolUnknown},
		{name: "repeated Action", method: "POST", url: base, ctype: formType,
			body: "Action=ListUsers&Action=DeleteUser", auth: scope("iam"),
			wantService: "iam", wantRegion: "ap-south-1", wantOp: Unknown, wantProto: ProtocolUnknown},
		{name: "empty Action", method: "POST", url: base, ctype: formType,
			body: "Action=&Version=2010-05-08", auth: scope("iam"),
			wantService: "iam", wantRegion: "ap-south-1", wantOp: Unknown, wantProto: ProtocolUnknown},
		{name: "form body without Action", method: "POST", url: base, ctype: formType,
			body: "Version=2010-05-08", auth: scope("iam"),
			wantService: "iam", wantRegion: "ap-south-1", wantOp: Unknown, wantProto: ProtocolUnknown},
		{name: "undecodable form body", method: "POST", url: base, ctype: formType,
			body: "Action=%zz&x", auth: scope("iam"),
			wantService: "iam", wantRegion: "ap-south-1", wantOp: Unknown, wantProto: ProtocolUnknown},
		{name: "both X-Amz-Target and Action", method: "POST", url: base, ctype: formType,
			target: "DynamoDB_20120810.ListTables", body: "Action=DeleteUser", auth: scope("dynamodb"),
			wantService: "dynamodb", wantRegion: "ap-south-1", wantOp: Unknown, wantProto: ProtocolUnknown},
		{name: "Action in a JSON body is ignored", method: "POST", url: base, ctype: json10,
			body: "Action=DeleteUser", auth: scope("dynamodb"),
			wantService: "dynamodb", wantRegion: "ap-south-1", wantOp: Unknown, wantProto: ProtocolUnknown},
		{name: "REST request for a service without a router", method: "GET", url: "http://127.0.0.1:43111/2015-03-31/functions", ctype: "",
			auth: scope("apigateway"), wantService: "apigateway", wantRegion: "ap-south-1", wantOp: Unknown, wantProto: ProtocolUnknown},
		{name: "lambda is routed by path", method: "GET", url: "http://127.0.0.1:43111/2015-03-31/functions", ctype: "",
			auth: scope("lambda"), wantService: "lambda", wantRegion: "ap-south-1", wantOp: "ListFunctions", wantProto: ProtocolRESTJSON},
		{name: "nil body", method: "POST", url: base, ctype: formType,
			auth: scope("iam"), wantService: "iam", wantRegion: "ap-south-1", wantOp: Unknown, wantProto: ProtocolUnknown},

		// Malformed operation names: the name later becomes a Cedar action id, so be strict.
		{name: "target without dot", method: "POST", url: base, ctype: json10,
			target: "ListTables", auth: scope("dynamodb"),
			wantService: "dynamodb", wantRegion: "ap-south-1", wantOp: Unknown, wantProto: ProtocolJSON},
		{name: "target with empty operation", method: "POST", url: base, ctype: json10,
			target: "DynamoDB_20120810.", auth: scope("dynamodb"),
			wantService: "dynamodb", wantRegion: "ap-south-1", wantOp: Unknown, wantProto: ProtocolJSON},
		{name: "target with empty prefix", method: "POST", url: base, ctype: json10,
			target: ".ListTables", auth: scope("dynamodb"),
			wantService: "dynamodb", wantRegion: "ap-south-1", wantOp: Unknown, wantProto: ProtocolJSON},
		{name: "target operation with a space", method: "POST", url: base, ctype: json10,
			target: "DynamoDB_20120810.Delete Table", auth: scope("dynamodb"),
			wantService: "dynamodb", wantRegion: "ap-south-1", wantOp: Unknown, wantProto: ProtocolJSON},
		{name: "Action with punctuation", method: "POST", url: base, ctype: formType,
			body: "Action=List%3BUsers", auth: scope("iam"),
			wantService: "iam", wantRegion: "ap-south-1", wantOp: Unknown, wantProto: ProtocolUnknown},
		{name: "Action with colon (would forge a Cedar action id)", method: "POST", url: base, ctype: formType,
			body: "Action=iam%3ADeleteUser", auth: scope("iam"),
			wantService: "iam", wantRegion: "ap-south-1", wantOp: Unknown, wantProto: ProtocolUnknown},
		{name: "Action that starts with a digit", method: "POST", url: base, ctype: formType,
			body: "Action=1ListUsers", auth: scope("iam"),
			wantService: "iam", wantRegion: "ap-south-1", wantOp: Unknown, wantProto: ProtocolUnknown},
		{name: "overlong Action", method: "POST", url: base, ctype: formType,
			body: "Action=" + strings.Repeat("A", 200), auth: scope("iam"),
			wantService: "iam", wantRegion: "ap-south-1", wantOp: Unknown, wantProto: ProtocolUnknown},

		// Scope handling.
		{name: "service and region come from the scope, not the Host", method: "POST", url: "http://dynamodb.us-east-1.amazonaws.com/", ctype: json10,
			target:      "DynamoDB_20120810.ListTables",
			auth:        sigv4.Authorization{Service: "dynamodb", Region: "eu-west-2"},
			wantService: "dynamodb", wantRegion: "eu-west-2", wantOp: "ListTables", wantProto: ProtocolJSON},
		{name: "missing scope gives unknown service and region but still finds the operation", method: "POST", url: base, ctype: json10,
			target: "DynamoDB_20120810.ListTables", auth: sigv4.Authorization{},
			wantService: Unknown, wantRegion: Unknown, wantOp: "ListTables", wantProto: ProtocolJSON},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := newReq(t, tt.method, tt.url, tt.ctype, tt.target)
			var body []byte
			if tt.body != "" {
				body = []byte(tt.body)
			}
			got := Classify(req, body, tt.auth)
			want := Result{Service: tt.wantService, Region: tt.wantRegion, Operation: tt.wantOp, Protocol: tt.wantProto, Resource: got.Resource}
			if got != want {
				t.Errorf("Classify() = %+v, want %+v", got, want)
			}
		})
	}
}

func TestClassifyResource(t *testing.T) {
	t.Parallel()
	const base = "http://127.0.0.1:43111/"
	tests := []struct {
		name         string
		ctype        string
		target, body string
		rawQuery     string
		service      string
		want         string
	}{
		{"dynamodb table", json10, "DynamoDB_20120810.DeleteTable", `{"TableName":"users"}`, "", "dynamodb", "users"},
		{"dynamodb no table member", json10, "DynamoDB_20120810.ListTables", `{}`, "", "dynamodb", ""},
		{"dynamodb empty body", json10, "DynamoDB_20120810.ListTables", ``, "", "dynamodb", ""},
		{"dynamodb table is not a string", json10, "DynamoDB_20120810.DeleteTable", `{"TableName":5}`, "", "dynamodb", ""},
		{"dynamodb malformed json", json10, "DynamoDB_20120810.DeleteTable", `{"TableName":`, "", "dynamodb", ""},
		{"dynamodb control character", json10, "DynamoDB_20120810.DeleteTable", `{"TableName":"a\nb"}`, "", "dynamodb", ""},
		{"dynamodb name too long", json10, "DynamoDB_20120810.DeleteTable", `{"TableName":"` + strings.Repeat("a", 1025) + `"}`, "", "dynamodb", ""},
		{"json service with no key table", json10, "Logs_20140328.DeleteLogGroup", `{"TableName":"x"}`, "", "logs", ""},
		{"rds instance", formType, "", "Action=DeleteDBInstance&DBInstanceIdentifier=prod-db&SkipFinalSnapshot=true", "", "rds", "prod-db"},
		{"rds cluster", formType, "", "Action=DeleteDBCluster&DBClusterIdentifier=c1", "", "rds", "c1"},
		{"rds instance and snapshot", formType, "", "Action=CreateDBSnapshot&DBInstanceIdentifier=a&DBSnapshotIdentifier=b", "", "rds", ""},
		{"cloudformation stack", formType, "", "Action=DeleteStack&StackName=prod-api", "", "cloudformation", "prod-api"},
		{"iam user", formType, "", "Action=DeleteUser&UserName=alice&Version=2010-05-08", "", "iam", "alice"},
		{"iam role", formType, "", "Action=GetRole&RoleName=lagaam-agent", "", "iam", "lagaam-agent"},
		{"iam from the URL query", "", "", "", "Action=GetUser&UserName=bob", "iam", "bob"},
		{"iam no name", formType, "", "Action=ListUsers", "", "iam", ""},
		{"iam name repeated, same value", formType, "", "Action=GetUser&UserName=a&UserName=a", "", "iam", "a"},
		{"iam name repeated, different values", formType, "", "Action=GetUser&UserName=a&UserName=b", "", "iam", ""},
		{"iam two members name different things", formType, "", "Action=X&UserName=a&RoleName=b", "", "iam", ""},
		{"iam form and URL disagree", formType, "", "Action=GetUser&UserName=a", "UserName=b", "iam", ""},
		{"sts role arn", formType, "", "Action=AssumeRole&RoleArn=arn%3Aaws%3Aiam%3A%3A1%3Arole%2Fr&RoleSessionName=s", "", "sts", "arn:aws:iam::1:role/r"},
		{"sts get-caller-identity", formType, "", "Action=GetCallerIdentity", "", "sts", ""},
		{"unmodelled query service", formType, "", "Action=DeleteVolume&VolumeId=vol-1", "", "ec2", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := newReq(t, "POST", base, tt.ctype, tt.target)
			req.URL.RawQuery = tt.rawQuery
			got := Classify(req, []byte(tt.body), scope(tt.service))
			if got.Resource != tt.want {
				t.Errorf("Resource = %q, want %q (result %+v)", got.Resource, tt.want, got)
			}
		})
	}
}

func TestProtocolString(t *testing.T) {
	t.Parallel()
	for p, want := range map[Protocol]string{ProtocolJSON: "json", ProtocolQuery: "query", ProtocolUnknown: Unknown, Protocol(99): Unknown} {
		if got := p.String(); got != want {
			t.Errorf("Protocol(%d).String() = %q, want %q", p, got, want)
		}
	}
}

var opName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,127}$`)

// FuzzClassify checks that Classify never panics, never returns an empty field, and only
// ever reports well-formed operation names.
func FuzzClassify(f *testing.F) {
	f.Add("POST", "DynamoDB_20120810.ListTables", json10, "", "{}")
	f.Add("POST", "", formType, "", "Action=GetCallerIdentity&Version=2011-06-15")
	f.Add("GET", "", "", "Action=ListUsers", "")
	f.Add("POST", "a.b", formType, "Action=x", "Action=y")
	f.Fuzz(func(t *testing.T, method, target, contentType, rawQuery, body string) {
		req, err := http.NewRequest("POST", "http://127.0.0.1:1/", nil)
		if err != nil {
			t.Skip()
		}
		if method != "" && !strings.ContainsAny(method, " \t\r\n") {
			req.Method = method
		}
		req.URL.RawQuery = rawQuery
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("X-Amz-Target", target)

		got := Classify(req, []byte(body), scope("svc"))
		if got.Service == "" || got.Region == "" || got.Operation == "" {
			t.Fatalf("empty field in %+v", got)
		}
		if got.Operation != Unknown && !opName.MatchString(got.Operation) {
			t.Fatalf("malformed operation %q reported for target=%q query=%q body=%q", got.Operation, target, rawQuery, body)
		}
		if len(got.Resource) > maxResource || strings.ContainsAny(got.Resource, "\x00\n\r") {
			t.Fatalf("bad resource %q", got.Resource)
		}
		if got.Operation == Unknown && got.Protocol == ProtocolQuery {
			t.Fatalf("unknown operation must not claim the query protocol: %+v", got)
		}
	})
}
