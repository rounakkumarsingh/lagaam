package classify

import (
	"encoding/json"
	"flag"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/rounakkumarsingh/lagaam/internal/sigv4"
)

// The golden corpus: requests that real clients (AWS CLI v2, boto3) sent, recorded by
// `lagaam run --record` into testdata/fixtures, with the operation each one must classify as
// written down by hand in testdata/golden.json. Two independent checks keep the corpus from
// being the classifier grading itself: the CLI states its own command in the User-Agent, and
// the boto3 calls are listed in scripts/fixtures_boto3.py.

var update = flag.Bool("update", false, "add placeholder entries for fixtures that have no golden entry yet")

const (
	fixturesGlob = "../../testdata/fixtures/*/*.json"
	goldenPath   = "testdata/golden.json"
)

type fixture struct {
	Method  string              `json:"method"`
	Path    string              `json:"path"`
	Query   string              `json:"query"`
	Headers map[string][]string `json:"headers"`
	Service string              `json:"service"`
	Region  string              `json:"region"`
	Action  string              `json:"action"`
	Version string              `json:"version"`
}

type expectation struct {
	Operation string `json:"operation"`
	Resource  string `json:"resource,omitempty"` // REST services only: bodies are not recorded
}

// key is "<client dir>/<file>", e.g. "awscli/s3-ListBuckets-001.json".
func fixtureFiles(t *testing.T) map[string]string {
	t.Helper()
	paths, err := filepath.Glob(fixturesGlob)
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]string, len(paths))
	for _, p := range paths {
		out[filepath.Base(filepath.Dir(p))+"/"+filepath.Base(p)] = p
	}
	return out
}

func loadFixture(t *testing.T, path string) fixture {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f fixture
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return f
}

// request rebuilds the request a fixture was recorded from. Bodies are not recorded, so a
// Query-protocol body is rebuilt from the recorded Action and Version.
func (f fixture) request(t *testing.T) *http.Request {
	t.Helper()
	target := "http://127.0.0.1:43111" + f.Path
	if f.Query != "" {
		target += "?" + f.Query
	}
	req, err := http.NewRequest(f.Method, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, vs := range f.Headers {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	return req
}

func (f fixture) body() []byte {
	if f.Action == "" {
		return nil
	}
	v := url.Values{"Action": {f.Action}}
	if f.Version != "" {
		v.Set("Version", f.Version)
	}
	return []byte(v.Encode())
}

func (f fixture) classify(t *testing.T) Result {
	t.Helper()
	return Classify(f.request(t), f.body(), sigv4.Authorization{Service: f.Service, Region: f.Region})
}

func loadGolden(t *testing.T) map[string]expectation {
	t.Helper()
	b, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatal(err)
	}
	var g map[string]expectation
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatalf("%s: %v", goldenPath, err)
	}
	return g
}

// The one non-parallel golden test: with -update it rewrites the golden file.
func TestGoldenUpdate(t *testing.T) {
	if !*update {
		t.Skip("run with -update to add placeholder entries for new fixtures")
	}
	g := loadGolden(t)
	for key := range fixtureFiles(t) {
		if _, ok := g[key]; !ok {
			g[key] = expectation{Operation: "?"}
		}
	}
	keys := make([]string, 0, len(g))
	for k := range g {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("{\n")
	for i, k := range keys {
		e, _ := json.Marshal(g[k])
		kk, _ := json.Marshal(k)
		b.WriteString("  " + string(kk) + ": " + string(e))
		if i < len(keys)-1 {
			b.WriteString(",")
		}
		b.WriteString("\n")
	}
	b.WriteString("}\n")
	if err := os.WriteFile(goldenPath, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestGoldenCorpus(t *testing.T) {
	t.Parallel()
	files := fixtureFiles(t)
	golden := loadGolden(t)
	if len(files) == 0 {
		t.Fatal("no fixtures found")
	}
	for key, path := range files {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			want, ok := golden[key]
			if !ok {
				t.Fatalf("no entry in %s: record the expectation by hand (go test -run GoldenUpdate -update adds a placeholder)", goldenPath)
			}
			if want.Operation == "" || want.Operation == "?" {
				t.Fatalf("the entry in %s is a placeholder: fill in the operation this request must classify as", goldenPath)
			}
			f := loadFixture(t, path)
			got := f.classify(t)
			if got.Operation != want.Operation {
				t.Errorf("Operation = %q, want %q (%s %s%s)", got.Operation, want.Operation, f.Method, f.Path, queryString(f.Query))
			}
			if _, rest := restProtocols[f.Service]; rest && got.Resource != want.Resource {
				t.Errorf("Resource = %q, want %q", got.Resource, want.Resource)
			}
			if got.Service != f.Service || got.Region != f.Region {
				t.Errorf("service/region = %s/%s, want %s/%s", got.Service, got.Region, f.Service, f.Region)
			}
		})
	}
}

func queryString(q string) string {
	if q == "" {
		return ""
	}
	return "?" + q
}

// A golden entry whose fixture was deleted, or a fixture nobody wrote an expectation for,
// is silent drift.
func TestGoldenHasNoOrphans(t *testing.T) {
	t.Parallel()
	files := fixtureFiles(t)
	for key := range loadGolden(t) {
		if _, ok := files[key]; !ok {
			t.Errorf("golden entry %q has no fixture file", key)
		}
	}
}

var userAgentCommand = regexp.MustCompile(`md/command#([a-z0-9-]+)\.([a-z0-9-]+)`)

// pascal turns "list-objects-v2" or "list_objects_v2" into "ListObjectsV2".
func pascal(s string) string {
	var b strings.Builder
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == '-' || r == '_' }) {
		b.WriteString(strings.ToUpper(part[:1]) + part[1:])
	}
	return b.String()
}

// The CLI names its own command in the User-Agent ("md/command#s3api.list-objects-v2"), which
// gives an operation name that does not come from the classifier. High-level s3 commands
// (s3 ls, cp, rm, sync) send several different requests each, so only their golden entries
// speak for them.
func TestCLIFixturesMatchTheirOwnCommand(t *testing.T) {
	t.Parallel()
	checked := 0
	for key, path := range fixtureFiles(t) {
		if !strings.HasPrefix(key, "awscli") {
			continue
		}
		f := loadFixture(t, path)
		m := userAgentCommand.FindStringSubmatch(strings.Join(f.Headers["User-Agent"], " "))
		if m == nil {
			t.Errorf("%s: no md/command in the User-Agent", key)
			continue
		}
		svc, cmd := m[1], m[2]
		if svc == "s3" {
			continue // high-level command
		}
		want := pascal(cmd)
		wantService := svc
		if svc == "s3api" {
			wantService = "s3"
		}
		checked++
		got := f.classify(t)
		if got.Service != wantService || got.Operation != want {
			t.Errorf("%s: classified as %s:%s, but the CLI says it ran %s.%s (%s:%s)", key, got.Service, got.Operation, svc, cmd, wantService, want)
		}
	}
	if checked < 30 {
		t.Errorf("only %d CLI fixtures were checked against their command", checked)
	}
}

// Every command listed in scripts/fixtures.sh that has been recorded must have produced a
// fixture, so a command that never reached the classifier (refused as aws-chunked, rejected
// client-side) is noticed.
func TestEveryScriptedCommandLeftAFixture(t *testing.T) {
	t.Parallel()
	script, err := os.ReadFile("../../scripts/fixtures.sh")
	if err != nil {
		t.Fatal(err)
	}
	recorded := map[string]map[string]bool{} // dir -> "svc.cmd"
	for key, path := range fixtureFiles(t) {
		dir := strings.SplitN(key, "/", 2)[0]
		if !strings.HasPrefix(dir, "awscli") {
			continue
		}
		m := userAgentCommand.FindStringSubmatch(strings.Join(loadFixture(t, path).Headers["User-Agent"], " "))
		if m == nil {
			continue
		}
		if recorded[dir] == nil {
			recorded[dir] = map[string]bool{}
		}
		recorded[dir][m[1]+"."+m[2]] = true
	}
	for fn, dir := range map[string]string{"cli_commands_base": "awscli", "cli_commands_rest": "awscli-rest"} {
		if len(recorded[dir]) == 0 {
			t.Logf("%s: nothing recorded yet, skipped", dir)
			continue
		}
		for _, line := range scriptCommands(string(script), fn) {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			if want := f[0] + "." + f[1]; !recorded[dir][want] {
				t.Errorf("%s: the script runs %q but no fixture has md/command#%s", dir, line, want)
			}
		}
	}
}

// scriptCommands returns the lines of the heredoc inside the shell function fn.
func scriptCommands(script, fn string) []string {
	_, rest, ok := strings.Cut(script, fn+"() {")
	if !ok {
		return nil
	}
	_, rest, ok = strings.Cut(rest, "<<EOF\n")
	if !ok {
		return nil
	}
	body, _, _ := strings.Cut(rest, "\nEOF")
	return strings.Split(body, "\n")
}

var boto3Call = regexp.MustCompile(`^\s*\("([a-z0-9]+)", "([a-z0-9_]+)",`)

// The boto3 fixtures carry no command name, but scripts/fixtures_boto3.py lists the calls it
// makes. The operations seen must be exactly those calls (as a multiset).
func TestBoto3FixturesMatchTheirCalls(t *testing.T) {
	t.Parallel()
	script, err := os.ReadFile("../../scripts/fixtures_boto3.py")
	if err != nil {
		t.Fatal(err)
	}
	head, restSection, _ := strings.Cut(string(script), "CALLS_REST = [")
	want := map[string]map[string]int{"boto3": {}, "boto3-rest": {}}
	for dir, section := range map[string]string{"boto3": head, "boto3-rest": restSection} {
		for _, line := range strings.Split(section, "\n") {
			if m := boto3Call.FindStringSubmatch(line); m != nil {
				want[dir][m[1]+":"+pascal(m[2])]++
			}
		}
	}
	got := map[string]map[string]int{"boto3": {}, "boto3-rest": {}}
	for key, path := range fixtureFiles(t) {
		dir := strings.SplitN(key, "/", 2)[0]
		if _, ok := got[dir]; !ok {
			continue
		}
		r := loadFixture(t, path).classify(t)
		got[dir][r.Service+":"+r.Operation]++
	}
	for dir := range want {
		if len(got[dir]) == 0 {
			t.Logf("%s: nothing recorded yet, skipped", dir)
			continue
		}
		for op, n := range want[dir] {
			if got[dir][op] != n {
				t.Errorf("%s: %s was called %d time(s) by the script but classified %d time(s)", dir, op, n, got[dir][op])
			}
		}
		for op, n := range got[dir] {
			if want[dir][op] == 0 {
				t.Errorf("%s: %d fixture(s) classified as %s, which the script never calls", dir, n, op)
			}
		}
	}
}
