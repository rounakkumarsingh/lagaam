package audit

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func entry(i int) Entry {
	return Entry{
		Time: time.Date(2026, 12, 17, 10, 0, i, 0, time.UTC), Session: "s1", Agent: "default",
		Action: "dynamodb:ListTables", Region: "ap-south-1", Decision: "allow", Forwarded: true, Status: 200, LatencyMS: int64(i),
	}
}

func newLog(t *testing.T) *Log {
	t.Helper()
	l, err := Open(filepath.Join(t.TempDir(), "state", "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.SplitAfter(strings.TrimSuffix(string(b), "\n"), "\n")
}

func appendN(t *testing.T, l *Log, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if err := l.Append(entry(i)); err != nil {
			t.Fatal(err)
		}
	}
}

func verifyFile(t *testing.T, path string) (Report, error) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	return Verify(f)
}

func TestAppendChainsAndVerifies(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	appendN(t, l, 5)
	rep, err := verifyFile(t, l.Path())
	if err != nil || rep.Entries != 5 {
		t.Fatalf("Verify = %+v, %v, want 5 entries and no error", rep, err)
	}
	lines := readLines(t, l.Path())
	if first, _ := Decode([]byte(lines[0])); first.Prev != Genesis {
		t.Errorf("first entry prev = %q, want the genesis hash", first.Prev)
	}
	if rep.Head != hashLine([]byte(strings.TrimSuffix(lines[4], "\n"))) {
		t.Error("Head is not the hash of the last line")
	}
}

func TestEmptyLogVerifies(t *testing.T) {
	t.Parallel()
	rep, err := Verify(strings.NewReader(""))
	if err != nil || rep.Entries != 0 || rep.Head != Genesis {
		t.Errorf("Verify(empty) = %+v, %v", rep, err)
	}
}

func TestPermissions(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	appendN(t, l, 1)
	for path, want := range map[string]os.FileMode{l.Path(): 0o600, filepath.Dir(l.Path()): 0o700} {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := st.Mode().Perm(); got != want {
			t.Errorf("%s mode = %o, want %o", path, got, want)
		}
	}
}

// A second Log value (as in a second `lagaam run`) continues the same chain.
func TestReopenContinuesChain(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	appendN(t, l, 3)
	l2, err := Open(l.Path())
	if err != nil {
		t.Fatal(err)
	}
	appendN(t, l2, 3)
	if rep, err := verifyFile(t, l.Path()); err != nil || rep.Entries != 6 {
		t.Fatalf("Verify = %+v, %v, want 6 entries", rep, err)
	}
}

// Many writers on separate Log values stand in for several processes sharing the file.
func TestConcurrentWritersKeepOneChain(t *testing.T) {
	t.Parallel()
	first := newLog(t)
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l, err := Open(first.Path())
			if err != nil {
				t.Error(err)
				return
			}
			for i := 0; i < 25; i++ {
				if err := l.Append(entry(i)); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	rep, err := verifyFile(t, first.Path())
	if err != nil || rep.Entries != 200 {
		t.Fatalf("Verify = %+v, %v, want 200 entries in one unbroken chain", rep, err)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	t.Parallel()
	build := func(t *testing.T) []string {
		l := newLog(t)
		appendN(t, l, 5)
		return readLines(t, l.Path())
	}
	tests := []struct {
		name     string
		mutate   func(lines []string) []string
		wantLine int
		wantText string
	}{
		{"edit an entry", func(l []string) []string {
			l[2] = strings.Replace(l[2], `"status":200`, `"status":403`, 1)
			return l
		}, 4, "prev"},
		{"edit the first entry", func(l []string) []string {
			l[0] = strings.Replace(l[0], `"decision":"allow"`, `"decision":"deny"`, 1)
			return l
		}, 2, "prev"},
		{"delete a middle entry", func(l []string) []string { return append(l[:2], l[3:]...) }, 3, "prev"},
		{"delete the first entry", func(l []string) []string { return l[1:] }, 1, "prev"},
		{"reorder two entries", func(l []string) []string { l[1], l[2] = l[2], l[1]; return l }, 2, "prev"},
		{"insert a copy of an entry", func(l []string) []string {
			return append(l[:3], append([]string{l[1]}, l[3:]...)...)
		}, 4, "prev"},
		{"garbage line", func(l []string) []string { l[2] = "not json\n"; return l }, 3, "not a valid entry"},
		{"blank line", func(l []string) []string { l[1] = "\n"; return l }, 2, "not a valid entry"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			lines := tt.mutate(build(t))
			_, err := Verify(strings.NewReader(strings.Join(lines, "")))
			var ce *ChainError
			if !errors.As(err, &ce) {
				t.Fatalf("Verify error = %v, want a ChainError", err)
			}
			if ce.Line != tt.wantLine || !strings.Contains(ce.Reason, tt.wantText) {
				t.Errorf("ChainError = %+v, want line %d mentioning %q", ce, tt.wantLine, tt.wantText)
			}
		})
	}
}

// Documented limit: removing entries from the end leaves a valid shorter chain.
func TestTruncatingTheTailIsNotDetected(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	appendN(t, l, 5)
	lines := readLines(t, l.Path())
	rep, err := Verify(strings.NewReader(strings.Join(lines[:3], "")))
	if err != nil || rep.Entries != 3 {
		t.Errorf("Verify = %+v, %v; the chain alone cannot see a dropped tail", rep, err)
	}
}

func TestTornWriteIsReportedAndAppendContinues(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	appendN(t, l, 2)
	f, err := os.OpenFile(l.Path(), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(`{"time":"2026-12-17T10:00:09Z","sess`) // a crash mid-write
	f.Close()

	_, err = verifyFile(t, l.Path())
	var ce *ChainError
	if !errors.As(err, &ce) || ce.Line != 3 || !strings.Contains(ce.Reason, "torn") {
		t.Fatalf("Verify error = %v, want a torn-write error on line 3", err)
	}
	if err := l.Append(entry(9)); err != nil {
		t.Fatalf("Append after a torn write: %v", err)
	}
}

func TestClip(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	e := entry(0)
	e.Action = strings.Repeat("a", 5000)
	e.Resource = strings.Repeat("ü", 2000) // 4000 bytes
	for i := 0; i < 40; i++ {
		e.PolicyIDs = append(e.PolicyIDs, "policy"+strings.Repeat("x", 400))
	}
	if err := l.Append(e); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(l.Path())
	if len(b) > 16*1024 {
		t.Errorf("entry is %d bytes, want it clipped well under 16 KiB", len(b))
	}
	got, err := Decode(bytes.TrimSpace(b))
	if err != nil {
		t.Fatalf("clipped entry does not decode: %v", err)
	}
	if len(got.PolicyIDs) != 16 || !strings.HasSuffix(got.Action, "…") || strings.ContainsRune(got.Resource, '\uFFFD') {
		t.Errorf("clip result unexpected: %d policy ids, action suffix %q, resource has replacement char: %v",
			len(got.PolicyIDs), got.Action[len(got.Action)-3:], strings.ContainsRune(got.Resource, '\uFFFD'))
	}
}

func TestOpenFailsOnUnusablePath(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	file := filepath.Join(dir, "afile")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(file, "sub", "audit.jsonl")); err == nil {
		t.Error("Open under a regular file succeeded, want an error")
	}
}

func TestDefaultPath(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", "/state")
	if got, err := DefaultPath(); err != nil || got != "/state/lagaam/audit.jsonl" {
		t.Errorf("DefaultPath = %q, %v", got, err)
	}
	t.Setenv("XDG_STATE_HOME", "relative/dir") // ignored, as the XDG spec says
	t.Setenv("HOME", "/home/x")
	if got, err := DefaultPath(); err != nil || got != "/home/x/.local/state/lagaam/audit.jsonl" {
		t.Errorf("DefaultPath = %q, %v", got, err)
	}
}

func FuzzVerify(f *testing.F) {
	f.Add(`{"prev":"` + Genesis + `"}` + "\n")
	f.Add("")
	f.Add("\n\n")
	f.Fuzz(func(t *testing.T, in string) {
		rep, err := Verify(strings.NewReader(in))
		if err == nil && rep.Entries > strings.Count(in, "\n") {
			t.Fatalf("%d entries from %d lines", rep.Entries, strings.Count(in, "\n"))
		}
	})
}

// Entries around and beyond the first read window must still chain.
func TestAppendAfterLongEntries(t *testing.T) {
	t.Parallel()
	l, err := Open(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 16)
	for i := range ids {
		ids[i] = strings.Repeat("p", 256)
	}
	for i := range 6 {
		e := Entry{Action: "a:B", Resource: strings.Repeat("r", 1024)}
		if i%2 == 0 {
			e.PolicyIDs = ids // a line of more than 4096 bytes
		}
		if err := l.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	f, err := os.Open(l.Path())
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if rep, err := Verify(f); err != nil || rep.Entries != 6 {
		t.Errorf("Verify = %+v, %v", rep, err)
	}
}
