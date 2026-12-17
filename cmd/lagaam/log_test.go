package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rounakkumarsingh/lagaam/internal/audit"
)

func fillLog(t *testing.T, n int) string {
	t.Helper()
	l, err := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		e := audit.Entry{Time: time.Date(2026, 12, 17, 10, 0, i, 0, time.UTC), Session: "s1", Agent: "claude-code",
			Action: "dynamodb:ListTables", Region: "ap-south-1", Decision: "allow", Forwarded: true, Status: 200, LatencyMS: int64(i)}
		if i%2 == 1 {
			e.Action, e.Resource, e.Decision, e.Forwarded, e.Status = "dynamodb:DeleteTable", "prod-users", "deny", false, 403
			e.PolicyIDs = []string{"policy3"}
		}
		if err := l.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	return l.Path()
}

func runLog(t *testing.T, args ...string) (code int, out, errOut string) {
	t.Helper()
	var so, se bytes.Buffer
	code = logCommand(context.Background(), args, &so, &se, time.Millisecond)
	return code, so.String(), se.String()
}

func TestLogShowsLastEntries(t *testing.T) {
	t.Parallel()
	path := fillLog(t, 6)
	code, out, _ := runLog(t, "--file", path, "-n", "2")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if code != 0 || len(lines) != 2 {
		t.Fatalf("code %d, %d lines, want 0 and 2:\n%s", code, len(lines), out)
	}
	if !strings.Contains(lines[0], "ALLOW") || !strings.Contains(lines[0], "dynamodb:ListTables") ||
		!strings.Contains(lines[1], "DENY") || !strings.Contains(lines[1], "dynamodb:DeleteTable prod-users") ||
		!strings.Contains(lines[1], "403") || !strings.Contains(lines[1], "policy=policy3") || !strings.Contains(lines[1], "s1/claude-code") {
		t.Errorf("unexpected rendering:\n%s", out)
	}
	if _, all, _ := runLog(t, "--file", path, "-n", "0"); strings.Count(all, "\n") != 6 {
		t.Errorf("-n 0 printed %d lines, want all 6", strings.Count(all, "\n"))
	}
}

func TestLogJSONAndErrors(t *testing.T) {
	t.Parallel()
	path := fillLog(t, 2)
	if _, out, _ := runLog(t, "--file", path, "--json"); !strings.HasPrefix(out, `{"time":"2026-12-17T10:00:00Z"`) {
		t.Errorf("--json output = %q", out)
	}
	if code, _, errOut := runLog(t, "--file", filepath.Join(t.TempDir(), "missing")); code != 1 || errOut == "" {
		t.Errorf("missing file: code %d, stderr %q, want 1 and a message", code, errOut)
	}
	if code, _, _ := runLog(t, "extra"); code != 2 {
		t.Errorf("stray argument: code %d, want 2", code)
	}
	if code, _, _ := runLog(t, "-n", "-1"); code != 2 {
		t.Errorf("negative -n: code %d, want 2", code)
	}
}

func TestLogSanitisesAndFlagsBadLines(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	bad := `{"time":"2026-12-17T10:00:00Z","action":"x:\u001b[31mred","decision":"allow","prev":"` + audit.Genesis + `"}` + "\nnot json\n"
	if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	_, out, _ := runLog(t, "--file", path)
	if strings.ContainsRune(out, 0x1b) {
		t.Errorf("escape character reached the terminal: %q", out)
	}
	if !strings.Contains(out, "line 2: unreadable entry") {
		t.Errorf("bad line not flagged:\n%s", out)
	}
}

func TestLogFollow(t *testing.T) {
	t.Parallel()
	path := fillLog(t, 2)
	l, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var out syncBuf
	done := make(chan int, 1)
	go func() {
		done <- logCommand(ctx, []string{"--file", path, "-f", "-n", "1"}, &out, &syncBuf{}, time.Millisecond)
	}()

	waitFor := func(substr string) {
		t.Helper()
		for i := 0; i < 500; i++ {
			if strings.Contains(out.String(), substr) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("never saw %q in:\n%s", substr, out.String())
	}
	waitFor("DENY") // the tail: only the last of the 2 entries
	if err := l.Append(audit.Entry{Time: time.Now(), Session: "s2", Agent: "a", Action: "sts:GetCallerIdentity", Decision: "allow", Status: 200}); err != nil {
		t.Fatal(err)
	}
	waitFor("sts:GetCallerIdentity")
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("exit = %d, want 0 after cancel", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("follow did not stop")
	}
	if strings.Count(out.String(), "dynamodb:ListTables") != 0 {
		t.Errorf("-n 1 should not have shown the first entry:\n%s", out.String())
	}
}

func TestVerifyLog(t *testing.T) {
	t.Parallel()
	path := fillLog(t, 4)
	var so, se bytes.Buffer
	if code := verifyLogCommand([]string{"--file", path}, &so, &se); code != 0 || !strings.Contains(so.String(), "ok:") || !strings.Contains(so.String(), "4 entries") {
		t.Errorf("clean log: code %d, out %q, err %q", code, so.String(), se.String())
	}

	b, _ := os.ReadFile(path)
	if err := os.WriteFile(path, []byte(strings.Replace(string(b), `"status":200`, `"status":500`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	so.Reset()
	if code := verifyLogCommand([]string{"--file", path}, &so, &se); code != 1 || !strings.Contains(so.String(), "FAILED") || !strings.Contains(so.String(), "line 2") {
		t.Errorf("tampered log: code %d, out %q", code, so.String())
	}
	if code := verifyLogCommand([]string{"--file", filepath.Join(t.TempDir(), "nope")}, &so, &se); code != 1 {
		t.Errorf("missing file: code %d, want 1", code)
	}
	if code := verifyLogCommand([]string{"extra"}, &so, &se); code != 2 {
		t.Errorf("stray argument: code %d, want 2", code)
	}
}

func TestRealMainDispatchesLogCommands(t *testing.T) {
	t.Parallel()
	path := fillLog(t, 1)
	var so, se bytes.Buffer
	if code := realMain([]string{"verify-log", "--file", path}, strings.NewReader(""), &so, &se); code != 0 {
		t.Errorf("verify-log via realMain: code %d, %s", code, se.String())
	}
	if code := realMain([]string{"log", "--file", path}, strings.NewReader(""), &so, &se); code != 0 {
		t.Errorf("log via realMain: code %d, %s", code, se.String())
	}
}

// syncBuf is a bytes.Buffer safe for the follower goroutine and the test to share.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
