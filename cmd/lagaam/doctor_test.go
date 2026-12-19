package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Built from pieces so this file is not itself a finding for secret scanners.
var (
	longKey = "AKIA" + "IOSFODNN7EXAMPLE"
	tempKey = "ASIA" + "IOSFODNN7EXAMPLE"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestDoctorFindsKeys(t *testing.T) {
	t.Parallel()
	home, project := t.TempDir(), t.TempDir()
	const secretValue = "wJalrXUtnFEMI-secret"
	write(t, filepath.Join(home, ".aws", "credentials"), "[default]\naws_access_key_id = "+longKey+"\naws_secret_access_key = "+secretValue+"\n")
	write(t, filepath.Join(home, ".bash_history"), strings.Repeat("x", 100000)+"\nexport AWS_ACCESS_KEY_ID="+tempKey)
	write(t, filepath.Join(project, "svc", ".env.local"), `KEY="`+longKey+`"`)
	write(t, filepath.Join(project, "node_modules", "pkg", ".env"), longKey)
	write(t, filepath.Join(project, "notes.txt"), longKey)

	var stdout, stderr strings.Builder
	got := doctorCommand([]string{"--dir", project}, home, []string{"PATH=/bin", "AWS_ACCESS_KEY_ID=" + longKey}, &stdout, &stderr)
	out := stdout.String() + stderr.String()
	if got != 1 {
		t.Fatalf("exit = %d\n%s", got, out)
	}
	for _, want := range []string{"credentials:2", ".bash_history:2", ".env.local:1", "environment variable AWS_ACCESS_KEY_ID", "4 place(s)"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	for _, leak := range []string{longKey, tempKey, secretValue, "node_modules", "notes.txt"} {
		if strings.Contains(out, leak) {
			t.Errorf("output contains %q:\n%s", leak, out)
		}
	}
}

func TestDoctorClean(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	// A placeholder key id, a too-long token and a lowercase one are not AWS keys.
	write(t, filepath.Join(home, ".zsh_history"), "LGMAABCDEFGHIJKLMNOP\n"+longKey+"EXTRA\nakiaiosfodnn7example\n")
	var stdout, stderr strings.Builder
	if got := doctorCommand([]string{"--dir", t.TempDir()}, home, nil, &stdout, &stderr); got != 0 {
		t.Errorf("exit = %d: %s%s", got, stdout.String(), stderr.String())
	}
}

func TestDoctorReportsUnreadableFiles(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root reads everything")
	}
	home := t.TempDir()
	path := filepath.Join(home, ".aws", "credentials")
	write(t, path, "x")
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr strings.Builder
	if got := doctorCommand([]string{"--dir", t.TempDir()}, home, nil, &stdout, &stderr); got != 1 {
		t.Errorf("exit = %d: a scan that could not look must not say ok", got)
	}
}
