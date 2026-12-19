package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	appconfig "github.com/rounakkumarsingh/lagaam/internal/config"
)

const initSecret = "fake/secret+value"

func credsFile() string {
	return "# mine\n[default]\naws_access_key_id = AKIADEFAULTDEFAULT00\naws_secret_access_key = keep-me\n\n" +
		"[lagaam-broker]\nregion = ap-south-1\naws_access_key_id=" + longKey + "\n  AWS_SECRET_ACCESS_KEY = " + initSecret + "\n"
}

type fakeInit struct {
	d      initDeps
	stored map[string]string
	out    strings.Builder
}

func newFakeInit(t *testing.T, answer string) *fakeInit {
	t.Helper()
	dir := t.TempDir()
	f := &fakeInit{stored: map[string]string{}}
	f.d = initDeps{
		stdin: strings.NewReader(answer), stdout: &f.out, stderr: &f.out,
		credentialsPath: filepath.Join(dir, "credentials"), configPath: filepath.Join(dir, "cfg", "lagaam.yaml"),
		setKeyring: func(n, v string) error { f.stored["keyring:"+n] = v; return nil },
		getSecret:  func(_ context.Context, ref string) (string, error) { return f.stored[ref], nil },
		op:         func(context.Context, []byte, ...string) ([]byte, error) { return nil, errors.New("no op") },
	}
	write(t, f.d.credentialsPath, credsFile())
	write(t, f.d.configPath, "# keep this comment\nprotect:\n  - \"*prod*\"")
	return f
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func backups(t *testing.T, f *fakeInit) []string {
	t.Helper()
	m, err := filepath.Glob(f.d.credentialsPath + ".lagaam-backup-*")
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestInitMovesTheKey(t *testing.T) {
	t.Parallel()
	f := newFakeInit(t, "yes\n")
	if got := initCommand(nil, f.d); got != 0 {
		t.Fatalf("exit = %d\n%s", got, f.out.String())
	}
	want := "# mine\n[default]\naws_access_key_id = AKIADEFAULTDEFAULT00\naws_secret_access_key = keep-me\n\n[lagaam-broker]\nregion = ap-south-1\n"
	if got := read(t, f.d.credentialsPath); got != want {
		t.Errorf("credentials =\n%q\nwant\n%q", got, want)
	}
	cfg, err := appconfig.Load(f.d.configPath, true)
	if err != nil || f.stored[cfg.Broker.AccessKeyID] != longKey || f.stored[cfg.Broker.SecretAccessKey] != initSecret || len(cfg.Protect) != 1 {
		t.Errorf("config = %+v, %v", cfg, err)
	}
	if !strings.Contains(read(t, f.d.configPath), "# keep this comment") {
		t.Error("the comment was lost")
	}
	b := backups(t, f)
	if len(b) != 1 || read(t, b[0]) != credsFile() {
		t.Fatalf("backups = %v", b)
	}
	if st, _ := os.Stat(b[0]); st.Mode().Perm() != 0o600 {
		t.Errorf("backup mode = %v", st.Mode())
	}
	if out := f.out.String(); strings.Contains(out, longKey) || strings.Contains(out, initSecret) {
		t.Errorf("a secret was printed:\n%s", out)
	}
}

func TestInitLeavesEverythingAloneWhenItCannot(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		args   []string
		answer string
		mutate func(*initDeps)
	}{
		"not confirmed":     {answer: "y\n"},
		"no input":          {answer: ""},
		"store fails":       {answer: "yes\n", mutate: func(d *initDeps) { d.setKeyring = func(string, string) error { return errors.New("locked") } }},
		"read back differs": {answer: "yes\n", mutate: func(d *initDeps) { d.getSecret = func(context.Context, string) (string, error) { return "x", nil } }},
		"no such profile":   {args: []string{"--profile", "other"}, answer: "yes\n"},
		"op fails":          {args: []string{"--store", "op"}, answer: "yes\n"},
		"unknown store":     {args: []string{"--store", "disk"}, answer: "yes\n"},
		"op item exists": {args: []string{"--store", "op"}, answer: "yes\n", mutate: func(d *initDeps) {
			d.op = func(context.Context, []byte, ...string) ([]byte, error) { return nil, nil }
		}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFakeInit(t, tc.answer)
			if tc.mutate != nil {
				tc.mutate(&f.d)
			}
			before := read(t, f.d.configPath)
			if got := initCommand(tc.args, f.d); got != 1 {
				t.Errorf("exit = %d\n%s", got, f.out.String())
			}
			if read(t, f.d.credentialsPath) != credsFile() || read(t, f.d.configPath) != before || len(backups(t, f)) != 0 {
				t.Error("something on disk changed")
			}
		})
	}
}

// The 1Password path sends the key on stdin, never as an argument.
func TestInitOnePassword(t *testing.T) {
	t.Parallel()
	f := newFakeInit(t, "yes\n")
	var sent string
	f.d.haveOP = true
	f.d.op = func(_ context.Context, stdin []byte, args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), initSecret) {
			t.Errorf("secret in arguments: %v", args)
		}
		if args[1] == "get" {
			return nil, errors.New("not found")
		}
		sent = string(stdin)
		return nil, nil
	}
	f.d.getSecret = func(_ context.Context, ref string) (string, error) {
		switch ref {
		case "op://Private/lagaam-broker/access_key_id":
			return longKey, nil
		case "op://Private/lagaam-broker/secret_access_key":
			return initSecret, nil
		}
		return "", io.EOF
	}
	if got := initCommand(nil, f.d); got != 0 {
		t.Fatalf("exit = %d\n%s", got, f.out.String())
	}
	if !strings.Contains(sent, initSecret) || !strings.Contains(sent, "API_CREDENTIAL") {
		t.Errorf("template = %s", sent)
	}
}
