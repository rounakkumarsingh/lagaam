package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// accessKeyRE matches long-lived (AKIA) and temporary (ASIA) access key ids.
var accessKeyRE = regexp.MustCompile(`(?:^|[^A-Z0-9])((?:AKIA|ASIA)[A-Z0-9]{16})(?:$|[^A-Z0-9])`)

const (
	maxScanBytes = 32 << 20
	maxEnvDepth  = 4
)

// finding is one place an agent could read a real key from. It never holds a secret.
type finding struct {
	where string // file:line, or "environment"
	key   string // masked access key id
}

// maskKey keeps enough of an access key id to recognise it.
func maskKey(id string) string {
	if len(id) < 8 {
		return "****"
	}
	return id[:4] + "************" + id[len(id)-4:]
}

// scanFile reports the lines of path that hold an access key id. Only regular files are
// read, so a pipe or device cannot stall the scan.
func scanFile(path string) ([]finding, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, nil
	}
	f, err := os.Open(path) //nolint:gosec // scanning the user's own files is the point
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []finding
	r := bufio.NewReader(io.LimitReader(f, maxScanBytes))
	for line := 1; ; line++ {
		text, err := r.ReadString('\n')
		for _, m := range accessKeyRE.FindAllStringSubmatch(text, -1) {
			out = append(out, finding{where: fmt.Sprintf("%s:%d", path, line), key: maskKey(m[1])})
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return out, nil
			}
			return out, err
		}
	}
}

// envFiles lists .env and .env.* under dir, skipping dependency and VCS directories.
func envFiles(dir string) []string {
	var out []string
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil //nolint:nilerr // an unreadable entry is skipped, not fatal
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", ".venv", "venv", "vendor":
				return filepath.SkipDir
			}
			if rel, rerr := filepath.Rel(dir, path); rerr == nil && strings.Count(rel, string(filepath.Separator)) >= maxEnvDepth {
				return filepath.SkipDir
			}
			return nil
		}
		if n := d.Name(); n == ".env" || strings.HasPrefix(n, ".env.") {
			out = append(out, path)
		}
		return nil
	})
	return out
}

// keyFiles are the places DESIGN's threat model names: AWS files, shell history and .env
// files in the home and project directories.
func keyFiles(home, project string) []string {
	var out []string
	for _, p := range []string{".aws/credentials", ".aws/config", ".bash_history", ".zsh_history",
		".local/share/fish/fish_history", ".env"} {
		out = append(out, filepath.Join(home, filepath.FromSlash(p)))
	}
	backups, _ := filepath.Glob(filepath.Join(home, ".aws", "credentials.*"))
	out = append(out, backups...)
	return append(out, envFiles(project)...)
}

// doctorCommand implements `lagaam doctor`: it looks for real AWS keys an agent running as
// this user could read. Exit 1 means it found some (or could not look).
func doctorCommand(args []string, home string, environ []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("doctor", flag.ContinueOnError)
	flags.SetOutput(stderr)
	project := flags.String("dir", ".", "project directory to search for .env files")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if home == "" {
		fmt.Fprintln(stderr, "lagaam doctor: cannot find your home directory")
		return 1
	}

	var found []finding
	unreadable := 0
	for _, kv := range environ {
		name, value, _ := strings.Cut(kv, "=")
		if m := accessKeyRE.FindStringSubmatch(value); m != nil {
			found = append(found, finding{where: "environment variable " + name, key: maskKey(m[1])})
		}
	}
	seen := map[string]bool{}
	for _, path := range keyFiles(home, *project) {
		abs, err := filepath.Abs(path)
		if err != nil || seen[abs] {
			continue
		}
		seen[abs] = true
		hits, err := scanFile(abs)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			unreadable++
			fmt.Fprintf(stderr, "lagaam doctor: could not read %s: %v\n", plain(abs), err)
		}
		found = append(found, hits...)
	}

	for _, f := range found {
		fmt.Fprintf(stdout, "WARNING  %s  %s\n", f.key, plain(f.where))
	}
	switch {
	case len(found) > 0:
		fmt.Fprintf(stdout, "\n%d place(s) where an agent running as you could read a real AWS key.\n"+
			"Move the key into 1Password or your keyring, delete these copies, and rotate any key\n"+
			"that has been in a shell history or a project directory.\n", len(found))
		return 1
	case unreadable > 0:
		fmt.Fprintln(stdout, "No keys found, but some files could not be read.")
		return 1
	}
	fmt.Fprintln(stdout, "ok: no AWS access keys in the environment, ~/.aws, shell history or .env files.")
	return 0
}
