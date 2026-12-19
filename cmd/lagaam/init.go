package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	appconfig "github.com/rounakkumarsingh/lagaam/internal/config"
	"github.com/rounakkumarsingh/lagaam/internal/secrets"
)

const (
	brokerIDField     = "access_key_id"
	brokerSecretField = "secret_access_key"
	opItemTitle       = "lagaam-broker"
)

type initDeps struct {
	stdin           io.Reader
	stdout, stderr  io.Writer
	credentialsPath string
	configPath      string
	// op runs the 1Password CLI with stdin and returns its stdout.
	op         func(ctx context.Context, stdin []byte, args ...string) ([]byte, error)
	haveOP     bool
	setKeyring func(name, value string) error
	getSecret  func(ctx context.Context, ref string) (string, error)
}

func realInitDeps(stdin io.Reader, stdout, stderr io.Writer) initDeps {
	d := initDeps{stdin: stdin, stdout: stdout, stderr: stderr,
		op: runOP, setKeyring: secrets.SetKeyring, getSecret: secrets.Store{}.Get}
	_, err := exec.LookPath("op")
	d.haveOP = err == nil
	d.configPath, _ = appconfig.DefaultPath()
	d.credentialsPath = os.Getenv("AWS_SHARED_CREDENTIALS_FILE")
	if home, err := os.UserHomeDir(); err == nil && d.credentialsPath == "" {
		d.credentialsPath = filepath.Join(home, ".aws", "credentials")
	}
	return d
}

func runOP(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "op", args...) //nolint:gosec // no shell; secrets go on stdin, never in arguments
	cmd.Stdin = strings.NewReader(string(stdin))
	return cmd.Output()
}

// profileKey is one profile's access key in a credentials file, and the file without it.
type profileKey struct {
	id, secret string
	remaining  string
}

// takeKey finds profile's access key and returns the file with exactly those lines removed.
func takeKey(content, profile string) (profileKey, error) {
	var (
		k       profileKey
		kept    []string
		section string
	)
	for _, line := range strings.SplitAfter(content, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") {
			if i := strings.IndexByte(t, ']'); i > 0 {
				section = strings.TrimSpace(t[1:i])
			}
		}
		name, value, ok := strings.Cut(t, "=")
		if ok && section == profile {
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "aws_access_key_id":
				k.id = strings.TrimSpace(value)
				continue
			case "aws_secret_access_key":
				k.secret = strings.TrimSpace(value)
				continue
			case "aws_session_token":
				return profileKey{}, errors.New("that profile holds temporary credentials; the broker needs a long-lived IAM user key")
			}
		}
		kept = append(kept, line)
	}
	if k.id == "" || k.secret == "" {
		return profileKey{}, fmt.Errorf("profile %q has no access key in that file", profile)
	}
	k.remaining = strings.Join(kept, "")
	return k, nil
}

// writeFileAtomic replaces path without ever leaving it half written.
func writeFileAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".lagaam-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }() // a no-op once renamed
	_, err = f.Write(data)
	if err = errors.Join(err, f.Chmod(0o600), f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// store puts the key in the chosen secret store and returns the references to it.
func (d initDeps) store(ctx context.Context, kind, vault string, k profileKey) (appconfig.Broker, error) {
	if kind == "keyring" {
		refs := appconfig.Broker{AccessKeyID: "keyring:broker-" + brokerIDField, SecretAccessKey: "keyring:broker-" + brokerSecretField}
		return refs, errors.Join(
			d.setKeyring(strings.TrimPrefix(refs.AccessKeyID, "keyring:"), k.id),
			d.setKeyring(strings.TrimPrefix(refs.SecretAccessKey, "keyring:"), k.secret))
	}
	// A second item with the same title would make the references ambiguous.
	if _, err := d.op(ctx, nil, "item", "get", opItemTitle, "--vault", vault); err == nil {
		return appconfig.Broker{}, fmt.Errorf("1Password vault %q already has an item %q; rename or delete it first", vault, opItemTitle)
	}
	type field struct {
		ID    string `json:"id"`
		Label string `json:"label"`
		Type  string `json:"type"`
		Value string `json:"value"`
	}
	item, err := json.Marshal(map[string]any{"title": opItemTitle, "category": "API_CREDENTIAL", "fields": []field{
		{brokerIDField, brokerIDField, "CONCEALED", k.id},
		{brokerSecretField, brokerSecretField, "CONCEALED", k.secret},
	}})
	if err != nil {
		return appconfig.Broker{}, err
	}
	if _, err := d.op(ctx, item, "item", "create", "--vault", vault, "-"); err != nil {
		return appconfig.Broker{}, fmt.Errorf("op item create failed (is the 1Password CLI signed in?): %w", err)
	}
	base := "op://" + vault + "/" + opItemTitle + "/"
	return appconfig.Broker{AccessKeyID: base + brokerIDField, SecretAccessKey: base + brokerSecretField}, nil
}

// initCommand implements `lagaam init`: move the broker's access key out of the AWS
// credentials file into 1Password or the OS keyring. Nothing on disk changes until the key
// has been stored and read back.
func initCommand(args []string, d initDeps) int {
	flags := flag.NewFlagSet("init", flag.ContinueOnError)
	flags.SetOutput(d.stderr)
	profile := flags.String("profile", "lagaam-broker", "profile in the credentials file that holds the broker key")
	kind := flags.String("store", "", `"op" (1Password) or "keyring"; default op when installed`)
	vault := flags.String("vault", "Private", "1Password vault")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(d.stderr, "lagaam init: "+format+"\n", a...)
		return 1
	}
	if *kind == "" {
		*kind = "keyring"
		if d.haveOP {
			*kind = "op"
		}
	}
	if *kind != "op" && *kind != "keyring" {
		return fail(`--store must be "op" or "keyring"`)
	}
	if d.credentialsPath == "" || d.configPath == "" {
		return fail("cannot find your home directory")
	}
	cfg, err := appconfig.Load(d.configPath, false)
	if err != nil {
		return fail("%v", err)
	}
	if cfg.Broker.AccessKeyID != "" {
		return fail("%s already has a broker section; nothing to do", plain(d.configPath))
	}
	credsPath, err := filepath.EvalSymlinks(d.credentialsPath) // edit the file, not a link to it
	if err != nil {
		return fail("%v", err)
	}
	content, err := os.ReadFile(credsPath) //nolint:gosec // the user's own credentials file
	if err != nil {
		return fail("%v", err)
	}
	k, err := takeKey(string(content), *profile)
	if err != nil {
		return fail("%s: %v", plain(credsPath), err)
	}
	backup := credsPath + ".lagaam-backup-" + time.Now().UTC().Format("20060102T150405Z")
	dest := "the OS keyring"
	if *kind == "op" {
		dest = fmt.Sprintf("1Password (vault %q)", *vault)
	}
	fmt.Fprintf(d.stdout, `This will:
  1. store access key %s of profile %q in %s
  2. add a broker section to %s
  3. back up %s to %s
  4. remove that key's two lines from the credentials file
Type yes to continue: `, maskKey(k.id), *profile, dest, plain(d.configPath), plain(credsPath), plain(backup))
	answer, err := bufio.NewReader(d.stdin).ReadString('\n')
	if strings.TrimSpace(answer) != "yes" || (err != nil && !errors.Is(err, io.EOF)) {
		return fail("not confirmed; nothing was changed")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	refs, err := d.store(ctx, *kind, *vault, k)
	if err != nil {
		return fail("%v; the credentials file was not changed", err)
	}
	gotID, idErr := d.getSecret(ctx, refs.AccessKeyID)
	gotSecret, secretErr := d.getSecret(ctx, refs.SecretAccessKey)
	if err := errors.Join(idErr, secretErr); err != nil || gotID != k.id || gotSecret != k.secret {
		return fail("the stored key could not be read back (%v); the credentials file was not changed", err)
	}
	bf, err := os.OpenFile(backup, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // next to the file it copies
	if err == nil {
		_, werr := bf.Write(content)
		err = errors.Join(werr, bf.Sync(), bf.Close())
	}
	if err != nil {
		return fail("back up: %v; the credentials file was not changed", err)
	}
	if err := addBroker(d.configPath, refs); err != nil {
		return fail("%v; the credentials file was not changed", err)
	}
	if err := writeFileAtomic(credsPath, []byte(k.remaining)); err != nil {
		return fail("rewrite %s: %v", plain(credsPath), err)
	}
	fmt.Fprintf(d.stdout, `Done. `+"`lagaam run`"+` now reads the broker key from %s and nothing from ~/.aws.

The backup still holds the key, so an agent can read it. Once `+"`lagaam run`"+` works:
  rm %s
`, dest, plain(backup))
	return 0
}

// addBroker appends the broker section, keeping the user's comments and order.
func addBroker(path string, refs appconfig.Broker) error {
	old, err := os.ReadFile(path) //nolint:gosec // the user's own config file
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if len(old) > 0 && old[len(old)-1] != '\n' {
		old = append(old, '\n')
	}
	// %q is a valid YAML double-quoted scalar for these printable references.
	text := fmt.Sprintf("%sbroker:\n  access_key_id: %q\n  secret_access_key: %q\n", old, refs.AccessKeyID, refs.SecretAccessKey)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return writeFileAtomic(path, []byte(text))
}
