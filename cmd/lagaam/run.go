package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/rounakkumarsingh/lagaam/internal/approval"
	"github.com/rounakkumarsingh/lagaam/internal/approvalapi"
	"github.com/rounakkumarsingh/lagaam/internal/audit"
	appconfig "github.com/rounakkumarsingh/lagaam/internal/config"
	"github.com/rounakkumarsingh/lagaam/internal/policy"
	"github.com/rounakkumarsingh/lagaam/internal/proxy"
	"github.com/rounakkumarsingh/lagaam/internal/secrets"
)

// credentialLoader returns the provider the proxy re-signs with and the region the agent will
// use. It runs in the parent, before the agent's environment is built.
type credentialLoader func(ctx context.Context, broker *aws.Credentials, roleARN, region, sessionName string) (aws.CredentialsProvider, string, error)

// deps are the things `run` needs from the outside world, replaceable in tests.
type deps struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	environ        []string
	auditPath      string // "" disables the audit log (tests); realDeps sets the standard path
	configPath     string // "" reads no configuration (tests); realDeps sets the standard path
	secret         func(ctx context.Context, ref string) (string, error)
	loadCreds      credentialLoader
	transport      http.RoundTripper // nil: the real AWS transport; tests inject a fake
}

func realDeps(stdin io.Reader, stdout, stderr io.Writer) deps {
	d := deps{stdin: stdin, stdout: stdout, stderr: stderr, environ: os.Environ(), loadCreds: loadAWSCredentials}
	d.auditPath, _ = audit.DefaultPath() // an unresolvable home is reported when run starts
	d.configPath, _ = appconfig.DefaultPath()
	d.secret = secrets.Store{}.Get
	return d
}

// runCommand implements `lagaam run`. It returns the exit code instead of calling os.Exit so
// deferred cleanup (proxy shutdown, temp directory removal) always runs.
func runCommand(args []string, d deps) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(d.stderr)
	roleARN := fs.String("role-arn", "", "IAM role ARN the proxy assumes and re-signs requests as (required)")
	region := fs.String("region", "", "AWS region for the agent (default: from your AWS configuration, else ap-south-1)")
	principal := fs.String("as", "", "agent name Cedar policies see as the principal (default \""+policy.DefaultPrincipal+"\")")
	var protect patternList
	fs.Var(&protect, "protect", "resource-name pattern to protect, * is a wildcard (repeatable), e.g. --protect '*prod*'")
	policyFile := fs.String("policies", "", "Cedar policy file to use instead of the built-in pack")
	auditLog := fs.String("audit-log", d.auditPath, "audit log file (default: $XDG_STATE_HOME/lagaam/audit.jsonl)")
	recordDir := fs.String("record", "", "write sanitized request fixtures to this directory")
	configFile := fs.String("config", "", "configuration file (default: $XDG_CONFIG_HOME/lagaam/lagaam.yaml)")
	verbose := fs.Bool("verbose", false, "log every proxied request to stderr")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	command := fs.Args()
	if *roleARN == "" || len(command) == 0 {
		fmt.Fprintln(d.stderr, "lagaam run: --role-arn and a command after `--` are required")
		usage(d.stderr)
		return 2
	}
	for _, kv := range d.environ {
		if strings.HasPrefix(kv, "LAGAAM_SESSION=") {
			fmt.Fprintln(d.stderr, "lagaam run: already running inside a lagaam session; nesting is not supported")
			return 1
		}
	}

	sessionID, err := newSessionID()
	if err != nil {
		return fail(d, err)
	}
	ph, err := newPlaceholder()
	if err != nil {
		return fail(d, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Configuration comes from the user's own directory or an explicit flag, never from the
	// working directory, which the agent can write to.
	var cfg appconfig.Config
	if path := cmp.Or(*configFile, d.configPath); path != "" {
		if cfg, err = appconfig.Load(path, *configFile != ""); err != nil {
			return fail(d, err)
		}
	}
	protected := append(append([]string(nil), cfg.Protect...), protect...)

	// Real credentials: loaded in the parent, retrieved now so a bad role fails before the
	// agent starts. They never enter the agent's environment.
	loadCtx, loadCancel := context.WithTimeout(ctx, 30*time.Second)
	defer loadCancel()
	var broker *aws.Credentials // nil: the SDK's default chain (AWS_PROFILE)
	if cfg.Broker.AccessKeyID != "" {
		id, idErr := d.secret(loadCtx, cfg.Broker.AccessKeyID)
		key, keyErr := d.secret(loadCtx, cfg.Broker.SecretAccessKey)
		if err := errors.Join(idErr, keyErr); err != nil {
			fmt.Fprintf(d.stderr, "lagaam run: broker key: %v\n", err)
			return 1
		}
		broker = &aws.Credentials{AccessKeyID: id, SecretAccessKey: key, Source: "lagaam.yaml broker"}
	}
	creds, resolvedRegion, err := d.loadCreds(loadCtx, broker, *roleARN, *region, "lagaam-"+sessionID)
	if err != nil {
		return fail(d, fmt.Errorf("could not assume %s: %w", *roleARN, err))
	}

	dir, err := os.MkdirTemp("", "lagaam-")
	if err != nil {
		return fail(d, fmt.Errorf("create temp directory: %w", err))
	}
	defer os.RemoveAll(dir)
	configPath, credsPath, err := writeAWSFiles(dir, resolvedRegion)
	if err != nil {
		return fail(d, err)
	}

	level := slog.LevelWarn
	if *verbose {
		level = slog.LevelInfo
	}
	logger := slog.New(slog.NewTextHandler(d.stderr, &slog.HandlerOptions{Level: level}))
	pol, err := newCedarPolicy(*principal, protected, *policyFile)
	if err != nil {
		return fail(d, err)
	}
	pcfg := proxy.Config{
		Policy:            pol,
		Session:           sessionID,
		Agent:             agentName(*principal),
		PlaceholderKeyID:  ph.KeyID,
		PlaceholderSecret: ph.Secret,
		Credentials:       creds,
		Transport:         d.transport,
		Logger:            logger,
	}
	if cfg.Approvals.URL != "" {
		// Fail now, not at the first risky call: a configured approval service that cannot be
		// used is a mistake to report.
		secretCtx, secretCancel := context.WithTimeout(ctx, time.Minute)
		key, err := d.secret(secretCtx, cfg.Approvals.HMACKey)
		secretCancel()
		if err != nil {
			return fail(d, fmt.Errorf("approvals: %w", err))
		}
		client, err := approvalapi.NewClient(cfg.Approvals.URL, []byte(key), nil)
		if err != nil {
			return fail(d, err)
		}
		pcfg.Approver = &approval.Broker{API: client, Grants: &policy.Grants{}, Timeout: cfg.Approvals.Timeout, Logger: logger}
		fmt.Fprintf(d.stderr, "lagaam: approvals go to %s\n", cfg.Approvals.URL)
	}
	if *auditLog != "" {
		lg, err := audit.Open(*auditLog)
		if err != nil {
			return fail(d, fmt.Errorf("cannot start without a writable audit log: %w", err))
		}
		pcfg.Audit = lg
		fmt.Fprintf(d.stderr, "lagaam: audit log %s\n", lg.Path())
	}
	if *recordDir != "" {
		rec, err := proxy.NewFileRecorder(*recordDir)
		if err != nil {
			return fail(d, err)
		}
		pcfg.Recorder = rec
	}
	srv, err := proxy.New(pcfg)
	if err != nil {
		return fail(d, err)
	}
	ln, err := proxy.Listen()
	if err != nil {
		return fail(d, err)
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx, ln) }()
	defer func() {
		cancel()
		select {
		case err := <-served:
			if err != nil {
				fmt.Fprintf(d.stderr, "lagaam: proxy shutdown: %v\n", err)
			}
		case <-time.After(proxy.DefaultShutdownTimeout + 2*time.Second):
		}
	}()

	endpoint := "http://" + ln.Addr().String()
	fmt.Fprintf(d.stderr, "lagaam: session %s, proxy on %s, re-signing as %s\n", sessionID, ln.Addr(), *roleARN)
	pack := "default policy pack"
	if *policyFile != "" {
		pack = "policies from " + plain(*policyFile)
	}
	fmt.Fprintf(d.stderr, "lagaam: %s, %d protected pattern(s)\n", pack, len(protected))

	cmd := exec.Command(command[0], command[1:]...) //nolint:gosec,noctx // the user's command, which outlives any request context
	cmd.Stdin, cmd.Stdout, cmd.Stderr = d.stdin, d.stdout, d.stderr
	cmd.Env = buildEnv(d.environ, envParams{
		KeyID: ph.KeyID, Secret: ph.Secret, Endpoint: endpoint,
		ConfigFile: configPath, CredsFile: credsPath, Region: resolvedRegion, SessionID: sessionID,
	})

	// Register before starting the child so no signal falls in the gap.
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)

	if err := cmd.Start(); err != nil {
		fmt.Fprintf(d.stderr, "lagaam: cannot start %q: %v\n", command[0], err)
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			return 127
		}
		return 126
	}
	done := make(chan struct{})
	defer close(done)
	go forwardSignals(sigs, cmd.Process, done)

	_ = cmd.Wait() // the exit status is read from cmd.ProcessState
	return exitCode(cmd)
}

// forwardSignals relays SIGTERM and SIGHUP to the child. SIGINT is swallowed: Ctrl-C reaches
// the child directly through the terminal's process group, so forwarding it would deliver it
// twice, while this process must survive to clean up.
func forwardSignals(sigs <-chan os.Signal, p *os.Process, done <-chan struct{}) {
	for {
		select {
		case s := <-sigs:
			if s == syscall.SIGTERM || s == syscall.SIGHUP {
				_ = p.Signal(s)
			}
		case <-done:
			return
		}
	}
}

// exitCode maps how the child ended to this process's exit code: its own code, or 128+signal.
func exitCode(cmd *exec.Cmd) int {
	if cmd.ProcessState == nil {
		return 1
	}
	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	if code := cmd.ProcessState.ExitCode(); code >= 0 {
		return code
	}
	return 1
}

func agentName(principal string) string {
	if principal == "" {
		return policy.DefaultPrincipal
	}
	return principal
}

func fail(d deps, err error) int {
	fmt.Fprintf(d.stderr, "lagaam: %v\n", err)
	return 1
}

// defaultRegion is used when neither --region nor the caller's AWS configuration names one.
const defaultRegion = "ap-south-1"

// resolveRegion returns the region from the AWS configuration chain (which already includes
// the --region flag), or defaultRegion when that chain found none.
func resolveRegion(configured string) string {
	if configured == "" {
		return defaultRegion
	}
	return configured
}

// loadAWSCredentials resolves the region and an assume-role provider from the caller's
// normal AWS configuration (environment, shared files, SSO), then fetches the first set of
// credentials. The returned provider caches and refreshes them.
func loadAWSCredentials(ctx context.Context, broker *aws.Credentials, roleARN, region, sessionName string) (aws.CredentialsProvider, string, error) {
	var cfg aws.Config
	if broker != nil {
		// Nothing is read from ~/.aws: the key came from the user's secret store.
		cfg = aws.Config{Credentials: credentials.StaticCredentialsProvider{Value: *broker},
			Region: cmp.Or(region, os.Getenv("AWS_REGION"), os.Getenv("AWS_DEFAULT_REGION"))}
	} else {
		var opts []func(*config.LoadOptions) error
		if region != "" {
			opts = append(opts, config.WithRegion(region))
		}
		var err error
		if cfg, err = config.LoadDefaultConfig(ctx, opts...); err != nil {
			return nil, "", fmt.Errorf("load AWS configuration: %w", err)
		}
	}
	cfg.Region = resolveRegion(cfg.Region)
	provider := aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(sts.NewFromConfig(cfg), roleARN,
		func(o *stscreds.AssumeRoleOptions) { o.RoleSessionName = sessionName }))
	if _, err := provider.Retrieve(ctx); err != nil {
		return nil, "", err
	}
	return provider, cfg.Region, nil
}
