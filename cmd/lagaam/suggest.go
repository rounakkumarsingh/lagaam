package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/rounakkumarsingh/lagaam/internal/audit"
	appconfig "github.com/rounakkumarsingh/lagaam/internal/config"
	"github.com/rounakkumarsingh/lagaam/internal/policy"
)

// suggestCommand implements `lagaam suggest`: print permit rules for what one session did.
// It only reads; applying the output is the user's decision.
func suggestCommand(args []string, defaultConfig string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("suggest", flag.ContinueOnError)
	flags.SetOutput(stderr)
	file := flags.String("file", "", "audit log to read (default: the standard location)")
	session := flags.String("session", "", "session id (default: the latest session that reached AWS)")
	configFile := flags.String("config", "", "configuration file with the protected patterns")
	var protect patternList
	flags.Var(&protect, "protect", "further protected pattern, as given to that run (repeatable)")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() > 0 {
		fmt.Fprintln(stderr, "lagaam suggest: unexpected argument "+strconv.Quote(flags.Arg(0)))
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "lagaam suggest: %v\n", err)
		return 1
	}

	var protected []string
	path := defaultConfig
	if *configFile != "" {
		path = *configFile
	}
	if path != "" {
		cfg, err := appconfig.Load(path, *configFile != "")
		if err != nil {
			return fail(err)
		}
		protected = cfg.Protect
	}
	protected = append(protected, protect...)

	logFile, err := logPath(*file)
	if err != nil {
		return fail(err)
	}
	data, err := os.ReadFile(logFile) //nolint:gosec // the user names their own log file
	if err != nil {
		return fail(err)
	}
	// Rules built from an edited log could permit anything, so a broken chain stops here.
	if _, err := audit.Verify(bytes.NewReader(data)); err != nil {
		return fail(fmt.Errorf("%s does not verify (see `lagaam verify-log`): %w", logFile, err))
	}

	var forwarded []audit.Entry
	lines := bufio.NewScanner(bytes.NewReader(data))
	lines.Buffer(nil, 2<<20)
	for lines.Scan() {
		e, err := audit.Decode(lines.Bytes())
		if err != nil {
			return fail(err)
		}
		if e.Forwarded && (e.Decision == "allow" || e.Decision == "approved") {
			forwarded = append(forwarded, e)
		}
	}
	if err := lines.Err(); err != nil {
		return fail(err)
	}
	wanted := *session
	if wanted == "" && len(forwarded) > 0 {
		wanted = forwarded[len(forwarded)-1].Session
	}
	var calls []policy.Observed
	for _, e := range forwarded {
		if e.Session == wanted {
			calls = append(calls, policy.Observed{Action: e.Action, Resource: e.Resource})
		}
	}
	if len(calls) == 0 {
		return fail(errors.New("no forwarded calls found for that session"))
	}

	fmt.Fprintf(stdout, `// Suggested by lagaam suggest from session %s (%d forwarded calls).
// A HUMAN MUST REVIEW THIS. It records what the agent did, not what it should be allowed.
//
// These are permits only. Put them in a copy of policies/default.cedar in place of its two
// general permits, keep its forbid rules, and run with --policies. Used on their own they
// would turn the hard refusals into questions.
//
// Protected patterns applied: %s
`, strconv.QuoteToASCII(wanted), len(calls), strconv.QuoteToASCII(strings.Join(protected, ", ")))
	_, err = stdout.Write(policy.Suggest(calls, protected))
	if err != nil {
		return fail(err)
	}
	return 0
}
