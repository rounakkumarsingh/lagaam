package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/rounakkumarsingh/lagaam/internal/audit"
	"github.com/rounakkumarsingh/lagaam/internal/policy"
)

// findEntry returns the last audit entry with the given request id.
func findEntry(r io.Reader, id string) (audit.Entry, bool, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	var found audit.Entry
	ok := false
	for {
		raw, err := br.ReadBytes('\n')
		if bytes.Contains(raw, []byte(id)) {
			if e, derr := audit.Decode(bytes.TrimSuffix(raw, []byte("\n"))); derr == nil && e.RequestID == id {
				found, ok = e, true
			}
		}
		if errors.Is(err, io.EOF) {
			return found, ok, nil
		}
		if err != nil {
			return found, ok, err
		}
	}
}

var decisionText = map[string]string{
	"allow":           "allowed by policy",
	"deny":            "refused by policy",
	"ask":             "needed your approval, and no approval service was configured",
	"approved":        "you approved it",
	"owner-denied":    "you denied it",
	"timeout":         "nobody answered the approval request in time",
	"unavailable":     "the approval service could not be reached",
	"canceled":        "the client gave up while waiting for approval",
	"unauthenticated": "the request was not signed with this session's placeholder credentials",
	"rejected":        "Lagaam could not accept the request",
}

// explainCommand implements `lagaam explain`: what happened to one request and why.
func explainCommand(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("explain", flag.ContinueOnError)
	flags.SetOutput(stderr)
	file := flags.String("file", "", "audit log to search (default: the standard location)")
	policyFile := flags.String("policies", "", "the policy file that session ran with, if not the built-in pack")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 1 || flags.Arg(0) == "" {
		fmt.Fprintln(stderr, "lagaam explain: usage: lagaam explain [--file PATH] [--policies FILE] REQUEST_ID")
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "lagaam explain: %v\n", err)
		return 1
	}
	path, err := logPath(*file)
	if err != nil {
		return fail(err)
	}
	f, err := os.Open(path) //nolint:gosec // the user names their own log file
	if err != nil {
		return fail(err)
	}
	defer f.Close()
	e, ok, err := findEntry(f, flags.Arg(0))
	if err != nil {
		return fail(err)
	}
	if !ok {
		return fail(fmt.Errorf("no request %s in %s", plain(flags.Arg(0)), path))
	}

	sent := "no"
	if e.Forwarded {
		sent = "yes"
	}
	result := e.Decision
	if t, ok := decisionText[e.Decision]; ok {
		result += " (" + t + ")"
	}
	rows := [][2]string{
		{"time", e.Time.Local().Format(time.DateTime)},
		{"session", e.Session + " / " + e.Agent},
		{"action", e.Action + " in " + e.Region},
		{"resource", e.Resource},
		{"decision", result},
		{"sent to AWS", sent},
		{"status", fmt.Sprint(e.Status)},
		{"approval", e.ApprovalID},
	}
	for _, r := range rows {
		if r[1] != "" {
			fmt.Fprintf(stdout, "%-12s %s\n", r[0], plain(r[1]))
		}
	}

	if len(e.PolicyIDs) == 0 {
		if e.Decision != "unauthenticated" && e.Decision != "rejected" {
			fmt.Fprintln(stdout, "\nNo policy covered this action, so it needed approval.")
		}
		return 0
	}
	cfg, err := policyConfig(*policyFile)
	if err != nil {
		return fail(err)
	}
	engine, err := policy.New(cfg)
	if err != nil {
		return fail(err)
	}
	fmt.Fprintln(stdout, "\nPolicies that decided it (from this binary's pack, or --policies):")
	for _, id := range e.PolicyIDs {
		source, ok := engine.Source(id)
		if !ok {
			source = "(not in this pack)"
		}
		fmt.Fprintf(stdout, "\n# %s\n%s\n", plain(id), strings.TrimSpace(source))
	}
	return 0
}
