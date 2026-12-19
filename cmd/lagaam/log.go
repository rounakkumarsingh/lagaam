package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/rounakkumarsingh/lagaam/internal/audit"
)

// pollInterval is how often `log -f` looks for new entries.
const pollInterval = 300 * time.Millisecond

// logCommand implements `lagaam log`: print the last entries of the audit log, and with -f
// keep printing new ones until ctx is cancelled.
func logCommand(ctx context.Context, args []string, stdout, stderr io.Writer, poll time.Duration) int {
	fs := flag.NewFlagSet("log", flag.ContinueOnError)
	fs.SetOutput(stderr)
	file := fs.String("file", "", "audit log to read (default: the standard location)")
	n := fs.Int("n", 20, "show the last N entries (0 shows all)")
	follow := fs.Bool("f", false, "keep running and print new entries as they are written")
	asJSON := fs.Bool("json", false, "print raw JSON lines")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 || *n < 0 {
		fmt.Fprintln(stderr, "lagaam log: usage: lagaam log [--file PATH] [-n N] [-f] [--json]")
		return 2
	}
	path, err := logPath(*file)
	if err != nil {
		fmt.Fprintf(stderr, "lagaam log: %v\n", err)
		return 1
	}
	f, err := os.Open(path) //nolint:gosec // the user names their own log file
	if err != nil {
		fmt.Fprintf(stderr, "lagaam log: %v\n", err)
		return 1
	}
	defer f.Close()

	render := renderLine
	if *asJSON {
		render = func(line []byte, _ int) string { return string(line) }
	}

	// Print the tail, remembering where it ended so -f continues from there.
	br := bufio.NewReaderSize(f, 64*1024)
	var tail []string
	lineNo, offset := 0, int64(0)
	for {
		raw, err := br.ReadBytes('\n')
		if len(raw) > 0 && raw[len(raw)-1] == '\n' {
			lineNo++
			offset += int64(len(raw))
			tail = append(tail, render(bytes.TrimSuffix(raw, []byte("\n")), lineNo))
			if *n > 0 && len(tail) > *n {
				tail = tail[1:]
			}
		}
		if err != nil {
			break // EOF; an unterminated last line is left for the next poll
		}
	}
	for _, l := range tail {
		fmt.Fprintln(stdout, l)
	}
	if !*follow {
		return 0
	}
	return followLog(ctx, f, offset, lineNo, render, stdout, stderr, poll)
}

// followLog prints lines appended after offset until ctx is done.
func followLog(ctx context.Context, f *os.File, offset int64, lineNo int, render func([]byte, int) string, stdout, stderr io.Writer, poll time.Duration) int {
	var partial []byte
	buf := make([]byte, 32*1024)
	t := time.NewTicker(poll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return 0
		case <-t.C:
		}
		st, err := f.Stat()
		if err != nil {
			fmt.Fprintf(stderr, "lagaam log: %v\n", err)
			return 1
		}
		if st.Size() < offset {
			fmt.Fprintln(stderr, "lagaam log: the log was truncated or replaced; run `lagaam verify-log`")
			return 1
		}
		for st.Size() > offset {
			n, err := f.ReadAt(buf, offset)
			offset += int64(n)
			partial = append(partial, buf[:n]...)
			for {
				i := bytes.IndexByte(partial, '\n')
				if i < 0 {
					break
				}
				lineNo++
				fmt.Fprintln(stdout, render(partial[:i], lineNo))
				partial = partial[i+1:]
			}
			if err != nil {
				break
			}
		}
	}
}

// renderLine formats one entry for people: time, decision, action, resource, status, latency.
func renderLine(line []byte, lineNo int) string {
	e, err := audit.Decode(line)
	if err != nil {
		return fmt.Sprintf("line %d: unreadable entry (run `lagaam verify-log`)", lineNo)
	}
	sent := "-"
	if e.Forwarded {
		sent = "aws"
	}
	res := ""
	if e.Resource != "" {
		res = " " + e.Resource
	}
	policies := ""
	if len(e.PolicyIDs) > 0 {
		policies = " policy=" + strings.Join(e.PolicyIDs, ",")
	}
	return plain(fmt.Sprintf("%s  %-15s %-34s %3d %5dms %-3s %s/%s%s",
		e.Time.Local().Format("2006-01-02 15:04:05"), strings.ToUpper(e.Decision), e.Action+res,
		e.Status, e.LatencyMS, sent, e.Session, e.Agent, policies))
}

// plain replaces control characters, so nothing in the log can drive the terminal.
func plain(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return '?'
		}
		return r
	}, s)
}

// verifyLogCommand implements `lagaam verify-log`.
func verifyLogCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-log", flag.ContinueOnError)
	fs.SetOutput(stderr)
	file := fs.String("file", "", "audit log to check (default: the standard location)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "lagaam verify-log: usage: lagaam verify-log [--file PATH]")
		return 2
	}
	path, err := logPath(*file)
	if err != nil {
		fmt.Fprintf(stderr, "lagaam verify-log: %v\n", err)
		return 1
	}
	f, err := os.Open(path) //nolint:gosec // the user names their own log file
	if err != nil {
		fmt.Fprintf(stderr, "lagaam verify-log: %v\n", err)
		return 1
	}
	defer f.Close()
	rep, err := audit.Verify(f)
	if err != nil {
		var ce *audit.ChainError
		if errors.As(err, &ce) {
			fmt.Fprintf(stdout, "FAILED: %s: %v\n", path, ce)
		} else {
			fmt.Fprintf(stderr, "lagaam verify-log: %v\n", err)
		}
		return 1
	}
	fmt.Fprintf(stdout, "ok: %s, %d entries, head %s\n", path, rep.Entries, rep.Head[:12])
	return 0
}

func logPath(flagValue string) (string, error) {
	if flagValue != "" {
		return flagValue, nil
	}
	return audit.DefaultPath()
}
