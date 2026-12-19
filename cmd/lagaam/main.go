// Command lagaam is the Lagaam CLI: run, log, verify-log, and later init, doctor, explain.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	appconfig "github.com/rounakkumarsingh/lagaam/internal/config"
)

func main() {
	os.Exit(realMain(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func realMain(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "run":
		return runCommand(args[1:], realDeps(stdin, stdout, stderr))
	case "log":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return logCommand(ctx, args[1:], stdout, stderr, pollInterval)
	case "init":
		return initCommand(args[1:], realInitDeps(os.Stdin, stdout, stderr))
	case "doctor":
		home, _ := os.UserHomeDir() // an empty home is reported by the command
		return doctorCommand(args[1:], home, os.Environ(), stdout, stderr)
	case "suggest":
		path, _ := appconfig.DefaultPath()
		return suggestCommand(args[1:], path, stdout, stderr)
	case "explain":
		return explainCommand(args[1:], stdout, stderr)
	case "verify-log":
		return verifyLogCommand(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "lagaam: unknown command %q\n\n", args[0])
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  lagaam run [--policies FILE] --role-arn ARN [--region REGION] [--as NAME] [--protect PATTERN]... [--config FILE] [--record DIR] [--verbose] -- command [args...]

  lagaam log [--file PATH] [-n N] [-f] [--json]
  lagaam verify-log [--file PATH]
  lagaam explain [--file PATH] [--policies FILE] REQUEST_ID
  lagaam suggest [--session ID] [--file PATH] [--config FILE] [--protect PATTERN]...
  lagaam init [--profile NAME] [--store op|keyring] [--vault NAME]
  lagaam doctor [--dir PROJECT]

suggest: prints Cedar permit rules for what one session (default: the latest) did, for you
to review. It changes nothing.

init: moves the broker access key from ~/.aws into 1Password or the OS keyring.

doctor: looks for real AWS keys an agent running as you could read.

run: runs command with placeholder AWS credentials; every AWS call it makes goes through a
local proxy that re-signs it with the role's credentials. The agent's region is --region,
else your AWS configuration, else ap-south-1.

Every call is checked against the default Cedar policy pack: reads and ordinary writes
pass, deletes and identity changes are held until you approve them (or refused with a
reason if no approval service is configured in lagaam.yaml), and protected or forbidden
calls are always refused.
`)
}
