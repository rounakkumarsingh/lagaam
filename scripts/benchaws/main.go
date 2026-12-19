// Command benchaws times AWS calls through whatever the environment points the SDK at, and
// turns two such runs (direct and through Lagaam) into the report in docs/BENCHMARKS.md.
// Run it with scripts/bench-aws.sh.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

const heading = "## Against AWS"

var operations = []string{"sts:GetCallerIdentity", "dynamodb:ListTables"}

// result is one run's measurements, in milliseconds.
type result struct {
	Samples map[string][]float64 `json:"samples"`
	Failed  map[string]int       `json:"failed"`
}

// percentile is the nearest-rank percentile of sorted samples.
func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return math.NaN()
	}
	rank := int(math.Ceil(p / 100 * float64(len(sorted))))
	return sorted[min(max(rank, 1), len(sorted))-1]
}

func measure(ctx context.Context, n, warmup int) (result, error) {
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return result{}, err
	}
	stsClient, ddb := sts.NewFromConfig(cfg), dynamodb.NewFromConfig(cfg)
	calls := map[string]func() error{
		"sts:GetCallerIdentity": func() error {
			_, err := stsClient.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
			return err
		},
		"dynamodb:ListTables": func() error {
			_, err := ddb.ListTables(ctx, &dynamodb.ListTablesInput{})
			return err
		},
	}
	res := result{Samples: map[string][]float64{}, Failed: map[string]int{}}
	for _, op := range operations {
		// The warm-up opens the connections, and fails fast if the calls cannot work at all.
		for range warmup {
			if err := calls[op](); err != nil {
				return result{}, fmt.Errorf("%s: %w", op, err)
			}
		}
		for i := range n {
			start := time.Now()
			if err := calls[op](); err != nil {
				res.Failed[op]++
				continue
			}
			res.Samples[op] = append(res.Samples[op], float64(time.Since(start).Microseconds())/1000)
			if (i+1)%200 == 0 {
				fmt.Fprintf(os.Stderr, "benchaws: %s %d/%d\n", op, i+1, n)
			}
		}
	}
	return res, nil
}

// report renders the "Against AWS" section.
func report(direct, through result, when, commit string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `%s

Measured %s at commit %s by scripts/bench-aws.sh, from the laptop to ap-south-1: sequential
calls with the AWS SDK for Go on warm connections.

| Call | Path | Calls | Failed | p50 | p95 | p99 |
| --- | --- | --- | --- | --- | --- | --- |
`, heading, when, commit)
	added := map[string][3]float64{}
	for _, op := range operations {
		var at [2][3]float64
		for i, run := range []struct {
			name string
			r    result
		}{{"direct", direct}, {"through Lagaam", through}} {
			s := slices.Sorted(slices.Values(run.r.Samples[op]))
			at[i] = [3]float64{percentile(s, 50), percentile(s, 95), percentile(s, 99)}
			fmt.Fprintf(&b, "| %s | %s | %d | %d | %.1f ms | %.1f ms | %.1f ms |\n", op, run.name, len(s), run.r.Failed[op], at[i][0], at[i][1], at[i][2])
		}
		added[op] = [3]float64{at[1][0] - at[0][0], at[1][1] - at[0][1], at[1][2] - at[0][2]}
	}
	b.WriteString("\n**Difference between the two paths** (through minus direct, percentile by percentile):\n\n")
	for _, op := range operations {
		d := added[op]
		fmt.Fprintf(&b, "- %s: p50 %+.1f ms, p95 %+.1f ms, p99 %+.1f ms\n", op, d[0], d[1], d[2])
	}
	b.WriteString(`
What to keep in mind: the Lagaam path includes verifying, classifying, the Cedar decision,
re-signing and an fsync of the audit log on a real disk. The direct calls use the admin
profile and the Lagaam calls the agent role, so AWS evaluates different policies for them.
The two runs happen one after the other, so network weather is part of the difference.
`)
	return b.String()
}

// splice replaces the section from heading to the end of the document.
func splice(doc, section string) (string, error) {
	i := strings.Index(doc, heading)
	if i < 0 {
		return "", fmt.Errorf("no %q section", heading)
	}
	return doc[:i] + section, nil
}

func read(path string) (result, error) {
	var r result
	b, err := os.ReadFile(path) //nolint:gosec // paths come from the script
	if err != nil {
		return r, err
	}
	return r, json.Unmarshal(b, &r)
}

func run() error {
	n := flag.Int("n", 1000, "timed calls per operation")
	warmup := flag.Int("warmup", 20, "untimed calls first")
	out := flag.String("out", "", "measure, and write the samples here")
	direct := flag.String("direct", "", "report: samples of the direct run")
	through := flag.String("through", "", "report: samples of the run through Lagaam")
	doc := flag.String("doc", "docs/BENCHMARKS.md", "report: document to update")
	commit := flag.String("commit", "unknown", "report: commit measured")
	flag.Parse()

	if *out != "" {
		res, err := measure(context.Background(), *n, *warmup)
		if err != nil {
			return err
		}
		b, err := json.Marshal(res)
		if err != nil {
			return err
		}
		return os.WriteFile(*out, b, 0o600)
	}

	d, err1 := read(*direct)
	t, err2 := read(*through)
	old, err3 := os.ReadFile(*doc)
	if err := errors.Join(err1, err2, err3); err != nil {
		return err
	}
	section := report(d, t, time.Now().Format("2006-01-02 15:04 MST"), *commit)
	updated, err := splice(string(old), section)
	if err != nil {
		return err
	}
	fmt.Print(section)
	return os.WriteFile(*doc, []byte(updated), 0o644) //nolint:gosec // a document in the repository
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "benchaws:", err)
		os.Exit(1)
	}
}
