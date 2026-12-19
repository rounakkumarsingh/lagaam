package main

import (
	"math"
	"strings"
	"testing"
)

func TestPercentile(t *testing.T) {
	t.Parallel()
	s := make([]float64, 100)
	for i := range s {
		s[i] = float64(i + 1)
	}
	for p, want := range map[float64]float64{50: 50, 95: 95, 99: 99, 100: 100, 0: 1} {
		if got := percentile(s, p); got != want {
			t.Errorf("p%v = %v, want %v", p, got, want)
		}
	}
	if !math.IsNaN(percentile(nil, 50)) {
		t.Error("no samples should not read as a number")
	}
}

func TestReportReplacesOnlyItsSection(t *testing.T) {
	t.Parallel()
	run := func(ms float64) result {
		return result{Samples: map[string][]float64{operations[0]: {ms}, operations[1]: {ms}}, Failed: map[string]int{}}
	}
	got, err := splice("# Benchmarks\nkept\n\n"+heading+"\n\nold text\n", report(run(40), run(52.5), "today", "abc"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"kept", "p50 +12.5 ms", "| direct | 1 | 0 | 40.0 ms", "commit abc"} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "old text") {
		t.Error("the old section survived")
	}
}
