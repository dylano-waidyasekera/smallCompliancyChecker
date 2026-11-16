package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"text/tabwriter"
)

func main() {
	flags := NewCmdFlags()

	checks, err := SelectChecks(AllChecks(), flags.Check, flags.Suggested)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	env, err := NewEnv(flags)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	results := RunChecks(ctx, env, checks)

	switch flags.Output {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(results)
	case "text", "":
		printText(results)
	default:
		fmt.Fprintf(os.Stderr, "unknown output format: %s\n", flags.Output)
		os.Exit(2)
	}

	for _, r := range results {
		if r.Mandatory && (r.Status == StatusFail || r.Status == StatusError) {
			os.Exit(1)
		}
	}
}

func printText(results []Result) {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "STATUS\tCATEGORY\tCHECK\tDETAILS")
	counts := map[Status]int{}
	for _, r := range results {
		name := r.Name
		if !r.Mandatory {
			name += " (suggested)"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", r.Status, r.Category, name, r.Message)
		counts[r.Status]++
	}
	_ = w.Flush()

	var parts []string
	for _, s := range []Status{StatusPass, StatusFail, StatusWarn, StatusSkip, StatusError} {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
		}
	}
	verdict := "COMPLIANT"
	if counts[StatusFail]+counts[StatusError] > 0 {
		verdict = "NOT COMPLIANT"
	} else if counts[StatusWarn] > 0 {
		verdict = "INCONCLUSIVE (review WARN results)"
	} else if counts[StatusSkip] > 0 {
		verdict = "COMPLIANT for automated checks (complete the SKIP items manually)"
	}
	fmt.Printf("\nSummary: %s\nHaven verdict: %s\n", strings.Join(parts, ", "), verdict)
}
