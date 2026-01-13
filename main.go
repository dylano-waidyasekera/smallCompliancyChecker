package main

import (
	"fmt"
	"os"

	"github.com/aquasecurity/table"
)

type CheckResult struct {
	Name    string
	Status  string
	Details string
}

func main() {
	flags := NewCmdFlags()
	results := []CheckResult{}

	switch flags.Check {
	case "", "all":
		results = append(results, checkControlPlane(flags.Kubeconfig))
		results = append(results, checkWorkerNode(flags.Kubeconfig))
		results = append(results, checkSecurity())
		results = append(results, checkMetrics(flags.Kubeconfig))
	case "control-plane":
		results = append(results, checkControlPlane(flags.Kubeconfig))
	case "worker-node", "worker-nodes":
		results = append(results, checkWorkerNode(flags.Kubeconfig))
	case "security":
		results = append(results, checkSecurity())
	case "metrics":
		results = append(results, checkMetrics(flags.Kubeconfig))
	default:
		fmt.Printf("Unknown check: %s\n", flags.Check)
		os.Exit(1)
	}

	renderResults(results)
	if hasError(results) {
		os.Exit(1)
	}
}

func renderResults(results []CheckResult) {
	tbl := table.New(os.Stdout)
	tbl.SetRowLines(false)
	tbl.SetHeaders("Check", "Status", "Details")
	for _, result := range results {
		tbl.AddRow(result.Name, result.Status, result.Details)
	}
	tbl.Render()
}

func hasError(results []CheckResult) bool {
	for _, result := range results {
		if result.Status == "ERROR" {
			return true
		}
	}
	return false
}
