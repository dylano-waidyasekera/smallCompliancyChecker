package main

import (
	"context"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

type Status string

const (
	StatusPass  Status = "PASS"
	StatusFail  Status = "FAIL"
	StatusWarn  Status = "WARN"  // could not be determined conclusively
	StatusSkip  Status = "SKIP"  // not checked by this tool (manual / external)
	StatusError Status = "ERROR" // check itself failed to run
)

const (
	CatFundamental    = "Fundamental"
	CatInfrastructure = "Infrastructure"
	CatCluster        = "Cluster"
	CatExternal       = "External"
	CatHavenPlus      = "Haven+"
	CatValidation     = "Validation"
)

type Result struct {
	ID        string `json:"id"`
	Category  string `json:"category"`
	Name      string `json:"name"`
	Mandatory bool   `json:"mandatory"`
	Status    Status `json:"status"`
	Message   string `json:"message"`
}

type Check struct {
	ID        string
	Category  string
	Name      string
	Mandatory bool
	Aliases   []string
	Run       func(ctx context.Context, env *Env) (Status, string)
}

// Env holds shared clients and lazily cached cluster data so checks don't refetch.
type Env struct {
	Flags     *CmdFlags
	Client    kubernetes.Interface
	Dynamic   dynamic.Interface
	nodes     []corev1.Node
	nodesErr  error
	nodesDone bool
}

func NewEnv(flags *CmdFlags) (*Env, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if flags.Kubeconfig != "" {
		rules.ExplicitPath = flags.Kubeconfig
	}
	config, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{}).ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("loading kubeconfig: %w", err)
	}
	client, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("creating clientset: %w", err)
	}
	dyn, err := dynamic.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("creating dynamic client: %w", err)
	}
	return &Env{Flags: flags, Client: client, Dynamic: dyn}, nil
}

func (e *Env) Nodes(ctx context.Context) ([]corev1.Node, error) {
	if !e.nodesDone {
		list, err := e.Client.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
		e.nodesDone = true
		e.nodesErr = err
		if err == nil {
			e.nodes = list.Items
		}
	}
	return e.nodes, e.nodesErr
}

func (e *Env) HasAPIGroup(group string) (bool, error) {
	groups, err := e.Client.Discovery().ServerGroups()
	if err != nil {
		return false, err
	}
	for _, g := range groups.Groups {
		if g.Name == group {
			return true, nil
		}
	}
	return false, nil
}

func isControlPlane(n corev1.Node) bool {
	l := n.GetLabels()
	_, cp := l["node-role.kubernetes.io/control-plane"]
	_, master := l["node-role.kubernetes.io/master"]
	return cp || master
}

// AllChecks returns the Haven checks in the order they appear in the standard.
func AllChecks() []Check {
	return []Check{
		{ID: "hcc-version", Category: CatFundamental, Mandatory: true,
			Name: "Self test: HCC version is latest major or within 3 months upgrade window",
			Run:  checkSelfVersion},
		{ID: "cluster-admin", Category: CatFundamental, Mandatory: true,
			Name: "Self test: does HCC have cluster-admin",
			Run:  checkClusterAdmin},
		{ID: "multiaz", Category: CatInfrastructure, Mandatory: true,
			Name: "Multiple availability zones in use",
			Run:  checkMultiAZ},
		{ID: "masters", Category: CatInfrastructure, Mandatory: true, Aliases: []string{"control-plane"},
			Name: "Running at least 3 master nodes",
			Run:  checkMasters},
		{ID: "workers", Category: CatInfrastructure, Mandatory: true, Aliases: []string{"worker-node", "worker-nodes"},
			Name: "Running at least 3 worker nodes",
			Run:  checkWorkers},
		{ID: "security-modules", Category: CatInfrastructure, Mandatory: true, Aliases: []string{"security", "selinux"},
			Name: "Nodes have SELinux, Grsecurity, AppArmor, LKRG, Talos or Flatcar enabled",
			Run:  checkSecurityModules},
		{ID: "private-networking", Category: CatInfrastructure, Mandatory: true,
			Name: "Private networking topology",
			Run:  checkPrivateNetworking},
		{ID: "k8s-version", Category: CatCluster, Mandatory: true,
			Name: "Kubernetes version is latest stable or max 3 minor versions behind",
			Run:  checkKubernetesVersion},
		{ID: "rbac", Category: CatCluster, Mandatory: true,
			Name: "Role Based Access Control is enabled",
			Run:  checkRBAC},
		{ID: "rwx", Category: CatCluster, Mandatory: true,
			Name: "ReadWriteMany persistent volumes support",
			Run:  checkRWX},
		{ID: "cncf-conformance", Category: CatExternal, Mandatory: true,
			Name: "CNCF Kubernetes Conformance",
			Run:  checkCNCF},
		{ID: "https-certs", Category: CatHavenPlus, Mandatory: true,
			Name: "Automated HTTPS certificate provisioning",
			Run:  checkHTTPSCerts},
		{ID: "log-aggregation", Category: CatHavenPlus, Mandatory: true,
			Name: "Log aggregation is running",
			Run:  checkLogAggregation},
		{ID: "metrics-server", Category: CatHavenPlus, Mandatory: true, Aliases: []string{"metrics"},
			Name: "Metrics-server is running",
			Run:  checkMetricsServer},
		{ID: "sha", Category: CatValidation, Mandatory: true,
			Name: "SHA has been validated",
			Run:  checkSHA},
		{ID: "cis", Category: CatExternal, Mandatory: false,
			Name: "CIS Kubernetes Security Benchmark",
			Run:  checkCIS},
		{ID: "kubescape", Category: CatExternal, Mandatory: false,
			Name: "Kubescape",
			Run:  checkKubescape},
	}
}

// SelectChecks filters checks by a comma-separated list of ids, aliases or categories.
func SelectChecks(all []Check, selector string, includeSuggested bool) ([]Check, error) {
	selector = strings.ToLower(strings.TrimSpace(selector))
	if selector == "" || selector == "all" {
		var out []Check
		for _, c := range all {
			if c.Mandatory || includeSuggested {
				out = append(out, c)
			}
		}
		return out, nil
	}

	want := map[string]bool{}
	for _, s := range strings.Split(selector, ",") {
		if s = strings.TrimSpace(s); s != "" {
			want[s] = true
		}
	}
	matched := map[string]bool{}
	var out []Check
	for _, c := range all {
		keys := append([]string{c.ID, strings.ToLower(c.Category)}, c.Aliases...)
		if !c.Mandatory {
			keys = append(keys, "suggested")
		}
		hit := false
		for _, k := range keys {
			if want[k] {
				matched[k] = true
				hit = true
			}
		}
		if hit {
			out = append(out, c)
		}
	}
	for k := range want {
		if !matched[k] {
			return nil, fmt.Errorf("unknown check or category: %s", k)
		}
	}
	return out, nil
}

func RunChecks(ctx context.Context, env *Env, checks []Check) []Result {
	results := make([]Result, 0, len(checks))
	for _, c := range checks {
		status, msg := func() (s Status, m string) {
			defer func() {
				if r := recover(); r != nil {
					s, m = StatusError, fmt.Sprintf("check panicked: %v", r)
				}
			}()
			return c.Run(ctx, env)
		}()
		results = append(results, Result{
			ID: c.ID, Category: c.Category, Name: c.Name, Mandatory: c.Mandatory,
			Status: status, Message: msg,
		})
	}
	return results
}
