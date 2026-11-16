package main

import (
	"flag"
	"path/filepath"
	"time"

	"k8s.io/client-go/util/homedir"
)

type CmdFlags struct {
	Check      string
	Kubeconfig string
	Output     string
	Deep       bool
	Namespace  string
	Image      string
	Timeout    time.Duration
	Suggested  bool
}

func NewCmdFlags() *CmdFlags {
	cf := CmdFlags{}
	defaultKubeconfig := ""
	if home := homedir.HomeDir(); home != "" {
		defaultKubeconfig = filepath.Join(home, ".kube", "config")
	}

	flag.StringVar(&cf.Check, "check", "all",
		"Comma-separated checks or categories to run: all, fundamental, infrastructure, cluster, external, haven+, validation, suggested, "+
			"or a check id (e.g. masters, workers, multiaz, security-modules, private-networking, k8s-version, rbac, rwx, https-certs, log-aggregation, metrics-server). "+
			"Legacy names control-plane, worker-node, security and metrics are still accepted.")
	flag.StringVar(&cf.Kubeconfig, "kubeconfig", defaultKubeconfig, "(optional) absolute path to the kubeconfig file")
	flag.StringVar(&cf.Output, "output", "text", "Output format: text or json")
	flag.BoolVar(&cf.Deep, "deep", false, "Run active checks that create temporary resources in the cluster (node security-module probe pods, RWX volume test)")
	flag.StringVar(&cf.Namespace, "namespace", "default", "Namespace for temporary resources created by --deep")
	flag.StringVar(&cf.Image, "image", "busybox:1.36", "Container image used by --deep probe pods")
	flag.DurationVar(&cf.Timeout, "timeout", 2*time.Minute, "Timeout per active (--deep) check")
	flag.BoolVar(&cf.Suggested, "suggested", false, "Also report Haven's suggested (non-mandatory) checks")
	flag.Parse()

	return &cf
}
