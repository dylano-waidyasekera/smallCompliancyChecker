package main

import (
	"flag"
	"path/filepath"

	"k8s.io/client-go/util/homedir"
)

type CmdFlags struct {
	Check      string
	Kubeconfig string
}

func NewCmdFlags() *CmdFlags {
	cf := CmdFlags{}
	defaultKubeconfig := ""
	if home := homedir.HomeDir(); home != "" {
		defaultKubeconfig = filepath.Join(home, ".kube", "config")
	}

	flag.StringVar(&cf.Check, "check", "all", "Run a specific check: all, control-plane, worker-node, security, metrics")
	flag.StringVar(&cf.Kubeconfig, "kubeconfig", defaultKubeconfig, "(optional) absolute path to the kubeconfig file")
	flag.Parse()

	return &cf
}
