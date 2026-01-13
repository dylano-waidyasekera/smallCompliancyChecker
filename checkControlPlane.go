package main

import (
	"context"
	"fmt"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

func checkControlPlane(kubeconfig string) CheckResult {

	// use the current context in kubeconfig
	config, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
	if err != nil {
		return CheckResult{
			Name:    "Control plane",
			Status:  "ERROR",
			Details: err.Error(),
		}
	}

	// create the clientset
	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return CheckResult{
			Name:    "Control plane",
			Status:  "ERROR",
			Details: err.Error(),
		}
	}

	nodes, err := clientset.CoreV1().Nodes().List(context.TODO(), metav1.ListOptions{})
	if err != nil {
		return CheckResult{
			Name:    "Control plane",
			Status:  "ERROR",
			Details: err.Error(),
		}
	}

	controlPlaneCount := 0
	for _, node := range nodes.Items {
		labels := node.GetLabels()
		if _, isControlPlane := labels["node-role.kubernetes.io/control-plane"]; isControlPlane {
			controlPlaneCount++
			continue
		}
		if _, isMaster := labels["node-role.kubernetes.io/master"]; isMaster {
			controlPlaneCount++
		}
	}

	if controlPlaneCount >= 3 {
		return CheckResult{
			Name:    "Control plane",
			Status:  "PASS",
			Details: fmt.Sprintf("%d control plane node(s)", controlPlaneCount),
		}
	}
	return CheckResult{
		Name:    "Control plane",
		Status:  "FAIL",
		Details: fmt.Sprintf("%d control plane node(s)", controlPlaneCount),
	}
}
