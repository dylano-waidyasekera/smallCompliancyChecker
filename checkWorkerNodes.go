package main

import (
	"context"
	"fmt"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

func checkWorkerNode(kubeconfig string) CheckResult {

	// use the current context in kubeconfig
	config, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
	if err != nil {
		return CheckResult{
			Name:    "Worker nodes",
			Status:  "ERROR",
			Details: err.Error(),
		}
	}

	// create the clientset
	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return CheckResult{
			Name:    "Worker nodes",
			Status:  "ERROR",
			Details: err.Error(),
		}
	}

	nodes, err := clientset.CoreV1().Nodes().List(context.TODO(), metav1.ListOptions{})
	if err != nil {
		return CheckResult{
			Name:    "Worker nodes",
			Status:  "ERROR",
			Details: err.Error(),
		}
	}

	workerCount := 0
	for _, node := range nodes.Items {
		labels := node.GetLabels()
		if _, isControlPlane := labels["node-role.kubernetes.io/control-plane"]; isControlPlane {
			continue
		}
		if _, isMaster := labels["node-role.kubernetes.io/master"]; isMaster {
			continue
		}
		workerCount++
	}

	if workerCount >= 3 {
		return CheckResult{
			Name:    "Worker nodes",
			Status:  "PASS",
			Details: fmt.Sprintf("%d worker node(s)", workerCount),
		}
	}
	return CheckResult{
		Name:    "Worker nodes",
		Status:  "FAIL",
		Details: fmt.Sprintf("%d worker node(s)", workerCount),
	}
}
