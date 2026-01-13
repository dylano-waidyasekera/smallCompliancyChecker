package main

import (
	"context"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

func checkMetrics(kubeconfig string) CheckResult {
	// use the current context in kubeconfig
	config, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
	if err != nil {
		return CheckResult{
			Name:    "Metrics server",
			Status:  "ERROR",
			Details: err.Error(),
		}
	}

	// create the clientset
	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return CheckResult{
			Name:    "Metrics server",
			Status:  "ERROR",
			Details: err.Error(),
		}
	}

	deployments := []string{
		"rke2-metrics-server",
		"metrics-server",
	}

	for _, name := range deployments {
		deployment, err := clientset.AppsV1().Deployments("kube-system").Get(context.TODO(), name, metav1.GetOptions{})

		if err != nil {
			// Try next option
			continue
		}

		isRunning := deployment.Status.AvailableReplicas > 0 &&
			deployment.Status.ReadyReplicas > 0

		switch {
		case isRunning:
			return CheckResult{
				Name:    "Metrics server",
				Status:  "PASS",
				Details: name + " is running",
			}
		default:
			return CheckResult{
				Name:    "Metrics server",
				Status:  "FAIL",
				Details: name + " is deployed but not running",
			}
		}
	}

	return CheckResult{
		Name:    "Metrics server",
		Status:  "FAIL",
		Details: "No metrics-server deployment found.",
	}
}
