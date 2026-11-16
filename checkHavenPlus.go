package main

import (
	"context"
	"fmt"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

func checkHTTPSCerts(ctx context.Context, env *Env) (Status, string) {
	ok, err := env.HasAPIGroup("cert-manager.io")
	if err != nil {
		return StatusError, "discovery: " + err.Error()
	}
	if !ok {
		return StatusFail, "cert-manager (API group cert-manager.io) is not installed"
	}

	count := func(resource string, namespaced bool) (int, error) {
		gvr := schema.GroupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: resource}
		var list *unstructured.UnstructuredList
		var err error
		if namespaced {
			list, err = env.Dynamic.Resource(gvr).Namespace(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
		} else {
			list, err = env.Dynamic.Resource(gvr).List(ctx, metav1.ListOptions{})
		}
		if err != nil {
			return 0, err
		}
		return len(list.Items), nil
	}
	cluster, err := count("clusterissuers", false)
	if err != nil {
		return StatusError, "listing ClusterIssuers: " + err.Error()
	}
	ns, err := count("issuers", true)
	if err != nil {
		return StatusError, "listing Issuers: " + err.Error()
	}
	msg := fmt.Sprintf("cert-manager installed with %d ClusterIssuer(s) and %d Issuer(s)", cluster, ns)
	if cluster+ns == 0 {
		return StatusWarn, msg + "; configure an (ACME) issuer to provision certificates automatically"
	}
	return StatusPass, msg
}

// Known log aggregation agents, matched against pod container images.
var logAggregators = []string{
	"fluentd", "fluent-bit", "fluentbit", "promtail", "grafana/alloy", "grafana/agent", "vector",
	"logstash", "filebeat", "elastic-agent", "opentelemetry-collector", "otel/opentelemetry",
	"splunk", "datadog/agent", "logging-operator", "kube-logging", "syslog-ng", "loki",
	"newrelic-logging", "sumologic", "cloudwatch-agent", "fluent/", "ama-logs", "omsagent",
}

func matchLogAggregator(image string) string {
	img := strings.ToLower(image)
	for _, k := range logAggregators {
		if strings.Contains(img, k) {
			return k
		}
	}
	return ""
}

func checkLogAggregation(ctx context.Context, env *Env) (Status, string) {
	pods, err := env.Client.CoreV1().Pods(metav1.NamespaceAll).List(ctx, metav1.ListOptions{
		FieldSelector: "status.phase=Running",
	})
	if err != nil {
		return StatusError, "listing pods: " + err.Error()
	}
	found := map[string]bool{}
	for _, p := range pods.Items {
		for _, c := range append(append([]corev1.Container{}, p.Spec.Containers...), p.Spec.InitContainers...) {
			if m := matchLogAggregator(c.Image); m != "" {
				found[fmt.Sprintf("%s/%s(%s)", p.Namespace, ownerName(p), m)] = true
			}
		}
	}
	if len(found) == 0 {
		return StatusFail, "no running pods of a known log aggregation agent found"
	}
	names := make([]string, 0, len(found))
	for n := range found {
		names = append(names, n)
	}
	sort.Strings(names)
	return StatusPass, "log aggregation running: " + strings.Join(names, ", ")
}

// ownerName returns the controlling workload's name so DaemonSet pods collapse into one entry.
func ownerName(p corev1.Pod) string {
	for _, o := range p.OwnerReferences {
		if o.Controller != nil && *o.Controller {
			return o.Name
		}
	}
	return p.Name
}

func checkMetricsServer(ctx context.Context, env *Env) (Status, string) {
	ok, err := env.HasAPIGroup("metrics.k8s.io")
	if err != nil {
		return StatusError, "discovery: " + err.Error()
	}
	if !ok {
		return StatusFail, "metrics API (metrics.k8s.io) is not registered; install metrics-server"
	}
	// Querying node metrics proves the APIService is backed by a working server.
	_, err = env.Client.Discovery().RESTClient().Get().AbsPath("/apis/metrics.k8s.io/v1beta1/nodes").DoRaw(ctx)
	if err != nil {
		return StatusFail, "metrics API registered but not serving: " + err.Error()
	}
	return StatusPass, "metrics API (metrics.k8s.io) is serving node metrics"
}
