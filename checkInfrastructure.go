package main

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"

	corev1 "k8s.io/api/core/v1"
)

const minMasters, minWorkers = 3, 3

func checkMasters(ctx context.Context, env *Env) (Status, string) {
	nodes, err := env.Nodes(ctx)
	if err != nil {
		return StatusError, "listing nodes: " + err.Error()
	}
	n := 0
	for _, node := range nodes {
		if isControlPlane(node) {
			n++
		}
	}
	if n == 0 {
		// Managed clusters (EKS/AKS/GKE) hide the control plane; it is HA by design there.
		return StatusWarn, "no control plane nodes visible; if this is a managed cluster verify the provider runs an HA control plane"
	}
	msg := fmt.Sprintf("%d control plane node(s) found (minimum %d)", n, minMasters)
	if n < minMasters {
		return StatusFail, msg
	}
	return StatusPass, msg
}

func checkWorkers(ctx context.Context, env *Env) (Status, string) {
	nodes, err := env.Nodes(ctx)
	if err != nil {
		return StatusError, "listing nodes: " + err.Error()
	}
	n := 0
	for _, node := range nodes {
		if !isControlPlane(node) {
			n++
		}
	}
	msg := fmt.Sprintf("%d worker node(s) found (minimum %d)", n, minWorkers)
	if n < minWorkers {
		return StatusFail, msg
	}
	return StatusPass, msg
}

func nodeZone(n corev1.Node) string {
	l := n.GetLabels()
	if z := l["topology.kubernetes.io/zone"]; z != "" {
		return z
	}
	return l["failure-domain.beta.kubernetes.io/zone"]
}

func checkMultiAZ(ctx context.Context, env *Env) (Status, string) {
	nodes, err := env.Nodes(ctx)
	if err != nil {
		return StatusError, "listing nodes: " + err.Error()
	}
	zones := map[string]int{}
	unlabeled := 0
	for _, n := range nodes {
		if z := nodeZone(n); z != "" {
			zones[z]++
		} else {
			unlabeled++
		}
	}
	names := make([]string, 0, len(zones))
	for z, c := range zones {
		names = append(names, fmt.Sprintf("%s(%d)", z, c))
	}
	sort.Strings(names)
	if len(zones) >= 2 {
		return StatusPass, fmt.Sprintf("%d zones in use: %s", len(zones), strings.Join(names, ", "))
	}
	msg := fmt.Sprintf("%d zone(s) found via topology.kubernetes.io/zone label", len(zones))
	if len(names) > 0 {
		msg += ": " + strings.Join(names, ", ")
	}
	if unlabeled > 0 {
		msg += fmt.Sprintf("; %d node(s) have no zone label (label them with topology.kubernetes.io/zone)", unlabeled)
	}
	return StatusFail, msg
}

var cgnat = mustCIDR("100.64.0.0/10")

func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

func isPrivateIP(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || cgnat.Contains(ip)
}

func checkPrivateNetworking(ctx context.Context, env *Env) (Status, string) {
	nodes, err := env.Nodes(ctx)
	if err != nil {
		return StatusError, "listing nodes: " + err.Error()
	}
	var public []string
	for _, n := range nodes {
		for _, a := range n.Status.Addresses {
			if a.Type != corev1.NodeInternalIP && a.Type != corev1.NodeExternalIP {
				continue
			}
			ip := net.ParseIP(a.Address)
			if ip != nil && !isPrivateIP(ip) {
				public = append(public, fmt.Sprintf("%s=%s(%s)", n.Name, a.Address, a.Type))
			}
		}
	}
	if len(public) > 0 {
		return StatusFail, "nodes with public IP addresses: " + strings.Join(public, ", ")
	}
	return StatusPass, fmt.Sprintf("all %d node(s) only have private IP addresses", len(nodes))
}

// Immutable, hardened OSes Haven accepts as-is.
var hardenedOS = []string{"talos", "flatcar"}

func hardenedOSName(n corev1.Node) string {
	img := strings.ToLower(n.Status.NodeInfo.OSImage)
	for _, os := range hardenedOS {
		if strings.Contains(img, os) {
			return os
		}
	}
	return ""
}

func checkSecurityModules(ctx context.Context, env *Env) (Status, string) {
	nodes, err := env.Nodes(ctx)
	if err != nil {
		return StatusError, "listing nodes: " + err.Error()
	}
	if len(nodes) == 0 {
		return StatusFail, "no nodes found"
	}

	var toProbe []corev1.Node
	found := map[string]string{}
	for _, n := range nodes {
		if os := hardenedOSName(n); os != "" {
			found[n.Name] = os
		} else {
			toProbe = append(toProbe, n)
		}
	}

	if len(toProbe) > 0 && !env.Flags.Deep {
		names := make([]string, 0, len(toProbe))
		for _, n := range toProbe {
			names = append(names, n.Name)
		}
		return StatusWarn, fmt.Sprintf("%d node(s) not running Talos/Flatcar, cannot verify kernel security modules without --deep: %s",
			len(toProbe), strings.Join(names, ", "))
	}

	var (
		mu       sync.Mutex
		failures []string
		wg       sync.WaitGroup
	)
	for _, n := range toProbe {
		wg.Add(1)
		go func(node corev1.Node) {
			defer wg.Done()
			mods, err := probeNodeSecurity(ctx, env, node.Name)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err != nil:
				failures = append(failures, fmt.Sprintf("%s: probe failed: %v", node.Name, err))
			case len(mods) == 0:
				failures = append(failures, node.Name+": none of SELinux(enforcing)/AppArmor/Grsecurity/LKRG active")
			default:
				found[node.Name] = strings.Join(mods, "+")
			}
		}(n)
	}
	wg.Wait()

	summary := make([]string, 0, len(found))
	for n, m := range found {
		summary = append(summary, n+"="+m)
	}
	sort.Strings(summary)
	sort.Strings(failures)
	if len(failures) > 0 {
		return StatusFail, strings.Join(failures, "; ")
	}
	return StatusPass, strings.Join(summary, ", ")
}
