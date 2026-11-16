package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	authv1 "k8s.io/api/authorization/v1"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/version"
)

const (
	maxMinorSkew     = 3
	stableReleaseURL = "https://dl.k8s.io/release/stable.txt"
)

func checkSelfVersion(ctx context.Context, env *Env) (Status, string) {
	return StatusSkip, "applies to the official Haven CLI (HCC); this custom checker is not versioned against the standard"
}

func checkSHA(ctx context.Context, env *Env) (Status, string) {
	return StatusSkip, "applies to the official Haven CLI download; verify its checksum when certifying with it"
}

func checkClusterAdmin(ctx context.Context, env *Env) (Status, string) {
	review := &authv1.SelfSubjectAccessReview{Spec: authv1.SelfSubjectAccessReviewSpec{
		ResourceAttributes: &authv1.ResourceAttributes{Verb: "*", Group: "*", Resource: "*"},
	}}
	res, err := env.Client.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, review, metav1.CreateOptions{})
	if err != nil {
		return StatusError, "SelfSubjectAccessReview: " + err.Error()
	}
	if res.Status.Allowed {
		return StatusPass, "current credentials can perform all verbs on all resources"
	}
	return StatusFail, "current credentials lack cluster-admin; results of other checks may be incomplete"
}

func latestStableKubernetes(ctx context.Context) (*version.Version, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, stableReleaseURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s returned %s", stableReleaseURL, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err != nil {
		return nil, err
	}
	return version.ParseGeneric(strings.TrimSpace(string(b)))
}

func checkKubernetesVersion(ctx context.Context, env *Env) (Status, string) {
	info, err := env.Client.Discovery().ServerVersion()
	if err != nil {
		return StatusError, "server version: " + err.Error()
	}
	server, err := version.ParseGeneric(info.GitVersion)
	if err != nil {
		return StatusError, fmt.Sprintf("parsing server version %q: %v", info.GitVersion, err)
	}
	latest, err := latestStableKubernetes(ctx)
	if err != nil {
		return StatusWarn, fmt.Sprintf("cluster runs %s; could not fetch latest stable release to compare: %v", info.GitVersion, err)
	}
	behind := int(latest.Minor()) - int(server.Minor())
	if latest.Major() != server.Major() {
		behind = maxMinorSkew + 1
	}
	msg := fmt.Sprintf("cluster runs %s, latest stable is v%s (%d minor version(s) behind, max %d)",
		info.GitVersion, latest.String(), max(behind, 0), maxMinorSkew)
	if behind > maxMinorSkew {
		return StatusFail, msg
	}
	return StatusPass, msg
}

func checkRBAC(ctx context.Context, env *Env) (Status, string) {
	ok, err := env.HasAPIGroup("rbac.authorization.k8s.io")
	if err != nil {
		return StatusError, "discovery: " + err.Error()
	}
	if !ok {
		return StatusFail, "API group rbac.authorization.k8s.io is not served"
	}
	return StatusPass, "API group rbac.authorization.k8s.io is served"
}

// Provisioners known to support ReadWriteMany volumes.
var rwxProvisioners = []string{
	"nfs", "cephfs", "azure-file", "file.csi.azure.com", "efs.csi.aws.com", "filestore.csi.storage.gke.io",
	"driver.longhorn.io", "smb.csi.k8s.io", "glusterfs", "portworx", "pxd.portworx.com", "csi.trident.netapp.io",
	"juicefs", "seaweedfs", "csi.vsphere.vmware.com",
}

func isRWXProvisioner(p string) bool {
	p = strings.ToLower(p)
	for _, k := range rwxProvisioners {
		if strings.Contains(p, k) {
			return true
		}
	}
	return false
}

func isDefaultClass(sc storagev1.StorageClass) bool {
	a := sc.GetAnnotations()
	return a["storageclass.kubernetes.io/is-default-class"] == "true" ||
		a["storageclass.beta.kubernetes.io/is-default-class"] == "true"
}

func checkRWX(ctx context.Context, env *Env) (Status, string) {
	list, err := env.Client.StorageV1().StorageClasses().List(ctx, metav1.ListOptions{})
	if err != nil {
		return StatusError, "listing storage classes: " + err.Error()
	}
	var candidates []string
	var defaultClass string
	for _, sc := range list.Items {
		if isRWXProvisioner(sc.Provisioner) {
			candidates = append(candidates, fmt.Sprintf("%s(%s)", sc.Name, sc.Provisioner))
		}
		if isDefaultClass(sc) {
			defaultClass = sc.Name
		}
	}

	if env.Flags.Deep {
		// Prefer the default class; otherwise test the first RWX-capable one.
		var target *string
		label := "default storage class"
		if defaultClass == "" {
			for _, sc := range list.Items {
				if isRWXProvisioner(sc.Provisioner) {
					name := sc.Name
					target, label = &name, "storage class "+name
					break
				}
			}
			if target == nil {
				return StatusFail, "no default storage class and no known RWX-capable storage class to test"
			}
		} else {
			label += " " + defaultClass
		}
		if err := testRWXVolume(ctx, env, target); err != nil {
			return StatusFail, fmt.Sprintf("RWX volume test on %s failed: %v", label, err)
		}
		return StatusPass, fmt.Sprintf("created, mounted and wrote to a ReadWriteMany volume on %s", label)
	}

	if len(candidates) > 0 {
		return StatusPass, "RWX-capable storage class(es) found: " + strings.Join(candidates, ", ") + " (run with --deep to verify by provisioning a volume)"
	}
	if len(list.Items) == 0 {
		return StatusFail, "no storage classes found"
	}
	return StatusWarn, fmt.Sprintf("%d storage class(es) found but none with a known RWX provisioner; run with --deep to test", len(list.Items))
}

func checkCNCF(ctx context.Context, env *Env) (Status, string) {
	return StatusSkip, "run externally: sonobuoy run --mode=certified-conformance, or use a CNCF-certified distribution"
}

func checkCIS(ctx context.Context, env *Env) (Status, string) {
	return StatusSkip, "run externally, e.g. kube-bench (https://github.com/aquasecurity/kube-bench)"
}

func checkKubescape(ctx context.Context, env *Env) (Status, string) {
	return StatusSkip, "run externally: kubescape scan"
}
