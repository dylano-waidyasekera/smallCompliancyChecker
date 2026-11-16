package main

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
)

const probeLabel = "haven-compliancy-checker"

// Reads kernel security state from the host. Run privileged so an enforcing
// SELinux policy does not block the reads and produce a false negative.
const securityProbeScript = `
echo "selinux=$(cat /host/sys/fs/selinux/enforce 2>/dev/null)"
echo "lsm=$(cat /host/sys/kernel/security/lsm 2>/dev/null)"
echo "apparmor=$(cat /host/sys/module/apparmor/parameters/enabled 2>/dev/null)"
[ -d /proc/sys/kernel/grsecurity ] && echo "grsecurity=1"
{ [ -d /host/sys/module/lkrg ] || grep -q '^lkrg ' /proc/modules 2>/dev/null; } && echo "lkrg=1"
true
`

func boolPtr(b bool) *bool { return &b }

func probeNodeSecurity(ctx context.Context, env *Env, nodeName string) ([]string, error) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			GenerateName: "haven-secprobe-",
			Namespace:    env.Flags.Namespace,
			Labels:       map[string]string{"app.kubernetes.io/name": probeLabel},
		},
		Spec: corev1.PodSpec{
			NodeName:      nodeName,
			RestartPolicy: corev1.RestartPolicyNever,
			HostPID:       false,
			Tolerations:   []corev1.Toleration{{Operator: corev1.TolerationOpExists}},
			Containers: []corev1.Container{{
				Name:            "probe",
				Image:           env.Flags.Image,
				Command:         []string{"sh", "-c", securityProbeScript},
				SecurityContext: &corev1.SecurityContext{Privileged: boolPtr(true)},
				VolumeMounts:    []corev1.VolumeMount{{Name: "sys", MountPath: "/host/sys", ReadOnly: true}},
				Resources: corev1.ResourceRequirements{Limits: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("50m"),
					corev1.ResourceMemory: resource.MustParse("32Mi"),
				}},
			}},
			Volumes: []corev1.Volume{{Name: "sys", VolumeSource: corev1.VolumeSource{
				HostPath: &corev1.HostPathVolumeSource{Path: "/sys"},
			}}},
		},
	}

	out, err := runPodToCompletion(ctx, env, pod)
	if err != nil {
		return nil, err
	}

	vals := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			vals[k] = strings.TrimSpace(v)
		}
	}
	var mods []string
	if vals["selinux"] == "1" {
		mods = append(mods, "selinux")
	}
	if strings.EqualFold(vals["apparmor"], "Y") && strings.Contains(vals["lsm"], "apparmor") {
		mods = append(mods, "apparmor")
	}
	if vals["grsecurity"] == "1" {
		mods = append(mods, "grsecurity")
	}
	if vals["lkrg"] == "1" {
		mods = append(mods, "lkrg")
	}
	return mods, nil
}

// runPodToCompletion creates the pod, waits until it terminates, returns its logs
// and always deletes it afterwards.
func runPodToCompletion(ctx context.Context, env *Env, pod *corev1.Pod) (string, error) {
	pods := env.Client.CoreV1().Pods(pod.Namespace)
	created, err := pods.Create(ctx, pod, metav1.CreateOptions{})
	if err != nil {
		return "", fmt.Errorf("creating pod: %w", err)
	}
	defer func() {
		_ = pods.Delete(context.Background(), created.Name, metav1.DeleteOptions{})
	}()

	waitCtx, cancel := context.WithTimeout(ctx, env.Flags.Timeout)
	defer cancel()
	var phase corev1.PodPhase
	err = wait.PollUntilContextCancel(waitCtx, 2*time.Second, true, func(ctx context.Context) (bool, error) {
		p, err := pods.Get(ctx, created.Name, metav1.GetOptions{})
		if err != nil {
			return false, err
		}
		phase = p.Status.Phase
		return phase == corev1.PodSucceeded || phase == corev1.PodFailed, nil
	})
	if err != nil {
		return "", fmt.Errorf("waiting for pod %s (phase %q): %w", created.Name, phase, err)
	}

	stream, err := pods.GetLogs(created.Name, &corev1.PodLogOptions{}).Stream(ctx)
	if err != nil {
		return "", fmt.Errorf("reading logs: %w", err)
	}
	defer stream.Close()
	b, err := io.ReadAll(stream)
	if err != nil {
		return "", fmt.Errorf("reading logs: %w", err)
	}
	if phase == corev1.PodFailed {
		return string(b), fmt.Errorf("pod %s failed: %s", created.Name, strings.TrimSpace(string(b)))
	}
	return string(b), nil
}

// testRWXVolume creates a ReadWriteMany PVC on the default (or given) storage class,
// mounts it in a pod (needed for WaitForFirstConsumer classes), writes to it and cleans up.
func testRWXVolume(ctx context.Context, env *Env, storageClass *string) error {
	pvcs := env.Client.CoreV1().PersistentVolumeClaims(env.Flags.Namespace)
	pvc := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			GenerateName: "haven-rwx-",
			Labels:       map[string]string{"app.kubernetes.io/name": probeLabel},
		},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes:      []corev1.PersistentVolumeAccessMode{corev1.ReadWriteMany},
			StorageClassName: storageClass,
			Resources: corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{
				corev1.ResourceStorage: resource.MustParse("1Gi"),
			}},
		},
	}
	created, err := pvcs.Create(ctx, pvc, metav1.CreateOptions{})
	if err != nil {
		return fmt.Errorf("creating RWX PVC: %w", err)
	}
	defer func() {
		_ = pvcs.Delete(context.Background(), created.Name, metav1.DeleteOptions{})
	}()

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			GenerateName: "haven-rwx-",
			Namespace:    env.Flags.Namespace,
			Labels:       map[string]string{"app.kubernetes.io/name": probeLabel},
		},
		Spec: corev1.PodSpec{
			RestartPolicy: corev1.RestartPolicyNever,
			Containers: []corev1.Container{{
				Name:         "writer",
				Image:        env.Flags.Image,
				Command:      []string{"sh", "-c", "echo haven > /data/test && cat /data/test"},
				VolumeMounts: []corev1.VolumeMount{{Name: "data", MountPath: "/data"}},
			}},
			Volumes: []corev1.Volume{{Name: "data", VolumeSource: corev1.VolumeSource{
				PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: created.Name},
			}}},
		},
	}
	out, err := runPodToCompletion(ctx, env, pod)
	if err != nil {
		return err
	}
	if strings.TrimSpace(out) != "haven" {
		return fmt.Errorf("unexpected output from RWX volume: %q", out)
	}
	return nil
}
