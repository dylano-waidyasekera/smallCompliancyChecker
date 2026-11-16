# Compliancy Checker

A Kubernetes compliancy checker for the [Haven](https://haven.commonground.nl) standard, the VNG standard for Kubernetes clusters at Dutch municipalities.

It runs the Haven checks against the cluster in your kubeconfig and reports PASS, FAIL, WARN or SKIP for each one, with a final verdict.

> This is an independent tool, not the official Haven Compliancy Checker (HCC). The Haven site lists the checks but not exactly how the official checker tests each one, so results may differ in edge cases. Use the official `haven` CLI for certification.

## Requirements

- Go 1.25 or newer (to build)
- A kubeconfig for the target cluster, with **cluster-admin** rights
- Internet access to `dl.k8s.io` for the Kubernetes version check (it shows WARN without it)

## Build

```sh
go build -o compliancychecker .
```

## Usage

```sh
# Run all mandatory checks against the current kube context (read-only)
./compliancychecker

# Include the suggested checks
./compliancychecker -suggested

# Run active tests that create temporary resources in the cluster
./compliancychecker -deep

# Run only some checks or categories
./compliancychecker -check infrastructure,rbac

# JSON output, for CI
./compliancychecker -output json
```

### Flags

| Flag | Default | Description |
|---|---|---|
| `-check` | `all` | Comma-separated check IDs or categories (see below) |
| `-kubeconfig` | `~/.kube/config` | Path to the kubeconfig file |
| `-output` | `text` | `text` or `json` |
| `-deep` | `false` | Run active tests that create temporary pods and a volume |
| `-namespace` | `default` | Namespace for the temporary resources created by `-deep` |
| `-image` | `busybox:1.36` | Container image for the `-deep` probe pods |
| `-timeout` | `2m` | Timeout for each active (`-deep`) test |
| `-suggested` | `false` | Also report Haven's suggested (non-mandatory) checks |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | No mandatory check failed |
| `1` | At least one mandatory check returned FAIL or ERROR |
| `2` | Bad flags or kubeconfig |

## Checks

Categories you can pass to `-check`: `fundamental`, `infrastructure`, `cluster`, `external`, `haven+`, `validation`, `suggested`.

| ID | Category | Haven check | How it is tested |
|---|---|---|---|
| `hcc-version` | Fundamental | HCC version is latest major or within 3 months | Always SKIP: applies to the official Haven CLI |
| `cluster-admin` | Fundamental | HCC has cluster-admin | `SelfSubjectAccessReview` for `*` on `*` |
| `multiaz` | Infrastructure | Multiple availability zones in use | At least 2 distinct `topology.kubernetes.io/zone` node labels |
| `masters` | Infrastructure | At least 3 master nodes | Nodes labelled `node-role.kubernetes.io/control-plane` or `master`. WARN if none are visible (managed clusters) |
| `workers` | Infrastructure | At least 3 worker nodes | All other nodes |
| `security-modules` | Infrastructure | SELinux, Grsecurity, AppArmor, LKRG, Talos or Flatcar | Talos/Flatcar from the node OS image. Other nodes need `-deep`, otherwise WARN |
| `private-networking` | Infrastructure | Private networking topology | Every node InternalIP/ExternalIP is private (RFC 1918, CGNAT, loopback, link-local) |
| `k8s-version` | Cluster | Latest stable or max 3 minor versions behind | Server version compared with `dl.k8s.io/release/stable.txt` |
| `rbac` | Cluster | RBAC is enabled | API group `rbac.authorization.k8s.io` is served |
| `rwx` | Cluster | ReadWriteMany volumes | Without `-deep`: a storage class with a known RWX provisioner. With `-deep`: provisions and writes to a real RWX volume |
| `cncf-conformance` | External | CNCF Kubernetes Conformance | Always SKIP: run `sonobuoy run --mode=certified-conformance` |
| `https-certs` | Haven+ | Automated HTTPS certificates | cert-manager installed (FAIL if not) with at least one Issuer or ClusterIssuer (WARN if none) |
| `log-aggregation` | Haven+ | Log aggregation is running | Running pods whose image matches a known agent (Fluentd, Fluent Bit, Promtail, Alloy, Vector, Filebeat, OpenTelemetry Collector, …) |
| `metrics-server` | Haven+ | Metrics-server is running | `metrics.k8s.io` is registered and serves node metrics |
| `sha` | Validation | SHA has been validated | Always SKIP: applies to the official Haven CLI download |
| `cis` | External (suggested) | CIS Kubernetes Security Benchmark | Always SKIP: run e.g. [kube-bench](https://github.com/aquasecurity/kube-bench) |
| `kubescape` | External (suggested) | Kubescape | Always SKIP: run `kubescape scan` |

The old check names still work: `control-plane` → `masters`, `worker-node` → `workers`, `security` → `security-modules`, `metrics` → `metrics-server`.

### Result statuses

- **PASS**: the check is met.
- **FAIL**: the check is not met.
- **WARN**: could not be decided without more information, often fixed by `-deep`.
- **SKIP**: not tested by this tool; check it manually or with the named external tool.
- **ERROR**: the check itself could not run (for example a permissions or API error).

## What `-deep` does

`-deep` creates resources in the cluster and deletes them afterwards:

- **Security modules:** one short-lived **privileged** pod per non-Talos/Flatcar node. It mounts the host's `/sys` read-only and reads the SELinux enforce state, active LSMs (AppArmor), Grsecurity and LKRG.
- **RWX storage:** a 1Gi `ReadWriteMany` PVC on the default storage class (or the first RWX-capable class), plus a pod that writes to it.

All of these are labelled `app.kubernetes.io/name=haven-compliancy-checker`. Pod Security Admission on the target namespace must allow privileged pods. Pick a suitable namespace with `-namespace`.

## Example output

```
STATUS  CATEGORY        CHECK                                                               DETAILS
PASS    Fundamental     Self test: does HCC have cluster-admin                              current credentials can perform all verbs on all resources
FAIL    Infrastructure  Running at least 3 master nodes                                     1 control plane node(s) found (minimum 3)
PASS    Infrastructure  Private networking topology                                         all 4 node(s) only have private IP addresses
PASS    Cluster         Kubernetes version is latest stable or max 3 minor versions behind  cluster runs v1.36.5, latest stable is v1.37.2 (1 minor version(s) behind, max 3)
...

Summary: 9 PASS, 1 FAIL, 1 WARN, 4 SKIP
Haven verdict: NOT COMPLIANT
```

## Project layout

| File | Contents |
|---|---|
| `main.go` | Entry point, text/JSON output, exit codes |
| `command.go` | Command-line flags |
| `checks.go` | Check registry, check selection, shared Kubernetes clients |
| `checkInfrastructure.go` | Node count, zones, private networking, security modules |
| `checkCluster.go` | Self tests, Kubernetes version, RBAC, RWX storage, external checks |
| `checkHavenPlus.go` | HTTPS certificates, log aggregation, metrics-server |
| `deep.go` | Active `-deep` tests (probe pods, RWX volume) |

### Adding a check

Write a function with the signature `func(ctx context.Context, env *Env) (Status, string)` and add it to `AllChecks()` in `checks.go`. `env.Nodes(ctx)` returns the cached node list, and `env.HasAPIGroup(name)` tests whether an API group is served.
