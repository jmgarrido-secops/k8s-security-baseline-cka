# Kubernetes Security Baseline — NetworkPolicies, RBAC & Pod Security (CKA)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Kubernetes](https://img.shields.io/badge/Kubernetes-1.28%2B-326CE5?logo=kubernetes&logoColor=white)](#quick-start)
[![CIS K8s Benchmark](https://img.shields.io/badge/Aligned-CIS_Kubernetes_Benchmark-0F172A)](#cis-kubernetes-benchmark-mapping)

A production-ready, Kustomize-deployable **Kubernetes security baseline** demonstrating defense-in-depth across **Pod Security Admission (`restricted`)**, **Zero-Trust NetworkPolicies**, **Least-Privilege RBAC**, **Resource Governance**, and a read-only **`kubectl` security audit script**.

Built to reflect practical **CKA** (`LF-hzynh5nfkb`) and **CISSP** operational security controls without legacy deprecated APIs (such as PodSecurityPolicy).

---

## Layered Zero-Trust Architecture

```mermaid
flowchart TB
    subgraph NS["Namespace: secops-prod (PSA: restricted · ResourceQuota · LimitRange)"]
        direction LR
        ING["Ingress Controller<br/>namespace: ingress-nginx"] -->|TCP 8080| FE["Frontend Pods<br/>non-root · readOnlyRootFS<br/>drop ALL · RuntimeDefault"]
        FE -->|TCP 8443| BE["Backend API Pods<br/>dedicated ServiceAccount"]
        BE -->|TCP 5432| DB["Database Pods<br/>isolated tier"]
        FE -.->|UDP/TCP 53| DNS["CoreDNS<br/>kube-system"]
        BE -.->|UDP/TCP 53| DNS
        MON["Prometheus<br/>namespace: monitoring"] -.->|TCP 9090| BE
    end
    DENY["00-default-deny-all NetworkPolicy<br/>Blocks all unspecified Ingress & Egress"] -.-> NS
    RBAC["Least-Privilege RBAC<br/>No wildcards · No Secrets read for CI/Auditors"] -.-> NS
```

---

## Repository Structure

```text
k8s-security-baseline-cka/
├── README.md
├── LICENSE
├── .gitignore
├── kustomization.yaml                             # Deploy entire baseline with kubectl apply -k .
├── 01-pod-security-admission/
│   ├── namespace-restricted.yaml                  # PSA restricted labels + ResourceQuota + LimitRange
│   └── hardened-deployment.yaml                   # PSS-restricted compliant Deployment + Service
├── 02-network-policies/
│   ├── 00-default-deny-all.yaml                   # Default deny all Ingress & Egress
│   ├── 01-allow-dns-egress.yaml                   # Scoped DNS egress to kube-system CoreDNS only
│   └── 02-allow-tier-traffic.yaml                 # Explicit tier-to-tier & Prometheus scrape rules
├── 03-rbac-least-privilege/
│   ├── serviceaccounts.yaml                       # Dedicated ServiceAccounts (automount disabled)
│   └── roles-and-bindings.yaml                    # Scoped CI Deployer Role & Read-Only SecOps Auditor
└── 04-audit/
    └── k8s-security-audit.sh                      # Read-only kubectl cluster security posture check
```

---

## Quick Start

### 1. Preview Rendered Manifests (Dry Run)

```bash
kubectl kustomize .
```

### 2. Apply Baseline to a Test / Staging Cluster

> **Note:** NetworkPolicy enforcement requires a supporting CNI plugin such as **Calico**, **Cilium**, or **Antrea**.

```bash
kubectl apply -k .
```

### 3. Verify Least-Privilege RBAC & Pod Security Enforcement

```bash
# Confirm CI deployer can update Deployments in secops-prod...
kubectl auth can-i update deployments -n secops-prod \
  --as=system:serviceaccount:secops-prod:ci-deployer
# -> yes

# ...but CANNOT read Secrets or act cluster-wide:
kubectl auth can-i get secrets -n secops-prod \
  --as=system:serviceaccount:secops-prod:ci-deployer
# -> no

# Confirm privileged pod creation is rejected by Pod Security Admission:
kubectl run privileged-test -n secops-prod --image=alpine \
  --overrides='{"spec":{"containers":[{"name":"test","image":"alpine","securityContext":{"privileged":true}}]}}'
# -> Error from server (Forbidden): violates PodSecurity "restricted:latest"
```

### 4. Run the Read-Only Cluster Security Audit

```bash
bash 04-audit/k8s-security-audit.sh
```

---

## CIS Kubernetes Benchmark Mapping

| Control Area | Manifest / Script | CIS K8s Benchmark Ref |
| :--- | :--- | :--- |
| Least-Privilege RBAC & No `cluster-admin` abuse | `03-rbac-least-privilege/roles-and-bindings.yaml` | 5.1.1, 5.1.2, 5.1.3 |
| Disable Default ServiceAccount Token Automount | `03-rbac-least-privilege/serviceaccounts.yaml` | 5.1.5, 5.1.6 |
| Pod Security Admission (`restricted`) | `01-pod-security-admission/namespace-restricted.yaml` | 5.2.x (No root, no privileged, drop `ALL`, seccomp) |
| Default-Deny & Segmented NetworkPolicies | `02-network-policies/*.yaml` | 5.3.2 |
| Namespace ResourceQuotas & LimitRanges | `01-pod-security-admission/namespace-restricted.yaml` | 5.7.x (DoS / resource exhaustion mitigation) |
| Continuous Posture Auditing | `04-audit/k8s-security-audit.sh` | Cross-domain verification |

---

## Author

**Jose Manuel Garrido Mellado** — Senior SecOps & Infrastructure Security Engineer (`CISSP` · `RHCE` · `CKA`)  
Portfolio & Public CV: [jmgarrido-secops.pages.dev](https://jmgarrido-secops.pages.dev) · [LinkedIn](https://www.linkedin.com/in/josemanuelgarrido)
