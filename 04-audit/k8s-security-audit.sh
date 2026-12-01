#!/usr/bin/env bash
# =============================================================================
# k8s-security-audit.sh — Read-Only Kubernetes Security Posture Audit (CKA)
# Author: Jose Manuel Garrido Mellado (CISSP, RHCE, CKA)
# License: MIT
# Usage:  bash 04-audit/k8s-security-audit.sh
# =============================================================================

set -euo pipefail

if ! command -v kubectl >/dev/null 2>&1; then
  echo "[ERROR] kubectl is not installed or not in PATH." >&2
  exit 1
fi

CONTEXT="$(kubectl config current-context 2>/dev/null || echo 'UNSET')"
echo "==============================================================================="
echo " Kubernetes Security Posture Audit (Read-Only) | Context: ${CONTEXT}"
echo " Date: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo "==============================================================================="

echo ""
echo "[1/5] Namespaces missing Pod Security Admission 'enforce' label (excluding kube-*):"
kubectl get namespaces -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.metadata.labels.pod-security\.kubernetes\.io/enforce}{"\n"}{end}' \
  | awk '$1 !~ /^kube-/ && $2 == "" { print "  - WARN: " $1 " (no PSA enforce label)" }'

echo ""
echo "[2/5] Pods running with privileged containers:"
PRIV_PODS="$(kubectl get pods -A -o go-template='{{range $p := .items}}{{range $c := $p.spec.containers}}{{if and $c.securityContext $c.securityContext.privileged}}  - FAIL: {{$p.metadata.namespace}}/{{$p.metadata.name}} (container={{$c.name}}){{"\n"}}{{end}}{{end}}{{end}}' 2>/dev/null || true)"
if [[ -z "$PRIV_PODS" ]]; then
  echo "  - PASS: No privileged containers detected."
else
  echo "$PRIV_PODS"
fi

echo ""
echo "[3/5] Non-system Pods using hostNetwork, hostPID, or hostIPC:"
kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}{"/"}{.metadata.name}{"\t"}net={.spec.hostNetwork}{" pid="}{.spec.hostPID}{" ipc="}{.spec.hostIPC}{"\n"}{end}' \
  | awk '$1 !~ /^kube-system\// && /true/ { print "  - WARN: " $0 }'

echo ""
echo "[4/5] Non-system Namespaces without any NetworkPolicy:"
for ns in $(kubectl get ns -o jsonpath='{.items[*].metadata.name}'); do
  [[ "$ns" == kube-* ]] && continue
  count="$(kubectl get networkpolicy -n "$ns" --no-headers 2>/dev/null | wc -l | tr -d ' ')"
  if [[ "$count" -eq 0 ]]; then
    echo "  - WARN: Namespace '$ns' has 0 NetworkPolicies"
  else
    echo "  - PASS: Namespace '$ns' has $count NetworkPolicy object(s)"
  fi
done

echo ""
echo "[5/5] ClusterRoleBindings referencing 'cluster-admin':"
kubectl get clusterrolebindings -o jsonpath='{range .items[?(@.roleRef.name=="cluster-admin")]}{"  - REVIEW: "}{.metadata.name}{" -> "}{.subjects[*].kind}{":"}{.subjects[*].name}{"\n"}{end}'

echo ""
echo "Audit complete."
