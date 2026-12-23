#!/usr/bin/env bash
# Installs the chart on a throwaway Kubernetes cluster made with kind, which runs one in Docker, with
# an image built from this checkout. It waits for the server to be ready and runs helm test. The
# cluster has its own kubeconfig, so the one your other clusters use isn't touched.
set -euo pipefail
cd "$(dirname "$0")/.."

name=smm-chart-test
kube=$(mktemp)
trap 'kind delete cluster --name "$name" --kubeconfig "$kube" >/dev/null 2>&1 || true; rm -f "$kube"' EXIT

kind create cluster --name "$name" --kubeconfig "$kube" --wait 120s
docker build --quiet -t smm:chart-test . >/dev/null
kind load docker-image smm:chart-test --name "$name"

helm install smm charts/smm --kubeconfig "$kube" -n smm --create-namespace \
	--set image.repository=smm --set image.tag=chart-test --set image.pullPolicy=Never --wait --timeout 5m
# helm install --wait doesn't always wait for the pod to be ready, so wait for the rollout too
kubectl --kubeconfig "$kube" -n smm rollout status deploy/smm --timeout 5m
helm test smm --kubeconfig "$kube" -n smm --timeout 2m --logs

# the API's token that the chart made: there, long enough and the same after an upgrade
first=$(kubectl --kubeconfig "$kube" -n smm get secret smm-token -o jsonpath='{.data.token}' | base64 -d)
[ "${#first}" -ge 32 ] || { echo "FAIL: the chart's API token is ${#first} characters" >&2; exit 1; }
helm upgrade smm charts/smm --kubeconfig "$kube" -n smm --reuse-values --wait --timeout 5m >/dev/null
again=$(kubectl --kubeconfig "$kube" -n smm get secret smm-token -o jsonpath='{.data.token}' | base64 -d)
[ "$first" = "$again" ] || { echo "FAIL: an upgrade changed the API token" >&2; exit 1; }
echo "ok: installed, healthy and the token kept across an upgrade"
