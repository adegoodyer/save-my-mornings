#!/usr/bin/env bash
# Runs a cluster's collector on a throwaway Kubernetes cluster made with kind, which runs one in
# Docker. Nothing is added to the cluster, so there's no Trivy Operator and every image has to be scanned.
# The collector, its scanner and an smm server for it to report to share one pod, because a
# collector only reports over HTTPS or to its own machine. The cluster has its own kubeconfig, so
# the one your other clusters use isn't touched.
set -euo pipefail
cd "$(dirname "$0")/.."

name=smm-collector-test
kube=$(mktemp)
trap 'kind delete cluster --name "$name" --kubeconfig "$kube" >/dev/null 2>&1 || true; rm -f "$kube"' EXIT
k() { kubectl --kubeconfig "$kube" "$@"; }

docker build --quiet -t smm-collector:test -f Dockerfile.collector . >/dev/null &
built=$!
kind create cluster --name "$name" --kubeconfig "$kube" --wait 120s
wait "$built"
kind load docker-image smm-collector:test --name "$name"

k apply -f scripts/test-cluster-collector.yaml
k -n smm wait pod/smm --for=condition=ContainersReady --timeout=120s

# the collector waits for its key, which joining writes
code=$(k -n smm exec smm -c server -- sh -c 'SMM_SERVER_TOKEN=$(cat /shared/token) smm server invite lab --server http://127.0.0.1:8080' | grep -oE 'smm(-[0-9A-Z]{4}){4}' | head -1)
k -n smm exec smm -c server -- smm collector join --file /shared/collector.json http://127.0.0.1:8080 "$code"

# the second report has the images that were scanned. Those that only exist on the node, such as smm's, can't be
for _ in $(seq 60); do
	said=$(k -n smm logs smm -c collector)
	grep -qE 'packages of [1-9][0-9]* images' <<<"$said" && break
	sleep 5
done
echo "$said"
grep -qE 'packages of [1-9][0-9]* images' <<<"$said" || { k -n smm logs smm -c scanner; k -n smm get pods; echo "FAIL: no image's packages were reported" >&2; exit 1; }
grep -q 'packages of 0 images' <<<"$said" || { echo "FAIL: it didn't report what it knew before the scans" >&2; exit 1; }
k -n smm logs smm -c server | grep '"a collector reported"' | tail -1 | grep -qE '"images":[1-9]' || { echo "FAIL: the server didn't get them" >&2; exit 1; }

# it has no more access than it says
for no in 'get secrets' 'list configmaps' 'create pods' 'create pods/exec'; do
	# shellcheck disable=SC2086
	if [ "$(k auth can-i $no --all-namespaces --as system:serviceaccount:smm:smm-collector 2>/dev/null)" != no ]; then echo "FAIL: it may $no" >&2; exit 1; fi
done
restarts=$(k -n smm get pod smm -o jsonpath='{.status.containerStatuses[*].restartCount}')
[ "$restarts" = "0 0 0" ] || { echo "FAIL: a container restarted: $restarts" >&2; exit 1; }
echo "ok: the collector scanned a plain cluster's images and the server has their packages"
