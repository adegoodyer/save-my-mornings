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

# a report has the images that were scanned by then. Those that only exist on the node, such as smm's, can't be
for _ in $(seq 60); do
	said=$(k -n smm logs smm -c collector)
	grep -qE 'packages of [1-9][0-9]* images' <<<"$said" && break
	sleep 5
done
echo "$said"
grep -qE 'packages of [1-9][0-9]* images' <<<"$said" || { k -n smm logs smm -c scanner; k -n smm get pods; echo "FAIL: no image's packages were reported" >&2; exit 1; }
k -n smm logs smm -c server | grep '"a collector reported"' | tail -1 | grep -qE '"images":[1-9]' || { echo "FAIL: the server didn't get them" >&2; exit 1; }

# the node's own collector gave its kernel, which the report has
k -n smm logs daemonset/smm-node
k -n smm logs daemonset/smm-node | grep -qE 'told .*: [1-9][0-9]* modules are loaded' || { echo "FAIL: the node's collector told nothing" >&2; exit 1; }
kept() { k -n smm exec smm -c server -- sh -c "cat /data/smm.db /data/smm.db-wal | grep -aq '@@node'"; }
for _ in $(seq 24); do kept && break; sleep 5; done
kept || { echo "FAIL: the server doesn't have what the node's collector read" >&2; exit 1; }

# another pod's token is no good, even for the right audience
other=$(k -n smm create token default --audience smm-collector)
code=$(k -n smm exec smm -c server -- sh -c "wget -S -q -O /dev/null --header 'Authorization: Bearer $other' http://smm-collector:8104/node/v1/reading/x 2>&1 || true")
grep -q ' 401 ' <<<"$code" || { echo "FAIL: another account's token was taken: $code" >&2; exit 1; }

# they have no more access than they say
for no in 'get secrets' 'list configmaps' 'create pods' 'create pods/exec'; do
	# shellcheck disable=SC2086
	if [ "$(k auth can-i $no --all-namespaces --as system:serviceaccount:smm:smm-collector 2>/dev/null)" != no ]; then echo "FAIL: it may $no" >&2; exit 1; fi
done
for no in 'list pods' 'get secrets' 'get nodes'; do
	# shellcheck disable=SC2086
	if [ "$(k auth can-i $no --all-namespaces --as system:serviceaccount:smm:smm-node 2>/dev/null)" != no ]; then echo "FAIL: a node's collector may $no" >&2; exit 1; fi
done
restarts=$(k -n smm get pod smm -o jsonpath='{.status.containerStatuses[*].restartCount}')
[ "$restarts" = "0 0 0" ] || { echo "FAIL: a container restarted: $restarts" >&2; exit 1; }
echo "ok: the server has the packages of a plain cluster's images and the kernel of its node"
