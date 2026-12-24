#!/usr/bin/env bash
# Installs the server and the collector's chart on a throwaway Kubernetes cluster of three nodes made
# with kind, which runs them in Docker. Nothing else is added to the cluster, so there's no Trivy
# Operator or Ingress controller. The collector reaches the server through its Service. The cluster has
# its own kubeconfig, so the one your other clusters use isn't touched.
set -euo pipefail
cd "$(dirname "$0")/.."

name=smm-collector-test
work=$(mktemp -d)
kube=$work/kubeconfig
trap 'kind delete cluster --name "$name" --kubeconfig "$kube" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
k() { kubectl --kubeconfig "$kube" "$@"; }
h() { helm --kubeconfig "$kube" "$@"; }
fail() {
	echo "FAIL: $*" >&2
	k get pods -A -o wide >&2 || true
	k -n smm-collector logs deploy/smm-collector --all-containers --tail=30 >&2 || true
	k -n smm-collector logs daemonset/smm-collector-node --tail=10 >&2 || true
	exit 1
}

docker build --quiet -t smm-collector:test -f Dockerfile.collector . >/dev/null &
built=$!
kind create cluster --name "$name" --kubeconfig "$kube" --wait 180s --config - <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes: [{role: control-plane}, {role: worker}, {role: worker}]
EOF
wait "$built"
kind load docker-image smm-collector:test --name "$name"
image=(--set image.repository=smm-collector --set image.tag=test --set image.pullPolicy=Never)

# without a Secret to join with, the chart says what to do
if h install smm-collector charts/smm-collector "${image[@]}" >"$work/refused" 2>&1; then fail "it installed without join.secret"; fi
grep -q 'smm server invite' "$work/refused" || fail "it doesn't say how to join: $(cat "$work/refused")"

h install smm charts/smm "${image[@]}" -n smm --create-namespace --wait --timeout 4m >/dev/null
server=http://smm.smm.svc:8080

# join <name> <namespace>: what someone does from their own machine, here from inside the server's pod
join() {
	local code
	code=$(k -n smm exec deploy/smm -- sh -c "SMM_SERVER_TOKEN=\$(cat /run/secrets/smm/token) smm server invite $1 --server http://127.0.0.1:8080" | grep -oE 'smm(-[0-9A-Z]{4}){4}' | head -1)
	k -n smm exec deploy/smm -- smm collector join --file "/tmp/$1.json" http://127.0.0.1:8080 "$code"
	k -n smm exec deploy/smm -- cat "/tmp/$1.json" >"$work/collector.json"
	k create namespace "$2"
	k -n "$2" create secret generic smm-collector --from-file="$work/collector.json"
}

join lab smm-collector
h install smm-collector charts/smm-collector "${image[@]}" -n smm-collector --set join.secret=smm-collector --set server="$server" --wait --timeout 4m
k -n smm-collector rollout status daemonset/smm-collector-node --timeout 2m
h test smm-collector -n smm-collector --timeout 2m --logs

# a second one where nothing may be mounted from the node, so with only what's allowed there
join strict strict
k label namespace strict pod-security.kubernetes.io/enforce=restricted
h install strict charts/smm-collector "${image[@]}" -n strict --set join.secret=smm-collector --set server="$server" \
	--set nodes.modules=false --set scanner.enabled=false --set networkPolicy.enabled=false --wait --timeout 4m >/dev/null
k -n strict rollout status daemonset/strict-node --timeout 2m

# images that only exist on the nodes, such as smm's, can't be scanned
for _ in $(seq 60); do
	said=$(k -n smm-collector logs deploy/smm-collector -c collector)
	grep -qE 'packages of [1-9][0-9]* images' <<<"$said" && break
	sleep 5
done
echo "$said"
grep -qE 'packages of [1-9][0-9]* images' <<<"$said" || fail "no image's packages were reported"

# every node told its kernel, which the server has
for ns in smm-collector strict; do
	for pod in $(k -n "$ns" get pods -l app.kubernetes.io/name=smm-collector-node -o name); do
		k -n "$ns" logs "$pod" | grep -qE 'told .*: [1-9][0-9]* modules are loaded' || fail "$pod in $ns told nothing"
	done
done
[ "$(k -n smm-collector get pods -l app.kubernetes.io/name=smm-collector-node --no-headers | wc -l)" = 3 ] || fail "there isn't a pod on each of the three nodes"
kept() { k -n smm exec deploy/smm -- sh -c "cat /data/smm.db /data/smm.db-wal | grep -aq '@@node'"; }
for _ in $(seq 24); do kept && break; sleep 5; done
kept || fail "the server doesn't have what the nodes' collectors read"

# only the node pods get through. Where nothing stops the others, their token is refused. Asked from a
# pod with no rules of its own, as the server's may not connect to this
k -n default run probe --image=smm-collector:test --image-pull-policy=Never --command -- sleep 600
k -n default wait pod/probe --for=condition=Ready --timeout=60s
ask() { k -n default exec probe -- sh -c "wget -T 5 -S -q -O /dev/null --header 'Authorization: Bearer $2' http://$1:8104/node/v1/reading/x 2>&1 || true"; }
other=$(k -n strict create token default --audience smm-collector)
answer=$(ask strict.strict.svc "$other")
grep -q ' 401 ' <<<"$answer" || fail "another account's token wasn't refused: $answer"
answer=$(ask smm-collector.smm-collector.svc "$other")
grep -q 'timed out' <<<"$answer" || fail "another pod wasn't kept from the collector: $answer"

# they have no more access than they say
may() { [ "$(k auth can-i $2 --all-namespaces --as "system:serviceaccount:smm-collector:$1" 2>/dev/null)" != no ]; } # shellcheck disable=SC2086
for no in 'get secrets' 'list secrets' 'list configmaps' 'create pods' 'create pods/exec' 'delete pods'; do
	if may smm-collector "$no"; then fail "the collector may $no"; fi
done
for no in 'list pods' 'get secrets' 'get nodes' 'create tokenreviews'; do
	if may smm-collector-node "$no"; then fail "a node's collector may $no"; fi
done
restarts=$(k get pods -A -l 'app.kubernetes.io/name in (smm,smm-collector,smm-collector-node)' -o jsonpath='{.items[*].status.containerStatuses[*].restartCount}')
[ -z "$(tr -d '0 ' <<<"$restarts")" ] || fail "a container restarted: $restarts"
for n in $(kind get nodes --name "$name"); do docker exec "$n" crictl stats -o table 2>/dev/null | grep -E ' (collector|node|scanner) ' || true; done
echo "ok: the chart covers a plain cluster of three nodes and a namespace with the strictest rules"
