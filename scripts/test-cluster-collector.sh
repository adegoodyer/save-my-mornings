#!/usr/bin/env bash
# Installs the server and the collector's chart on a throwaway Kubernetes cluster of three nodes
# made with kind, which runs them in Docker. Nothing else is added to the cluster, so there's no
# Trivy Operator or Ingress controller. A fourth node joins later on and leaves again.
# The collector reaches the server through its Service. The cluster has its own kubeconfig, so the
# one your other clusters use isn't touched.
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

# every node told its kernel, which the server has. One that's just started may have to try again, as
# the cluster's collector can start after it
heard() { k -n "$1" logs "$2" 2>/dev/null | grep -qE 'told .*: [1-9][0-9]* modules are loaded'; }
for ns in smm-collector strict; do
	for pod in $(k -n "$ns" get pods -l app.kubernetes.io/name=smm-collector-node -o name); do
		for _ in $(seq 24); do heard "$ns" "$pod" && break; sleep 5; done
		heard "$ns" "$pod" || fail "$pod in $ns told nothing within 2 minutes"
	done
done
[ "$(k -n smm-collector get pods -l app.kubernetes.io/name=smm-collector-node --no-headers | wc -l)" = 3 ] || fail "there isn't a pod on each of the three nodes"
kept() { k -n smm exec deploy/smm -- sh -c "cat /data/smm.db /data/smm.db-wal | grep -aq '@@node'"; }
for _ in $(seq 24); do kept && break; sleep 5; done
kept || fail "the server doesn't have what the nodes' collectors read"

# reported <python>: whether that holds for what the server was last told, as r. Its database is copied
# out with its log, as SQLite keeps the newest changes there
reported() {
	k -n smm exec deploy/smm -- cat /data/smm.db >"$work/smm.db"
	k -n smm exec deploy/smm -- cat /data/smm.db-wal >"$work/smm.db-wal"
	rm -f "$work/smm.db-shm"
	python3 - "$work/smm.db" "$work/pods.json" "$1" <<'PY'
import json, sqlite3, sys, traceback
try:
    row = sqlite3.connect(sys.argv[1]).execute("SELECT containers FROM reports WHERE collector = 'lab'").fetchone()
except sqlite3.DatabaseError as e:
    sys.exit(f"not yet: {e}")  # it was written to while it was copied
if not row:
    sys.exit("not yet: there's no report")
try:
    r = json.loads(row[0])
    systems, images = r["containers"], r.get("images") or {}
    facts = lambda s, kind: [f["Text"] for f in s["Context"] or [] if f["Kind"] == kind]
    short = lambda image: image.split(", from a private")[0].split("@")[0].split("/")[-1]
    runs = lambda s: [short(t.split("in container image ")[1]) for t in facts(s, "os") if "in container image " in t]
    named = lambda n: [s for s in systems if n in s["Name"]]
    ways = lambda n: [t for s in named(n) for t in facts(s, "exposure") if "NodePort" in t or "LoadBalancer" in t or "routes into" in t]
    seen = {i for s in systems for i in runs(s)}
    pods = json.load(open(sys.argv[2]))["items"]
    running = {short(c["image"]) for p in pods if p["status"]["phase"] == "Running" for c in p["spec"]["containers"]}
    # every one has its packages or says that they're missing
    silent = [s["Name"] for s in systems if runs(s) and s.get("Image") not in images and not any("no package list" in g for g in s["Gaps"] or [])]
    ok = eval(sys.argv[3])
except Exception:
    traceback.print_exc()
    sys.exit(2)  # this test is wrong, so waiting won't help
if not ok:
    sys.exit(f"not yet: {sys.argv[3]}\nrunning but not reported: {sorted(running - seen)}\nno packages and no reason: {silent}\nshop: {ways('shop')}\nwiki: {ways('wiki')}")
PY
}
# soon <python> <seconds>: waits for it to hold
soon() {
	local until=$((SECONDS + $2)) bad
	while :; do
		bad=0
		reported "$1" 2>"$work/why" || bad=$?
		[ "$bad" = 0 ] && return
		if [ "$bad" = 2 ] || [ "$SECONDS" -ge "$until" ]; then cat "$work/why" >&2; return 1; fi
		sleep 5
	done
}

# the same image twice, where only one can be reached from outside the cluster
for app in shop wiki; do
	k -n default create deployment "$app" --image=registry.k8s.io/pause:3.10 >/dev/null
	k -n default expose deployment "$app" --port 80 --type "$([ "$app" = shop ] && echo NodePort || echo ClusterIP)" >/dev/null
	k -n default rollout status "deploy/$app" --timeout 2m
done
k get pods -A -o json >"$work/pods.json"
soon 'running <= seen and not silent' 300 || fail "a running image is missing from the report or has no packages and no reason"
soon 'named("shop") and named("wiki")' 60 || fail "the shop or the wiki isn't in the report"
reported 'ways("shop")' || fail "it doesn't say that the shop can be reached"
reported 'not ways("wiki")' || fail "it says that the wiki can be reached"
echo "ok: every running image is in the report and only the shop can be reached"

# a setting that's kept in a Secret, which the collector may not read but whoever runs this may
k -n default create secret generic secretive --from-literal=site.conf='server { listen 443 ssl; }' >/dev/null
k -n default apply -f - >/dev/null <<'EOF'
apiVersion: v1
kind: Pod
metadata: {name: secretive}
spec:
  containers: [{name: nginx, image: "registry.k8s.io/pause:3.10", volumeMounts: [{name: conf, mountPath: /etc/nginx/conf.d}]}]
  volumes: [{name: conf, secret: {secretName: secretive}}]
EOF
k -n default wait pod/secretive --for=condition=Ready --timeout=60s
KUBECONFIG=$kube SMM_TEST_CONTEXT=kind-$name go test ./internal/collect -run TestASettingOnARealCluster -count=1 -v || fail "a setting in a Secret couldn't be read"

# a node that joins later is heard from by itself. It's made as kind makes its own, whose label has
# kind delete it with the rest
late=$name-late
docker run --detach --name "$late" --hostname "$late" --label "io.x-k8s.kind.cluster=$name" --label io.x-k8s.kind.role=worker \
	--privileged --security-opt seccomp=unconfined --security-opt apparmor=unconfined --cgroupns private --network kind --tty \
	--tmpfs /tmp --tmpfs /run --volume /var --volume /lib/modules:/lib/modules:ro \
	"$(docker inspect --format '{{.Config.Image}}' "$name-worker")" >/dev/null
for _ in $(seq 30); do docker exec "$late" crictl info >/dev/null 2>&1 && break; sleep 2; done
kind load docker-image smm-collector:test --name "$name" --nodes "$late"
joining=$(docker exec "$name-control-plane" kubeadm token create --print-join-command 2>/dev/null)
# shellcheck disable=SC2086 # it's a whole command
docker exec "$late" $joining --ignore-preflight-errors=all >"$work/joined" 2>&1 || fail "the node couldn't join: $(tail -5 "$work/joined")"
since=$SECONDS
told() {
	local pod
	pod=$(k -n smm-collector get pods -l app.kubernetes.io/name=smm-collector-node --field-selector "spec.nodeName=$late" -o name)
	[ -n "$pod" ] && heard smm-collector "$pod"
}
until told; do [ $((SECONDS - since)) -lt 600 ] || fail "the new node told nothing within 10 minutes"; sleep 5; done
soon 'any("on 4 nodes" in t for s in systems for t in facts(s, "os")) and not any("no collector has reported" in g for s in systems for g in s["Gaps"] or [])' $((600 - SECONDS + since)) ||
	fail "the server didn't hear from the new node within 10 minutes"
echo "ok: the server heard from a new node after $((SECONDS - since)) seconds"

# and one that leaves is forgotten, with nothing said about it
# Nothing tells the collector that a node left, so that waits for its next look, up to 15 minutes later
problems() { k -n smm exec deploy/smm -- sh -c 'wget -q -O - --header "Authorization: Bearer $(cat /run/secrets/smm/token)" http://127.0.0.1:8080/api/v1/problems'; }
before=$(problems) || fail "the server doesn't say which problems it has"
docker rm --force --volumes "$late" >/dev/null
k delete node "$late"
soon 'any("on 3 nodes" in t for s in systems for t in facts(s, "os")) and not any("no collector has reported" in g for s in systems for g in s["Gaps"] or [])' 1080 ||
	fail "the server still counts the node that left after 18 minutes"
after=$(problems)
[ "$after" = "$before" ] || fail "a node that left is a problem: $after"
if grep -q "$late" <<<"$after"; then fail "the node is named in a problem: $after"; fi
echo "ok: a node that left is no longer counted and isn't a problem. The server's problems: $after"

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
