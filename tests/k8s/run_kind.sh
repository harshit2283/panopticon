#!/usr/bin/env bash
# Multi-node, dual-stack Kubernetes check of the agent DaemonSet (kind):
# a three-node kind cluster (tests/k8s/kind-dual.yaml, IPv4 + IPv6), the
# Helm chart with a locally built image and the JSON export on each node,
# a server pod on one worker (workload.yaml) and a client Job on the other
# (client-job.yaml),
# then score_k8s.py: IPv4 requests attributed to both workloads on both
# nodes, IPv6 known not captured (fails if it starts being captured).
#
# Usage: tests/k8s/run_kind.sh AGENT_BINARY [requests=200] [min_recall=0.99]
# Env: CLUSTER (kind cluster name, default panop-k8s), KEEP=1 keeps the
#      cluster, PY_IMAGE (default python:3.12-alpine), OUT (results dir).
# Needs: docker, kind, kubectl, helm, python3. Runs as a user who can use
# docker. The cluster is deleted on exit unless KEEP=1.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
AGENT=$(realpath "${1:?usage: run_kind.sh AGENT_BINARY [requests] [min_recall]}")
N=${2:-200}
MIN_RECALL=${3:-0.99}
CLUSTER=${CLUSTER:-panop-k8s}
PY_IMAGE=${PY_IMAGE:-python:3.12-alpine}
OUT=${OUT:-$(mktemp -d)}
IMAGE=panopticon:kind-ci
CTX=kind-$CLUSTER
k() { kubectl --context "$CTX" "$@"; }
mkdir -p "$OUT"

cleanup() {
  if [[ ${KEEP:-0} != 1 ]]; then kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT

# The image: the prebuilt agent on the distribution the CI runner builds on
# (glibc matches), root as the chart requires.
B=$(mktemp -d)
cp "$AGENT" "$B/panopticon-agent"
cat >"$B/Dockerfile" <<'EOF'
FROM ubuntu:24.04
COPY panopticon-agent /panopticon-agent
USER 0
ENTRYPOINT ["/panopticon-agent"]
EOF
docker build -q -t "$IMAGE" "$B" >/dev/null
rm -rf "$B"

kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
kind create cluster --name "$CLUSTER" --config "$HERE/kind-dual.yaml" --wait 180s
kind load docker-image --name "$CLUSTER" "$IMAGE"
# The python image is pulled by the nodes themselves (kind load fails on
# multi-platform images).
mapfile -t WORKERS < <(k get nodes -l '!node-role.kubernetes.io/control-plane' -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}')
[[ ${#WORKERS[@]} -ge 2 ]] || { echo "FAIL: need two workers, have ${WORKERS[*]}"; exit 1; }
SERVER_NODE=${WORKERS[0]}
CLIENT_NODE=${WORKERS[1]}
echo "server node $SERVER_NODE, client node $CLIENT_NODE"

helm --kube-context "$CTX" install panopticon "$ROOT/helm/panopticon" -n panopticon --create-namespace \
  --set image.repository=panopticon --set image.tag=kind-ci --set image.pullPolicy=Never \
  --set export.hostPath=/var/lib/panopticon --set privacy.mode=redacted --wait --timeout 300s
k -n panopticon rollout status ds/panopticon --timeout 300s
# Every agent must be ready (probes attached) before traffic.
ready=0
for _ in $(seq 120); do
  ready=$(k -n panopticon get ds panopticon -o jsonpath='{.status.numberReady}')
  want=$(k -n panopticon get ds panopticon -o jsonpath='{.status.desiredNumberScheduled}')
  [[ $ready == "$want" && $ready -ge 3 ]] && break
  ready=0
  sleep 2
done
k -n panopticon get pods -o wide
if [[ $ready == 0 ]]; then
  for p in $(k -n panopticon get pods -o name); do k -n panopticon logs "$p" --tail 20 || true; done
  echo "FAIL: the agents did not all become ready within 240 s"; exit 1
fi

sed -e "s/SERVER_NODE/$SERVER_NODE/" -e "s/CLIENT_NODE/$CLIENT_NODE/" -e "s#IMAGE#$PY_IMAGE#" \
  "$HERE/workload.yaml" | k apply -f -
k -n k8sora rollout status deploy/server --timeout 180s
SERVER_IPS=$(k -n k8sora get pod -l app=server -o jsonpath='{range .items[0].status.podIPs[*]}{.ip}{","}{end}')
SERVER_IPS=${SERVER_IPS%,}
echo "server pod IPs: $SERVER_IPS"
[[ $SERVER_IPS == *:* && $SERVER_IPS == *.* ]] || { echo "FAIL: the server pod is not dual-stack ($SERVER_IPS)"; exit 1; }
# Let the agents' Kubernetes sync see the server pod before traffic.
sleep 15
sed -e "s/SERVER_NODE/$SERVER_NODE/" -e "s/CLIENT_NODE/$CLIENT_NODE/" -e "s#IMAGE#$PY_IMAGE#" \
  -e "s/SERVER_IPS_VALUE/$SERVER_IPS/" -e "s/N_VALUE/$N/" "$HERE/client-job.yaml" | k apply -f -
k -n k8sora wait --for=condition=complete job/client --timeout 600s ||
  { k -n k8sora logs job/client | tail -20; echo "FAIL: the client job did not complete"; exit 1; }
k -n k8sora logs job/client >"$OUT/truth.log"
sleep 5
for p in $(k -n panopticon get pods -o name); do
  k -n panopticon logs "$p" >"$OUT/$(basename "$p").log" 2>&1 || true
done
# Stop the agents (SIGTERM: each flushes and closes its export) before
# reading the exports, so no file is read mid-write.
k -n panopticon delete ds panopticon --wait=true --timeout 120s
k -n panopticon wait --for=delete pod -l app.kubernetes.io/name=panopticon --timeout 120s ||
  { echo "FAIL: the agents did not stop"; exit 1; }
for n in "$SERVER_NODE" "$CLIENT_NODE"; do
  docker exec "$n" cat /var/lib/panopticon/events.jsonl >"$OUT/$n.jsonl" ||
    { echo "FAIL: no export on $n"; exit 1; }
done
echo "artifacts: $OUT"
python3 -I "$HERE/score_k8s.py" "$OUT/truth.log" "$MIN_RECALL" k8sora \
  "$SERVER_NODE=$OUT/$SERVER_NODE.jsonl" "$CLIENT_NODE=$OUT/$CLIENT_NODE.jsonl"
