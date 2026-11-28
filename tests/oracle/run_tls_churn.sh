#!/usr/bin/env bash
# TLS attach release under container churn (proc_scanner.rs
# `Attached::release_unused`): a long-running container of a Go TLS image
# (go_tls_oracle.go, the run_overlay.sh image) is attached and must stay
# attached; then N short-lived containers of that image are started one at
# a time (`docker run --rm`), each living past a TLS scan, and killed.
# Each container's root overlay is a filesystem of its own: when it ends,
# that filesystem is mounted in no namespace, its attach is released
# within two scans, and the agent's uprobe descriptors come back. Checks:
#   - at no point more than MAX_EXTRA attaches above the baseline;
#   - after the churn, the attach count is back to the baseline, every
#     attach made during the churn was released
#     (panopticon_tls_released_files_total), and the agent's uprobe
#     descriptors (perf events, BPF links) are back to the baseline;
#   - the long-running container was attached once and never again (its
#     attach was kept, and covers it).
# Kernels without attach cookies (RHEL 8) cover the churn containers by
# the long-running one's landed inode: there they attach nothing and the
# checks hold trivially (printed).
#
# Usage: sudo tests/oracle/run_tls_churn.sh [containers=40] [max_extra=4]
# Needs: root, docker (or DOCKER=podman), a built agent
# (target/release/panopticon-agent), go to build the oracle (or ORACLE=a
# statically linked go_tls_oracle).
set -euo pipefail
N=${1:-40}
MAX_EXTRA=${2:-4}
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
AGENT=${AGENT:-$ROOT/target/release/panopticon-agent}
DOCKER=${DOCKER:-docker}
PORT=${METRICS_PORT:-19436}
OUT=$(mktemp -d)
IMG=panopticon-churn-oracle:$$
LONG=
AP=

cleanup() {
  [[ -n $AP ]] && { kill -INT "$AP" 2>/dev/null; wait "$AP" 2>/dev/null || true; }
  [[ -n $LONG ]] && $DOCKER rm -f "$LONG" >/dev/null 2>&1 || true
  $DOCKER ps -aq --filter "ancestor=$IMG" | xargs -r $DOCKER rm -f >/dev/null 2>&1 || true
  $DOCKER rmi "$IMG" >/dev/null 2>&1 || true
  rm -rf "$OUT"
}
trap cleanup EXIT

if [[ -n ${ORACLE:-} ]]; then
  cp "$ORACLE" "$OUT/o"
else
  GO=${GO:-$(command -v go || echo /usr/local/go/bin/go)}
  CGO_ENABLED=0 "$GO" build -o "$OUT/o" "$HERE/go_tls_oracle.go"
fi
mkdir -p "$OUT/root"
cp "$OUT/o" "$OUT/root/o"
tar -C "$OUT/root" -cf "$OUT/img.tar" .
$DOCKER import "$OUT/img.tar" "$IMG" >/dev/null
printf 'tls_scan_interval_secs = 2\nmetrics_bind = "127.0.0.1:%s"\n' "$PORT" >"$OUT/agent.toml"

agent_log() { sed 's/\x1b\[[0-9;]*m//g' "$OUT/agent.log"; }
metric() { curl -sf "http://127.0.0.1:$PORT/metrics" | awk -v m="$1" '$1 == m { print $2 }'; }
probe_fds() {
  local n=0 l
  for f in /proc/"$AP"/fd/*; do
    l=$(readlink "$f" 2>/dev/null) || continue
    [[ $l == *perf_event* || $l == *bpf_link* ]] && n=$((n + 1))
  done
  echo "$n"
}

LONG=$($DOCKER run -d --network host "$IMG" /o server 127.0.0.1:19555)
LONG_PID=$($DOCKER inspect -f '{{.State.Pid}}' "$LONG")
"$AGENT" --config "$OUT/agent.toml" >"$OUT/agent.log" 2>&1 &
AP=$!
for _ in $(seq 120); do
  grep -q 'Initial TLS scan complete' "$OUT/agent.log" && break
  kill -0 "$AP" 2>/dev/null || { cat "$OUT/agent.log" >&2; exit 1; }
  sleep 0.5
done
sleep 5 # two scans
BASE=$(metric panopticon_tls_attached_files)
BASE_REL=$(metric panopticon_tls_released_files_total)
BASE_FDS=$(probe_fds)
BASE_LINES=$(agent_log | grep -c 'TLS uprobes attached' || true)
echo "CHURN baseline attaches=$BASE uprobe_fds=$BASE_FDS (long-running container pid $LONG_PID)"

MAX=$BASE
for i in $(seq 1 "$N"); do
  C=$($DOCKER run --rm -d --network host "$IMG" /o server "127.0.0.1:$((20000 + i))")
  sleep 3 # past a scan: attached
  $DOCKER kill "$C" >/dev/null
  a=$(metric panopticon_tls_attached_files)
  ((a > MAX)) && MAX=$a
done
# Every ended container's attach released within two scans of its
# filesystem going (docker's teardown of a killed --rm container can take
# a few seconds): wait up to 30 s for the count to come back.
for _ in $(seq 30); do
  (($(metric panopticon_tls_attached_files) == BASE)) && break
  sleep 1
done
sleep 2
END=$(metric panopticon_tls_attached_files)
REL=$(($(metric panopticon_tls_released_files_total) - BASE_REL))
FDS=$(probe_fds)
MADE=$(($(agent_log | grep -c 'TLS uprobes attached' || true) - BASE_LINES))
LONG_ATTACHES=$(agent_log | grep 'TLS uprobes attached' | grep -c "pid=$LONG_PID " || true)
echo "CHURN containers=$N attached_during=$MADE released=$REL max_attaches=$MAX end_attaches=$END uprobe_fds=$FDS long_running_attaches=$LONG_ATTACHES"
status=0
((MAX <= BASE + MAX_EXTRA)) || { echo "FAIL: $MAX attaches at once (baseline $BASE, max extra $MAX_EXTRA)"; status=1; }
((END == BASE)) || { echo "FAIL: $END attaches after the churn, baseline $BASE"; status=1; }
((REL == MADE)) || { echo "FAIL: $MADE attaches made during the churn, $REL released"; status=1; }
((FDS == BASE_FDS)) || { echo "FAIL: $FDS uprobe descriptors after the churn, baseline $BASE_FDS"; status=1; }
((LONG_ATTACHES == 1)) || { echo "FAIL: the long-running container was attached $LONG_ATTACHES times"; status=1; }
((MADE == 0)) && echo "CHURN note: no attach during the churn (covered by the long-running container's landed inode: a kernel without attach cookies)"
if ((status != 0)); then
  echo "TLS attach and release lines:"
  agent_log | grep -E 'TLS uprobes (attached|released)' | sed -E 's/^.*(TLS uprobes)/\1/' | cut -c1-200
  [[ -n ${KEEP_LOG:-} ]] && cp "$OUT/agent.log" "$KEEP_LOG"
fi
((status == 0)) && echo "CHURN OK"
exit $status
