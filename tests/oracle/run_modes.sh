#!/usr/bin/env bash
# Ground-truth leak test for the privacy modes (full, redacted, metrics_only).
#
# For each mode, one agent run sees three legs of traffic carrying planted,
# unique PII values (in request bodies, query strings, headers and a
# Content-Type parameter) and credentials (X-Vault-Token, a JWT after an
# overlapping access_token=, Redis AUTH passwords):
#   http   http_oracle.py over a veth pair, captured at both sockets by
#          cgroup_skb (as run.sh)
#   tls    http_oracle.py over TLS on loopback, captured by the OpenSSL
#          uprobes (as run_tls.sh's openssl stack)
#   proto  secrets_oracle.py over the veth: Redis AUTH / HELLO AUTH and Kafka
#          ApiVersions with an email client id, against fake servers, after
#          a DNS lookup of a name carrying an SSN that resolves to the Kafka
#          server (the name must not become the audit log's service name)
# The agent runs at debug level with every sink the mode allows: the export
# (full, redacted), OTLP spans to a stand-in collector (otlp_sink.py; full,
# redacted), --log-events (full, redacted), the raw dump (full; also
# converted to pcap), the PII audit log and the HTTP endpoints (/metrics,
# /debug/state, scraped before it stops). score_modes.py then searches every
# sink for the planted values and fails on a value in a sink the mode
# forbids (the debug-level log included, outside full), on a required sink
# that is missing or carried nothing, on a full-mode dump that misses them,
# or on recall below MIN_RECALL. tshark (required; TSHARK=skip prints SKIP
# and fails the run) checks that the pcap opens and that each leg's
# requests appear once (at least MIN_RECALL of them, none twice), in the
# reassembled TCP streams and (tshark 3+) as decoded HTTP requests: the http
# leg's connections are captured at both sockets, and the pcap writes each
# connection once. metrics_only must refuse to start with --log-events or
# [otlp] enabled: both are tried first and must exit non-zero with the
# refusal.
#
# Usage: sudo tests/oracle/run_modes.sh [requests=300] [seed=1234] [min_recall=0.99] [modes="full redacted metrics_only"]
# Needs: root, a built agent (target/release/panopticon-agent), openssl,
# python3 3.7+ (the first new enough, or set PYTHON) linked against a shared libssl, with grpcio
# (the OTLP sink; or set OTLP_PYTHON), iproute2, nsenter, curl, tshark.
set -euo pipefail
NS=${ORACLE_NS:-pclient}
HOST_IP=10.99.${ORACLE_NET:-0}.1
N=${1:-300}
SEED=${2:-1234}
MIN_RECALL=${3:-0.99}
MODES=${4:-full redacted metrics_only}
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
AGENT=${AGENT:-$ROOT/target/release/panopticon-agent}
OUT=$(mktemp -d)
# One python3 >= 3.7 for every step (RHEL 8's python3 is 3.6): $PYTHON, or
# the first of these that is new enough.
PY=${PYTHON:-}
if [[ -z $PY ]]; then
  for c in python3 python3.12 python3.11 python3.9 python3.8; do
    if command -v "$c" >/dev/null && "$c" -c 'import sys; sys.exit(sys.version_info < (3, 7))'; then
      PY=$c
      break
    fi
  done
fi
[[ -n $PY ]] || { echo "needs python3 >= 3.7 (set PYTHON)" >&2; exit 1; }
HTTP_PORT=18091
TLS_PORT=18445
METRICS=127.0.0.1:19190
OTLP_ADDR=127.0.0.1:14317
OTLP_PYTHON=${OTLP_PYTHON:-$PY}
"$OTLP_PYTHON" -c 'import grpc' 2>/dev/null ||
  { echo "FAIL: $OTLP_PYTHON has no grpcio (the OTLP sink needs it; set OTLP_PYTHON)" >&2; exit 1; }
if [[ ${TSHARK:-} == skip ]]; then
  echo "SKIP: tshark pcap check (TSHARK=skip): the run fails"
elif ! command -v tshark >/dev/null; then
  echo "FAIL: tshark not installed (needed to check the pcap; TSHARK=skip to run without it)" >&2
  exit 1
fi

# stop_bounded PID: SIGINT, then up to 90 s for the process to flush and
# exit; past that SIGKILL and a failure (message, returns 1). Sets
# STOP_EXIT to the process's exit status.
stop_bounded() {
  local p=$1 i
  STOP_EXIT=0
  [[ -n $p ]] || return 0
  if kill -INT "$p" 2>/dev/null; then
    for ((i = 0; i < 900; i++)); do
      kill -0 "$p" 2>/dev/null || break
      sleep 0.1
    done
    if kill -0 "$p" 2>/dev/null; then
      echo "FAIL: pid $p still running 90 s after SIGINT: killed (SIGKILL), its output may be incomplete" >&2
      kill -KILL "$p" 2>/dev/null || true
      wait "$p" 2>/dev/null || true
      STOP_EXIT=137
      return 1
    fi
  fi
  wait "$p" 2>/dev/null || STOP_EXIT=$?
  return 0
}

cleanup() {
  [[ -n ${AP:-} ]] && stop_bounded "$AP" || true
  [[ -n ${OP:-} ]] && kill "$OP" 2>/dev/null || true
  for p in ${SPS:-}; do kill "$p" 2>/dev/null || true; done
  "$PY" "$HERE/netns.py" down >/dev/null 2>&1 || true
}
trap cleanup EXIT

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=oracle \
  -keyout "$OUT/key.pem" -out "$OUT/cert.pem" 2>/dev/null
"$PY" "$HERE/netns.py" down >/dev/null 2>&1 || true  # leftovers from an aborted run
"$PY" "$HERE/netns.py" up

# Servers first: the agent's initial TLS scan must find the server's libssl.
MODE=server HOST=$HOST_IP "$PY" -I "$HERE/http_oracle.py" "$HTTP_PORT" &
SPS=$!
env TLS=1 HOST=127.0.0.1 TLS_CERT="$OUT/cert.pem" TLS_KEY="$OUT/key.pem" MODE=server \
  "$PY" -I "$HERE/http_oracle.py" "$TLS_PORT" &
SPS="$SPS $!"
MODE=server HOST=$HOST_IP "$PY" -I "$HERE/secrets_oracle.py" &
SPS="$SPS $!"
sleep 1

status=0
[[ ${TSHARK:-} == skip ]] && status=1
# expect_refusal NAME PATTERN ARGS...: the agent must exit non-zero within
# 60 s, printing PATTERN (it never starts capturing).
expect_refusal() {
  local name=$1 pat=$2 log=$OUT/refuse-$1.log i
  shift 2
  "$AGENT" "$@" >"$log" 2>&1 &
  local p=$!
  for ((i = 0; i < 600; i++)); do kill -0 "$p" 2>/dev/null || break; sleep 0.1; done
  if kill -0 "$p" 2>/dev/null; then
    kill -KILL "$p"; wait "$p" 2>/dev/null
    echo "FAIL: metrics_only with $name: the agent started (it must refuse)"; status=1; return
  fi
  if wait "$p"; then
    echo "FAIL: metrics_only with $name: exit 0 (it must refuse)"; status=1
  elif ! grep -q -- "$pat" "$log"; then
    echo "FAIL: metrics_only with $name: exited non-zero without the refusal '$pat':"; tail -3 "$log"; status=1
  else
    echo "  metrics_only refuses $name: ok"
  fi
}
printf '[otlp]\nenabled = true\nendpoint = "http://%s"\n' "$OTLP_ADDR" >"$OUT/otlp.toml"
for mode in $MODES; do
  D=$OUT/$mode
  mkdir -p "$D/http" "$D/tls" "$D/proto"
  args=(-v --privacy-mode "$mode" --metrics-bind "$METRICS"
        --pii-audit-log "$D/audit.jsonl")
  if [[ $mode == metrics_only ]]; then
    expect_refusal --log-events "log_events / --log-events exports per-request data" "${args[@]}" --log-events
    expect_refusal "[otlp] enabled" "\[otlp\] enabled exports per-request data" "${args[@]}" --config "$OUT/otlp.toml"
  else
    args+=(--json-export "$D/agent.jsonl" --log-events --config "$OUT/otlp.toml")
    "$OTLP_PYTHON" -I "$HERE/otlp_sink.py" "$OTLP_ADDR" "$D/otlp.bin" >"$D/otlp_sink.log" 2>&1 &
    OP=$!
    for _ in $(seq 50); do grep -q listening "$D/otlp_sink.log" && break; sleep 0.1; done
  fi
  [[ $mode == full ]] && args+=(--capture-raw "$D/raw.pncap")
  echo "==== $mode: agent ${args[*]}"
  "$AGENT" "${args[@]}" >"$D/agent.log" 2>&1 &
  AP=$!
  sleep 4
  # Distinct tags per leg: one agent sees both.
  PLANT=${mode}http SEED=$SEED MODE=client HOST=$HOST_IP nsenter --net=/var/run/netns/$NS \
    "$PY" -I "$HERE/http_oracle.py" "$HTTP_PORT" "$N" "$D/http/truth.jsonl"
  env PLANT=${mode}tls SSN_AREA=234 TLS=1 HOST=127.0.0.1 SEED=$SEED MODE=client \
    "$PY" -I "$HERE/http_oracle.py" "$TLS_PORT" "$N" "$D/tls/truth.jsonl"
  PLANT=${mode}proto HOST=$HOST_IP nsenter --net=/var/run/netns/$NS \
    "$PY" -I "$HERE/secrets_oracle.py" "$N" "$D/proto/truth.jsonl"
  sleep 12  # past one 10 s stats/graph flush, so its log line is checked too
  # A failed scrape leaves no file (an empty one would pass as clean).
  curl -sf "http://$METRICS/metrics" -o "$D/metrics.txt" || { rm -f "$D/metrics.txt"; echo "metrics scrape failed"; }
  curl -sf "http://$METRICS/debug/state" -o "$D/debug_state.json" || { rm -f "$D/debug_state.json"; echo "debug scrape failed"; }
  stop_bounded "$AP" || status=1; AP=
  # The agent flushed its spans on shutdown: now stop the collector.
  if [[ -n ${OP:-} ]]; then
    kill "$OP" 2>/dev/null; wait "$OP" 2>/dev/null; OP=
    echo "otlp sink: $(cat "$D/otlp.bin.count" 2>/dev/null) calls"
  fi
  if [[ -f $D/raw.pncap ]]; then
    "$AGENT" --privacy-mode full --decode-capture "$D/raw.pncap" --pcap "$D/raw.pcap"
    if [[ ${TSHARK:-} != skip ]]; then
      # Each leg's requests once (MIN_RECALL of them, none twice), checked
      # twice: in the TCP streams as tshark reassembles them (Follow TCP
      # Stream; fewer is a stream it could not put together, more a
      # connection written twice), and as requests its HTTP dissector
      # decodes. tshark 2.x (RHEL 8) waits for a body on a request with a
      # Content-Type and no Content-Length (the oracle's GETs carry one), so
      # it decodes few requests from any capture: there only the streams are
      # checked.
      least=$(awk -v n="$N" -v r="$MIN_RECALL" 'BEGIN { m = n * r; print (m == int(m)) ? m : int(m) + 1 }')
      tsv=$(tshark --version 2>/dev/null | sed -n '1s/[^0-9]*\([0-9][0-9]*\)\..*/\1/p')
      for leg in "http $HTTP_PORT cgroup_skb packets" "tls $TLS_PORT TLS plaintext"; do
        read -r name port what <<<"$leg"
        follow=()
        for s in $(tshark -r "$D/raw.pcap" -Y "tcp.port == $port" -T fields -e tcp.stream 2>/dev/null | sort -un); do
          follow+=(-z "follow,tcp,ascii,$s")
        done
        lines=0
        ((${#follow[@]})) &&
          lines=$(tshark -r "$D/raw.pcap" -q "${follow[@]}" 2>/dev/null | grep -cE '^(GET|POST|PUT|DELETE|HEAD) /[^ ]* HTTP/1\.1' || true)
        echo "tshark: $lines request lines in the pcap's reassembled TCP streams on port $port ($what)"
        ((lines >= least && lines <= N)) ||
          { echo "FAIL: the $name leg's streams hold $lines requests, not $least to $N"; status=1; }
        if [[ ${tsv:-0} -ge 3 ]]; then
          reqs=$(tshark -r "$D/raw.pcap" -Y "http.request && tcp.port == $port" 2>/dev/null | wc -l)
          echo "tshark: $reqs HTTP requests decoded from the pcap on port $port ($what)"
          ((reqs >= least && reqs <= N)) ||
            { echo "FAIL: tshark decoded $reqs requests of the $name leg, not $least to $N"; status=1; }
        else
          echo "tshark ${tsv:-?}.x: decoded HTTP requests not counted (a 2.x request waits for a body without Content-Length)"
        fi
      done
    fi
  fi
  # The TLS leg's server listens on 127.0.0.1, the others on $HOST_IP.
  MODES_HOSTS="$HOST_IP 127.0.0.1" "$PY" -I "$HERE/score_modes.py" "$mode" "$D" "$MIN_RECALL" || status=1
done
echo "artifacts: $OUT"
exit $status
