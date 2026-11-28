#!/usr/bin/env bash
# Kernel smoke test, run as root inside the virtme-ng guest of
# multi-kernel.yml (or on any host): does the agent load on this kernel,
# and does it capture a known request?
#
# Usage: kernel-smoke.sh AGENT load|refuse [RESULT]
#   load    the agent must reach /readyz, and an HTTP/1.1 request carrying a
#           unique id over loopback (capture_loopback = true) must be in its
#           JSON export with its method, path and status
#   refuse  the agent must exit non-zero before it is ready, with a log line
#           matching REFUSE_RE (an unsupported kernel, e.g. 5.4 or 5.10), and must
#           never report ready or export a record
#
# REFUSE_RE (env): the refusals the agent prints on a kernel it cannot run
# on, matched exactly; keep them in sync with:
#   loader.rs `load_and_attach` "kernel X.Y.Z has no BPF ring buffer: the agent
#                               needs it ..."
#   scope_loader.rs            "refusing to start: capture needs cgroup_skb
#                               with sk_storage ..."
#   scope_loader.rs            "kernel BTF (/sys/kernel/btf/vmlinux) is not
#                               available"
# RESULT (optional): a file this script writes "exit N" to as it exits,
#   N its exit status. multi-kernel.yml reads it from a --rwdir: vng's own
#   exit status is lost when the guest falls back to running the script on
#   the console (virtio-serial not up in time, as on 5.15 under TCG).
# READY_SECS (env, default 600): how long the agent may take to become ready
# or to refuse. Under virtme-ng without KVM, startup is emulated and slow.
set -uo pipefail
AGENT=${1:?usage: kernel-smoke.sh AGENT load|refuse [RESULT]}
EXPECT=${2:?usage: kernel-smoke.sh AGENT load|refuse [RESULT]}
RESULT=${3:-}
cleanup() {
  [[ -n ${AP:-} ]] && kill -INT "$AP" 2>/dev/null
  [[ -n ${SP:-} ]] && kill "$SP" 2>/dev/null
  true
}
finish() {
  local rc=$?
  cleanup
  [[ -z $RESULT ]] || echo "exit $rc" >"$RESULT"
  exit "$rc"
}
trap finish EXIT
REFUSE_RE=${REFUSE_RE:-'kernel [0-9]+\.[0-9]+\.[0-9]+ has no BPF ring buffer: the agent needs it|refusing to start: capture needs cgroup_skb with sk_storage|kernel BTF \(/sys/kernel/btf/vmlinux\) is not available'}
READY_SECS=${READY_SECS:-600}
PORT=18970
MPORT=19970
T=$(mktemp -d)
echo "kernel $(uname -r), expect $EXPECT"
[[ $(id -u) == 0 ]] || { echo "FAIL: needs root"; exit 1; }
# A minimal guest may not mount these.
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf 2>/dev/null || true
[[ $(stat -fc %T /sys/fs/cgroup 2>/dev/null) == cgroup2fs ]] ||
  mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null || true
mountpoint -q /sys/kernel/tracing || mount -t tracefs tracefs /sys/kernel/tracing 2>/dev/null || true

printf 'capture_loopback = true\n' >"$T/agent.toml"
"$AGENT" --config "$T/agent.toml" --json-export "$T/agent.jsonl" \
  --metrics-bind "127.0.0.1:$MPORT" >"$T/agent.log" 2>&1 &
AP=$!

ready=0
for _ in $(seq $((READY_SECS * 2))); do
  kill -0 "$AP" 2>/dev/null || break
  if curl -sf -o /dev/null "http://127.0.0.1:$MPORT/readyz"; then ready=1; break; fi
  sleep 0.5
done

if [[ $EXPECT == refuse ]]; then
  if [[ $ready == 1 ]]; then
    echo "FAIL: the agent reported ready on a kernel it must refuse"
    tail -20 "$T/agent.log"; exit 1
  fi
  for _ in $(seq $((READY_SECS * 2))); do kill -0 "$AP" 2>/dev/null || break; sleep 0.5; done
  if kill -0 "$AP" 2>/dev/null; then
    echo "FAIL: the agent neither became ready nor exited"; tail -20 "$T/agent.log"; exit 1
  fi
  wait "$AP"; rc=$?
  tail -20 "$T/agent.log"
  [[ $rc != 0 ]] || { echo "FAIL: the agent exited 0 on a kernel it must refuse"; exit 1; }
  grep -Eq "$REFUSE_RE" "$T/agent.log" || {
    echo "FAIL: exit $rc, but no log line matches REFUSE_RE='$REFUSE_RE'"; exit 1; }
  [[ ! -s $T/agent.jsonl ]] || { echo "FAIL: records exported before the refusal"; exit 1; }
  echo "PASS: refused (exit $rc)"
  exit 0
fi

[[ $ready == 1 ]] || { echo "FAIL: the agent did not become ready"; tail -40 "$T/agent.log"; exit 1; }
python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "$T" >/dev/null 2>&1 &
SP=$!
for _ in $(seq 40); do curl -s -o /dev/null "http://127.0.0.1:$PORT/" && break; sleep 0.25; done
for i in 1 2 3 4 5; do
  curl -s -o /dev/null "http://127.0.0.1:$PORT/kernel-smoke-$i?id=ks$i"
done
sleep 2
kill -INT "$AP"
for _ in $(seq 120); do kill -0 "$AP" 2>/dev/null || break; sleep 0.5; done
kill -0 "$AP" 2>/dev/null && { echo "FAIL: the agent did not stop on SIGINT"; exit 1; }
wait "$AP"; rc=$?
[[ $rc == 0 ]] || { echo "FAIL: the agent exited $rc"; tail -20 "$T/agent.log"; exit 1; }
python3 - "$T/agent.jsonl" <<'EOF'
import json, sys
want = {f"/kernel-smoke-{i}?id=ks{i}" for i in range(1, 6)}
got = {}
for line in open(sys.argv[1]):
    e = json.loads(line)
    if e.get("protocol") == "http1" and e.get("path") in want:
        got.setdefault(e["path"], []).append(e)
missing = sorted(want - set(got))
bad = [p for p, es in got.items() if not all(e.get("method") == "GET" and e.get("status") == 404 for e in es)]
print(f"captured {len(got)}/{len(want)} requests; wrong method/status: {bad}")
sys.exit(1 if missing or bad else 0)
EOF
rc=$?
[[ $rc == 0 ]] || { echo "FAIL: requests missing from the export"; exit 1; }
echo "PASS: loaded and captured"
