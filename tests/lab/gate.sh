#!/usr/bin/env bash
# The lab gate: every kernel-level suite on one lab VM, pass/fail.
#
# Run inside a provisioned lab VM (tests/lab/provision.sh), as a sudo-capable
# user, from a source checkout:
#
#   tests/lab/gate.sh [-b] ART OUT [suite...]
#
#   -b     build every artifact into ART first (the agent with its eBPF
#          object, the scope_attach and unit test binaries, the Go and C
#          fixtures, the foreign BPF objects); without -b ART must hold them
#   ART    artifact directory (see build_artifacts for its contents)
#   OUT    results directory: OUT/logs/SUITE.log per suite, OUT/summary.md
#          (committed as docs/gate-results/<sha>-<kernel>.md), OUT/keep-SUITE
#          (a failed suite's artifacts)
#   suite  default: every suite in SUITES. EXTRA_SUITES (e2e_host e2e_compose
#          integration: docker-based, not kernel-specific) run only when named.
#
# Each suite runs alone (one agent at a time), with a timeout. A suite PASSes
# only when it exits 0 and prints no SKIP for a case the gate requires on
# this kernel; it FAILs on a non-zero exit, a timeout, a required case
# skipped, or anything left behind (agents, netns, containers, bpffs pins,
# k3s). A suite that cannot run here at all is reported SKIP and fails the
# gate unless named in ALLOW_SKIP. The gate exits non-zero unless every
# suite passed. Nothing is retried.
#
# Required cases (scope_attach SKIP lines; override with SCOPE_ATTACH_REQUIRE):
#   ktls_rewrite, relisten  always
#   dedup                   upstream 5.15 or later, or RHEL 9 (attach cookies;
#                           RHEL 9's 5.14 carries them, RHEL 8's 4.18 does not)
#   vrf                     when the vrf module is available (modinfo vrf)
# scope_lab.py's T-12 runs PARTIAL without a BPF map iterator; it fails the
# gate unless ALLOW_PARTIAL names it (scope_lab.py).
#
# The summary is a committable gate result only when the artifacts were
# built with -b from the same clean commit the scripts run from (ART holds
# BUILT_FROM); otherwise it says NOT A GATE RESULT and the gate fails. In a
# source archive without .git, set GATE_SHA to the archive's commit.
#
# Env: VENV (the oracle venv; default /opt/oracle-venv, as provision.sh),
#      TIMEOUT_SCALE (multiply every suite timeout; default 1).
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
SRC=$(cd "$HERE/../.." && pwd)
BUILD=0
[[ ${1:-} == -b ]] && { BUILD=1; shift; }
[[ $# -ge 2 ]] || { sed -n '2,36p' "$0"; exit 2; }
ART=$(realpath -m "$1"); OUT=$(realpath -m "$2"); shift 2
SUITES="matrix unit http modes tls protocols messaging sampling lab overlay scope"
EXTRA_SUITES="e2e_host e2e_compose integration"
REQ=${*:-$SUITES}
VENV=${VENV:-/opt/oracle-venv}
VPY=$VENV/bin/python
SCALE=${TIMEOUT_SCALE:-1}
X=x86_64-unknown-linux-gnu
export PATH=$PATH:/usr/local/go/bin:/usr/sbin:$HOME/.cargo/bin
mkdir -p "$OUT/logs" "$ART"
cd "$SRC" || exit 1

# One python3 >= 3.7 for the oracles that need no third-party module
# (RHEL 8's python3 is 3.6).
PY=
for c in python3 python3.12 python3.11 python3.9 python3.8; do
  if command -v "$c" >/dev/null && "$c" -c 'import sys; sys.exit(sys.version_info < (3, 7))'; then
    PY=$(command -v "$c"); break
  fi
done
[[ -n $PY ]] || { echo "needs python3 >= 3.7" >&2; exit 1; }

ARTIFACTS="panopticon-agent scope_attach agent_unit scope_go_tls go_tls_oracle tcp_repair tcp_repair32
  ktls_drv64 ktls_drv32 foreign_skb.bpf.o sockopt_rewrite.bpf.o sk_storage_count.bpf.o"
build_artifacts() {
  local L=$OUT/build T=${CARGO_TARGET_DIR:-$SRC/target} O=tests/oracle CL step bin
  mkdir -p "$L"
  # The test binaries' paths, from cargo's own build messages.
  exe() { "$PY" -c 'import json, sys
name = sys.argv[1]
for line in sys.stdin:
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and m.get("executable") and m["target"]["name"] == name:
        print(m["executable"])' "$1"; }
  CL=$(command -v clang-18 || command -v clang)
  # Each step must succeed (errexit does not apply inside a function called
  # from `||`): the first failure stops the build.
  run_step() { step=$1; shift; "$@" >>"$L/$step.log" 2>&1 || { echo "FAIL: build step $step (see $L/$step.log)"; return 1; }; }
  # Stale artifacts must not survive a failed build.
  local f
  for f in $ARTIFACTS BUILT_FROM; do rm -f "${ART:?}/$f"; done
  run_step xtask cargo xtask build-ebpf --release || return 1
  run_step agent env RUSTFLAGS="-C target-feature=+crt-static" cargo build -p panopticon-agent --release --target $X || return 1
  run_step agent cp "$T/$X/release/panopticon-agent" "$ART/" || return 1
  RUSTFLAGS="-C target-feature=+crt-static" cargo test --release -p panopticon-agent --test scope_attach \
    --no-run --target $X --message-format=json 2>>"$L/attach.log" >"$L/attach.json" ||
    { echo "FAIL: build step attach (see $L/attach.log)"; return 1; }
  bin=$(exe scope_attach <"$L/attach.json" | tail -1)
  run_step attach cp "$bin" "$ART/scope_attach" || return 1
  RUSTFLAGS="-C target-feature=+crt-static" cargo test --release -p panopticon-agent --bins \
    --no-run --target $X --message-format=json 2>>"$L/unit.log" >"$L/unit.json" ||
    { echo "FAIL: build step unit (see $L/unit.log)"; return 1; }
  bin=$(exe panopticon-agent <"$L/unit.json" | tail -1)
  run_step unit cp "$bin" "$ART/agent_unit" || return 1
  run_step go env CGO_ENABLED=0 go build -o "$ART/scope_go_tls" $O/scope_go_tls.go || return 1
  run_step go env CGO_ENABLED=0 go build -o "$ART/go_tls_oracle" $O/go_tls_oracle.go || return 1
  run_step c gcc -O2 -static -o "$ART/tcp_repair" $O/tcp_repair.c || return 1
  run_step c gcc -O2 -static -m32 -o "$ART/tcp_repair32" $O/tcp_repair.c || return 1
  run_step c gcc -O2 -static -o "$ART/ktls_drv64" $O/ktls_drv.c || return 1
  run_step c gcc -O2 -static -m32 -o "$ART/ktls_drv32" $O/ktls_drv.c || return 1
  run_step bpf "$CL" -O2 -g -target bpf -I/usr/include/$X -c $O/foreign_skb.bpf.c -o "$ART/foreign_skb.bpf.o" || return 1
  run_step bpf "$CL" -O2 -g -target bpf -I/usr/include/$X -c $O/sockopt_rewrite.bpf.c -o "$ART/sockopt_rewrite.bpf.o" || return 1
  mkdir -p "$OUT/inc"
  sudo bpftool btf dump file /sys/kernel/btf/vmlinux format c >"$OUT/inc/vmlinux.h" ||
    { echo "FAIL: bpftool btf dump (bpftool installed? kernel BTF?)"; return 1; }
  run_step bpf "$CL" -O2 -g -target bpf -I"$OUT/inc" -c $O/sk_storage_count.bpf.c -o "$ART/sk_storage_count.bpf.o" || return 1
  (cd "$ART" && sha256sum ./*) >"$OUT/artifacts.sha256"
  # The commit the artifacts were built from (and whether the tree was
  # clean): the summary is only a gate result for that commit.
  echo "$(git -C "$SRC" rev-parse HEAD 2>/dev/null || echo "${GATE_SHA:-unknown}") $(git -C "$SRC" status --porcelain 2>/dev/null | grep -c .)" \
    >"$ART/BUILT_FROM"
}

if [[ $BUILD == 1 ]]; then
  echo "building artifacts into $ART"
  build_artifacts || { echo "FAIL: artifact build (logs in $OUT/build)"; exit 1; }
fi
for f in $ARTIFACTS BUILT_FROM; do
  [[ -e $ART/$f ]] || { echo "FAIL: $ART/$f missing (run with -b)"; exit 1; }
done

kver=$(uname -r)
kmaj=${kver%%.*}; rest=${kver#*.}; kmin=${rest%%[.-]*}
required=${SCOPE_ATTACH_REQUIRE-"ktls_rewrite relisten"}
if [[ -z ${SCOPE_ATTACH_REQUIRE+x} ]]; then
  # Attach cookies: upstream 5.15+, and RHEL 9's 5.14 (backported); not
  # RHEL 8's 4.18 or upstream 5.14 and older.
  rhel_major=$( (. /etc/os-release 2>/dev/null; case " ${ID:-} ${ID_LIKE:-} " in *" rhel "*) echo "${VERSION_ID%%.*}" ;; esac) )
  if (( kmaj > 5 || (kmaj == 5 && kmin >= 15) )) || [[ ${rhel_major:-0} -ge 9 ]]; then required+=" dedup"; fi
  modinfo vrf >/dev/null 2>&1 && required+=" vrf"
fi

leftovers() {
  echo "agents=$(pgrep -c '^(panopticon-agen|scope_attach)') netns=$(ip netns list 2>/dev/null | wc -l)" \
    "containers=$(sudo docker ps -aq 2>/dev/null | wc -l) pins=$(sudo ls /sys/fs/bpf 2>/dev/null | grep -ci panop)" \
    "k3s=$(pgrep -c k3s)"
}
CLEAN="agents=0 netns=0 containers=0 pins=0 k3s=0"
[[ $(leftovers) == "$CLEAN" ]] || { echo "FAIL: the VM is not clean before the gate: $(leftovers)"; exit 1; }

# run_suite SUITE LOG: run one suite; its exit status is the suite's.
run_suite() {
  local s=$1 log=$2 t=$(( 3600 * SCALE ))
  local A=$ART AG=$ART/panopticon-agent
  case $s in
    matrix)
      sudo env PANOPTICON_GO_TLS="$A/scope_go_tls" SOCKOPT_REWRITE_OBJ="$A/sockopt_rewrite.bpf.o" \
        SCOPE_ATTACH_REQUIRE="$required" timeout -k 30 $t \
        "$A/scope_attach" --ignored --nocapture --test-threads=1 >"$log" 2>&1 ;;
    unit) timeout -k 30 $t "$A/agent_unit" >"$log" 2>&1 ;;
    http) sudo env AGENT="$AG" PYTHON=$PY timeout -k 30 $t tests/oracle/run.sh 2000 1234 0.99 >"$log" 2>&1 ;;
    modes)
      # The OTLP sink needs grpcio: the venv's python.
      sudo env PATH="$PATH" AGENT="$AG" PYTHON=$VPY timeout -k 30 $t tests/oracle/run_modes.sh 300 1234 0.99 >"$log" 2>&1 ;;
    tls) sudo env PATH="$PATH" GO="$(command -v go)" AGENT="$AG" PYTHON=$PY timeout -k 30 $t \
        tests/oracle/run_tls.sh 500 1234 0.99 >"$log" 2>&1 ;;
    protocols) sudo env PATH="$VENV/bin:$PATH" AGENT="$AG" PYTHON=$VPY timeout -k 30 $t \
        tests/oracle/run_protocols.sh 500 7 0.99 >"$log" 2>&1 ;;
    messaging) sudo env PATH="$VENV/bin:$PATH" AGENT="$AG" PYTHON=$VPY timeout -k 30 $t \
        tests/oracle/run_messaging.sh 500 7 0.99 >"$log" 2>&1 ;;
    sampling) sudo env AGENT="$AG" PYTHON=$PY timeout -k 30 $t tests/oracle/run_sampling.sh 600 1234 0.99 >"$log" 2>&1 ;;
    lab) sudo env AGENT="$AG" OUT="$OUT/lab" HELPERS="$A" ALLOW_PARTIAL="${ALLOW_PARTIAL:-}" \
        timeout -k 30 $(( t * 3 / 2 )) "$PY" tests/oracle/scope_lab.py all >"$log" 2>&1 ;;
    overlay) sudo env AGENT="$AG" ORACLE="$A/go_tls_oracle" PYTHON=$PY timeout -k 30 $t \
        tests/oracle/run_overlay.sh 300 42 0.99 >"$log" 2>&1
      local rc=$?
      sudo docker images -q panopticon-overlay-oracle | xargs -r sudo docker rmi -f >/dev/null 2>&1
      return $rc ;;
    scope) sudo rm -rf "$OUT/scope"
      # No scenario: run_scope.sh runs this host's whole gate set, k8s included.
      sudo env AGENT="$AG" PY=$PY GO_TLS="$A/scope_go_tls" KTLS_DRV="$A" FOREIGN_OBJ="$A/foreign_skb.bpf.o" \
        timeout -k 30 $(( t * 3 )) tests/oracle/run_scope.sh "$OUT/scope" >"$log" 2>&1 ;;
    e2e_host) timeout -k 30 $t bash tests/e2e/run_tests_host.sh >"$log" 2>&1 ;;
    e2e_compose) sudo timeout -k 30 $t bash tests/e2e/run_tests.sh >"$log" 2>&1 ;;
    integration) sudo timeout -k 30 $t bash tests/integration/runner.sh >"$log" 2>&1 ;;
    *) echo "unknown suite $s" >"$log"; return 2 ;;
  esac
}

# keep_artifacts LOG RC: a failed suite's runner directory ("artifacts: DIR")
# is kept as OUT/keep-SUITE; a passed one's is removed.
keep_artifacts() {
  local d
  d=$(sed -n 's/^artifacts: //p' "$1" | tail -1)
  [[ -n $d && -d $d ]] || return 0
  if [[ $2 == 0 ]]; then sudo rm -rf "$d"; else
    sudo rm -rf "$OUT/keep-$3"; sudo mv "$d" "$OUT/keep-$3"; sudo chmod -R a+rX "$OUT/keep-$3"
  fi
}

# Without .git (a source archive), GATE_SHA names the archive's commit.
sha=$(git -C "$SRC" rev-parse HEAD 2>/dev/null || echo "${GATE_SHA:-unknown}")
dirty=$(git -C "$SRC" status --porcelain 2>/dev/null | grep -c . || true)
read -r built_sha built_dirty <"$ART/BUILT_FROM"
# A committable result needs artifacts built (-b) from this clean HEAD, and
# the scripts run from that same tree.
committable=1
[[ $sha != unknown && $built_sha == "$sha" && $built_dirty == 0 && $dirty == 0 ]] || committable=0
. /etc/os-release 2>/dev/null
{
  echo "# Lab gate: ${sha}"
  echo
  echo "- Kernel: $kver (${PRETTY_NAME:-unknown OS})"
  echo "- Source: $sha$([[ $dirty != 0 ]] && echo " (+$dirty uncommitted changes)")"
  echo "- Artifacts built from: $built_sha$([[ $built_dirty != 0 ]] && echo " (+$built_dirty uncommitted changes)")"
  if [[ $committable == 0 ]]; then
    echo "- NOT A GATE RESULT: the artifacts were not built from this clean HEAD (rebuild with -b on a clean checkout); do not commit this summary"
  fi
  echo "- Date: $(date -u +%Y-%m-%dT%H:%MZ)"
  echo "- Required scope_attach cases: $required"
  echo "- run_scope.sh scenarios: $(tests/oracle/run_scope.sh "$OUT/scope-list" --list 2>/dev/null)"
  echo
  echo "| Suite | Result | Time | Notes |"
  echo "|---|---|---|---|"
} >"$OUT/summary.md"

fail=0
for s in $REQ; do
  case " $SUITES $EXTRA_SUITES " in *" $s "*) ;; *) echo "unknown suite $s"; fail=1; continue ;; esac
  log=$OUT/logs/$s.log
  echo "$(date +%T) ==== $s"
  start=$(date +%s)
  run_suite "$s" "$log"; rc=$?
  secs=$(( $(date +%s) - start ))
  keep_artifacts "$log" "$rc" "$s"
  notes=()
  result=PASS
  [[ $rc == 124 || $rc == 137 ]] && notes+=("timed out")
  [[ $rc != 0 ]] && { result=FAIL; notes+=("exit $rc"); }
  # Visible skips: every SKIP / PARTIAL line, required or not.
  skips=$(grep -E '^SKIP |PARTIAL|required case .* skipped' "$log" | sort -u | head -8 | tr '\n' ';')
  [[ -n $skips ]] && notes+=("skips: $skips")
  grep -q 'required case .* skipped' "$log" && { result=FAIL; notes+=("a required case skipped"); }
  left=$(leftovers)
  if [[ $left != "$CLEAN" ]]; then result=FAIL; notes+=("left behind: $left"); fi
  [[ $result == PASS ]] || fail=1
  echo "| $s | $result | ${secs}s | ${notes[*]:-} |" >>"$OUT/summary.md"
  echo "$(date +%T) $s: $result (${secs}s) ${notes[*]:-}"
  if [[ $left != "$CLEAN" ]]; then
    echo "STOP: the VM is not clean after $s; later suites would not be independent"
    for r in $REQ; do
      [[ $r == "$s" ]] && { stop=1; continue; }
      [[ -n ${stop:-} ]] && echo "| $r | NOT RUN | | the VM was left dirty by $s |" >>"$OUT/summary.md"
    done
    break
  fi
done
for s in $SUITES; do
  case " $REQ " in *" $s "*) ;; *)
    if [[ " ${ALLOW_SKIP:-} " == *" $s "* ]]; then
      echo "| $s | SKIP | | not run (allowed by ALLOW_SKIP) |" >>"$OUT/summary.md"
    else
      echo "| $s | SKIP | | not run: fails the gate (name it in ALLOW_SKIP to allow) |" >>"$OUT/summary.md"
      fail=1
    fi ;;
  esac
done
echo >>"$OUT/summary.md"
echo "Gate: $([[ $fail == 0 ]] && echo PASS || echo FAIL)$([[ $committable == 0 ]] && echo " (not committable: artifacts not built from this clean HEAD)")" >>"$OUT/summary.md"
[[ $committable == 1 ]] || fail=1
cat "$OUT/summary.md"
exit $fail
